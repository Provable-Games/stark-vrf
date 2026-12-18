//! The suite `ECVRF-STARK-POSEIDON-SSWU-V1` (the specification, `docs/SPEC.md`) on the
//! constant-time core: its domain-separation tags, its hashes, prove and verify. The crate's
//! public API converts felts at the boundary and calls these.
//!
//! **Prove** meets section 16.6: no branch and no memory index depends on `x`, `k`, alpha's
//! value, or the proof before it is released, and the multiplications by `x` and `k` are
//! blinded. It runs straight through, and branches at the end on two public outcomes: a nonce
//! out of range (section 8), and a failed self-check, which only a fault causes. Its
//! verification of its own proof (section 11, step 10) runs verify's checks, which are
//! constant time (see [`verify_checks`]), as masks.
//!
//! alpha's felts arrive as their canonical 32 big-endian bytes (anything that borrows as
//! `[u8; 32]`, the public `Felt` included), read with [`Fp::from_bytes_be_checked`] in
//! constant time.

use core::borrow::Borrow;

use rand_core::CryptoRng;

use super::dit::DitGuard;
use super::field::{fp_to_fs, fs_to_fp, Fp, Fs};
use super::ladder::{ct_mul_blinded, Blinding};
use super::map::{map_to_curve_checked, map_to_curve_ct};
use super::point::{Affine, Proj, GENERATOR};
use super::poseidon::Hasher;
use super::secret::SecretScalar;

/// The suite string (the specification, section 4).
#[cfg(test)]
pub(crate) const SUITE_STRING: &str = "ECVRF-STARK-POSEIDON-SSWU-V1";
/// `DST(t) = short_string(SUITE_STRING || byte(t))`, one felt per hash (section 4).
pub(crate) const DST_H2C: Fp =
    Fp::from_hex("45435652462d535441524b2d504f534549444f4e2d535357552d563101");
pub(crate) const DST_CHALLENGE: Fp =
    Fp::from_hex("45435652462d535441524b2d504f534549444f4e2d535357552d563102");
pub(crate) const DST_BETA: Fp =
    Fp::from_hex("45435652462d535441524b2d504f534549444f4e2d535357552d563103");
pub(crate) const DST_NONCE: Fp =
    Fp::from_hex("45435652462d535441524b2d504f534549444f4e2d535357552d563104");

/// The errors of the suite (the specification, section 14): the verifier's five, identical to
/// the Cairo verifier's, then the prover's and the key's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(
    clippy::enum_variant_names,
    reason = "the specification's names, the Cairo verifier's too"
)]
pub enum Error {
    /// `verify`: the public key is not a point of the curve (section 12, step 1).
    InvalidPublicKey,
    /// `verify`: the proof's Gamma is not a point of the curve (step 2).
    InvalidPoint,
    /// `verify`: the proof's `s` is at or above the group order `n` (step 3).
    InvalidScalar,
    /// `verify`: the proof's square-root hint fits neither branch of the map, or is not the
    /// canonical one (step 4; section 6.3).
    InvalidHint,
    /// `verify`: `U` or `V` is the identity, or the challenge differs (steps 5 to 7).
    ProofVerificationError,
    /// A secret key that is 0 or at least `n`.
    InvalidSecretKey,
    /// `prove`: the nonce hash is 0 or at least `n` (section 8; probability about
    /// `2^-124.8`). `prove` is deterministic, so it refuses this key and input every time;
    /// `verify` doesn't check how a nonce was made, so a proof made with another nonce would
    /// still verify.
    NonceOutOfRange,
    /// `prove`: the proof just made did not verify (section 11, step 10), which only a fault
    /// causes. The proof is not released.
    SelfCheckFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::InvalidPublicKey => "invalid public key",
            Error::InvalidPoint => "invalid proof point",
            Error::InvalidScalar => "proof scalar out of range",
            Error::InvalidHint => "invalid square-root hint",
            Error::ProofVerificationError => "couldn't verify proof",
            Error::InvalidSecretKey => "invalid secret key",
            Error::NonceOutOfRange => "nonce out of range",
            Error::SelfCheckFailed => "the proof failed its own verification",
        })
    }
}

impl std::error::Error for Error {}

/// A proof, `(Gamma, c, s, hint)` (the specification, section 5).
#[derive(Clone, Copy)]
pub(crate) struct ProofParts {
    pub(crate) gamma: Affine,
    pub(crate) c: Fp,
    pub(crate) s: Fp,
    pub(crate) hint: Fp,
}

impl ProofParts {
    /// Overwrites every field in a way the compiler keeps: a proof that is not released.
    pub(crate) fn wipe(&mut self) {
        self.gamma.wipe();
        self.c.wipe();
        self.s.wipe();
        self.hint.wipe();
    }
}

/// The felt of canonical bytes.
#[inline]
fn felt<A: Borrow<[u8; 32]>>(a: &A) -> Fp {
    Fp::from_bytes_be_checked(a.borrow()).0
}

/// `u = Hash(DST_H2C, Y.x, Y.y, alpha...)` (section 6.1).
pub(crate) fn hash_to_field<A: Borrow<[u8; 32]>>(y: &Affine, alpha: &[A]) -> Fp {
    let mut h = Hasher::new();
    h.update(&DST_H2C).update(&y.x).update(&y.y);
    for a in alpha {
        h.update(&felt(a));
    }
    h.finalize()
}

/// `c = Hash(DST_CHALLENGE, Y, H, Gamma, U, V)` (section 9). In test builds, the value set in
/// `CHALLENGE` (a test-only thread-local) stands in for the hash, in prove and in verify's
/// checks alike.
pub(crate) fn challenge(y: &Affine, h: &Affine, gamma: &Affine, u: &Affine, v: &Affine) -> Fp {
    #[cfg(test)]
    if let Some(c) = CHALLENGE.with(|c| c.get()) {
        return c;
    }
    let mut hs = Hasher::new();
    hs.update(&DST_CHALLENGE);
    for p in [y, h, gamma, u, v] {
        hs.update(&p.x).update(&p.y);
    }
    hs.finalize()
}

/// `beta = Hash(DST_BETA, Gamma.x, Gamma.y)` (section 10). Internal: beta is defined only on a
/// proof that verified, so only `prove` and `verify` return it.
pub(crate) fn proof_to_hash(gamma: &Affine) -> Fp {
    let mut h = Hasher::new();
    h.update(&DST_BETA).update(&gamma.x).update(&gamma.y);
    h.finalize()
}

/// `s * P - c * Q`, for felts `s` and `c` (each acts as its value mod `n`): `U = s G - c Y`
/// and `V = s H - c Gamma` (section 12, steps 5 and 6). Its products are wiped: the prover
/// runs this on its own proof before it releases it.
pub(crate) fn sub_mul(s: &Fp, p: &Affine, c: &Fp, q: &Affine) -> Proj {
    let mut sp = super::ladder::mul_public(p, s);
    let mut cq = super::ladder::mul_public(q, c);
    let mut minus_cq = cq.neg();
    let out = Proj::add(&sp, &minus_cq);
    sp.wipe();
    cq.wipe();
    minus_cq.wipe();
    out
}

/// Step 7's comparison of the proof's `c` with the recomputed `c'`: as felts, not mod `n`.
/// All ones if equal.
pub(crate) fn challenge_matches(c: &Fp, c_prime: &Fp) -> u64 {
    c.eq_mask(c_prime)
}

/// The checks of verify (the specification, section 12), each a mask that is all ones if it
/// passed, and beta.
pub(crate) struct Checks {
    public_key: u64,
    gamma: u64,
    scalar: u64,
    hint: u64,
    u: u64,
    v: u64,
    challenge: u64,
    pub(crate) beta: Fp,
}

impl Checks {
    /// The first check that failed, in the order of section 12, or beta.
    pub(crate) fn result(&self) -> Result<Fp, Error> {
        if self.public_key != !0 {
            return Err(Error::InvalidPublicKey);
        }
        if self.gamma != !0 {
            return Err(Error::InvalidPoint);
        }
        if self.scalar != !0 {
            return Err(Error::InvalidScalar);
        }
        if self.hint != !0 {
            return Err(Error::InvalidHint);
        }
        if self.u & self.v & self.challenge != !0 {
            return Err(Error::ProofVerificationError);
        }
        Ok(self.beta)
    }

    /// All ones if every check passed.
    pub(crate) fn passed(&self) -> u64 {
        self.public_key & self.gamma & self.scalar & self.hint & self.u & self.v & self.challenge
    }
}

/// Every check of verify, in constant time: each runs on every input, whatever an earlier one
/// gave (on values that are then meaningless, but never a panic), and none branches on its
/// inputs, since the prover runs them on its own proof before releasing it (section 16.6).
/// [`Checks::result`] then reports the first failure, which gives the result of section 12's
/// early returns. What it derives on the way (`s mod n`, `u`, `H`, `U`, `V`, `c'`) is wiped
/// before it returns, since the prover's proof is not yet released.
pub(crate) fn verify_checks<A: Borrow<[u8; 32]>>(
    y: &Affine,
    alpha: &[A],
    proof: &ProofParts,
) -> Checks {
    // 1. and 2. With cofactor 1, every point of the curve other than O is valid, and O has
    // no affine encoding.
    let public_key = y.on_curve_mask();
    let gamma = proof.gamma.on_curve_mask();
    // 3. s < n
    let (mut s_mod_n, scalar) = fp_to_fs(&proof.s);
    s_mod_n.wipe();
    // 4. u, and H from the hint
    let mut u = hash_to_field(y, alpha);
    let mut h = map_to_curve_checked(&u, &proof.hint);
    // 5. and 6.
    let mut u_proj = sub_mul(&proof.s, &GENERATOR, &proof.c, y);
    let mut v_proj = sub_mul(&proof.s, &h.point, &proof.c, &proof.gamma);
    let (mut u_point, u_identity) = u_proj.to_affine_masked();
    let (mut v_point, v_identity) = v_proj.to_affine_masked();
    // 7.
    let mut c_prime = challenge(y, &h.point, &proof.gamma, &u_point, &v_point);
    let checks = Checks {
        public_key,
        gamma,
        scalar,
        hint: h.ok,
        u: !u_identity,
        v: !v_identity,
        challenge: challenge_matches(&proof.c, &c_prime),
        beta: proof_to_hash(&proof.gamma),
    };
    u.wipe();
    h.point.wipe();
    u_proj.wipe();
    v_proj.wipe();
    u_point.wipe();
    v_point.wipe();
    c_prime.wipe();
    checks
}

/// `ECVRF_verify(Y, alpha, pi)` (section 12): beta, or the first check that failed. Never
/// panics.
pub(crate) fn verify<A: Borrow<[u8; 32]>>(
    y: &Affine,
    alpha: &[A],
    proof: &ProofParts,
) -> Result<Fp, Error> {
    verify_checks(y, alpha, proof).result()
}

/// Section 8's range check on `k_int`: the nonce `k`, into the caller's `k` (an
/// out-parameter, so that the secret is not moved), and a mask that is all ones if `k_int` is
/// in `[1, n)`.
pub(crate) fn nonce_range(k_int: &Fp, k: &mut SecretScalar) -> u64 {
    let (mut v, below) = fp_to_fs(k_int);
    let ok = below & !v.is_zero_mask();
    k.set(&v);
    v.wipe();
    ok
}

/// The nonce (section 8): `k_int = Hash(DST_NONCE, x, H.x, H.y)`, range-checked by
/// [`nonce_range`] into `k`. The hasher's state, from which `x` can be computed, is wiped in
/// place by [`Hasher::finalize`].
pub(crate) fn nonce(x: &Fs, h: &Affine, k: &mut SecretScalar) -> u64 {
    let mut xf = fs_to_fp(x);
    let mut hs = Hasher::new();
    hs.update(&DST_NONCE).update(&xf).update(&h.x).update(&h.y);
    xf.wipe();
    let mut k_int = hs.finalize();
    let ok = nonce_range(&k_int, k);
    k_int.wipe();
    ok
}

/// `s = (k + c x) mod n`, with `c` a felt: its integer value, which acts as `c mod n` (section
/// 11, step 7).
pub(crate) fn scalar_s(k: &Fs, c: &Fp, x: &Fs) -> Fs {
    let (mut cn, _) = fp_to_fs(c);
    let mut cx = cn.mul(x);
    let s = k.add(&cx);
    cn.wipe();
    cx.wipe();
    s
}

/// A fault to inject into [`prove_guarded`], for the tests of its self-check: set for the
/// calling thread (tests run on several), taken by the next proof. Test builds only.
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(crate) enum Fault {
    /// `V` is corrupted before it is hashed into the challenge: the fault attack of section
    /// 16.5 on a deterministic nonce.
    V,
    /// Gamma is corrupted after the challenge.
    Gamma,
    /// `s` is corrupted after it is computed.
    S,
    /// The nonce hash is `n`, out of range: `k = 0`, so `U = V = O`, and the self-check fails
    /// as well.
    Nonce,
    /// The nonce hash is `n + 1`, out of range: `k = 1`, so the proof verifies, and only the
    /// range check refuses it.
    NonceAboveN,
    /// beta is corrupted after it is computed, the proof left as it is.
    Beta,
}

#[cfg(test)]
thread_local!(pub(crate) static FAULT: core::cell::Cell<Option<Fault>> = const { core::cell::Cell::new(None) });

// Test builds: whether the proof and beta that the last failed `prove_guarded` on this
// thread held were all zeros after its wipes, observed in place just before it returned.
#[cfg(test)]
thread_local!(pub(crate) static FAILED_PROOF_WIPED: core::cell::Cell<Option<bool>> = const { core::cell::Cell::new(None) });

// Test builds: a challenge that `challenge` returns in place of the hash, on this thread, so
// that the tests can prove and verify with a challenge the hash gives only with negligible
// probability (0, or at or above n), as the reference's own checks do.
#[cfg(test)]
thread_local!(pub(crate) static CHALLENGE: core::cell::Cell<Option<Fp>> = const { core::cell::Cell::new(None) });

#[cfg(test)]
fn fault(f: Fault) -> bool {
    FAULT.with(|c| match c.get() {
        Some(g) if core::mem::discriminant(&g) == core::mem::discriminant(&f) => {
            c.set(None);
            true
        }
        _ => false,
    })
}

/// `ECVRF_prove(x, alpha)` (section 11) for the key `x` and its public key `Y = x G`: the
/// proof and beta. With PSTATE.DIT set for its duration on aarch64 (see [`super::dit`]). The
/// RNG only blinds the multiplications by `x` and `k`: the outputs are a function of `x` and
/// alpha alone.
pub(crate) fn prove<R: CryptoRng + ?Sized, A: Borrow<[u8; 32]>>(
    x: &SecretScalar,
    y: &Affine,
    alpha: &[A],
    rng: &mut R,
) -> Result<(ProofParts, Fp), Error> {
    let _dit = DitGuard::new();
    prove_guarded(x, y, alpha, rng)
}

/// [`prove`]'s work, under its DIT guard. Never inlined, so that the assembly check can tell
/// the guard's switch from the work it guards.
///
/// It draws all of its randomness first, the blinding of its three multiplications: the RNG
/// is the caller's, and if it panics, nothing derived from `x` or alpha exists yet to be left
/// unwiped. Nothing after that calls the RNG. Then every value it derives is wiped on both
/// ways out, but the proof and beta it releases: the nonce `k` when it is dropped, the
/// blinding values when they are used, the others explicitly.
#[inline(never)]
pub(crate) fn prove_guarded<R: CryptoRng + ?Sized, A: Borrow<[u8; 32]>>(
    x: &SecretScalar,
    y: &Affine,
    alpha: &[A],
    rng: &mut R,
) -> Result<(ProofParts, Fp), Error> {
    let mut blind_gamma = Blinding::draw(rng);
    let mut blind_u = Blinding::draw(rng);
    let mut blind_v = Blinding::draw(rng);
    // 1. and 2.
    let mut u = hash_to_field(y, alpha);
    let (mut h, mut hint) = map_to_curve_ct(&u);
    // 4. k, and whether it is in [1, n). Out of range (probability about 2^-124.8), the steps
    // below run on k anyway, and prove fails at the end, so that nothing here branches on it.
    // (in test builds, the fault injection below takes it over)
    let mut k = SecretScalar::new(Fs::ZERO);
    let k_ok = nonce(x.expose(), &h, &mut k);
    #[cfg(test)]
    let k_ok = {
        let n = Fp::from_canonical(&<super::field::StarkN as super::field::Modulus>::M);
        if fault(Fault::Nonce) {
            nonce_range(&n, &mut k)
        } else if fault(Fault::NonceAboveN) {
            nonce_range(&n.add(&Fp::ONE), &mut k)
        } else {
            k_ok
        }
    };
    // 3. and 5. The identity, which only a zero scalar gives (x never is, and k only when out
    // of range), comes out as (0, 0), off the curve, and fails the self-check.
    let (mut gamma, _) = ct_mul_blinded(&h, x.expose(), &mut blind_gamma);
    let (mut u_point, _) = ct_mul_blinded(&GENERATOR, k.expose(), &mut blind_u);
    let (mut v_point, _) = ct_mul_blinded(&h, k.expose(), &mut blind_v);
    #[cfg(test)]
    if fault(Fault::V) {
        v_point.x = v_point.x.add(&Fp::ONE);
    }
    // 6. to 9.
    let mut c = challenge(y, &h, &gamma, &u_point, &v_point);
    let mut s = scalar_s(k.expose(), &c, x.expose());
    k.wipe();
    let mut proof = ProofParts {
        gamma,
        c,
        s: fs_to_fp(&s),
        hint,
    };
    // the proof holds the only copies now
    gamma.wipe();
    c.wipe();
    s.wipe();
    hint.wipe();
    u_point.wipe();
    v_point.wipe();
    let mut beta = proof_to_hash(&proof.gamma);
    #[cfg(test)]
    if fault(Fault::Beta) {
        beta = beta.add(&Fp::ONE);
    }
    #[cfg(test)]
    if fault(Fault::Gamma) {
        proof.gamma.y = proof.gamma.y.neg();
    }
    #[cfg(test)]
    if fault(Fault::S) {
        proof.s = proof.s.add(&Fp::ONE);
    }
    // 10. The proof must verify, with this beta, before it is released.
    let mut checks = verify_checks(y, alpha, &proof);
    let verified = checks.passed() & checks.beta.eq_mask(&beta);
    checks.beta.wipe();
    u.wipe();
    h.wipe();
    if (k_ok & verified) != !0 {
        // nothing is released
        proof.wipe();
        beta.wipe();
        #[cfg(test)]
        FAILED_PROOF_WIPED.with(|w| {
            let p = &proof;
            let zero = [p.gamma.x, p.gamma.y, p.c, p.s, p.hint, beta]
                .iter()
                .all(|v| v.montgomery() == [0; 4]);
            w.set(Some(zero));
        });
        return Err(if k_ok != !0 {
            Error::NonceOutOfRange
        } else {
            Error::SelfCheckFailed
        });
    }
    Ok((proof, beta))
}
