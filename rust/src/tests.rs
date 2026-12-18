//! Tests of the public API beyond the vectors (`vectors.rs`): round trips, determinism and
//! RNG invariance, tampering by exact error, the self-check under injected faults, key
//! handling (validity, the cached public key, wiping, no heap copies), and a verify that never
//! panics.

use ark_ec::{short_weierstrass::SWCurveConfig, CurveGroup};
use ark_ff::{BigInteger, PrimeField};
use proptest::prelude::*;
use rand_core::{TryCryptoRng, TryRng};

use crate::ct::test_support::{allocations, ConstRng, ScalarField, StarkCurve, TestRng};
use crate::ct::vrf::{Fault, CHALLENGE, FAILED_PROOF_WIPED, FAULT};
use crate::{verify, Error, Felt, Point, Proof, SecretKey};

const N: &str = "0x800000000000010ffffffffffffffffb781126dcae7b2321e66a241adc64d2f";
const P_MINUS_1: &str = "0x800000000000011000000000000000000000000000000000000000000000000";

fn felt(s: &str) -> Felt {
    Felt::from_hex(s).unwrap()
}

/// `a + b` as felts, or `None` if the integer sum is `p` or more.
fn add(a: &Felt, b: &Felt) -> Option<Felt> {
    let (a, b) = (a.to_bytes_be(), b.to_bytes_be());
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let t = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = t as u8;
        carry = t >> 8;
    }
    (carry == 0).then(|| Felt::from_bytes_be(&out)).flatten()
}

/// `p - a` for `a != 0`: the felt negation.
fn neg(a: &Felt) -> Felt {
    Felt::from_fp(&a.to_fp().neg())
}

fn key(x: u64) -> SecretKey {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&x.to_be_bytes());
    SecretKey::from_bytes_be(&b, &mut TestRng(x)).unwrap()
}

fn alpha(len: usize, seed: u64) -> Vec<Felt> {
    let mut r = TestRng(seed);
    (0..len).map(|_| random_felt(&mut r)).collect()
}

/// A felt below `2^251`, from 32 random bytes.
fn random_felt(r: &mut TestRng) -> Felt {
    let mut b = r.bytes32();
    b[0] &= 0x07;
    Felt::from_bytes_be(&b).unwrap()
}

/// An RNG that returns zeros for its first `zeros` bytes, then ones.
struct ZerosThenOnes(usize);

impl TryRng for ZerosThenOnes {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for b in dst {
            *b = u8::from(self.0 == 0);
            self.0 = self.0.saturating_sub(1);
        }
        Ok(())
    }
}

impl TryCryptoRng for ZerosThenOnes {}

/// The specification's example, section 18: `x = 190`, `alpha = [42]`.
#[test]
fn the_specification_example() {
    let k = key(190);
    let y = k.public_key();
    assert_eq!(
        y.x.to_string(),
        "0x5733e5c2c8030bc06888747525b1a1f0242ca770c9387b58a4529df0ca55499"
    );
    let (proof, beta) = k.prove(&[Felt::from(42u64)], &mut TestRng(1)).unwrap();
    assert_eq!(
        proof.c.to_string(),
        "0x480e9b7a7a56de1d6281d5f1cbfa52c85ad69a8a561be9af200b2fe612225f0"
    );
    assert_eq!(
        proof.sqrt_ratio_hint.to_string(),
        "0x588c8a5780970dc18076002669372cbfbe882d07c87cba4e9ec493cdb3e755d"
    );
    assert_eq!(
        beta.to_string(),
        "0x42ee9d8816dea04135cf504ea15e91c4112729171b62278c185a63d3d861f64"
    );
    assert_eq!(verify(&y, &[Felt::from(42u64)], &proof), Ok(beta));
}

/// Keys are integers in `[1, n)`: 0, `n`, `n + 1`, `p - 1` and `2^256 - 1` are refused, and 1
/// and `n - 1` accepted.
#[test]
fn secret_keys_are_from_1_to_n_minus_1() {
    let n = felt(N).to_bytes_be();
    let mut n1 = n;
    n1[31] += 1;
    for b in [[0u8; 32], n, n1, felt(P_MINUS_1).to_bytes_be(), [0xff; 32]] {
        assert_eq!(
            SecretKey::from_bytes_be(&b, &mut TestRng(1)).err(),
            Some(Error::InvalidSecretKey)
        );
    }
    let mut nm1 = n;
    nm1[31] -= 1;
    for b in [Felt::ONE.to_bytes_be(), nm1] {
        let k = SecretKey::from_bytes_be(&b, &mut TestRng(1)).unwrap();
        let (p, beta) = k.prove(&[], &mut TestRng(2)).unwrap();
        assert_eq!(verify(&k.public_key(), &[], &p), Ok(beta));
    }
}

/// The public key is arkworks' `x G`, for keys from bytes and generated ones.
#[test]
fn the_public_key_is_x_g() {
    let mut r = TestRng(3);
    for _ in 0..4 {
        let x = r.field::<ScalarField>();
        let b: [u8; 32] = x.into_bigint().to_bytes_be().try_into().unwrap();
        let k = SecretKey::from_bytes_be(&b, &mut r).unwrap();
        let want = (StarkCurve::GENERATOR * x).into_affine();
        let y = k.public_key();
        assert_eq!(
            y.x.to_bytes_be().to_vec(),
            want.x.into_bigint().to_bytes_be()
        );
        assert_eq!(
            y.y.to_bytes_be().to_vec(),
            want.y.into_bigint().to_bytes_be()
        );
        let g = SecretKey::generate(&mut r);
        let gx = ScalarField::from_be_bytes_mod_order(&g.x.expose().to_bytes_be());
        let want = (StarkCurve::GENERATOR * gx).into_affine();
        assert_eq!(
            g.public_key().x.to_bytes_be().to_vec(),
            want.x.into_bigint().to_bytes_be()
        );
    }
}

/// `generate` draws 64 bytes and reduces them mod `n`: one draw of `00..01` gives 1; a draw
/// that reduces to 0 is drawn again.
#[test]
fn generate_reduces_64_bytes_and_redraws_zero() {
    let k = SecretKey::generate(&mut ZerosThenOnes(63));
    assert_eq!(k.x.expose().to_bytes_be(), Felt::ONE.to_bytes_be());
    // the first 64 bytes are zero: redrawn; the next 64 (ones, then the blinding) are not
    let k = SecretKey::generate(&mut ZerosThenOnes(64));
    let ones = crate::ct::secret::reduce_entropy(&[1u8; 64]);
    assert_eq!(k.x.expose().to_bytes_be(), ones.to_bytes_be());
}

/// `generate` makes exactly 4 draws: three zero draws, then `00..01`, give the key 1; four
/// zero draws panic.
#[test]
fn generate_makes_four_draws() {
    let k = SecretKey::generate(&mut ZerosThenOnes(3 * 64 + 63));
    assert_eq!(k.x.expose().to_bytes_be(), Felt::ONE.to_bytes_be());
    let fourth = std::panic::catch_unwind(|| SecretKey::generate(&mut ZerosThenOnes(4 * 64)));
    assert!(fourth.is_err());
}

/// An RNG that returns only zeros makes every draw 0: `generate` panics rather than hang.
#[test]
#[should_panic(expected = "reduce to 0 mod n")]
fn generate_panics_on_an_all_zero_rng() {
    SecretKey::generate(&mut ConstRng(0));
}

/// Proofs are deterministic, and the RNG never changes a key or a proof: two RNGs and the
/// broken ones that return always 0, always 1 and always all ones give the same public key,
/// proof and beta.
#[test]
fn the_rng_never_changes_an_output() {
    let mut b = [0u8; 32];
    b[1] = 0x5a;
    b[31] = 7;
    let alpha = alpha(3, 4);
    let reference = SecretKey::from_bytes_be(&b, &mut TestRng(1)).unwrap();
    let want = reference.prove(&alpha, &mut TestRng(1)).unwrap();
    assert_eq!(reference.prove(&alpha, &mut TestRng(1)).unwrap(), want);
    let mut rngs: Vec<Box<dyn rand_core::CryptoRng>> = vec![
        Box::new(TestRng(2)),
        Box::new(ConstRng(0)),
        Box::new(ConstRng(1)),
        Box::new(ConstRng(u64::MAX)),
    ];
    for (i, rng) in rngs.iter_mut().enumerate() {
        let k = SecretKey::from_bytes_be(&b, rng.as_mut()).unwrap();
        assert_eq!(k.public_key(), reference.public_key(), "rng {i}");
        assert_eq!(k.prove(&alpha, rng.as_mut()).unwrap(), want, "rng {i}");
    }
}

/// The challenge is any felt, compared as a felt (section 9). With the challenge hash replaced
/// (test builds only) by one that returns 0, n or n + 1, prove makes a proof with that `c`
/// (x = 190, alpha = [42], the reference's `check_high_challenges`: the same `s` and beta);
/// verify accepts it, and rejects it when the hash returns an alias, equal mod n but not as a
/// felt (n, 0 and 1). The suite's hash rejects each too.
#[test]
fn the_challenge_is_compared_as_a_felt() {
    let k = key(190);
    let pk = k.public_key();
    let alpha = [Felt::from(42u64)];
    let n = felt(N);
    let s = felt("0x7d1e8ea84101206b273180e65c9d228575200bd8521d9b6d6736607f21d0b56");
    let s_n_plus_1 = felt("0x7d1e8ea84101206b273180e65c9d228575200bd8521d9b6d6736607f21d0c14");
    let beta = felt("0x42ee9d8816dea04135cf504ea15e91c4112729171b62278c185a63d3d861f64");
    let set = |c: Option<Felt>| CHALLENGE.with(|cell| cell.set(c.map(|c| c.to_fp())));
    // (c, the reference's s, an alias of c)
    let cases = [
        (Felt::ZERO, s, n),
        (n, s, Felt::ZERO),
        (add(&n, &Felt::ONE).unwrap(), s_n_plus_1, Felt::ONE),
    ];
    for (c, want_s, alias) in cases {
        set(Some(c));
        let (proof, b) = k.prove(&alpha, &mut TestRng(1)).unwrap();
        assert_eq!((proof.c, proof.s, b), (c, want_s, beta), "c = {c}");
        assert_eq!(verify(&pk, &alpha, &proof), Ok(beta), "c = {c}");
        set(Some(alias));
        assert_eq!(
            verify(&pk, &alpha, &proof),
            Err(Error::ProofVerificationError),
            "c = {c}, hashed {alias}"
        );
        set(None);
        assert_eq!(
            verify(&pk, &alpha, &proof),
            Err(Error::ProofVerificationError),
            "c = {c}, the suite's hash"
        );
    }
}

/// A valid proof, with each of its fields changed as section 13 lists, gives exactly its
/// error: the negated hint, `hint + 1` and `hint = 0` give `InvalidHint`; `s = n`, `n + 1` and
/// `p - 1` give `InvalidScalar`; `c + 1` and `-Gamma` give `ProofVerificationError` (a `c` equal
/// mod n is `the_challenge_is_compared_as_a_felt`'s); an off-curve Gamma `InvalidPoint`; an off-curve key
/// `InvalidPublicKey`; a changed, extended or truncated alpha `InvalidHint` (the hint is that
/// of another `u`).
#[test]
fn each_tampering_gives_its_error() {
    let mut r = TestRng(5);
    for i in 0..16u64 {
        let k = key(1000 + i);
        let pk = k.public_key();
        let alpha = alpha((i % 4) as usize + 1, i);
        let (p, beta) = k.prove(&alpha, &mut r).unwrap();
        assert_eq!(verify(&pk, &alpha, &p), Ok(beta));
        let check = |q: Proof, want: Error, what: &str| {
            assert_eq!(verify(&pk, &alpha, &q), Err(want), "case {i}: {what}");
        };
        let hint = |h: Felt| Proof {
            sqrt_ratio_hint: h,
            ..p
        };
        check(
            hint(neg(&p.sqrt_ratio_hint)),
            Error::InvalidHint,
            "negated hint",
        );
        check(
            hint(add(&p.sqrt_ratio_hint, &Felt::ONE).unwrap_or(Felt::ZERO)),
            Error::InvalidHint,
            "hint + 1",
        );
        check(hint(Felt::ZERO), Error::InvalidHint, "hint = 0");
        let s = |s: Felt| Proof { s, ..p };
        for v in [felt(N), add(&felt(N), &Felt::ONE).unwrap(), felt(P_MINUS_1)] {
            check(s(v), Error::InvalidScalar, "s >= n");
        }
        let c = |c: Felt| Proof { c, ..p };
        check(
            c(add(&p.c, &Felt::ONE).unwrap_or(Felt::ZERO)),
            Error::ProofVerificationError,
            "c + 1",
        );
        let gamma = |g: Point| Proof { gamma: g, ..p };
        let mut minus = p.gamma;
        minus.y = neg(&minus.y);
        check(gamma(minus), Error::ProofVerificationError, "-Gamma");
        check(gamma(pk), Error::ProofVerificationError, "Y as Gamma");
        let mut off = p.gamma;
        off.y = add(&off.y, &Felt::ONE).unwrap_or(Felt::ZERO);
        check(gamma(off), Error::InvalidPoint, "off-curve Gamma");
        let mut bad_pk = pk;
        bad_pk.x = add(&bad_pk.x, &Felt::ONE).unwrap_or(Felt::ZERO);
        assert_eq!(verify(&bad_pk, &alpha, &p), Err(Error::InvalidPublicKey));
        let mut changed = alpha.clone();
        changed[0] = add(&changed[0], &Felt::ONE).unwrap();
        let mut extended = alpha.clone();
        extended.push(Felt::ZERO);
        for other in [&changed, &extended, &alpha[1..].to_vec()] {
            assert_eq!(verify(&pk, other, &p), Err(Error::InvalidHint), "case {i}");
        }
    }
}

/// `s + n` is a felt only for `s < p - n` (about `2^126`), which a proof's `s` almost never
/// is: `s = 5 + n` is refused with `InvalidScalar` whatever the rest of the proof, as is
/// `s = n + 1`. (`c + n` is the `u_point` vectors' alias.)
#[test]
fn s_plus_n_is_refused() {
    let k = key(77);
    let (p, _) = k.prove(&[], &mut TestRng(6)).unwrap();
    let small = Felt::from(5u64);
    let q = Proof {
        s: add(&small, &felt(N)).unwrap(),
        ..p
    };
    assert_eq!(verify(&k.public_key(), &[], &q), Err(Error::InvalidScalar));
    // s = n + 1 exactly
    let q = Proof {
        s: add(&felt(N), &Felt::ONE).unwrap(),
        ..p
    };
    assert_eq!(verify(&k.public_key(), &[], &q), Err(Error::InvalidScalar));
}

/// The self-check catches a fault: `V` corrupted before the challenge (section 16.5's attack),
/// Gamma or `s` corrupted after, or beta corrupted with the proof left valid, each gives
/// `SelfCheckFailed` and no proof. The fault is set
/// for this thread and taken by the next proof; the proof after it is valid again.
#[test]
fn the_self_check_rejects_an_injected_fault() {
    let k = key(190);
    let alpha = [Felt::from(42u64)];
    let good = k.prove(&alpha, &mut TestRng(1)).unwrap();
    for f in [Fault::V, Fault::Gamma, Fault::S, Fault::Beta] {
        FAULT.with(|c| c.set(Some(f)));
        assert_eq!(
            k.prove(&alpha, &mut TestRng(1)),
            Err(Error::SelfCheckFailed),
            "{f:?}"
        );
        assert!(FAULT.with(|c| c.get()).is_none(), "{f:?} was taken");
        assert_eq!(k.prove(&alpha, &mut TestRng(1)).unwrap(), good);
    }
}

/// A failed prove wipes the proof and beta it made before it returns, on both of its ways to
/// fail: observed in place in `prove_guarded`, right before its `Err`, for every injected fault
/// (`SelfCheckFailed`) and both forced nonces out of range (`NonceOutOfRange`).
#[test]
fn a_failed_prove_wipes_its_proof_and_beta() {
    let k = key(190);
    let alpha = [Felt::from(42u64)];
    let faults = [
        (Fault::V, Error::SelfCheckFailed),
        (Fault::Gamma, Error::SelfCheckFailed),
        (Fault::S, Error::SelfCheckFailed),
        (Fault::Beta, Error::SelfCheckFailed),
        (Fault::Nonce, Error::NonceOutOfRange),
        (Fault::NonceAboveN, Error::NonceOutOfRange),
    ];
    for (f, e) in faults {
        FAILED_PROOF_WIPED.with(|w| w.set(None));
        FAULT.with(|c| c.set(Some(f)));
        assert_eq!(k.prove(&alpha, &mut TestRng(1)), Err(e), "{f:?}");
        assert_eq!(FAILED_PROOF_WIPED.with(|w| w.get()), Some(true), "{f:?}");
    }
    FAILED_PROOF_WIPED.with(|w| w.set(None));
    assert!(k.prove(&alpha, &mut TestRng(1)).is_ok());
    assert_eq!(
        FAILED_PROOF_WIPED.with(|w| w.get()),
        None,
        "a proof released"
    );
}

/// `ProofParts::wipe`, which prove's failure paths use, zeroes every field of a proof.
#[test]
fn an_unreleased_proof_is_wiped_in_full() {
    let k = key(190);
    let alpha = [Felt::from(42u64)];
    let (mut p, _) = crate::ct::vrf::prove(&k.x, &k.y, &alpha, &mut TestRng(1)).unwrap();
    let fields = |p: &crate::ct::vrf::ProofParts| {
        [p.gamma.x, p.gamma.y, p.c, p.s, p.hint].map(|v| v.montgomery())
    };
    assert!(fields(&p).iter().all(|l| *l != [0; 4]));
    p.wipe();
    assert!(fields(&p).iter().all(|l| *l == [0; 4]));
}

/// A nonce hash out of range (forced: it happens with probability about `2^-124.8`) fails
/// with `NonceOutOfRange`: at `n`, where `k = 0` fails the self-check too, and at `n + 1`,
/// where `k = 1` gives a proof that verifies, so that only the range check refuses it.
#[test]
fn a_nonce_out_of_range_fails_prove() {
    let k = key(190);
    let alpha = [Felt::from(42u64)];
    for f in [Fault::Nonce, Fault::NonceAboveN] {
        FAULT.with(|c| c.set(Some(f)));
        assert_eq!(
            k.prove(&alpha, &mut TestRng(1)),
            Err(Error::NonceOutOfRange),
            "{f:?}"
        );
        assert!(FAULT.with(|c| c.get()).is_none(), "{f:?} was taken");
    }
    assert!(k.prove(&alpha, &mut TestRng(1)).is_ok());
}

/// The key holder can make `U = V = O` with `c` hashed over `(0, 0)`, the coordinates the
/// verifier's masked conversion gives the identity: Gamma = `x H`, `c = Hash(DST_CHALLENGE, Y,
/// H, Gamma, (0, 0), (0, 0))`, `s = c x`. Every other check passes, so only steps 5 and 6
/// reject it, with `ProofVerificationError`. (Either alone suffices: `U = O` with `V != O`, or
/// the reverse, would need `c` as a fixed point of the hash, since the other point depends on
/// `c`.)
#[test]
fn a_proof_with_u_and_v_at_the_identity_is_refused() {
    use crate::ct::field::{fs_to_fp, Fp};
    use crate::ct::ladder::ct_mul;
    use crate::ct::map::map_to_curve_ct;
    use crate::ct::point::{Affine, GENERATOR};
    use crate::ct::vrf::{challenge, hash_to_field, scalar_s, sub_mul, verify_checks, ProofParts};
    let k = key(190);
    let alpha = [Felt::from(42u64)];
    let u = hash_to_field(&k.y, &alpha);
    let (h, hint) = map_to_curve_ct(&u);
    let gamma = ct_mul(&h, k.x.expose(), &mut TestRng(1)).unwrap();
    let zero = Affine {
        x: Fp::ZERO,
        y: Fp::ZERO,
    };
    let c = challenge(&k.y, &h, &gamma, &zero, &zero);
    let s = fs_to_fp(&scalar_s(&crate::ct::field::Fs::ZERO, &c, k.x.expose()));
    let parts = ProofParts { gamma, c, s, hint };
    let (u_point, u_identity) = sub_mul(&s, &GENERATOR, &c, &k.y).to_affine_masked();
    let (v_point, v_identity) = sub_mul(&s, &h, &c, &gamma).to_affine_masked();
    assert_eq!((u_identity, v_identity), (!0, !0), "U = V = O");
    // the challenge matches, over (0, 0); steps 1 to 4 pass
    let c_prime = challenge(&k.y, &h, &gamma, &u_point, &v_point);
    assert_eq!(c_prime.eq_mask(&c), !0);
    assert_eq!(
        verify_checks(&k.y, &alpha, &parts).result().err(),
        Some(Error::ProofVerificationError)
    );
    let proof = Proof::from_parts(&parts);
    assert_eq!(
        verify(&k.public_key(), &alpha, &proof),
        Err(Error::ProofVerificationError)
    );
}

/// `enable_dit` sets PSTATE.DIT where the CPU has FEAT_DIT, and says so; elsewhere it returns
/// false. On a new thread, since PSTATE is per thread.
#[test]
fn enable_dit_says_whether_it_set_dit() {
    std::thread::spawn(|| {
        let set = crate::enable_dit();
        assert_eq!(set, crate::ct::dit::dit_enabled() == Some(true));
        assert_eq!(set, crate::ct::dit::dit_enabled().is_some());
    })
    .join()
    .unwrap();
}

/// Dropping a key wipes `x` and `Y` (read back through `ManuallyDrop`).
#[test]
fn drop_wipes_the_key() {
    fn zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    zeroize_on_drop::<SecretKey>();
    let mut k = core::mem::ManuallyDrop::new(key(190));
    assert_ne!(k.x.expose().montgomery(), [0; 4]);
    // SAFETY: dropped once, then only read (zero limbs are valid values).
    unsafe { core::ptr::drop_in_place(&mut *k) };
    assert_eq!(k.x.expose().montgomery(), [0; 4]);
    assert_eq!(k.y.x.montgomery(), [0; 4]);
    assert_eq!(k.y.y.montgomery(), [0; 4]);
}

/// Key construction, key generation, proving and verifying make no heap allocation, so no
/// heap copy of a secret.
#[test]
fn no_heap_allocation() {
    let mut r = TestRng(8);
    let b = key(5).x.expose().to_bytes_be();
    let (k, n) = allocations(|| SecretKey::from_bytes_be(&b, &mut r).unwrap());
    assert_eq!(n, 0, "from_bytes_be");
    let (_, n) = allocations(|| SecretKey::generate(&mut r));
    assert_eq!(n, 0, "generate");
    let alpha = alpha(5, 9);
    let ((p, beta), n) = allocations(|| k.prove(&alpha, &mut r).unwrap());
    assert_eq!(n, 0, "prove");
    let (got, n) = allocations(|| verify(&k.public_key(), &alpha, &p));
    assert_eq!(n, 0, "verify");
    assert_eq!(got, Ok(beta));
}

/// The redacting `Debug`, and the errors' messages.
#[test]
fn debug_redacts_and_errors_display() {
    assert_eq!(format!("{:?}", key(190)), "SecretKey(..)");
    assert_eq!(Error::InvalidHint.to_string(), "invalid square-root hint");
    let e: Box<dyn std::error::Error> = Box::new(Error::SelfCheckFailed);
    assert_eq!(e.to_string(), "the proof failed its own verification");
}

/// Felts at the edges of every range the verifier checks, and some points.
fn edge_felts() -> Vec<Felt> {
    let mut v: Vec<Felt> = [0u64, 1, 2, 3, 19].map(Felt::from).to_vec();
    v.extend([N, P_MINUS_1].map(felt));
    v.extend([add(&felt(N), &Felt::ONE).unwrap(), neg(&felt(N))]);
    v.push(Felt::from(1u128 << 127));
    let g = key(1).public_key();
    v.extend([g.x, g.y, neg(&g.y)]);
    v
}

fn any_felt() -> impl Strategy<Value = Felt> {
    let edges = edge_felts();
    prop_oneof![
        (0..edges.len()).prop_map(move |i| edges[i]),
        any::<[u8; 32]>().prop_map(|mut b| {
            b[0] &= 0x07;
            Felt::from_bytes_be(&b).unwrap()
        }),
    ]
}

fn any_point() -> impl Strategy<Value = Point> {
    prop_oneof![
        (any_felt(), any_felt()).prop_map(|(x, y)| Point { x, y }),
        (1u64..1000).prop_map(|x| key(x).public_key()),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Any key and alpha of up to 8 felts: the proof verifies with beta, and verifies only for
    /// its own key and alpha.
    #[test]
    fn prove_then_verify(b in any::<[u8; 32]>(), seed in any::<u64>(), len in 0usize..9) {
        let mut b = b;
        b[0] &= 0x07;
        prop_assume!(b != [0u8; 32]);
        let k = SecretKey::from_bytes_be(&b, &mut TestRng(seed)).unwrap();
        let alpha = alpha(len, seed);
        let (p, beta) = k.prove(&alpha, &mut TestRng(seed ^ 1)).unwrap();
        prop_assert_eq!(verify(&k.public_key(), &alpha, &p), Ok(beta));
        prop_assert_eq!(k.prove(&alpha, &mut TestRng(seed ^ 2)).unwrap(), (p, beta));
        let other = key(seed % 1000 + 1).public_key();
        prop_assert!(other == k.public_key() || verify(&other, &alpha, &p).is_err());
    }

    /// Verify never panics, on any felts: edges, random values and points.
    #[test]
    fn verify_never_panics(
        pk in any_point(),
        gamma in any_point(),
        c in any_felt(),
        s in any_felt(),
        h in any_felt(),
        alpha in proptest::collection::vec(any_felt(), 0..4),
    ) {
        let p = Proof { gamma, c, s, sqrt_ratio_hint: h };
        let _ = verify(&pk, &alpha, &p);
    }
}
