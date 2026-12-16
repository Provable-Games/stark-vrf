//! ECVRF verifier (RFC 9381 shape) on the Stark curve with Poseidon.
//!
//! Gas: verification computes exactly what dojoengine/stark-vrf f0a6d10 computes, more
//! cheaply (the changes P1 to P6 below; src/test_suite/test_differential.cairo checks
//! every result against a test-only copy of the f0a6d10 verifier):
//!   P1  u = s*G - c*pk and v = s*H - c*Gamma each in one `EcState` (two `add_mul` and one
//!       `finalize_nz`) instead of two `mul`s and an `EcPoint` subtraction; -pk and -Gamma
//!       are validated directly as (x, -y), which is on the curve exactly when (x, y) is.
//!   P2  the square-root hint is checked as hint^2 * v == u (or Z * u) instead of dividing
//!       u / v (v = tv4^3 is never 0).
//!   P3  hash-to-curve absorbs pk, 1 and alpha into a Poseidon `HashState` instead of
//!       building an array for `poseidon_hash_span`.
//!   P4  sgn0 (the parity) from the low u128 limb instead of `u256 % 2`.
//!   P5  no `proof.clone()`; beta from the destructured gamma.
//!   P6  the fixed-length challenge and beta hashes as explicit Hades sponges with
//!       `poseidon_hash_span`'s exact framing (pairs into s0, s1; an even length adds 1 to s0,
//!       then one last permutation).
use core::ec::{EcPoint, EcPointImpl, EcStateTrait, NonZeroEcPoint, ec_point_unwrap, stark_curve};

// Upstream redeclared corelib's `felt252_div` extern here, which Cairo 2.22 warns about
// (E2201: externs outside corelib "may cause compiler crashes"). The re-export keeps the
// public path `stark_vrf::ecvrf::felt252_div`.
pub use core::felt252_div;
use core::hash::HashStateTrait;
use core::num::traits::Zero;
use core::poseidon::{PoseidonTrait, hades_permutation};
use super::error::Error;
use super::math::{B, Z};

#[derive(Copy, Drop, Serde)]
pub struct Point {
    pub x: felt252,
    pub y: felt252,
}

/// An ECVRF proof. Proofs are malleable (README.md, "Security notes"): the negated hint, other
/// `(c, s)` pairs from the key holder, and rarely `s + n` verify too, to the same beta. Key
/// on the seed or on beta, never on proof bytes.
#[derive(Clone, Drop, Serde)]
pub struct Proof {
    pub gamma: Point,
    pub c: felt252,
    pub s: felt252,
    pub sqrt_ratio_hint: felt252,
}

#[derive(Drop)]
pub struct ECVRF {
    pub pk: Point,
    g: EcPoint,
}

#[generate_trait]
pub impl ECVRFImpl of ECVRFTrait {
    fn new(pk: Point) -> ECVRF {
        ECVRF { pk, g: EcPointImpl::new(stark_curve::GEN_X, stark_curve::GEN_Y).unwrap() }
    }

    /// Verifies `proof` for `seed` under the public key and returns beta, the VRF output.
    ///
    /// Returns `Err` for an invalid key or gamma (`PointAtInfinity`) or a proof that does not
    /// verify (`ProofVerificationError`). As upstream, it **panics** (`Option::unwrap failed.`)
    /// when `proof.sqrt_ratio_hint` is not a square root for this key and seed, which is also
    /// what a proof for another seed usually does: one bad proof reverts the whole
    /// transaction. Use `try_verify` to get an `Err` instead.
    fn verify(self: @ECVRF, proof: Proof, seed: Span<felt252>) -> Result<felt252, Error> {
        let Proof { gamma, c, s, sqrt_ratio_hint } = proof;
        // -pk, validated (P1). Checked before hash-to-curve, as upstream checks pk.
        let neg_pk = neg_point(*self.pk)?;
        let h = hash_to_curve_nz(*self.pk, seed, sqrt_ratio_hint).unwrap();
        check_dleq(self, neg_pk, h, gamma, c, s)
    }

    /// As `verify`, but never panics: a `sqrt_ratio_hint` that does not fit returns
    /// `Err(Error::ProofVerificationError)`, like any other proof that does not verify. The
    /// checks run in `verify`'s order, so the results are otherwise identical.
    fn try_verify(self: @ECVRF, proof: Proof, seed: Span<felt252>) -> Result<felt252, Error> {
        let Proof { gamma, c, s, sqrt_ratio_hint } = proof;
        let neg_pk = neg_point(*self.pk)?;
        let h = hash_to_curve_nz(*self.pk, seed, sqrt_ratio_hint)
            .ok_or(Error::ProofVerificationError)?;
        check_dleq(self, neg_pk, h, gamma, c, s)
    }

    /// beta = Poseidon(3, gamma, 0). It **verifies nothing**, as upstream: gamma need not even
    /// be on the curve. Its value is the VRF output only for a proof that `verify` or
    /// `try_verify` accepted, which already returned it: use that result instead.
    fn proof_to_hash(self: @ECVRF, proof: Proof) -> Result<felt252, Error> {
        Result::Ok(beta_of(proof.gamma.x, proof.gamma.y))
    }
}

/// -P for a point given by its coordinates, or `PointAtInfinity` if P is not on the curve
/// ((x, -y) is on the curve exactly when (x, y) is; (0, 0) is not on it) (P1).
#[inline(always)]
fn neg_point(p: Point) -> Result<NonZeroEcPoint, Error> {
    EcPointImpl::new_nz(p.x, -p.y).ok_or(Error::PointAtInfinity)
}

/// The rest of `verify` once H is known: U, V, the challenge and beta.
#[inline(always)]
fn check_dleq(
    vrf: @ECVRF, neg_pk: NonZeroEcPoint, h: NonZeroEcPoint, gamma: Point, c: felt252, s: felt252,
) -> Result<felt252, Error> {
    let g: NonZeroEcPoint = (*vrf.g).try_into().unwrap();
    let Point { x: pk_x, y: pk_y } = *vrf.pk;
    let Point { x: gamma_x, y: gamma_y } = gamma;
    let (h_x, h_y) = ec_point_unwrap(h);
    // u = s*G - c*pk (P1). The point is negated, not the scalar: the builtin multiplies by
    // the felt's integer value, and p - c is not -c mod n.
    let mut st = EcStateTrait::init();
    st.add_mul(s, g);
    st.add_mul(c, neg_pk);
    let (u_x, u_y) = ec_point_unwrap(st.finalize_nz().ok_or(Error::PointAtInfinity)?);
    let neg_gamma = neg_point(gamma)?;
    // v = s*H - c*Gamma (P1).
    let mut st = EcStateTrait::init();
    st.add_mul(s, h);
    st.add_mul(c, neg_gamma);
    let (v_x, v_y) = ec_point_unwrap(st.finalize_nz().ok_or(Error::PointAtInfinity)?);
    // c' = poseidon_hash_span([2, pk, h, gamma, u, v, 0]) (P6): 6 pairs, then the pad.
    let (s0, s1, s2) = hades_permutation(2, pk_x, 0);
    let (s0, s1, s2) = hades_permutation(s0 + pk_y, s1 + h_x, s2);
    let (s0, s1, s2) = hades_permutation(s0 + h_y, s1 + gamma_x, s2);
    let (s0, s1, s2) = hades_permutation(s0 + gamma_y, s1 + u_x, s2);
    let (s0, s1, s2) = hades_permutation(s0 + u_y, s1 + v_x, s2);
    let (s0, s1, s2) = hades_permutation(s0 + v_y, s1, s2);
    let (c_prim, _, _) = hades_permutation(s0 + 1, s1, s2);
    if challenge_matches(c, c_prim) {
        Result::Ok(beta_of(gamma_x, gamma_y))
    } else {
        Result::Err(Error::ProofVerificationError)
    }
}

/// The proof's challenge `c` against the recomputed `c_prim`, as felts, as upstream: not mod n,
/// so `c + n` (when it is below p) is a different challenge. A separate function so that the
/// tests can pin this comparison: no vector has a `c_prim` below p - n.
#[inline(always)]
pub(crate) fn challenge_matches(c: felt252, c_prim: felt252) -> bool {
    c == c_prim
}

/// beta = poseidon_hash_span([3, x, y, 0]) (cofactor 1) (P5, P6).
fn beta_of(x: felt252, y: felt252) -> felt252 {
    let (s0, s1, s2) = hades_permutation(3, x, 0);
    let (s0, s1, s2) = hades_permutation(s0 + y, s1, s2);
    let (r, _, _) = hades_permutation(s0 + 1, s1, s2);
    r
}

/// H = map_to_curve(poseidon_hash_span([pk.x, pk.y, 1, a...])), given the prover's square-root
/// hint. As upstream, it panics (`Option::unwrap failed.`) if the hint does not fit.
pub fn hash_to_curve(
    pk: Point, a: Span<felt252>, sqrt_ratio_hint: felt252,
) -> Result<EcPoint, Error> {
    Result::Ok(hash_to_curve_nz(pk, a, sqrt_ratio_hint).unwrap().into())
}

/// map_to_curve(poseidon_hash_span([pk.x, pk.y, 1, a...]), hint) (P3), or `None` if the hint
/// does not fit.
fn hash_to_curve_nz(
    pk: Point, a: Span<felt252>, sqrt_ratio_hint: felt252,
) -> Option<NonZeroEcPoint> {
    let mut st = PoseidonTrait::new().update(pk.x).update(pk.y).update(1);
    for e in a {
        st = st.update(*e);
    }
    map_to_curve_nz(st.finalize(), sqrt_ratio_hint)
}

// map_to_curve_simple_swu(u) (RFC 9380, A = 1), as upstream's `map_to_curve`.
//   Input: u, an element of F, and a square root of gx1 or Z * gx1 as the hint.
//   Output: (x, y), a point on E, or `None` if the hint does not fit (so callers choose
//   between upstream's panic and an error).
pub(crate) fn map_to_curve_nz(u: felt252, sqrt_ratio_hint: felt252) -> Option<NonZeroEcPoint> {
    let tv1 = Z * u * u;
    let tv2 = tv1 * tv1 + tv1;
    let tv3 = B * (tv2 + 1);
    let tv4 = if tv2.is_zero() {
        Z
    } else {
        -tv2
    };
    let tv6 = tv4 * tv4;
    let tv2 = (tv3 * tv3 + tv6) * tv3;
    let tv6 = tv6 * tv4;
    let tv2 = tv2 + B * tv6;
    // sqrt_ratio(tv2, tv6) without the division (P2).
    let h2v = sqrt_ratio_hint * sqrt_ratio_hint * tv6;
    let (x, y) = if h2v == tv2 {
        (tv3, sqrt_ratio_hint)
    } else if h2v == Z * tv2 {
        (tv1 * tv3, tv1 * u * sqrt_ratio_hint)
    } else {
        return Option::None;
    };
    // sgn0(u) == sgn0(y) (P4).
    let u_256: u256 = u.into();
    let y_256: u256 = y.into();
    let y = if (u_256.low % 2) == (y_256.low % 2) {
        y
    } else {
        -y
    };
    // tv4 is never 0, and (x, y) is on the curve whenever the hint fits: these never fail.
    let x = felt252_div(x, tv4.try_into()?);
    EcPointImpl::new_nz(x, y)
}
