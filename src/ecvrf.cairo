//! The ECVRF verifier of the suite ECVRF-STARK-POSEIDON-SSWU-V1 (docs/SPEC.md): RFC 9381's
//! ECVRF on the Stark curve, with Poseidon and RFC 9380's simplified SWU map. The proof carries
//! a square-root hint, so that the verifier needs no square root.
//!
//! `verify` runs the checks of section 12 in that order, and never panics: every failure is an
//! `Err` (section 14.1).
//!
//! For gas:
//! - U = s*G - c*Y and V = s*H - c*Gamma each take one `EcState`: two `add_mul` and one
//!   `finalize_nz`. -Y and -Gamma are validated directly as (x, -y), which is on the curve
//!   exactly when (x, y) is.
//! - The hint is checked by squaring (hint^2 * D against N or Z * N), with no division.
//! - The challenge and beta hashes have fixed lengths: explicit Hades permutations, with
//!   `poseidon_hash_span`'s framing. u's hash, of any length, absorbs two felts per
//!   permutation in the same framing, with no branch on the state's parity per felt.
//! - sgn0 comes from the low u128 limb, and `s < n` takes one u128 conversion.
use core::ec::{EcPoint, EcPointImpl, EcStateTrait, NonZeroEcPoint, ec_point_unwrap, stark_curve};
use core::felt252_div;
use core::num::traits::Zero;
use core::poseidon::hades_permutation;
use super::error::Error;
use super::math::{B, Z};

// The domain-separation tags (section 4): short_string("ECVRF-STARK-POSEIDON-SSWU-V1" || tag),
// one felt at the head of each hash.
pub(crate) const DST_H2C: felt252 = 0x45435652462d535441524b2d504f534549444f4e2d535357552d563101;
pub(crate) const DST_CHALLENGE: felt252 =
    0x45435652462d535441524b2d504f534549444f4e2d535357552d563102;
pub(crate) const DST_BETA: felt252 = 0x45435652462d535441524b2d504f534549444f4e2d535357552d563103;
// The prover's nonce tag. The verifier never uses it; it is here so that the tests check the
// four tags together.
pub(crate) const DST_NONCE: felt252 = 0x45435652462d535441524b2d504f534549444f4e2d535357552d563104;

/// p - n, below 2^127.
const P_MINUS_N: u128 = 0x487eed9235184dcde1995dbe5239b2d2;

#[derive(Copy, Drop, Serde)]
pub struct Point {
    pub x: felt252,
    pub y: felt252,
}

/// An ECVRF proof (section 5), serialized as Gamma, c, s, sqrt_ratio_hint.
///
/// A third party can't turn a valid proof into another valid proof for the same key and alpha
/// (section 13). The key holder can make many, one per nonce, all with the same beta: key on
/// alpha or on beta, never on proof bytes.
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
    g: NonZeroEcPoint,
}

#[generate_trait]
pub impl ECVRFImpl of ECVRFTrait {
    /// A verifier for the public key `pk`. `verify` validates the key on every call.
    fn new(pk: Point) -> ECVRF {
        ECVRF { pk, g: EcPointImpl::new_nz(stark_curve::GEN_X, stark_curve::GEN_Y).unwrap() }
    }

    /// Verifies `proof` for `alpha` under the public key, and returns beta, the VRF output
    /// (sections 10 and 12).
    ///
    /// The checks run in the order of section 12, and the first that fails decides the error:
    /// the key (`InvalidPublicKey`), Gamma (`InvalidPoint`), `s < n` (`InvalidScalar`), the
    /// hint (`InvalidHint`), then U, V and the challenge (`ProofVerificationError`). It never
    /// panics.
    fn verify(self: @ECVRF, proof: Proof, alpha: Span<felt252>) -> Result<felt252, Error> {
        SuiteVerifier::verify(@SuiteChallenge {}, self, proof, alpha)
    }
}

/// `verify`'s checks, with the challenge hash of step 7 as the one item an impl provides:
/// `ECVRFTrait::verify` is `SuiteVerifier::verify`, with the suite's hash (section 9). The tests
/// provide other hashes, to run every check of `verify` on proofs whose challenge they choose
/// (0, or at or above n), which the suite's hash gives only with negligible probability.
/// Inlined, so that `verify` costs what it did before this seam.
pub(crate) trait Verifier<T> {
    fn challenge(self: @T, pk: Point, h: Point, gamma: Point, u: Point, v: Point) -> felt252;

    #[inline(always)]
    fn verify(
        self: @T, vrf: @ECVRF, proof: Proof, alpha: Span<felt252>,
    ) -> Result<
        felt252, Error,
    > {
        let Proof { gamma, c, s, sqrt_ratio_hint } = proof;
        let pk = *vrf.pk;
        // 1. Y is a valid point (-Y is what U needs).
        let neg_pk = neg_point(pk).ok_or(Error::InvalidPublicKey)?;
        // 2. Gamma is a valid point.
        let neg_gamma = neg_point(gamma).ok_or(Error::InvalidPoint)?;
        // 3. s < n.
        if !scalar_below_n(s) {
            return Result::Err(Error::InvalidScalar);
        }
        // 4. H, from u and the canonical hint.
        let h = map_to_curve_nz(hash_to_field(pk, alpha), sqrt_ratio_hint)
            .ok_or(Error::InvalidHint)?;
        // 5. U = s*G - c*Y.
        let u = mul_sub(s, *vrf.g, c, neg_pk).ok_or(Error::ProofVerificationError)?;
        // 6. V = s*H - c*Gamma.
        let v = mul_sub(s, h, c, neg_gamma).ok_or(Error::ProofVerificationError)?;
        // 7. The challenge, compared as felts.
        let c_prime = Self::challenge(self, pk, point_of(h), gamma, point_of(u), point_of(v));
        if !challenge_matches(c, c_prime) {
            return Result::Err(Error::ProofVerificationError);
        }
        // 8. beta.
        Result::Ok(proof_to_hash(gamma))
    }
}

/// The suite: section 9's challenge hash.
#[derive(Drop)]
pub(crate) struct SuiteChallenge {}

impl SuiteVerifier of Verifier<SuiteChallenge> {
    #[inline(always)]
    fn challenge(
        self: @SuiteChallenge, pk: Point, h: Point, gamma: Point, u: Point, v: Point,
    ) -> felt252 {
        challenge(pk, h, gamma, u, v)
    }
}

/// H = map_to_curve(u), where u = Hash(DST_H2C, pk.x, pk.y, alpha...) (section 6), given its
/// canonical hint: `verify`'s steps 1 and 4, in that order. It returns
/// `Err(Error::InvalidPublicKey)` if `pk` is not a valid point, and `Err(Error::InvalidHint)`
/// if `sqrt_ratio_hint` is not the canonical hint. It never panics.
pub fn hash_to_curve(
    pk: Point, alpha: Span<felt252>, sqrt_ratio_hint: felt252,
) -> Result<EcPoint, Error> {
    if !on_curve(pk) {
        return Result::Err(Error::InvalidPublicKey);
    }
    match map_to_curve_nz(hash_to_field(pk, alpha), sqrt_ratio_hint) {
        Option::Some(h) => Result::Ok(h.into()),
        Option::None => Result::Err(Error::InvalidHint),
    }
}

/// -P for P = (x, y), or `None` if P is not on the curve. (x, -y) is on the curve exactly when
/// (x, y) is. O has no encoding (section 5), and (0, 0) is not on the curve.
#[inline(always)]
fn neg_point(p: Point) -> Option<NonZeroEcPoint> {
    EcPointImpl::new_nz(p.x, -p.y)
}

/// Whether (x, y) is a point of the curve: y^2 = x^3 + x + B. (0, 0) is not.
#[inline(always)]
fn on_curve(p: Point) -> bool {
    p.y * p.y == (p.x * p.x + 1) * p.x + B
}

#[inline(always)]
fn point_of(p: NonZeroEcPoint) -> Point {
    let (x, y) = ec_point_unwrap(p);
    Point { x, y }
}

/// Whether s < n, as integers (section 12, step 3), with one u128 conversion: s >= n exactly
/// when (s - n) mod p fits in a u128 and is below p - n, since p - n < 2^127. For s < n,
/// (s - n) mod p = s + (p - n) is at least p - n.
#[inline(always)]
pub(crate) fn scalar_below_n(s: felt252) -> bool {
    let d: Option<u128> = (s - stark_curve::ORDER).try_into();
    match d {
        Option::Some(d) => d >= P_MINUS_N,
        Option::None => true,
    }
}

/// s * P - c * Q, given -Q, or `None` for O (section 12, steps 5 and 6). The point is
/// negated, not the scalar: the builtin multiplies by the felt's integer value, and the felt -c
/// is p - c, which is not -c mod n.
#[inline(always)]
pub(crate) fn mul_sub(
    s: felt252, p: NonZeroEcPoint, c: felt252, neg_q: NonZeroEcPoint,
) -> Option<NonZeroEcPoint> {
    let mut st = EcStateTrait::init();
    st.add_mul(s, p);
    st.add_mul(c, neg_q);
    st.finalize_nz()
}

/// The proof's `c` against the recomputed `c_prime`, as felts (section 9): not mod n, so `c + n`
/// (when it is a felt) is another challenge.
#[inline(always)]
pub(crate) fn challenge_matches(c: felt252, c_prime: felt252) -> bool {
    c == c_prime
}

/// u = Hash(DST_H2C, pk.x, pk.y, alpha...) (section 6.1), framed as `poseidon_hash_span`
/// frames it, two felts per permutation: (DST_H2C, pk.x), then pk.y in the first rate lane and
/// alpha's felts after it, in pairs; then the pad, a 1 after the last felt.
#[inline(always)]
pub(crate) fn hash_to_field(pk: Point, alpha: Span<felt252>) -> felt252 {
    let (s0, s1, s2) = hades_permutation(DST_H2C, pk.x, 0);
    // s0 holds a felt still to be paired: pk.y, then every second felt of alpha.
    let (mut s0, mut s1, mut s2) = (s0 + pk.y, s1, s2);
    let mut alpha = alpha;
    loop {
        match alpha.pop_front() {
            Option::Some(a) => {
                let (t0, t1, t2) = hades_permutation(s0, s1 + *a, s2);
                match alpha.pop_front() {
                    Option::Some(b) => {
                        s0 = t0 + *b;
                        s1 = t1;
                        s2 = t2;
                    },
                    // alpha ends after a pair: an even number of felts in all, and the pad
                    // alone in the last block.
                    Option::None => {
                        let (u, _, _) = hades_permutation(t0 + 1, t1, t2);
                        break u;
                    },
                }
            },
            // alpha ends with s0's felt unpaired: an odd number of felts in all, and the pad
            // after that felt.
            Option::None => {
                let (u, _, _) = hades_permutation(s0, s1 + 1, s2);
                break u;
            },
        }
    }
}

/// c = Hash(DST_CHALLENGE, Y, H, Gamma, U, V) (section 9), each point as x then y. Eleven felts,
/// framed as `poseidon_hash_span` frames them: five pairs, then the last felt with the pad.
#[inline(always)]
pub(crate) fn challenge(pk: Point, h: Point, gamma: Point, u: Point, v: Point) -> felt252 {
    let (s0, s1, s2) = hades_permutation(DST_CHALLENGE, pk.x, 0);
    let (s0, s1, s2) = hades_permutation(s0 + pk.y, s1 + h.x, s2);
    let (s0, s1, s2) = hades_permutation(s0 + h.y, s1 + gamma.x, s2);
    let (s0, s1, s2) = hades_permutation(s0 + gamma.y, s1 + u.x, s2);
    let (s0, s1, s2) = hades_permutation(s0 + u.y, s1 + v.x, s2);
    let (c, _, _) = hades_permutation(s0 + v.y, s1 + 1, s2);
    c
}

/// beta = Hash(DST_BETA, Gamma.x, Gamma.y) (section 10), framed as `poseidon_hash_span` frames
/// three felts. It verifies nothing: only `verify` returns it, for a proof that verified.
#[inline(always)]
pub(crate) fn proof_to_hash(gamma: Point) -> felt252 {
    let (s0, s1, s2) = hades_permutation(DST_BETA, gamma.x, 0);
    let (beta, _, _) = hades_permutation(s0 + gamma.y, s1 + 1, s2);
    beta
}

/// map_to_curve_checked(u, hint) of section 6.2: H = map_to_curve(u), RFC 9380's simplified SWU
/// with A = 1 and Z = 19, or `None` if `hint` is not u's canonical hint (section 6.3).
pub(crate) fn map_to_curve_nz(u: felt252, hint: felt252) -> Option<NonZeroEcPoint> {
    let tv1 = Z * u * u;
    let tv2 = tv1 * tv1 + tv1;
    let tv3 = B * (tv2 + 1);
    // tv2 = 0 only at u = 0: the exceptional case.
    let tv4 = if tv2.is_zero() {
        Z
    } else {
        -tv2
    };
    let tv4_2 = tv4 * tv4;
    // g(x1) = num / den, where x1 = tv3 / tv4. Neither is 0.
    let den = tv4_2 * tv4;
    let num = (tv3 * tv3 + tv4_2) * tv3 + B * den;
    // hint^2 = num / den, or Z * num / den, checked without the division.
    let h2d = hint * hint * den;
    let (x_num, y) = if h2d == num {
        (tv3, hint)
    } else if h2d == Z * num {
        (tv1 * tv3, tv1 * u * hint)
    } else {
        return Option::None;
    };
    // The canonical hint: sgn0(y) == sgn0(u), with no sign flip.
    let u_256: u256 = u.into();
    let y_256: u256 = y.into();
    if u_256.low % 2 != y_256.low % 2 {
        return Option::None;
    }
    // tv4 is never 0, and (x, y) is on the curve once the hint fits: neither returns `None`.
    EcPointImpl::new_nz(felt252_div(x_num, tv4.try_into()?), y)
}
