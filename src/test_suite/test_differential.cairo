//! The optimized verifier (src/ecvrf.cairo, with the gas changes P1 to P6 its header lists)
//! against the f0a6d10 verifier (`reference`): the same outputs, the same errors and the same
//! panics, on every cross-implementation vector and on every mutation of its proof and key.
use core::ec::{EcPoint, EcPointImpl, EcPointTrait, NonZeroEcPoint, ec_point_unwrap, stark_curve};
use crate::ecvrf::{challenge_matches, hash_to_curve, map_to_curve_nz};
use crate::error::Error;
use crate::{ECVRFImpl, Point, Proof};
use super::common::{
    CANONICAL_README_HINT, N, README_BETA, RUST_COLLISION_PARTNER_OF_42, readme_pk, readme_proof,
    upstream_readme_proof,
};
use super::reference;
use super::vectors::{Vector, map_vectors, vectors};

/// A verification result as one felt, so results can be compared (`Error` has no `PartialEq`).
fn code(r: Result<felt252, Error>) -> felt252 {
    match r {
        Result::Ok(beta) => beta,
        Result::Err(Error::ProofVerificationError) => 'ERR_PROOF',
        Result::Err(Error::PointAtInfinity) => 'ERR_POINT',
    }
}

/// The optimized and the reference verifier agree, and give `expected`.
fn same(pk: Point, proof: Proof, alpha: Span<felt252>, expected: felt252) {
    let ours = code(ECVRFImpl::new(pk).verify(proof.clone(), alpha));
    let theirs = code(reference::verify(pk, proof, alpha));
    assert_eq!(ours, theirs);
    assert_eq!(ours, expected);
}

/// Every non-panicking mutation of `v`'s proof and key, with its expected result.
fn check_vector(v: Vector) {
    let Vector { pk, alpha, proof, beta, h: _, gx1_square: _ } = v;
    same(pk, proof.clone(), alpha, beta);
    // the other square root: a second encoding of the same proof, the same beta
    let mut p = proof.clone();
    p.sqrt_ratio_hint = -p.sqrt_ratio_hint;
    same(pk, p, alpha, beta);
    assert_eq!(ECVRFImpl::new(pk).proof_to_hash(proof.clone()).unwrap(), beta);
    assert_eq!(reference::proof_to_hash(proof.clone()).unwrap(), beta);
    // tampered scalars
    let mut p = proof.clone();
    p.c += 1;
    same(pk, p, alpha, 'ERR_PROOF');
    let mut p = proof.clone();
    p.c = p.c + N; // another scalar: every vector's c is above p - n, so c + n wraps mod p
    same(pk, p, alpha, 'ERR_PROOF');
    let mut p = proof.clone();
    p.s += 1;
    same(pk, p, alpha, 'ERR_PROOF');
    let mut p = proof.clone();
    p.s = p.s + N; // wraps mod p unless s < p - n
    same(pk, p, alpha, 'ERR_PROOF');
    let mut p = proof.clone();
    p.c = 0;
    same(pk, p, alpha, 'ERR_PROOF');
    let mut p = proof.clone();
    p.s = 0;
    same(pk, p, alpha, 'ERR_PROOF');
    // gamma: negated, off the curve, (0, 0), another point
    let mut p = proof.clone();
    p.gamma.y = -p.gamma.y;
    same(pk, p, alpha, 'ERR_PROOF');
    let mut p = proof.clone();
    p.gamma.y += 1;
    same(pk, p, alpha, 'ERR_POINT');
    let mut p = proof.clone();
    p.gamma = Point { x: 0, y: 0 };
    same(pk, p, alpha, 'ERR_POINT');
    let mut p = proof.clone();
    p.gamma = Point { x: stark_curve::GEN_X, y: stark_curve::GEN_Y };
    same(pk, p, alpha, 'ERR_PROOF');
    // the key: off the curve, (0, 0), checked before the hint
    same(Point { x: pk.x, y: pk.y + 1 }, proof.clone(), alpha, 'ERR_POINT');
    same(Point { x: 0, y: 0 }, proof.clone(), alpha, 'ERR_POINT');
    let mut p = proof;
    p.sqrt_ratio_hint += 1;
    same(Point { x: 0, y: 0 }, p, alpha, 'ERR_POINT');
}

#[test]
fn vectors_and_mutations_match_the_reference() {
    let mut n = 0_u32;
    for v in vectors() {
        check_vector(v);
        n += 1;
    }
    assert_eq!(n, 16);
}

fn is_identity(p: EcPoint) -> bool {
    let nz: Option<NonZeroEcPoint> = p.try_into();
    nz.is_none()
}

/// (U, V) = (s*G - c*pk, s*H - c*gamma) for the README key and alpha [42].
fn readme_u_v(proof: @Proof) -> (EcPoint, EcPoint) {
    let pk = readme_pk();
    let g = EcPointImpl::new(stark_curve::GEN_X, stark_curve::GEN_Y).unwrap();
    let h = hash_to_curve(pk, [42].span(), *proof.sqrt_ratio_hint).unwrap();
    let pk = EcPointImpl::new(pk.x, pk.y).unwrap();
    let gamma = EcPointImpl::new(*proof.gamma.x, *proof.gamma.y).unwrap();
    (g.mul(*proof.s) - pk.mul(*proof.c), h.mul(*proof.s) - gamma.mul(*proof.c))
}

/// U = O alone, V = O alone, and both: `PointAtInfinity` from both verifiers. U and V alone
/// test each identity check on its own. README key, sk = 190.
#[test]
fn identity_u_or_v_is_a_point_error() {
    // U = 190*G - pk = O; V = 190*H - G is not.
    let mut p = readme_proof();
    p.gamma = Point { x: stark_curve::GEN_X, y: stark_curve::GEN_Y };
    p.c = 1;
    p.s = 190;
    let (u, v) = readme_u_v(@p);
    assert!(is_identity(u) && !is_identity(v));
    same(readme_pk(), p, [42].span(), 'ERR_POINT');
    // gamma = t*H: V = t*H - t*H = O; U = t*G - pk is not.
    let t = 12345;
    let mut p = readme_proof();
    let h = hash_to_curve(readme_pk(), [42].span(), p.sqrt_ratio_hint).unwrap();
    let (gx, gy) = ec_point_unwrap(h.mul(t).try_into().unwrap());
    p.gamma = Point { x: gx, y: gy };
    p.c = 1;
    p.s = t;
    let (u, v) = readme_u_v(@p);
    assert!(!is_identity(u) && is_identity(v));
    same(readme_pk(), p, [42].span(), 'ERR_POINT');
    // c = s = 0: both.
    let mut p = readme_proof();
    p.c = 0;
    p.s = 0;
    let (u, v) = readme_u_v(@p);
    assert!(is_identity(u) && is_identity(v));
    same(readme_pk(), p, [42].span(), 'ERR_POINT');
}

/// The challenge is compared as a felt, not mod n, as in the reference (`c == c_prim`). A
/// felt `c + n` is the same scalar as `c`, but only a `c` below p - n has one, and no vector's
/// challenge is (the `c + N` cases above wrap mod p to another scalar), so this pins the
/// comparison directly.
#[test]
fn challenge_is_compared_as_a_felt() {
    assert!(challenge_matches(1, 1));
    assert!(!challenge_matches(1, N + 1));
    assert!(!challenge_matches(N + 1, 1));
    assert!(!challenge_matches(0, N));
    assert!(!challenge_matches(N, 0));
}

#[test]
fn readme_vector_matches_the_reference() {
    same(readme_pk(), readme_proof(), [42].span(), README_BETA);
}

/// map_to_curve on arkworks' outputs, including the exceptional u = 0 (tv2 == 0) branch.
#[test]
fn map_to_curve_matches_the_reference() {
    for (u, hint, x, y) in map_vectors() {
        for root in array![hint, -hint] {
            assert_eq!(ec_point_unwrap(map_to_curve_nz(u, root).unwrap()), (x, y));
            let r: NonZeroEcPoint = reference::map_to_curve(u, root).unwrap().try_into().unwrap();
            assert_eq!(ec_point_unwrap(r), (x, y));
        }
    }
}

#[test]
fn upstream_rust_proof_with_canonical_hint_matches_the_reference() {
    let mut p = upstream_readme_proof();
    p.sqrt_ratio_hint = CANONICAL_README_HINT;
    same(readme_pk(), p, [42].span(), 'ERR_PROOF');
}

/// `proof_to_hash` verifies nothing, as upstream (callers must use `verify`'s result).
#[test]
fn proof_to_hash_does_not_verify() {
    let mut p = readme_proof();
    p.gamma = Point { x: 1, y: 2 }; // not even on the curve
    assert_eq!(
        ECVRFImpl::new(readme_pk()).proof_to_hash(p.clone()).unwrap(),
        reference::proof_to_hash(p).unwrap(),
    );
}

// A hint that does not fit panics in `verify`, with upstream's message, in both verifiers.

#[test]
#[should_panic(expected: 'Option::unwrap failed.')]
fn wrong_hint_panics() {
    let mut p = readme_proof();
    p.sqrt_ratio_hint += 1;
    let _ = ECVRFImpl::new(readme_pk()).verify(p, [42].span());
}

#[test]
#[should_panic(expected: 'Option::unwrap failed.')]
fn wrong_hint_panics_in_the_reference() {
    let mut p = readme_proof();
    p.sqrt_ratio_hint += 1;
    let _ = reference::verify(readme_pk(), p, [42].span());
}

#[test]
#[should_panic(expected: 'Option::unwrap failed.')]
fn other_alpha_panics() {
    let _ = ECVRFImpl::new(readme_pk()).verify(readme_proof(), [43].span());
}

#[test]
#[should_panic(expected: 'Option::unwrap failed.')]
fn longer_alpha_panics() {
    let _ = ECVRFImpl::new(readme_pk()).verify(readme_proof(), [42, 0].span());
}

/// The alpha whose f0a6d10-Rust encoding collided with 42's: Cairo hashes canonical felts.
#[test]
#[should_panic(expected: 'Option::unwrap failed.')]
fn rust_encoding_collision_does_not_verify() {
    let _ = ECVRFImpl::new(readme_pk())
        .verify(readme_proof(), [RUST_COLLISION_PARTNER_OF_42].span());
}

// The public `hash_to_curve` panics on a hint that does not fit, as at f0a6d10, where `verify`
// called it. `verify` now calls a private function, so these test the public one directly.

#[test]
#[should_panic(expected: 'Option::unwrap failed.')]
fn public_hash_to_curve_panics_on_a_wrong_hint() {
    let _ = hash_to_curve(readme_pk(), [42].span(), readme_proof().sqrt_ratio_hint + 1);
}

#[test]
#[should_panic(expected: 'Option::unwrap failed.')]
fn reference_hash_to_curve_panics_on_a_wrong_hint() {
    let _ = reference::hash_to_curve(readme_pk(), [42].span(), readme_proof().sqrt_ratio_hint + 1);
}
