//! The verifier against the suite's vectors (vectors/ecvrf-v1.json, rendered as
//! vectors_v1.cairo by tools/render_cairo_vectors.py): every value it computes, intermediates
//! included, and every rejection by its exact error.
use core::dict::{Felt252Dict, Felt252DictTrait};
use core::ec::{EcPointImpl, NonZeroEcPoint, ec_point_unwrap, stark_curve};
use crate::ecvrf::{
    DST_BETA, DST_CHALLENGE, DST_H2C, DST_NONCE, challenge, challenge_matches, hash_to_curve,
    hash_to_field, map_to_curve_nz, mul_sub, proof_to_hash,
};
use crate::error::Error;
use crate::{ECVRFImpl, Point, math};
use super::vectors_v1;
use super::vectors_v1::{
    ChallengeCompareVector, MapVector, ProofVector, RejectionVector, UPointVector, UvPointsVector,
    challenge_compare_vectors, map_vectors, proofs, rejections, u_point_vectors, uv_points_vectors,
};

fn g() -> NonZeroEcPoint {
    EcPointImpl::new_nz(stark_curve::GEN_X, stark_curve::GEN_Y).unwrap()
}

fn nz(p: Point) -> NonZeroEcPoint {
    EcPointImpl::new_nz(p.x, p.y).unwrap()
}

fn neg(p: Point) -> NonZeroEcPoint {
    EcPointImpl::new_nz(p.x, -p.y).unwrap()
}

fn xy(p: Point) -> (felt252, felt252) {
    (p.x, p.y)
}

fn some_xy(p: Option<NonZeroEcPoint>) -> Option<(felt252, felt252)> {
    match p {
        Option::Some(p) => Option::Some(ec_point_unwrap(p)),
        Option::None => Option::None,
    }
}

#[test]
fn dsts_and_parameters_are_the_vectors() {
    assert_eq!(DST_H2C, vectors_v1::DST_H2C);
    assert_eq!(DST_CHALLENGE, vectors_v1::DST_CHALLENGE);
    assert_eq!(DST_BETA, vectors_v1::DST_BETA);
    assert_eq!(DST_NONCE, vectors_v1::DST_NONCE);
    // short_string(SUITE_STRING || tag), with the tags 1 to 4 (section 4)
    let suite = vectors_v1::SUITE;
    assert_eq!(suite, 'ECVRF-STARK-POSEIDON-SSWU-V1');
    assert_eq!(DST_H2C, suite * 0x100 + 1);
    assert_eq!(DST_CHALLENGE, suite * 0x100 + 2);
    assert_eq!(DST_BETA, suite * 0x100 + 3);
    assert_eq!(DST_NONCE, suite * 0x100 + 4);
    // the curve the verifier uses (section 2)
    let p_minus_1: u256 = (-1).into();
    assert_eq!(p_minus_1 + 1, vectors_v1::P);
    assert_eq!(math::A, vectors_v1::A);
    assert_eq!(math::B, vectors_v1::B);
    assert_eq!(math::Z, vectors_v1::Z);
    assert_eq!(stark_curve::ALPHA, vectors_v1::A);
    assert_eq!(stark_curve::BETA, vectors_v1::B);
    assert_eq!(stark_curve::ORDER, vectors_v1::N);
    assert_eq!(stark_curve::GEN_X, vectors_v1::G_X);
    assert_eq!(stark_curve::GEN_Y, vectors_v1::G_Y);
    assert_eq!(vectors_v1::COFACTOR, 1);
}

#[test]
fn proof_vectors_verify() {
    let mut i = 0_u32;
    for v in proofs() {
        let ProofVector { pk, alpha, proof, beta, .. } = v;
        let vrf = ECVRFImpl::new(pk);
        assert_eq!(vrf.verify(proof.clone(), alpha), Result::Ok(beta), "proofs[{}]", i);
        // the other sign of the hint
        let mut p = proof;
        p.sqrt_ratio_hint = -p.sqrt_ratio_hint;
        assert_eq!(vrf.verify(p, alpha), Result::Err(Error::InvalidHint), "proofs[{}]", i);
        i += 1;
    }
    assert!(i > 0);
}

/// Every value verify computes on the way: u, H, U, V, c and beta.
#[test]
fn proof_vectors_intermediates() {
    let mut i = 0_u32;
    let (mut squares, mut nonsquares) = (0_u32, 0_u32);
    let mut lengths: Felt252Dict<bool> = Default::default();
    for v in proofs() {
        let ProofVector { pk, alpha, u, h, gx1_square, proof, u_point, v_point, beta } = v;
        assert_eq!(hash_to_field(pk, alpha), u, "proofs[{}] u", i);
        let hint = proof.sqrt_ratio_hint;
        assert_eq!(some_xy(map_to_curve_nz(u, hint)), Option::Some(xy(h)), "proofs[{}] H", i);
        // the canonical hint is H.y itself exactly in the first branch (section 6.3)
        assert_eq!(hint == h.y, gx1_square, "proofs[{}] branch", i);
        let (s, c) = (proof.s, proof.c);
        assert_eq!(
            some_xy(mul_sub(s, g(), c, neg(pk))), Option::Some(xy(u_point)), "proofs[{}] U", i,
        );
        assert_eq!(
            some_xy(mul_sub(s, nz(h), c, neg(proof.gamma))),
            Option::Some(xy(v_point)),
            "proofs[{}] V",
            i,
        );
        assert_eq!(challenge(pk, h, proof.gamma, u_point, v_point), c, "proofs[{}] c", i);
        assert_eq!(proof_to_hash(proof.gamma), beta, "proofs[{}] beta", i);
        if gx1_square {
            squares += 1;
        } else {
            nonsquares += 1;
        }
        lengths.insert(alpha.len().into(), true);
        i += 1;
    }
    assert!(squares > 0 && nonsquares > 0, "both branches");
    for l in array![0_felt252, 1, 2, 3, 4, 5, 6, 7, 8, 16, 31, 64] {
        assert!(lengths.get(l), "alpha of length {}", l);
    }
}

#[test]
fn proof_vectors_through_hash_to_curve() {
    let mut i = 0_u32;
    for v in proofs() {
        let ProofVector { pk, alpha, h, proof, .. } = v;
        let hint = proof.sqrt_ratio_hint;
        let point: NonZeroEcPoint = hash_to_curve(pk, alpha, hint).unwrap().try_into().unwrap();
        assert_eq!(ec_point_unwrap(point), xy(h), "proofs[{}]", i);
        assert_eq!(
            hash_to_curve(pk, alpha, -hint).map(|_p| 0_felt252),
            Result::Err(Error::InvalidHint),
            "proofs[{}]",
            i,
        );
        i += 1;
    }
}

#[test]
fn rejection_vectors_give_their_error() {
    let mut i = 0_u32;
    let mut seen: Felt252Dict<u32> = Default::default();
    for r in rejections() {
        let RejectionVector { pk, alpha, proof, error } = r;
        assert_eq!(
            ECVRFImpl::new(pk).verify(proof, alpha), Result::Err(error), "rejections[{}]", i
        );
        let key = match error {
            Error::InvalidPublicKey => 1,
            Error::InvalidPoint => 2,
            Error::InvalidScalar => 3,
            Error::InvalidHint => 4,
            Error::ProofVerificationError => 5,
        };
        seen.insert(key, seen.get(key) + 1);
        i += 1;
    }
    for key in array![1_felt252, 2, 3, 4, 5] {
        assert!(seen.get(key) > 0, "an error without a vector: {}", key);
    }
}

#[test]
fn map_vectors_with_the_canonical_hint_only() {
    let mut i = 0_u32;
    let (mut squares, mut nonsquares, mut zero) = (0_u32, 0_u32, false);
    for m in map_vectors() {
        let MapVector { u, h, gx1_square, hint, negated_hint } = m;
        assert_eq!(some_xy(map_to_curve_nz(u, hint)), Option::Some(xy(h)), "map_to_curve[{}]", i);
        assert_eq!(negated_hint, -hint, "map_to_curve[{}]", i);
        assert!(map_to_curve_nz(u, negated_hint).is_none(), "map_to_curve[{}]", i);
        assert_eq!(hint == h.y, gx1_square, "map_to_curve[{}] branch", i);
        if gx1_square {
            squares += 1;
        } else {
            nonsquares += 1;
        }
        if u == 0 {
            zero = true;
        }
        i += 1;
    }
    assert!(squares > 0 && nonsquares > 0, "both branches");
    assert!(zero, "u = 0");
}

/// U = s * G - c * Y for c and for c + n or c - n (section 9: c acts as c mod n).
#[test]
fn u_point_is_the_same_for_c_and_its_alias() {
    let mut i = 0_u32;
    for v in u_point_vectors() {
        let UPointVector { s, c, c_alias, pk, u_point } = v;
        assert_eq!(
            some_xy(mul_sub(s, g(), c, neg(pk))), Option::Some(xy(u_point)), "u_point[{}]", i
        );
        assert_eq!(
            some_xy(mul_sub(s, g(), c_alias, neg(pk))), Option::Some(xy(u_point)), "u_point[{}]", i,
        );
        i += 1;
    }
    assert!(i > 0);
}

/// Steps 5 and 6 where one product is O and the sum is not.
#[test]
fn uv_points_where_one_product_is_infinity() {
    let mut i = 0_u32;
    for v in uv_points_vectors() {
        let UvPointsVector { s, c, pk, h, gamma, u_point, v_point } = v;
        assert_eq!(
            some_xy(mul_sub(s, g(), c, neg(pk))), Option::Some(xy(u_point)), "uv_points[{}]", i
        );
        assert_eq!(
            some_xy(mul_sub(s, nz(h), c, neg(gamma))),
            Option::Some(xy(v_point)),
            "uv_points[{}]",
            i,
        );
        i += 1;
    }
    assert!(i > 0);
}

#[test]
fn challenge_is_compared_as_a_felt() {
    let mut i = 0_u32;
    for v in challenge_compare_vectors() {
        let ChallengeCompareVector { c, c_prime, equal } = v;
        assert_eq!(challenge_matches(c, c_prime), equal, "challenge_compare[{}]", i);
        i += 1;
    }
    assert!(i > 0);
}
