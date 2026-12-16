//! The verifier against the cross-implementation vectors (vectors/ecvrf.json): every proof the
//! Rust prover makes for them verifies, with either square root as the hint, to the same beta.
use core::ec::{NonZeroEcPoint, ec_point_unwrap};
use crate::ecvrf::{hash_to_curve, map_to_curve_nz};
use crate::{ECVRFImpl, Point};
use super::common::{CANONICAL_README_HINT, readme_pk, upstream_readme_proof};
use super::vectors::{Vector, map_vectors, vectors};

fn h_of(pk: Point, alpha: Span<felt252>, hint: felt252) -> (felt252, felt252) {
    let h: NonZeroEcPoint = hash_to_curve(pk, alpha, hint).unwrap().try_into().unwrap();
    ec_point_unwrap(h)
}

#[test]
fn vectors_verify_with_either_root() {
    let (mut squares, mut nonsquares) = (0_u32, 0_u32);
    let (mut min_len, mut max_len) = (0xffffffff_u32, 0_u32);
    for v in vectors() {
        let Vector { pk, alpha, proof, beta, h, gx1_square } = v;
        assert_eq!(ECVRFImpl::new(pk).verify(proof.clone(), alpha).unwrap(), beta);
        let mut other_root = proof.clone();
        other_root.sqrt_ratio_hint = -proof.sqrt_ratio_hint;
        assert_eq!(ECVRFImpl::new(pk).verify(other_root, alpha).unwrap(), beta);
        assert_eq!(ECVRFImpl::new(pk).proof_to_hash(proof.clone()).unwrap(), beta);
        // hash-to-curve is arkworks' point, whichever root the hint is
        assert_eq!(h_of(pk, alpha, proof.sqrt_ratio_hint), (h.x, h.y));
        assert_eq!(h_of(pk, alpha, -proof.sqrt_ratio_hint), (h.x, h.y));
        if gx1_square {
            squares += 1;
        } else {
            nonsquares += 1;
        }
        if alpha.len() < min_len {
            min_len = alpha.len();
        }
        if alpha.len() > max_len {
            max_len = alpha.len();
        }
    }
    assert!(squares > 0 && nonsquares > 0, "both SSWU branches");
    assert_eq!((min_len, max_len), (0, 31));
}

#[test]
fn map_to_curve_matches_arkworks() {
    for (u, hint, x, y) in map_vectors() {
        for root in array![hint, -hint] {
            assert_eq!(ec_point_unwrap(map_to_curve_nz(u, root).unwrap()), (x, y));
        }
    }
}

#[test]
fn tampered_vectors_are_rejected() {
    for v in vectors() {
        let Vector { pk, alpha, proof, beta: _, h: _, gx1_square: _ } = v;
        let mut p = proof.clone();
        p.c += 1;
        assert!(ECVRFImpl::new(pk).verify(p, alpha).is_err());
        let mut p = proof.clone();
        p.s += 1;
        assert!(ECVRFImpl::new(pk).verify(p, alpha).is_err());
        let mut p = proof.clone();
        p.gamma.y = -p.gamma.y;
        assert!(ECVRFImpl::new(pk).verify(p, alpha).is_err());
    }
}

/// The f0a6d10 Rust prover's output never verified in Cairo. Its hint does not fit the
/// canonical hash (a panic, or an error from `try_verify`) ...
#[test]
#[should_panic(expected: 'Option::unwrap failed.')]
fn upstream_rust_proof_does_not_verify() {
    let _ = ECVRFImpl::new(readme_pk()).verify(upstream_readme_proof(), [42].span());
}

/// ... and with the right hint, gamma, c and s are for another H.
#[test]
fn upstream_rust_proof_with_canonical_hint_is_err() {
    let mut p = upstream_readme_proof();
    p.sqrt_ratio_hint = CANONICAL_README_HINT;
    assert!(ECVRFImpl::new(readme_pk()).verify(p, [42].span()).is_err());
}
