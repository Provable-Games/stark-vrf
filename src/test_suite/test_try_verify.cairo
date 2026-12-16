//! `try_verify` returns an error wherever `verify` panics on the hint, and otherwise
//! gives exactly `verify`'s result.
use crate::ecvrf::map_to_curve_nz;
use crate::error::Error;
use crate::{ECVRFImpl, Point, Proof};
use super::common::{
    N, README_BETA, RUST_COLLISION_PARTNER_OF_42, readme_pk, readme_proof, upstream_readme_proof,
};
use super::vectors::{Vector, map_vectors, vectors};

fn code(r: Result<felt252, Error>) -> felt252 {
    match r {
        Result::Ok(beta) => beta,
        Result::Err(Error::ProofVerificationError) => 'ERR_PROOF',
        Result::Err(Error::PointAtInfinity) => 'ERR_POINT',
    }
}

/// `try_verify` and `verify` agree, and give `expected` (no panicking cases).
fn same(pk: Point, proof: Proof, alpha: Span<felt252>, expected: felt252) {
    let tried = code(ECVRFImpl::new(pk).try_verify(proof.clone(), alpha));
    assert_eq!(tried, code(ECVRFImpl::new(pk).verify(proof, alpha)));
    assert_eq!(tried, expected);
}

fn tried(pk: Point, proof: Proof, alpha: Span<felt252>) -> felt252 {
    code(ECVRFImpl::new(pk).try_verify(proof, alpha))
}

#[test]
fn agrees_with_verify_where_verify_does_not_panic() {
    same(readme_pk(), readme_proof(), [42].span(), README_BETA);
    for v in vectors() {
        let Vector { pk, alpha, proof, beta, h: _, gx1_square: _ } = v;
        same(pk, proof.clone(), alpha, beta);
        let mut p = proof.clone();
        p.sqrt_ratio_hint = -p.sqrt_ratio_hint;
        same(pk, p, alpha, beta);
        let mut p = proof.clone();
        p.c = p.c + N; // another scalar: c + n wraps mod p (see test_differential)
        same(pk, p, alpha, 'ERR_PROOF');
        let mut p = proof.clone();
        p.s += 1;
        same(pk, p, alpha, 'ERR_PROOF');
        let mut p = proof.clone();
        p.gamma.y = -p.gamma.y;
        same(pk, p, alpha, 'ERR_PROOF');
        let mut p = proof.clone();
        p.gamma.y += 1;
        same(pk, p, alpha, 'ERR_POINT');
        same(Point { x: pk.x, y: pk.y + 1 }, proof, alpha, 'ERR_POINT');
    }
}

/// Every input on which `verify` panics: an error instead.
#[test]
fn errors_where_verify_panics() {
    let pk = readme_pk();
    let mut p = readme_proof();
    p.sqrt_ratio_hint += 1;
    assert_eq!(tried(pk, p, [42].span()), 'ERR_PROOF');
    let mut p = readme_proof();
    p.sqrt_ratio_hint = 0;
    assert_eq!(tried(pk, p, [42].span()), 'ERR_PROOF');
    assert_eq!(tried(pk, readme_proof(), [43].span()), 'ERR_PROOF');
    assert_eq!(tried(pk, readme_proof(), [42, 0].span()), 'ERR_PROOF');
    assert_eq!(tried(pk, readme_proof(), [].span()), 'ERR_PROOF');
    assert_eq!(tried(pk, readme_proof(), [RUST_COLLISION_PARTNER_OF_42].span()), 'ERR_PROOF');
    assert_eq!(tried(pk, upstream_readme_proof(), [42].span()), 'ERR_PROOF');
    // the key is checked first, as in `verify`
    let mut p = readme_proof();
    p.sqrt_ratio_hint += 1;
    assert_eq!(tried(Point { x: pk.x, y: pk.y + 1 }, p, [42].span()), 'ERR_POINT');
    for v in vectors() {
        let Vector { pk, alpha, proof, beta: _, h: _, gx1_square: _ } = v;
        let mut p = proof.clone();
        p.sqrt_ratio_hint += 1;
        assert_eq!(tried(pk, p, alpha), 'ERR_PROOF');
        // another vector's key: its hint is for another H
        assert_eq!(tried(readme_pk(), proof, alpha), 'ERR_PROOF');
    }
}

#[test]
fn map_to_curve_rejects_a_hint_that_does_not_fit() {
    for (u, hint, _, _) in map_vectors() {
        assert!(map_to_curve_nz(u, hint + 1).is_none());
        assert!(map_to_curve_nz(u, 0).is_none());
    }
}
