//! Gas: every `gas_*` test but `gas_setup` makes exactly one library call and checks its result,
//! so that the gas estimate `scarb test` prints for it moves only with the cost of that call. CI
//! compares the estimates with `.gas-snapshot` (`.github/scripts/gas-snapshot.sh`) at the Scarb
//! version in .tool-versions only: estimates differ between compilers.
//!
//! The inputs come from the vectors at run time, so the compiler can't fold the call. Building
//! them is the same fixed cost in every test, which `gas_setup` measures alone: a test's estimate
//! minus `gas_setup`'s is the call plus the check of its result.
use core::ec::{NonZeroEcPoint, ec_point_unwrap};
use crate::ECVRFImpl;
use crate::ecvrf::hash_to_curve;
use super::vectors::{Vector, vectors};

/// The vector at `i`. Alpha has 1 element at i = 1, 3 at i = 3 and 6 at i = 4.
fn vector(i: u32) -> Vector {
    vectors().at(i).clone()
}

/// The setup alone, without a call or a check: the baseline of the other `gas_*` tests.
#[test]
fn gas_setup() {
    let _ = vector(3);
}

#[test]
fn gas_verify_alpha_1() {
    let Vector { pk, alpha, proof, beta, h: _, gx1_square: _ } = vector(1);
    assert(ECVRFImpl::new(pk).verify(proof, alpha).unwrap() == beta, 'beta');
}

#[test]
fn gas_verify_alpha_3() {
    let Vector { pk, alpha, proof, beta, h: _, gx1_square: _ } = vector(3);
    assert(ECVRFImpl::new(pk).verify(proof, alpha).unwrap() == beta, 'beta');
}

#[test]
fn gas_verify_alpha_6() {
    let Vector { pk, alpha, proof, beta, h: _, gx1_square: _ } = vector(4);
    assert(ECVRFImpl::new(pk).verify(proof, alpha).unwrap() == beta, 'beta');
}

#[test]
fn gas_try_verify_alpha_3() {
    let Vector { pk, alpha, proof, beta, h: _, gx1_square: _ } = vector(3);
    assert(ECVRFImpl::new(pk).try_verify(proof, alpha).unwrap() == beta, 'beta');
}

#[test]
fn gas_proof_to_hash() {
    let Vector { pk, alpha: _, proof, beta, h: _, gx1_square: _ } = vector(3);
    assert(ECVRFImpl::new(pk).proof_to_hash(proof).unwrap() == beta, 'beta');
}

#[test]
fn gas_hash_to_curve_alpha_3() {
    let Vector { pk, alpha, proof, beta: _, h, gx1_square: _ } = vector(3);
    let p: NonZeroEcPoint = hash_to_curve(pk, alpha, proof.sqrt_ratio_hint)
        .unwrap()
        .try_into()
        .unwrap();
    assert(ec_point_unwrap(p) == (h.x, h.y), 'h');
}
