//! Gas: every `gas_*` test but `gas_setup` makes exactly one library call and checks its result,
//! so that the gas estimate `scarb test` prints for it moves only with the cost of that call. CI
//! compares the estimates with `.gas-snapshot` (`.github/scripts/gas-snapshot.sh`) at the Scarb
//! version in .tool-versions only: estimates differ between compilers.
//!
//! The inputs come from the vectors at run time, so the compiler can't fold the call. Every test
//! builds the same inputs in the same way (`input`), a fixed cost that `gas_setup` measures
//! alone: a test's estimate minus `gas_setup`'s is the call plus the check of its result.
use core::ec::{EcPointImpl, NonZeroEcPoint, ec_point_unwrap, stark_curve};
use crate::ecvrf::{hash_to_curve, map_to_curve_nz, mul_sub};
use crate::error::Error;
use crate::{ECVRFImpl, Point, Proof};
use super::vectors_v1::{MapVector, ProofVector, RejectionVector, map_vectors, proofs, rejections};

/// One test's input: the fields its call needs (the others are 0).
#[derive(Drop, Clone)]
struct Input {
    pk: Point,
    alpha: Span<felt252>,
    proof: Proof,
    // verify's result: Ok(beta) for a proof, Err(error) for a rejection
    beta: felt252,
    error: Error,
    // u for the map; H for the map and hash_to_curve
    u: felt252,
    h: Point,
}

const ZERO: Point = Point { x: 0, y: 0 };

fn of_proof(v: @ProofVector) -> Input {
    Input {
        pk: *v.pk,
        alpha: *v.alpha,
        proof: v.proof.clone(),
        beta: *v.beta,
        error: Error::ProofVerificationError,
        u: *v.u,
        h: *v.h,
    }
}

fn of_rejection(r: @RejectionVector) -> Input {
    Input {
        pk: *r.pk, alpha: *r.alpha, proof: r.proof.clone(), beta: 0, error: *r.error, u: 0, h: ZERO,
    }
}

fn of_map(m: @MapVector) -> Input {
    Input {
        pk: ZERO,
        alpha: array![].span(),
        proof: Proof { gamma: ZERO, c: 0, s: 0, sqrt_ratio_hint: *m.hint },
        beta: 0,
        error: Error::InvalidHint,
        u: *m.u,
        h: *m.h,
    }
}

// The inputs, by their index in `inputs()`. The three valid proofs have the branches of the
// unversioned verifier's gas tests (gx1_square true, false and false), and the rejections share the
// alpha-3 proof.
const VERIFY_ALPHA_1: u32 = 0; // proofs[3], "alpha of 1 felt (1)", gx1_square true
const VERIFY_ALPHA_3: u32 = 1; // proofs[7], "alpha of 3 felts (1)", gx1_square false
const VERIFY_ALPHA_6: u32 = 2; // proofs[91], "random 22", gx1_square false
const INVALID_PUBLIC_KEY: u32 = 3; // rejections[40]: Y = (Y.x, Y.y + 1)
const INVALID_POINT: u32 = 4; // rejections[42]: Gamma = (Gamma.x, Gamma.y + 1)
const INVALID_SCALAR: u32 = 5; // rejections[43]: s = n
const INVALID_HINT: u32 = 6; // rejections[45]: the negated hint
const U_IS_INFINITY: u32 = 7; // rejections[71]: U = O, V != O
const V_IS_INFINITY: u32 = 8; // rejections[72]: V = O, U != O
const CHALLENGE_DIFFERS: u32 = 9; // rejections[55]: c + 1
const MAP_U_0: u32 = 10; // map_to_curve[0]: u = 0

fn inputs() -> Array<Input> {
    let proofs = proofs();
    let rejections = rejections();
    let maps = map_vectors();
    array![
        of_proof(proofs.at(3)), of_proof(proofs.at(7)), of_proof(proofs.at(91)),
        of_rejection(rejections.at(40)), of_rejection(rejections.at(42)),
        of_rejection(rejections.at(43)), of_rejection(rejections.at(45)),
        of_rejection(rejections.at(71)), of_rejection(rejections.at(72)),
        of_rejection(rejections.at(55)), of_map(maps.at(0)),
    ]
}

/// The setup of every test: the same work whichever input `i` is. Never inlined, so that the
/// compiler can't specialize it for one index (`at(0)` was cheaper).
#[inline(never)]
fn input(i: u32) -> Input {
    inputs().at(i).clone()
}

/// The setup alone, without a call or a check: the baseline of the other `gas_*` tests.
#[test]
fn gas_setup() {
    let _ = input(VERIFY_ALPHA_3);
}


#[test]
fn gas_verify_alpha_1() {
    let Input { pk, alpha, proof, beta, error: _, u: _, h: _ } = input(VERIFY_ALPHA_1);
    assert(ECVRFImpl::new(pk).verify(proof, alpha).unwrap() == beta, 'beta');
}

#[test]
fn gas_verify_alpha_3() {
    let Input { pk, alpha, proof, beta, error: _, u: _, h: _ } = input(VERIFY_ALPHA_3);
    assert(ECVRFImpl::new(pk).verify(proof, alpha).unwrap() == beta, 'beta');
}

#[test]
fn gas_verify_alpha_6() {
    let Input { pk, alpha, proof, beta, error: _, u: _, h: _ } = input(VERIFY_ALPHA_6);
    assert(ECVRFImpl::new(pk).verify(proof, alpha).unwrap() == beta, 'beta');
}

#[test]
fn gas_hash_to_curve_alpha_3() {
    let Input { pk, alpha, proof, beta: _, error: _, u: _, h } = input(VERIFY_ALPHA_3);
    let p: NonZeroEcPoint = hash_to_curve(pk, alpha, proof.sqrt_ratio_hint)
        .unwrap()
        .try_into()
        .unwrap();
    assert(ec_point_unwrap(p) == (h.x, h.y), 'h');
}

// One test per rejection path of verify, in the order of its checks: the cost up to each exit.
// Each matches the exact error (its input's `error`, which `inputs_are_the_named_vectors`
// checks); a match costs less than comparing errors with `==`.

#[test]
fn gas_verify_rejects_1_invalid_public_key() {
    let Input { pk, alpha, proof, beta: _, error: _, u: _, h: _ } = input(INVALID_PUBLIC_KEY);
    let rejected = match ECVRFImpl::new(pk).verify(proof, alpha) {
        Result::Err(Error::InvalidPublicKey) => true,
        _ => false,
    };
    assert(rejected, 'error');
}

#[test]
fn gas_verify_rejects_2_invalid_point() {
    let Input { pk, alpha, proof, beta: _, error: _, u: _, h: _ } = input(INVALID_POINT);
    let rejected = match ECVRFImpl::new(pk).verify(proof, alpha) {
        Result::Err(Error::InvalidPoint) => true,
        _ => false,
    };
    assert(rejected, 'error');
}

#[test]
fn gas_verify_rejects_3_invalid_scalar() {
    let Input { pk, alpha, proof, beta: _, error: _, u: _, h: _ } = input(INVALID_SCALAR);
    let rejected = match ECVRFImpl::new(pk).verify(proof, alpha) {
        Result::Err(Error::InvalidScalar) => true,
        _ => false,
    };
    assert(rejected, 'error');
}

#[test]
fn gas_verify_rejects_4_invalid_hint() {
    let Input { pk, alpha, proof, beta: _, error: _, u: _, h: _ } = input(INVALID_HINT);
    let rejected = match ECVRFImpl::new(pk).verify(proof, alpha) {
        Result::Err(Error::InvalidHint) => true,
        _ => false,
    };
    assert(rejected, 'error');
}

#[test]
fn gas_verify_rejects_5_u_is_infinity() {
    let Input { pk, alpha, proof, beta: _, error: _, u: _, h: _ } = input(U_IS_INFINITY);
    let rejected = match ECVRFImpl::new(pk).verify(proof, alpha) {
        Result::Err(Error::ProofVerificationError) => true,
        _ => false,
    };
    assert(rejected, 'error');
}

#[test]
fn gas_verify_rejects_6_v_is_infinity() {
    let Input { pk, alpha, proof, beta: _, error: _, u: _, h: _ } = input(V_IS_INFINITY);
    let rejected = match ECVRFImpl::new(pk).verify(proof, alpha) {
        Result::Err(Error::ProofVerificationError) => true,
        _ => false,
    };
    assert(rejected, 'error');
}

#[test]
fn gas_verify_rejects_7_challenge_differs() {
    let Input { pk, alpha, proof, beta: _, error: _, u: _, h: _ } = input(CHALLENGE_DIFFERS);
    let rejected = match ECVRFImpl::new(pk).verify(proof, alpha) {
        Result::Err(Error::ProofVerificationError) => true,
        _ => false,
    };
    assert(rejected, 'error');
}

/// The map at its exceptional input, u = 0.
#[test]
fn gas_map_to_curve_u_0() {
    let Input { pk: _, alpha: _, proof, beta: _, error: _, u, h } = input(MAP_U_0);
    let p = map_to_curve_nz(u, proof.sqrt_ratio_hint).unwrap();
    assert(ec_point_unwrap(p) == (h.x, h.y), 'h');
}

/// The inputs are the vectors the constants name, with the results the tests expect. (Not a
/// `gas_*` test: it is not in the snapshot.)
#[test]
fn inputs_are_the_named_vectors() {
    assert_eq!(input(VERIFY_ALPHA_1).alpha.len(), 1);
    assert_eq!(input(VERIFY_ALPHA_3).alpha.len(), 3);
    assert_eq!(input(VERIFY_ALPHA_6).alpha.len(), 6);
    // the branch: the canonical hint is H.y exactly when gx1 is a square
    let Input { proof, h, .. } = input(VERIFY_ALPHA_1);
    assert!(proof.sqrt_ratio_hint == h.y, "gx1_square true");
    let Input { proof, h, .. } = input(VERIFY_ALPHA_3);
    assert!(proof.sqrt_ratio_hint != h.y, "gx1_square false");
    let Input { proof, h, .. } = input(VERIFY_ALPHA_6);
    assert!(proof.sqrt_ratio_hint != h.y, "gx1_square false");
    let base = input(VERIFY_ALPHA_3);
    let errors = array![
        (INVALID_PUBLIC_KEY, Error::InvalidPublicKey), (INVALID_POINT, Error::InvalidPoint),
        (INVALID_SCALAR, Error::InvalidScalar), (INVALID_HINT, Error::InvalidHint),
        (U_IS_INFINITY, Error::ProofVerificationError),
        (V_IS_INFINITY, Error::ProofVerificationError),
        (CHALLENGE_DIFFERS, Error::ProofVerificationError),
    ];
    for (i, error) in errors {
        let input = input(i);
        assert_eq!(input.error, error, "input {}", i);
        assert!(input.alpha == base.alpha, "input {}: not the alpha-3 proof's alpha", i);
    }
    // the three ProofVerificationError inputs fail at steps 5, 6 and 7 (H is the base's)
    let g = EcPointImpl::new_nz(stark_curve::GEN_X, stark_curve::GEN_Y).unwrap();
    let h = EcPointImpl::new_nz(base.h.x, base.h.y).unwrap();
    let steps = array![
        (U_IS_INFINITY, true, false), (V_IS_INFINITY, false, true),
        (CHALLENGE_DIFFERS, false, false)
    ];
    for (i, u_is_o, v_is_o) in steps {
        let Input { pk, proof, .. } = input(i);
        assert!(pk.x == base.pk.x && pk.y == base.pk.y, "input {}: not the base's key", i);
        let neg_pk = EcPointImpl::new_nz(pk.x, -pk.y).unwrap();
        let neg_gamma = EcPointImpl::new_nz(proof.gamma.x, -proof.gamma.y).unwrap();
        assert_eq!(mul_sub(proof.s, g, proof.c, neg_pk).is_none(), u_is_o, "input {}: U", i);
        assert_eq!(mul_sub(proof.s, h, proof.c, neg_gamma).is_none(), v_is_o, "input {}: V", i);
    }
    let Input { proof, .. } = input(INVALID_HINT);
    assert_eq!(proof.sqrt_ratio_hint, -base.proof.sqrt_ratio_hint);
    assert_eq!(input(INVALID_SCALAR).proof.s, stark_curve::ORDER);
    assert_eq!(input(MAP_U_0).u, 0);
}
