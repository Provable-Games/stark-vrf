//! Keys, points and felts from outside are validated, and bad ones return
//! errors instead of panicking or being accepted.

use ark_ec::{
    short_weierstrass::{Affine, SWCurveConfig},
    AffineRepr, CurveGroup,
};
use ark_ff::{BigInt, BigInteger, Field, One, PrimeField, Zero};
use stark_vrf::{
    error::Error, field_element_from_scalar_field, hash::HashToField,
    scalar_field_from_field_element, BaseField, ScalarField, ScalarValue, SecretKey, StarkCurve,
    StarkVRF, ECVRF,
};
use starknet_crypto::Felt;

fn key() -> SecretKey<StarkCurve> {
    SecretKey::from_scalar(ScalarValue!("190")).unwrap()
}

fn seed() -> [BaseField; 1] {
    [BaseField::from(42u64)]
}

/// sk = 0 made pk the identity and the same beta for every alpha, and Rust accepted it.
#[test]
fn zero_secret_key_is_rejected() {
    assert!(matches!(
        SecretKey::<StarkCurve>::from_scalar(ScalarField::zero()),
        Err(Error::InvalidSecretKey)
    ));
}

#[test]
fn invalid_public_keys_are_rejected() {
    let identity = Affine::<StarkCurve>::identity();
    assert!(matches!(
        StarkVRF::new(identity),
        Err(Error::InvalidPublicKey)
    ));
    let pk = key().public_key();
    let off_curve = Affine::new_unchecked(pk.x, pk.y + BaseField::one());
    assert!(matches!(
        StarkVRF::new(off_curve),
        Err(Error::InvalidPublicKey)
    ));
    let zero = Affine::new_unchecked(BaseField::zero(), BaseField::zero());
    assert!(matches!(StarkVRF::new(zero), Err(Error::InvalidPublicKey)));
    assert!(StarkVRF::new(pk).is_ok());
}

#[test]
fn prove_rejects_another_key() {
    let vrf = StarkVRF::new(key().public_key()).unwrap();
    let other = SecretKey::from_scalar(ScalarValue!("191")).unwrap();
    assert!(matches!(
        vrf.prove(&other, &seed()),
        Err(Error::InvalidSecretKey)
    ));
}

#[test]
fn invalid_gamma_is_rejected() {
    let sk = key();
    let vrf = StarkVRF::new(sk.public_key()).unwrap();
    let (gamma, c, s) = vrf.prove(&sk, &seed()).unwrap();
    vrf.verify(&(gamma, c, s), &seed()).unwrap();

    let identity = Affine::identity();
    assert!(matches!(
        vrf.verify(&(identity, c, s), &seed()),
        Err(Error::InvalidPoint)
    ));
    let off_curve = Affine::new_unchecked(gamma.x, gamma.y + BaseField::one());
    assert!(matches!(
        vrf.verify(&(off_curve, c, s), &seed()),
        Err(Error::InvalidPoint)
    ));
    // a valid point, but not sk * H
    assert!(matches!(
        vrf.verify(&(-gamma, c, s), &seed()),
        Err(Error::ProofVerificationError)
    ));
    assert!(matches!(
        vrf.verify(&(StarkCurve::GENERATOR, c, s), &seed()),
        Err(Error::ProofVerificationError)
    ));
}

/// U = s*G - c*pk and V = s*H - c*gamma are the identity for s = c * sk and gamma = sk * H:
/// rejected as the Cairo verifier does, before the challenge is even computed.
#[test]
fn identity_u_and_v_are_rejected() {
    let sk_scalar: ScalarField = ScalarValue!("190");
    let sk = key();
    let vrf = StarkVRF::new(sk.public_key()).unwrap();
    let (gamma, _, _) = vrf.prove(&sk, &seed()).unwrap();
    let c = ScalarField::from(12345u64);
    let s = c * sk_scalar;
    assert!((StarkCurve::GENERATOR * s - sk.public_key() * c)
        .into_affine()
        .is_zero());
    assert!(matches!(
        vrf.verify(&(gamma, c, s), &seed()),
        Err(Error::InvalidPoint)
    ));
}

/// U = s*G - c*pk and V = s*H - c*gamma for the README key.
fn u_and_v(gamma: Affine<StarkCurve>, c: ScalarField, s: ScalarField) -> (bool, bool) {
    let sk = key();
    let vrf = StarkVRF::new(sk.public_key()).unwrap();
    let (real_gamma, _, _) = vrf.prove(&sk, &seed()).unwrap();
    // gamma = sk * H, so H = gamma / sk
    let h = (real_gamma * ScalarValue!("190").inverse().unwrap()).into_affine();
    let u = (StarkCurve::GENERATOR * s - sk.public_key() * c).into_affine();
    let v = (h * s - gamma * c).into_affine();
    (u.is_zero(), v.is_zero())
}

/// U = O alone (s = c * sk, gamma = G, a valid point but not sk * H): `InvalidPoint`
/// (drop the `u.is_zero()` check and this fails).
#[test]
fn identity_u_alone_is_rejected() {
    let vrf = StarkVRF::new(key().public_key()).unwrap();
    let (gamma, c, s) = (
        StarkCurve::GENERATOR,
        ScalarField::one(),
        ScalarValue!("190"),
    );
    assert_eq!(u_and_v(gamma, c, s), (true, false));
    assert!(matches!(
        vrf.verify(&(gamma, c, s), &seed()),
        Err(Error::InvalidPoint)
    ));
}

/// V = O alone (gamma = t * H, c = 1, s = t): `InvalidPoint` (drop the
/// `v.is_zero()` check and this fails).
#[test]
fn identity_v_alone_is_rejected() {
    let sk = key();
    let vrf = StarkVRF::new(sk.public_key()).unwrap();
    let (real_gamma, _, _) = vrf.prove(&sk, &seed()).unwrap();
    let t = ScalarField::from(12345u64);
    let gamma = (real_gamma * (t * ScalarValue!("190").inverse().unwrap())).into_affine();
    let (c, s) = (ScalarField::one(), t);
    assert_eq!(u_and_v(gamma, c, s), (false, true));
    assert!(matches!(
        vrf.verify(&(gamma, c, s), &seed()),
        Err(Error::InvalidPoint)
    ));
}

#[test]
fn proof_to_hash_does_not_panic_on_any_gamma() {
    let vrf = StarkVRF::new(key().public_key()).unwrap();
    let c = ScalarField::one();
    for gamma in [
        Affine::identity(),
        Affine::new_unchecked(BaseField::one(), BaseField::from(2u64)),
    ] {
        assert!(vrf.proof_to_hash(&(gamma, c, c)).is_ok());
    }
}

/// n - 1 is the largest scalar; n .. p - 1 are felts but not scalars.
#[test]
fn felt_to_scalar_rejects_values_at_or_above_the_order() {
    let n = ScalarField::MODULUS;
    let felt_of = |b: BigInt<4>| Felt::from_bytes_be_slice(&b.to_bytes_be());
    let mut n_minus_1 = n;
    n_minus_1.sub_with_borrow(&BigInt::from(1u64));
    let s = scalar_field_from_field_element(&felt_of(n_minus_1)).unwrap();
    assert_eq!(field_element_from_scalar_field(&s), felt_of(n_minus_1));
    assert!(matches!(
        scalar_field_from_field_element(&felt_of(n)),
        Err(Error::ScalarOutOfRange)
    ));
    assert!(matches!(
        scalar_field_from_field_element(&(Felt::ZERO - Felt::ONE)),
        Err(Error::ScalarOutOfRange)
    ));
}

/// A hasher whose every output is at or above n: prove and verify return
/// `ScalarOutOfRange` instead of panicking (with Poseidon this has probability 2^-124.8).
struct OutOfRangeHash;

impl HashToField<StarkCurve> for OutOfRangeHash {
    fn new() -> Self {
        Self
    }
    fn hash_private(&self, _: &[BaseField]) -> BigInt<4> {
        ScalarField::MODULUS
    }
    fn hash_to_base(&self, _: &[BaseField]) -> BaseField {
        BaseField::from(7u64)
    }
    fn hash_to_scalar(&self, msg: &[BaseField]) -> Option<ScalarField> {
        ScalarField::from_bigint(self.hash_private(msg))
    }
}

#[test]
fn out_of_range_hashes_are_errors() {
    let sk = key();
    let vrf = ECVRF::<StarkCurve, OutOfRangeHash>::new(sk.public_key()).unwrap();
    assert!(matches!(
        vrf.prove(&sk, &seed()),
        Err(Error::ScalarOutOfRange)
    ));
    let gamma = StarkCurve::GENERATOR;
    let one = ScalarField::one();
    assert!(matches!(
        vrf.verify(&(gamma, one, one + one), &seed()),
        Err(Error::ScalarOutOfRange)
    ));
}
