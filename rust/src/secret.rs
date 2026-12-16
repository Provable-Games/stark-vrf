//! The VRF secret key, wiped from memory when dropped.

use ark_ec::{
    hashing::{
        curve_maps::swu::{SWUConfig, SWUMap},
        map_to_curve_hasher::MapToCurve,
    },
    short_weierstrass::{Affine, SWCurveConfig},
};
use ark_ff::{BigInt, PrimeField, Zero};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Error, Result};
use crate::ladder::{self, CtSwap, SecretScalar};

/// A VRF secret key, with the point its proofs' nonces are derived from.
///
/// It has no `Debug`, `Display`, `Clone` or serialization, so it cannot be printed or copied
/// by accident, and it is wiped from memory when dropped. Values derived from it during
/// proving (the nonce, hash inputs) are wiped after use too. Wiping is best effort: copies
/// that arkworks and starknet-crypto make internally, and any made by the caller before
/// constructing the key, are out of its reach.
///
/// Its scalar is a [`SecretScalar`], which only the fixed-sequence ladder can multiply a point
/// by. arkworks' variable-time multiplication doesn't compile with it:
///
/// ```compile_fail
/// use ark_ec::short_weierstrass::SWCurveConfig;
/// use stark_vrf::{ScalarField, SecretScalar, StarkCurve};
/// let sk = SecretScalar::new(ScalarField::from(190u64));
/// let _ = StarkCurve::GENERATOR * sk; // no `Mul<SecretScalar>`: `SecretScalar` is not `Borrow<ScalarField>`
/// ```
///
/// ```compile_fail
/// use ark_ec::short_weierstrass::SWCurveConfig;
/// use stark_vrf::{ScalarField, SecretScalar, StarkCurve};
/// let sk = SecretScalar::new(ScalarField::from(190u64));
/// let _ = StarkCurve::GENERATOR * &sk; // nor by reference
/// ```
///
/// The same lines with a plain scalar compile, so the examples above fail for that reason only:
///
/// ```
/// use ark_ec::short_weierstrass::SWCurveConfig;
/// use stark_vrf::{ScalarField, SecretScalar, StarkCurve};
/// let _sk = SecretScalar::new(ScalarField::from(190u64));
/// let _ = StarkCurve::GENERATOR * ScalarField::from(190u64);
/// let _ = StarkCurve::GENERATOR * &ScalarField::from(190u64);
/// ```
pub struct SecretKey<Curve: SWCurveConfig> {
    scalar: SecretScalar<Curve::ScalarField>,
    /// `map_to_curve(sk)`, the nonce key (see `ECVRF::prove`). The simplified SWU map is not
    /// constant time (square roots, Legendre symbol), so it is computed once, here, rather
    /// than for every proof.
    nonce_key: Affine<Curve>,
}

impl<Curve> SecretKey<Curve>
where
    Curve: SWCurveConfig + SWUConfig,
    Curve::BaseField: PrimeField + CtSwap + From<BigInt<4>>,
    Curve::ScalarField: Into<BigInt<4>>,
{
    /// The key for the scalar `sk`; `InvalidSecretKey` for zero, whose public key is the
    /// identity and whose output would be the same for every seed.
    pub fn from_scalar(mut sk: Curve::ScalarField) -> Result<Self> {
        if sk.is_zero() {
            return Err(Error::InvalidSecretKey);
        }
        let mut limbs: BigInt<4> = sk.into();
        let mut as_base = Curve::BaseField::from(limbs);
        let nonce_key = SWUMap::<Curve>::map_to_curve(as_base);
        limbs.zeroize();
        as_base.zeroize();
        let key = nonce_key.map(|nonce_key| Self {
            scalar: SecretScalar::new(sk),
            nonce_key,
        });
        sk.zeroize();
        Ok(key?)
    }

    /// The public key `sk * G`, computed with the fixed-sequence ladder.
    pub fn public_key(&self) -> Affine<Curve> {
        ladder::mul(&Curve::GENERATOR, &self.scalar)
    }

    pub(crate) fn scalar(&self) -> &SecretScalar<Curve::ScalarField> {
        &self.scalar
    }

    pub(crate) fn nonce_key(&self) -> &Affine<Curve> {
        &self.nonce_key
    }
}

impl<Curve: SWCurveConfig> Drop for SecretKey<Curve> {
    fn drop(&mut self) {
        // `scalar` wipes itself.
        self.nonce_key.zeroize();
    }
}

impl<Curve: SWCurveConfig> ZeroizeOnDrop for SecretKey<Curve> {}
