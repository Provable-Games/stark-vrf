use ark_ec::{
    hashing::{
        curve_maps::swu::{SWUConfig, SWUMap},
        map_to_curve_hasher::MapToCurve,
    },
    short_weierstrass::{Affine, SWCurveConfig},
    AffineRepr, CurveConfig, CurveGroup,
};
use ark_ff::{BigInt, Field, One, PrimeField, Zero};
use zeroize::Zeroizing;

use crate::error::Error;
use crate::ladder::{self, CtSwap, SecretScalar};
use crate::secret::SecretKey;
use crate::{error::Result, hash::HashToField};

/// An ECVRF proof `(gamma, c, s)`. Proofs are malleable (README.md, "Security notes"): the
/// key holder can make other `(c, s)` pairs for the same gamma, all with the same output, so
/// never use proof bytes as identifiers.
pub type Proof<Curve> = (
    Affine<Curve>,
    <Curve as CurveConfig>::ScalarField,
    <Curve as CurveConfig>::ScalarField,
);

/// An ECVRF on `Curve` with `Hasher`, for one public key; `StarkVRF` is the Stark curve with
/// Poseidon, the suite the Cairo verifier checks.
///
/// `Curve` must have cofactor 1, as the Stark curve has: H is the simplified SWU map's point,
/// with no cofactor clearing, and `proof_to_hash` hashes gamma itself, where RFC 9381 hashes
/// cofactor * gamma. `ECVRF::new` asserts this at compile time, so a build that uses it with
/// any other cofactor fails:
///
/// ```compile_fail
/// # use ark_ec::{hashing::curve_maps::swu::SWUConfig, short_weierstrass::*, CurveConfig};
/// # use ark_ff::{BigInt, Field};
/// # use stark_vrf::{hash::HashToField, BaseField, ScalarField, StarkCurve, ECVRF};
/// // The Stark curve's equation and generator, with cofactor 2.
/// struct Curve;
/// impl CurveConfig for Curve {
///     const COFACTOR: &'static [u64] = &[2];
/// #   const COFACTOR_INV: ScalarField = ScalarField::ONE;
/// #   type BaseField = BaseField;
/// #   type ScalarField = ScalarField;
/// }
/// # impl SWCurveConfig for Curve {
/// #   const COEFF_A: BaseField = StarkCurve::COEFF_A;
/// #   const COEFF_B: BaseField = StarkCurve::COEFF_B;
/// #   const GENERATOR: Affine<Self> =
/// #       Affine::new_unchecked(StarkCurve::GENERATOR.x, StarkCurve::GENERATOR.y);
/// # }
/// # impl SWUConfig for Curve {
/// #   const ZETA: BaseField = <StarkCurve as SWUConfig>::ZETA;
/// # }
/// # struct Hasher;
/// # impl HashToField<Curve> for Hasher {
/// #   fn new() -> Self { Hasher }
/// #   fn hash_private(&self, _: &[BaseField]) -> BigInt<4> { BigInt::from(0u64) }
/// #   fn hash_to_base(&self, _: &[BaseField]) -> BaseField { BaseField::ONE }
/// #   fn hash_to_scalar(&self, _: &[BaseField]) -> Option<ScalarField> { None }
/// # }
/// let _ = ECVRF::<Curve, Hasher>::new(Curve::GENERATOR);
/// ```
///
/// The same with cofactor 1 builds, so the example above fails for that reason only:
///
/// ```
/// # use ark_ec::{hashing::curve_maps::swu::SWUConfig, short_weierstrass::*, CurveConfig};
/// # use ark_ff::{BigInt, Field};
/// # use stark_vrf::{hash::HashToField, BaseField, ScalarField, StarkCurve, ECVRF};
/// // The Stark curve's equation and generator, with cofactor 1.
/// struct Curve;
/// impl CurveConfig for Curve {
///     const COFACTOR: &'static [u64] = &[1];
/// #   const COFACTOR_INV: ScalarField = ScalarField::ONE;
/// #   type BaseField = BaseField;
/// #   type ScalarField = ScalarField;
/// }
/// # impl SWCurveConfig for Curve {
/// #   const COEFF_A: BaseField = StarkCurve::COEFF_A;
/// #   const COEFF_B: BaseField = StarkCurve::COEFF_B;
/// #   const GENERATOR: Affine<Self> =
/// #       Affine::new_unchecked(StarkCurve::GENERATOR.x, StarkCurve::GENERATOR.y);
/// # }
/// # impl SWUConfig for Curve {
/// #   const ZETA: BaseField = <StarkCurve as SWUConfig>::ZETA;
/// # }
/// # struct Hasher;
/// # impl HashToField<Curve> for Hasher {
/// #   fn new() -> Self { Hasher }
/// #   fn hash_private(&self, _: &[BaseField]) -> BigInt<4> { BigInt::from(0u64) }
/// #   fn hash_to_base(&self, _: &[BaseField]) -> BaseField { BaseField::ONE }
/// #   fn hash_to_scalar(&self, _: &[BaseField]) -> Option<ScalarField> { None }
/// # }
/// let _ = ECVRF::<Curve, Hasher>::new(Curve::GENERATOR);
/// ```
pub struct ECVRF<Curve, Hasher>
where
    Curve: SWCurveConfig + SWUConfig,
    Curve::BaseField: From<BigInt<4>> + Into<BigInt<4>>,
    Curve::ScalarField: From<BigInt<4>> + Into<BigInt<4>>,
    Hasher: HashToField<Curve>,
{
    public_key: Affine<Curve>,
    hasher: Hasher,
}

impl<Curve, Hasher> ECVRF<Curve, Hasher>
where
    Curve: SWCurveConfig + SWUConfig,
    Curve::BaseField: From<BigInt<4>> + Into<BigInt<4>> + PrimeField + CtSwap,
    Curve::ScalarField: From<BigInt<4>> + Into<BigInt<4>>,
    Hasher: HashToField<Curve>,
{
    /// An ECVRF for `public_key`; `InvalidPublicKey` if it is the identity or not a point of
    /// the curve's prime-order group. It does not build for a curve whose cofactor isn't 1.
    pub fn new(public_key: Affine<Curve>) -> Result<Self> {
        const {
            assert!(
                Curve::COFACTOR.len() == 1 && Curve::COFACTOR[0] == 1,
                "ECVRF needs a curve with cofactor 1"
            )
        };
        if !is_group_point(&public_key) {
            return Err(Error::InvalidPublicKey);
        }
        Ok(Self {
            public_key,
            hasher: Hasher::new(),
        })
    }

    /// Proves `seed` under `secret_key`: the proof `(gamma, c, s)`; `hash_to_sqrt_ratio_hint`
    /// gives the hint the Cairo verifier also needs.
    ///
    /// Every scalar multiplication by the secret key or the nonce uses the fixed-sequence
    /// ladder (`ladder.rs`), and the nonce and its hash input are wiped after use. The field
    /// arithmetic is still arkworks', which is not constant time: see README.md, "Side
    /// channels".
    pub fn prove(
        &self,
        secret_key: &SecretKey<Curve>,
        seed: &[Curve::BaseField],
    ) -> Result<Proof<Curve>> {
        if self.public_key != secret_key.public_key() {
            return Err(Error::InvalidSecretKey);
        }

        let h = self.hash_to_curve(seed)?;

        let gamma = ladder::mul(&h, secret_key.scalar());
        let k = self.nonce(secret_key, seed)?;
        let c = self.hash_points(&[
            self.public_key,
            h,
            gamma,
            ladder::mul(&Curve::GENERATOR, &k),
            ladder::mul(&h, &k),
        ])?;
        let s = SecretScalar::response(&k, &c, secret_key.scalar());
        Ok((gamma, c, s))
    }

    /// beta = Poseidon(3, gamma, 0), the VRF output of a proof. It **does not verify** the
    /// proof: use it only on a proof `verify` accepted.
    pub fn proof_to_hash(&self, proof: &Proof<Curve>) -> Result<Curve::BaseField> {
        // RFC 9381 hashes cofactor * gamma; `new` requires cofactor 1, so this is gamma.
        let string: Vec<Curve::BaseField> = vec![
            BigInt!("3").into(),
            proof.0.x,
            proof.0.y,
            BigInt!("0").into(),
        ];
        Ok(self.hasher.hash_to_base(&string))
    }

    /// Verifies `proof` for `seed`, with the Cairo verifier's checks: gamma must be a point of
    /// the group other than the identity (`InvalidPoint`), U and V must not be the identity
    /// (`InvalidPoint`), and the challenge must match (`ProofVerificationError`).
    pub fn verify(&self, proof: &Proof<Curve>, seed: &[Curve::BaseField]) -> Result<()> {
        let pk = self.public_key;
        let (gamma, c, s) = proof;
        if !is_group_point(gamma) {
            return Err(Error::InvalidPoint);
        }

        let h = self.hash_to_curve(seed)?;
        let u = ((Curve::GENERATOR * s) - (pk * *c)).into_affine();
        let v = ((h * s) - (*gamma * *c)).into_affine();
        if u.is_zero() || v.is_zero() {
            return Err(Error::InvalidPoint);
        }
        let c_prim = self.hash_points(&[pk, h, *gamma, u, v])?;

        if *c == c_prim {
            Ok(())
        } else {
            Err(Error::ProofVerificationError)
        }
    }

    fn hash_to_curve(&self, message: &[Curve::BaseField]) -> Result<Affine<Curve>> {
        let pk = self.public_key;
        let mut buf: Vec<Curve::BaseField> = Vec::new();
        buf.push(pk.x);
        buf.push(pk.y);
        buf.push(BigInt!("1").into());
        buf.extend_from_slice(message);
        let t = self.hasher.hash_to_base(&buf);
        Ok(SWUMap::map_to_curve(t)?)
    }

    pub fn hash_to_sqrt_ratio_hint(&self, message: &[Curve::BaseField]) -> Curve::BaseField {
        let pk = self.public_key;
        let mut buf: Vec<Curve::BaseField> = Vec::new();
        buf.push(pk.x);
        buf.push(pk.y);
        buf.push(BigInt!("1").into());
        buf.extend_from_slice(message);
        let u = self.hasher.hash_to_base(&buf);
        Self::sqrt_ratio_hint(u)
    }

    /// The square-root hint for the hash `u`: a square root of gx1 = g(x1), the simplified SWU
    /// map's first candidate (RFC 9380), if gx1 is a square, else of Z * gx1.
    fn sqrt_ratio_hint(u: Curve::BaseField) -> Curve::BaseField {
        let a = Curve::COEFF_A;
        let b = Curve::COEFF_B;

        let z = Curve::ZETA;

        let tv1 = z * u * u;
        let tv2 = tv1 * tv1 + tv1;
        let tv3 = b * (tv2 + Curve::BaseField::one());
        let tv4 = if tv2.is_zero() { z } else { -tv2 };
        let tv4 = a * tv4;
        let tv2 = tv3 * tv3;
        let tv6 = tv4 * tv4;
        let tv5 = a * tv6;
        let tv2 = tv2 + tv5;
        let tv2 = tv2 * tv3;
        let tv6 = tv6 * tv4;
        let tv5 = b * tv6;
        let tv2 = tv2 + tv5;

        let gx1 = tv2 / tv6;
        if gx1.legendre().is_qr() {
            gx1.sqrt()
                .expect("We have checked that gx1 is a quadratic residue. Q.E.D")
        } else {
            let zeta_gx1 = z * gx1;
            zeta_gx1
                .sqrt()
                .expect("ZETA * gx1 is a quadratic residue because legard is multiplicative. Q.E.D")
        }
    }

    fn hash_points(&self, points: &[Affine<Curve>]) -> Result<Curve::ScalarField> {
        let mut string = vec![BigInt!("2").into()];
        for point in points {
            string.push(point.x);
            string.push(point.y);
        }
        string.extend_from_slice(&[BigInt!("0").into()]);

        // TODO: typically challenges have half the number of bits of the
        // scalar field.
        // for now this returns a full scalar field value
        self.hasher
            .hash_to_scalar(&string)
            .ok_or(Error::ScalarOutOfRange)
    }

    /// The nonce k = Poseidon(SWU(sk).x, SWU(sk).y, seed...), as upstream (5.4.2.2, RFC 8032
    /// style). It is not bound to the public key or H: this is safe only because
    /// `prove` checks that the public key is `sk * G`. Private: k must never leave `prove`.
    ///
    /// k must be in [1, n): `ScalarOutOfRange` for a hash at or above n, or for 0, which would
    /// make U and V the identity, a proof that no verifier accepts.
    fn nonce(
        &self,
        secret_key: &SecretKey<Curve>,
        seed: &[Curve::BaseField],
    ) -> Result<SecretScalar<Curve::ScalarField>> {
        let nonce_key = secret_key.nonce_key();
        let mut buf = Zeroizing::new(Vec::with_capacity(2 + seed.len()));
        buf.push(nonce_key.x);
        buf.push(nonce_key.y);
        buf.extend_from_slice(seed);
        self.hasher
            .hash_to_scalar(buf.as_slice())
            .filter(|k| !k.is_zero())
            .map(SecretScalar::new)
            .ok_or(Error::ScalarOutOfRange)
    }
}

/// On the curve, in the prime-order subgroup, and not the identity.
fn is_group_point<Curve: SWCurveConfig>(p: &Affine<Curve>) -> bool {
    !p.infinity && p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve()
}

#[cfg(test)]
mod tests {
    use starknet_crypto::Felt;

    use crate::{base_field_from_field_element, BaseField, StarkVRF};

    fn base(hex: &str) -> BaseField {
        base_field_from_field_element(&Felt::from_hex(hex).unwrap())
    }

    /// `(u, sqrt_ratio_hint)` of the `map_to_curve` entries in vectors/ecvrf.json (a file
    /// outside this crate's package, so copied here). u = 0 is the exceptional tv2 = 0 case,
    /// which `prove` can't reach (it needs a Poseidon preimage of 0); gx1 is a square for the
    /// first two and not for the third.
    const MAP_TO_CURVE: [(&str, &str); 3] = [
        (
            "0x0",
            "0x24bb3d5004149f2aed90d719d5fb11bf941d9f4311d2565701e63b9657e4e1c",
        ),
        (
            "0x50be45e73c5dce57af72dde4462b5a6f6df669875e77957effd5514bc6fbcc4",
            "0x269591c87450f18d094c7987d01334d940998a554732870c8a5412ed09ba4d2",
        ),
        (
            "0x48894f5f61340c275ac52fc2bba0197c8a4d22c385d18b3d1e4781da950d88d",
            "0x2b37285ca57a207c6141b2a97a6a7598ae2b5f4aeb4aaa50cad0abde6c4804b",
        ),
    ];

    /// The production hint function on the JSON's u values, the same root included.
    #[test]
    fn sqrt_ratio_hint_matches_the_map_to_curve_vectors() {
        assert_eq!(base(MAP_TO_CURVE[0].0), BaseField::from(0u64));
        for (u, hint) in MAP_TO_CURVE {
            assert_eq!(StarkVRF::sqrt_ratio_hint(base(u)), base(hint), "u = {u}");
        }
    }
}
