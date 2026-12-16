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
    /// the curve's prime-order group.
    pub fn new(public_key: Affine<Curve>) -> Result<Self> {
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
    /// ladder (`ladder.rs`), and the nonce and its hash input are wiped after use.
    /// The field arithmetic is still arkworks', which is not constant time: see
    /// README.md, "Side channels".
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
        // The cofactor is 1, so gamma itself is hashed.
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
            .map(SecretScalar::new)
            .ok_or(Error::ScalarOutOfRange)
    }
}

/// On the curve, in the prime-order subgroup, and not the identity.
fn is_group_point<Curve: SWCurveConfig>(p: &Affine<Curve>) -> bool {
    !p.infinity && p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve()
}
