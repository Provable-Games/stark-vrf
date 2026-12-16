mod curve;
mod ecvrf;
pub mod error;
pub mod hash;
mod ladder;
mod secret;

use ark_ec::{
    short_weierstrass::{Affine, SWCurveConfig},
    CurveConfig,
};
pub use ark_ff::MontFp as ScalarValue;
pub use curve::*;
pub use ecvrf::*;
pub use ladder::CtSwap;
#[doc(hidden)]
pub use ladder::SecretScalar;
pub use secret::SecretKey;

pub type StarkVRF = ECVRF<StarkCurve, hash::PoseidonHash>;

/// `secret * G`, with the fixed-sequence ladder. `SecretKey::public_key` does the same
/// without leaving a copy of the scalar with the caller.
pub fn generate_public_key(
    secret: <curve::StarkCurve as CurveConfig>::ScalarField,
) -> Affine<StarkCurve> {
    ladder::mul(&StarkCurve::GENERATOR, &ladder::SecretScalar::new(secret))
}

#[cfg(test)]
mod tests {
    use ark_ff::{One, PrimeField, UniformRand, Zero};
    use ark_std::rand::Rng;
    use starknet_crypto::Felt;

    use crate::{
        error::Error, field_element_from_base_field, field_element_from_scalar_field,
        generate_public_key, BaseField, ScalarField, ScalarValue, SecretKey, StarkVRF,
    };

    fn felt(dec: &str) -> Felt {
        Felt::from_dec_str(dec).unwrap()
    }

    /// The vector in README.md, which the Cairo package's own test verifies
    /// (`src/lib.cairo`): sk = 190, alpha = [42].
    #[test]
    fn readme_vector() {
        let secret_key = ScalarValue!("190");
        let public_key = generate_public_key(secret_key);
        assert_eq!(
            field_element_from_base_field(&public_key.x),
            felt("2465182048640915825114623967805639036884813714770257338089158027381626459289")
        );
        assert_eq!(
            field_element_from_base_field(&public_key.y),
            felt("3038635738014387716559859267483610492356329532552881764846792983975787300333")
        );

        let seed = &[ScalarValue!("42")];
        let ecvrf = StarkVRF::new(public_key).unwrap();
        let secret_key = SecretKey::from_scalar(secret_key).unwrap();
        assert_eq!(secret_key.public_key(), public_key);
        let proof = ecvrf.prove(&secret_key, seed).unwrap();
        ecvrf.verify(&proof, seed).expect("proof correct");

        let (gamma, c, s) = proof;
        assert_eq!(
            field_element_from_base_field(&gamma.x),
            felt("1506339363762384048749124975867331702319430609263271304275332020910807468800")
        );
        assert_eq!(
            field_element_from_base_field(&gamma.y),
            felt("36259598506905210600179635686591002688831785399437338349196739602416217657")
        );
        assert_eq!(
            field_element_from_scalar_field(&c),
            felt("2613903846701008054856365693011070443633034612733309583190565217827378733393")
        );
        assert_eq!(
            field_element_from_scalar_field(&s),
            felt("1867682679224997956048283066055885717352683300581532690215097247223135564277")
        );
        // Either square root verifies; the README has this one.
        let hint = field_element_from_base_field(&ecvrf.hash_to_sqrt_ratio_hint(seed));
        let readme_hint =
            felt("2921944847064913001096235045564630676660517332237551444115611698074403533689");
        assert!(hint == readme_hint || hint == Felt::ZERO - readme_hint);
        assert_eq!(
            field_element_from_base_field(&ecvrf.proof_to_hash(&proof).unwrap()),
            felt("1749760720107131022781690892024891617311129198096286233628341005792224087740")
        );
    }

    /// The encoding is the integer value, so it is injective. At f0a6d10 it read the
    /// Montgomery limbs, and 42 shared its encoding with this element (one of 31).
    #[test]
    fn encoding_is_canonical_and_injective() {
        let x = BaseField::from(42u64);
        let partner = BaseField::from_be_bytes_mod_order(
            &felt("3392346364374497956347324490671499683477089760589657044621514830912415596588")
                .to_bytes_be(),
        );
        assert_eq!(field_element_from_base_field(&x), Felt::from(42u64));
        assert_ne!(
            field_element_from_base_field(&x),
            field_element_from_base_field(&partner)
        );

        let secret_key = SecretKey::from_scalar(ScalarValue!("190")).unwrap();
        let ecvrf = StarkVRF::new(secret_key.public_key()).unwrap();
        let proof = ecvrf.prove(&secret_key, &[x]).unwrap();
        assert!(ecvrf.verify(&proof, &[partner]).is_err());

        let mut rng = ark_std::test_rng();
        for _ in 0..1000 {
            let v = BaseField::rand(&mut rng);
            let bytes = field_element_from_base_field(&v).to_bytes_be();
            assert_eq!(BaseField::from_be_bytes_mod_order(&bytes), v);
        }
    }

    /// Random keys in [1, n) and alphas of every length from 0 to 40 (a fixed-seed
    /// `test_rng`, so the cases are the same on every run): each proof verifies, and it no
    /// longer does for an alpha with one element changed, for c ± 1 or for s ± 1.
    #[test]
    fn proofs_verify_and_tampered_ones_do_not() {
        const CASES: usize = 2 * 41; // each alpha length from 0 to 40, twice
        let mut rng = ark_std::test_rng();
        for i in 0..CASES {
            let sk = loop {
                let sk = ScalarField::rand(&mut rng);
                if !sk.is_zero() {
                    break sk;
                }
            };
            let alpha: Vec<BaseField> = (0..i % 41).map(|_| BaseField::rand(&mut rng)).collect();
            let secret_key = SecretKey::from_scalar(sk).unwrap();
            let vrf = StarkVRF::new(secret_key.public_key()).unwrap();
            let (gamma, c, s) = vrf.prove(&secret_key, &alpha).unwrap();
            vrf.verify(&(gamma, c, s), &alpha).unwrap();

            let rejected = |c: ScalarField, s: ScalarField, alpha: &[BaseField]| {
                matches!(
                    vrf.verify(&(gamma, c, s), alpha),
                    Err(Error::ProofVerificationError)
                )
            };
            if !alpha.is_empty() {
                let mut other = alpha.clone();
                other[rng.gen_range(0..alpha.len())] += BaseField::one();
                assert!(rejected(c, s, &other), "case {i}: alpha");
            }
            let one = ScalarField::one();
            assert!(rejected(c + one, s, &alpha), "case {i}: c + 1");
            assert!(rejected(c - one, s, &alpha), "case {i}: c - 1");
            assert!(rejected(c, s + one, &alpha), "case {i}: s + 1");
            assert!(rejected(c, s - one, &alpha), "case {i}: s - 1");
        }
    }
}
