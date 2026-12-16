use ark_ec::{short_weierstrass::SWCurveConfig, CurveConfig};
use ark_ff::{BigInt, BigInteger, PrimeField};
use starknet_crypto::PoseidonHasher;
use zeroize::Zeroizing;

use crate::curve::{field_element_from_base_field, StarkCurve};
pub trait HashToField<Curve>
where
    Curve: SWCurveConfig,
    Curve::BaseField: From<BigInt<4>> + Into<BigInt<4>>,
    Curve::ScalarField: From<BigInt<4>> + Into<BigInt<4>>,
{
    fn new() -> Self;
    fn hash_private(&self, msg: &[Curve::BaseField]) -> BigInt<4>;
    fn hash_to_base(&self, msg: &[Curve::BaseField]) -> Curve::BaseField;
    /// The hash as a scalar, or `None` if it is at or above the curve order n (probability
    /// about 2^-124.8). It is never reduced mod n: the Cairo verifier compares the challenge
    /// `c` with the hash as a felt, so a reduced `c` would not verify. Zero is `Some`: the
    /// nonce must not be 0, and `prove` rejects that itself.
    fn hash_to_scalar(&self, msg: &[Curve::BaseField]) -> Option<Curve::ScalarField>;
}

pub struct PoseidonHash;

impl HashToField<StarkCurve> for PoseidonHash {
    fn new() -> Self {
        Self
    }

    fn hash_private(&self, msg: &[<StarkCurve as CurveConfig>::BaseField]) -> BigInt<4> {
        // poseidon_hash_many's sponge, absorbing one felt at a time: the inputs (secret ones
        // for the nonce) are not copied into a heap buffer.
        let mut hasher = PoseidonHasher::new();
        for x in msg {
            hasher.update(field_element_from_base_field(x));
        }
        // The hash's bits, secret for the nonce: wiped when dropped. Best effort: the felts,
        // the sponge's state and `finalize`'s result are starknet-crypto's, and stay.
        let bits = Zeroizing::new(hasher.finalize().to_bits_le());
        BigInt::from_bits_le(&bits[..])
    }

    fn hash_to_scalar(
        &self,
        msg: &[<StarkCurve as CurveConfig>::BaseField],
    ) -> Option<<StarkCurve as CurveConfig>::ScalarField> {
        // The hash as an integer, secret for the nonce: wiped when dropped (`from_bigint`
        // converts a copy).
        let hash = Zeroizing::new(self.hash_private(msg));
        <StarkCurve as CurveConfig>::ScalarField::from_bigint(*hash)
    }

    fn hash_to_base(
        &self,
        msg: &[<StarkCurve as CurveConfig>::BaseField],
    ) -> <StarkCurve as CurveConfig>::BaseField {
        // A Poseidon output is a felt, always below p.
        let mont = self.hash_private(msg);
        <StarkCurve as CurveConfig>::BaseField::from_bigint(mont).unwrap()
    }
}
