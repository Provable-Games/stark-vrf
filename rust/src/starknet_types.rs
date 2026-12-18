//! Conversions between [`Felt`] and starknet-types-core's `Felt`, the felt of starknet-rs, with
//! the `starknet-types-core` feature.
//!
//! Both hold an element of the same field, and give it as its canonical 32 big-endian bytes, an
//! integer below `p`. So both conversions go through those bytes, keep the field element, and
//! can't fail: they are `From`, not `TryFrom`. [`Point`](crate::Point) (two `Felt` fields) and
//! [`Proof`](crate::Proof) (a `Point` and three `Felt` fields) convert field by field.
//!
//! **Equality after a round trip** holds for every felt of starknet-types-core in reduced form,
//! which its byte, hex and integer constructors give. Its `Felt::from_raw` takes internal limbs
//! unchecked, and can make an unreduced felt (the limbs of `p`, say, which is 0) that its
//! derived `==` doesn't equate with the reduced felt of the same element: that one converts to
//! the element (0), and back to the reduced felt, not to the unreduced original.
//!
//! There is no conversion for [`SecretKey`](crate::SecretKey), nor anything else that holds a
//! secret: starknet-types-core's `Felt` is a `Copy` type, not wiped when dropped, whose
//! arithmetic isn't constant time, so a key in one would leave copies of itself in memory and
//! could leak through timing. A key comes in only as bytes, through
//! [`SecretKey::from_bytes_be`](crate::SecretKey::from_bytes_be).
//!
//! The conversions are for public values (alpha, beta, keys, proofs): starknet-types-core
//! doesn't promise that its byte conversions run in constant time.

use crate::Felt;

/// Exact: the same field element, through its canonical bytes. With the `starknet-types-core`
/// feature.
///
/// ```
/// use starknet_types_core::felt::Felt as TheirFelt;
///
/// let ours = stark_vrf::Felt::from(42u64);
/// let theirs = TheirFelt::from(ours);
/// assert_eq!(theirs, TheirFelt::from(42u64));
/// assert_eq!(stark_vrf::Felt::from(theirs), ours);
/// ```
impl From<Felt> for starknet_types_core::felt::Felt {
    fn from(f: Felt) -> Self {
        // Below p, so starknet-types-core doesn't reduce them.
        Self::from_bytes_be(&f.to_bytes_be())
    }
}

/// Exact: the same field element, through its canonical bytes. With the `starknet-types-core`
/// feature.
impl From<starknet_types_core::felt::Felt> for Felt {
    fn from(f: starknet_types_core::felt::Felt) -> Felt {
        // starknet-types-core's bytes are canonical, below p: checked all the same, so that
        // every `Felt` is.
        Felt::from_bytes_be(&f.to_bytes_be())
            .expect("starknet-types-core's felts are canonical, below p")
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use starknet_types_core::felt::Felt as TheirFelt;

    use super::*;

    const P_MINUS_1: &str = "0x800000000000011000000000000000000000000000000000000000000000000";

    /// Ours to theirs and back, at 0, 1, 2^251, `p - 1` and in between, each against theirs from
    /// the same hexadecimal.
    #[test]
    fn felts_convert_both_ways_at_the_edges() {
        for s in [
            "0x0",
            "0x1",
            "0x2a",
            "0x1000000000000000000000000000000",
            "0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
            // 2^251: 252 bits, as p - 1
            "0x800000000000000000000000000000000000000000000000000000000000000",
            P_MINUS_1,
        ] {
            let ours = Felt::from_hex(s).unwrap();
            let theirs = TheirFelt::from_hex(s).unwrap();
            assert_eq!(TheirFelt::from(ours), theirs, "{s}");
            assert_eq!(Felt::from(theirs), ours, "{s}");
        }
        assert_eq!(TheirFelt::from(Felt::ZERO), TheirFelt::ZERO);
        assert_eq!(TheirFelt::from(Felt::ONE), TheirFelt::ONE);
        assert_eq!(Felt::from(TheirFelt::MAX).to_string(), P_MINUS_1);
        assert_eq!(TheirFelt::MAX + TheirFelt::ONE, TheirFelt::ZERO);
    }

    /// An unreduced felt of theirs, from `from_raw` with the limbs of `p`: it converts as the
    /// element it is, 0, and comes back as their reduced 0, which their `==` tells apart from
    /// the unreduced original. The field element survives; the raw limbs don't.
    #[test]
    fn an_unreduced_felt_of_theirs_converts_as_its_element() {
        let unreduced = TheirFelt::from_raw([0x0800000000000011, 0, 0, 1]);
        assert_eq!(unreduced.to_bytes_be(), [0; 32]);
        assert_eq!(Felt::from(unreduced), Felt::ZERO);
        let back = TheirFelt::from(Felt::from(unreduced));
        assert_eq!(back, TheirFelt::ZERO);
        assert_eq!(back.to_bytes_be(), unreduced.to_bytes_be());
        assert_ne!(back, unreduced);
    }

    /// Neither side holds a value at or above `p`: ours refuses its bytes, theirs reduces them
    /// mod `p`, and the reduced value converts to ours.
    #[test]
    fn non_canonical_bytes_are_refused_or_reduced() {
        let p = Felt::from_hex(P_MINUS_1).unwrap().to_bytes_be();
        let mut p_plus = [p, p, [0xff; 32]];
        p_plus[0][31] += 1; // p
        p_plus[1][31] += 2; // p + 1
        let reduced = [
            "0x0",
            "0x1",
            "0x7fffffffffffdf0ffffffffffffffffffffffffffffffffffffffffffffffe0",
        ];
        for (b, r) in p_plus.iter().zip(reduced) {
            assert_eq!(Felt::from_bytes_be(b), None);
            let theirs = TheirFelt::from_bytes_be(b);
            assert_eq!(Felt::from(theirs).to_string(), r);
            assert_eq!(TheirFelt::from(Felt::from(theirs)), theirs);
        }
    }

    proptest! {
        /// Random bytes below `p` round-trip through theirs unchanged.
        #[test]
        fn ours_round_trip(b in any::<[u8; 32]>()) {
            let mut b = b;
            b[0] &= 0x07;
            let ours = Felt::from_bytes_be(&b).unwrap();
            prop_assert_eq!(TheirFelt::from(ours).to_bytes_be(), b);
            prop_assert_eq!(Felt::from(TheirFelt::from(ours)), ours);
        }

        /// Any felt of theirs, from any 32 bytes, round-trips through ours unchanged.
        #[test]
        fn theirs_round_trip(b in any::<[u8; 32]>()) {
            let theirs = TheirFelt::from_bytes_be(&b);
            let ours = Felt::from(theirs);
            prop_assert_eq!(ours.to_bytes_be(), theirs.to_bytes_be());
            prop_assert_eq!(TheirFelt::from(ours), theirs);
        }
    }
}
