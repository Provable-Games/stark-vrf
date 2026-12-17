//! [`Felt`], the field element at the API boundary.

use core::fmt;

use crate::ct::field::Fp;

/// An element of the Stark field `F_p`, `p = 2^251 + 17 * 2^192 + 1`: Cairo's `felt252`.
///
/// Held as its canonical value, 32 big-endian bytes of an integer below `p`, so two felts are
/// equal exactly when their bytes are; every constructor checks the range or can't exceed
/// it. It is a container for the API's inputs and outputs only, with no arithmetic: convert
/// to and from other felt types through the bytes. With the `starknet-types-core` feature, it
/// converts to and from `starknet_types_core::felt::Felt` with `From`, both ways:
///
/// ```ignore
/// let theirs: starknet_types_core::felt::Felt = ours.into();
/// let ours: stark_vrf::Felt = theirs.into();
/// ```
///
/// [`Felt::from_bytes_be`] and [`Felt::to_bytes_be`] run in constant time in the value of a
/// valid felt; whether 32 bytes are a felt (below `p`) is public: `from_bytes_be` returns
/// `None` by a branch. Parsing and formatting ([`Felt::from_hex`], `Display`) don't run in
/// constant time. Nor do the conversions to and from `starknet_types_core::felt::Felt`, whose
/// own byte conversions don't promise it: they are for public values.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Felt([u8; 32]);

impl Felt {
    /// 0.
    pub const ZERO: Felt = Felt([0; 32]);
    /// 1.
    pub const ONE: Felt = Felt::from_u128(1);

    /// The felt of 32 big-endian bytes, or `None` if they are `p` or more. Constant time in the
    /// value of a valid felt; validity is public (an invalid input returns early).
    pub fn from_bytes_be(bytes: &[u8; 32]) -> Option<Felt> {
        let (_, below) = Fp::from_bytes_be_checked(bytes);
        (below == !0).then_some(Felt(*bytes))
    }

    /// The canonical 32 big-endian bytes.
    pub const fn to_bytes_be(&self) -> [u8; 32] {
        self.0
    }

    /// The felt of a hexadecimal string, with or without `0x`: 1 to 64 digits, of either case,
    /// below `p`. `None` otherwise.
    pub fn from_hex(s: &str) -> Option<Felt> {
        let digits = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .unwrap_or(s)
            .as_bytes();
        if digits.is_empty() || digits.len() > 64 {
            return None;
        }
        let mut out = [0u8; 32];
        // the last digit is the low nibble of the last byte
        for (i, d) in digits.iter().rev().enumerate() {
            let v = (*d as char).to_digit(16)? as u8;
            out[31 - i / 2] |= v << (4 * (i % 2));
        }
        Felt::from_bytes_be(&out)
    }

    const fn from_u128(v: u128) -> Felt {
        let b = v.to_be_bytes();
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 16 {
            out[16 + i] = b[i];
            i += 1;
        }
        Felt(out)
    }

    /// From a field element of the core, which is always canonical.
    pub(crate) fn from_fp(x: &Fp) -> Felt {
        Felt(x.to_bytes_be())
    }

    /// To a field element of the core.
    pub(crate) fn to_fp(self) -> Fp {
        Fp::from_bytes_be_checked(&self.0).0
    }
}

impl From<u64> for Felt {
    fn from(v: u64) -> Felt {
        Felt::from_u128(v.into())
    }
}

impl From<u128> for Felt {
    fn from(v: u128) -> Felt {
        Felt::from_u128(v)
    }
}

impl core::borrow::Borrow<[u8; 32]> for Felt {
    fn borrow(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Felt {
    /// The lowercase hexadecimal digits, without leading zeros (`0` for zero), written into
    /// `buf`.
    fn hex_digits<'a>(&self, buf: &'a mut [u8; 64]) -> &'a str {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        for (i, b) in self.0.iter().enumerate() {
            buf[2 * i] = DIGITS[usize::from(b >> 4)];
            buf[2 * i + 1] = DIGITS[usize::from(b & 0xf)];
        }
        let start = buf[..63].iter().take_while(|&&d| d == b'0').count();
        // ASCII digits only: this can't fail
        core::str::from_utf8(&buf[start..]).unwrap_or("")
    }
}

/// Lowercase hexadecimal, without leading zeros; `#` adds `0x`. Width, fill, alignment and
/// `0` (zeros after the `0x`) apply as for the integer types.
impl fmt::LowerHex for Felt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 64];
        f.pad_integral(true, "0x", self.hex_digits(&mut buf))
    }
}

/// `0x` and the digits, padded as the integer types pad `{:#x}`: to the width, with the fill
/// on the alignment's side (right by default), or with `0` as zeros after the `0x`.
fn pad_0x(f: &mut fmt::Formatter<'_>, digits: &str) -> fmt::Result {
    use fmt::Write;
    let pad = f.width().unwrap_or(0).saturating_sub(digits.len() + 2);
    let (fill, before) = if f.sign_aware_zero_pad() {
        f.write_str("0x")?;
        ('0', pad)
    } else {
        let before = match f.align() {
            Some(fmt::Alignment::Left) => 0,
            Some(fmt::Alignment::Center) => pad / 2,
            Some(fmt::Alignment::Right) | None => pad,
        };
        (f.fill(), before)
    };
    for _ in 0..before {
        f.write_char(fill)?;
    }
    if !f.sign_aware_zero_pad() {
        f.write_str("0x")?;
    }
    f.write_str(digits)?;
    for _ in before..pad {
        f.write_char(fill)?;
    }
    Ok(())
}

/// `0x` and lowercase hexadecimal, without leading zeros (`0x0` for zero): the encoding of
/// the test vectors. Width, fill, alignment and `0` apply as for `{:#x}`.
impl fmt::Display for Felt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 64];
        pad_0x(f, self.hex_digits(&mut buf))
    }
}

/// As `Display`.
impl fmt::Debug for Felt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P_MINUS_1: &str = "0x800000000000011000000000000000000000000000000000000000000000000";
    const P: &str = "0x800000000000011000000000000000000000000000000000000000000000001";

    /// Hex parsing and printing round-trip, at 0, 1, `p - 1` and in between; `p`, `2^256 - 1`,
    /// 65 digits, an empty string and a non-digit are refused.
    #[test]
    fn hex_round_trips_below_p_only() {
        for s in [
            "0x0",
            "0x1",
            "0x2a",
            "0x1000000000000000000000000000000",
            P_MINUS_1,
        ] {
            let f = Felt::from_hex(s).unwrap();
            assert_eq!(f.to_string(), s);
            assert_eq!(format!("{f:?}"), s);
            assert_eq!(format!("{f:x}"), &s[2..]);
            assert_eq!(Felt::from_hex(&s[2..]), Some(f));
            assert_eq!(
                Felt::from_hex(&s.to_uppercase().replace("0X", "0x")),
                Some(f)
            );
            assert_eq!(Felt::from_bytes_be(&f.to_bytes_be()), Some(f));
        }
        assert_eq!(Felt::from_hex("0x00000002a"), Felt::from_hex("0x2a"));
        // 64 digits, the most
        assert_eq!(
            Felt::from_hex(&format!("0x{:0>64}", "2a")),
            Felt::from_hex("0x2a")
        );
        let max = format!("0x{}", "f".repeat(64));
        for s in [
            P,
            &max,
            &format!("0x1{}", "0".repeat(64)),
            "",
            "0x",
            "0x2g",
            "+1",
        ] {
            assert_eq!(Felt::from_hex(s), None, "{s}");
        }
        assert_eq!(Felt::from_bytes_be(&[0xff; 32]), None);
    }

    /// Width, fill, alignment and `0` apply to every format, as for the integer types, and
    /// the defaults are unpadded.
    #[test]
    fn formatting_honours_width_fill_and_alignment() {
        let one = Felt::ONE;
        let p1 = Felt::from_hex(P_MINUS_1).unwrap();
        let cases: [(String, &str); 20] = [
            (format!("{one:064x}"), &format!("{}1", "0".repeat(63))),
            (format!("{one:#066x}"), &format!("0x{}1", "0".repeat(63))),
            (format!("{:064x}", Felt::ZERO), &"0".repeat(64)),
            (format!("{one:>10x}"), "         1"),
            (format!("{one:10x}"), "         1"),
            (format!("{one:<4x}"), "1   "),
            (format!("{one:*^6x}"), "**1***"),
            (format!("{one:#6x}"), "   0x1"),
            (format!("{one:>10}"), "       0x1"),
            (format!("{one:10}"), "       0x1"),
            (format!("{one:<6}"), "0x1   "),
            (format!("{one:*^8}"), "**0x1***"),
            (format!("{one:*^9}"), "***0x1***"),
            (format!("{one:010}"), "0x00000001"),
            (format!("{one:<010}"), "0x00000001"),
            (format!("{one:>10?}"), "       0x1"),
            (format!("{one:3}"), "0x1"),
            (format!("{one:2}"), "0x1"),
            (format!("{p1:2x}"), &P_MINUS_1[2..]),
            (format!("{p1:70}"), &format!("{P_MINUS_1:>70}")),
        ];
        for (got, want) in cases {
            assert_eq!(got, want);
        }
        // the integer types agree
        let v = 0x2a_u64;
        let f = Felt::from(v);
        for (got, want) in [
            (format!("{f:#012x}"), format!("{v:#012x}")),
            (format!("{f:_^9x}"), format!("{v:_^9x}")),
            (format!("{f:012}"), format!("{v:#012x}")),
            (format!("{f:_<9}"), format!("{v:_<#9x}")),
        ] {
            assert_eq!(got, want);
        }
    }

    /// The integer constructors and constants are the big-endian values.
    #[test]
    fn integers_are_big_endian() {
        assert_eq!(Felt::from(0u64), Felt::ZERO);
        assert_eq!(Felt::from(1u64), Felt::ONE);
        assert_eq!(Felt::from(0x2au64).to_string(), "0x2a");
        let v = u128::MAX - 5;
        assert_eq!(Felt::from(v).to_string(), format!("{v:#x}"));
        let mut b = [0u8; 32];
        b[31] = 1;
        assert_eq!(Felt::ONE.to_bytes_be(), b);
        assert!(Felt::from(2u64) > Felt::ONE);
    }

    /// The core's field elements convert both ways, for values above 2^128 too.
    #[test]
    fn felts_convert_to_and_from_the_core() {
        for s in [
            "0x0",
            "0x1",
            P_MINUS_1,
            "0x123456789abcdef0123456789abcdef0123",
        ] {
            let f = Felt::from_hex(s).unwrap();
            assert_eq!(Felt::from_fp(&f.to_fp()), f);
        }
    }
}
