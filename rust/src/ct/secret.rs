//! The secret scalar type, wiping, and key construction.

use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::dit::DitGuard;
use super::field::{Fs, Modulus, StarkN};
use super::ladder::ct_mul;
use super::point::{Affine, GENERATOR};

/// Defines a constant that fails to build if `$t` implements `$tr`: with the trait, both
/// blanket implementations apply and the call is ambiguous. A compile-time negative test,
/// for a type outside the public API that doctests can't name. The technique, and these
/// names, are those of `assert_not_impl_any!` in the `static_assertions` crate (Nikolai
/// Vazquez, MIT OR Apache-2.0).
macro_rules! not_implemented {
    ($t:ty: $tr:path) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            #[allow(dead_code)]
            struct Invalid;
            impl<T: ?Sized + $tr> AmbiguousIfImpl<Invalid> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

/// A secret scalar modulo the group order: the key `x`, a nonce `k`, `c x`. Unlike [`Fs`] it
/// is not `Copy` or `Clone`, has no `Display` and no public field, its `Debug` prints nothing
/// of it, and it is wiped when dropped (`ZeroizeOnDrop`), so a secret scalar is never copied
/// or printed by accident. [`SecretScalar::expose`] lends the value for arithmetic. A secret
/// holder: never moved once it holds a secret (see the wiping rules of the `ct` module), so a
/// function that computes a secret scalar fills its caller's ([`SecretScalar::set`]).
pub(crate) struct SecretScalar(Fs);

// The properties above, checked at compile time: each line fails to build if the type
// implements the trait.
not_implemented!(SecretScalar: Clone);
not_implemented!(SecretScalar: Copy);
not_implemented!(SecretScalar: core::fmt::Display);
// Nor can the arithmetic types it lends be printed.
not_implemented!(Fs: core::fmt::Debug);
not_implemented!(super::field::Fp: core::fmt::Debug);
not_implemented!(Affine: core::fmt::Debug);

impl SecretScalar {
    pub(crate) fn new(v: Fs) -> Self {
        Self(v)
    }

    /// The value, by reference, for arithmetic.
    pub(crate) fn expose(&self) -> &Fs {
        &self.0
    }

    /// Overwrites the value in place with a copy of `v`: how a function that computes a secret
    /// scalar hands it to its caller's `SecretScalar` (an out-parameter), instead of returning
    /// one, which would move it. The caller of `set` wipes `v`.
    pub(crate) fn set(&mut self, v: &Fs) {
        self.0 = *v;
    }

    /// Overwrites the value in place, before the end of its scope (its `Drop` wipes it again).
    /// A `drop(x)` would move it first and wipe the copy, leaving the original where it was.
    pub(crate) fn wipe(&mut self) {
        self.0.wipe();
    }
}

impl Zeroize for SecretScalar {
    fn zeroize(&mut self) {
        self.wipe();
    }
}

impl Drop for SecretScalar {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SecretScalar {}

impl core::fmt::Debug for SecretScalar {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretScalar(..)")
    }
}

/// Overwrites `v` with its default value in a way the compiler keeps: every variable that held
/// a secret (scalar limbs, field elements, byte buffers) is wiped with this, never with an
/// ordinary store such as `fill(0)`, which the compiler may drop as dead. Copies the compiler
/// made itself, in registers or spill slots, are out of its reach.
pub(crate) fn wipe<T: Copy + Default>(v: &mut T) {
    // SAFETY: `v` is a valid, aligned, exclusive reference, and `T: Copy` has no drop glue.
    unsafe { core::ptr::write_volatile(v, T::default()) };
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Overwrites a buffer that held secret bytes.
pub(crate) fn wipe_bytes(b: &mut [u8]) {
    for x in b.iter_mut() {
        wipe(x);
    }
}

/// A buffer of secret bytes, wiped ([`wipe_bytes`]) when it goes out of scope: on every path,
/// a panic unwinding through its owner included, such as a caller's RNG that panics while it
/// fills the buffer.
pub(crate) struct WipedBytes<const N: usize>(pub(crate) [u8; N]);

impl<const N: usize> Drop for WipedBytes<N> {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

/// Big-endian `bytes`, of any length, modulo the group order, in the constant-time scalar
/// field: by Horner's rule over 32-byte words (`rchunks`, reversed: the first word is the
/// shorter one if the length is not a multiple of 32), `acc = acc * 2^256 + word`. A 256-bit
/// word enters Montgomery form reduced ([`Fs::from_canonical`]), and `2^256 mod n` in
/// Montgomery form is `R2`. Only the length, which is public, decides the work. Its buffers of
/// the bytes are on the stack and wiped. For key generation (the specification,
/// section 7: 64 uniform bytes reduced mod `n`).
pub(crate) fn reduce_entropy(bytes: &[u8]) -> Fs {
    let r256 = Fs::from_montgomery(StarkN::R2);
    let mut acc = Fs::ZERO;
    let mut word = [0u8; 32];
    for w in bytes.rchunks(32).rev() {
        wipe_bytes(&mut word);
        word[32 - w.len()..].copy_from_slice(w);
        let (mut v, _) = Fs::from_bytes_be_checked(&word);
        acc = acc.mul(&r256).add(&v);
        v.wipe();
    }
    wipe_bytes(&mut word);
    acc
}

/// The scalar of 32 big-endian bytes, into `x`, and a mask that is all ones if it is a valid
/// secret key, `1 <= x < n` (the specification, section 7). Bytes at or above `n` give
/// `x mod n`, flagged invalid.
pub(crate) fn scalar_from_bytes_be(bytes: &[u8; 32], x: &mut SecretScalar) -> u64 {
    let (mut v, below) = Fs::from_bytes_be_checked(bytes);
    let ok = below & !v.is_zero_mask();
    x.set(&v);
    v.wipe();
    ok
}

/// Key construction from 32 big-endian bytes: the secret scalar, into `x`, and the public key
/// `Y = x G`, with a blinded ladder; or `None`, with `x` wiped, if `x` is not in `[1, n)`.
/// With PSTATE.DIT set for its duration on aarch64 (see [`super::dit`]). The branch on the
/// key's validity is on a public outcome: the caller reports it.
pub(crate) fn key_from_bytes_be<R: CryptoRng + ?Sized>(
    bytes: &[u8; 32],
    rng: &mut R,
    x: &mut SecretScalar,
) -> Option<Affine> {
    let _dit = DitGuard::new();
    key_from_bytes_be_guarded(bytes, rng, x)
}

/// [`key_from_bytes_be`]'s work, under its DIT guard. Never inlined, so that the assembly
/// check can tell the guard's switch from the work it guards.
#[inline(never)]
pub(crate) fn key_from_bytes_be_guarded<R: CryptoRng + ?Sized>(
    bytes: &[u8; 32],
    rng: &mut R,
    x: &mut SecretScalar,
) -> Option<Affine> {
    if scalar_from_bytes_be(bytes, x) == !0 {
        if let Some(y) = ct_mul(&GENERATOR, x.expose(), rng) {
            return Some(y);
        }
    }
    // an invalid key, or the identity (only for x = 0, refused before): no key
    x.wipe();
    None
}

/// Key generation (the specification, section 7): 64 bytes from the RNG, which must be
/// cryptographically secure, reduced mod `n` ([`reduce_entropy`]; the bias is below
/// `2^-260`), into `x`, and `Y = x G` with a blinded ladder; `None` if `x` is 0, which a
/// working RNG gives with probability about `2^-251`. With PSTATE.DIT set for its duration on
/// aarch64.
pub(crate) fn key_from_rng<R: CryptoRng + ?Sized>(
    rng: &mut R,
    x: &mut SecretScalar,
) -> Option<Affine> {
    let _dit = DitGuard::new();
    key_from_rng_guarded(rng, x)
}

/// [`key_from_rng`]'s work, under its DIT guard. Never inlined, as above.
#[inline(never)]
pub(crate) fn key_from_rng_guarded<R: CryptoRng + ?Sized>(
    rng: &mut R,
    x: &mut SecretScalar,
) -> Option<Affine> {
    // Wiped in place just after the reduction (not by `drop(b)`, which would move it first and
    // wipe the copy), and by its `Drop` if the RNG panics while it fills it.
    let mut b = WipedBytes([0u8; 64]);
    rng.fill_bytes(&mut b.0);
    let mut v = reduce_entropy(&b.0);
    wipe_bytes(&mut b.0);
    x.set(&v);
    v.wipe();
    if x.expose().is_zero_mask() == !0 {
        return None;
    }
    // `None` only for x = 0, refused above
    ct_mul(&GENERATOR, x.expose(), rng)
}

#[cfg(test)]
mod tests {
    use ark_ec::{short_weierstrass::SWCurveConfig, CurveGroup};
    use ark_ff::{BigInteger, PrimeField};

    use super::*;
    use crate::ct::test_support::{
        allocations, ark_affine, ark_fs, ConstRng, ScalarField, StarkCurve, TestRng,
    };

    /// The reduction of key bytes gives arkworks' `from_be_bytes_mod_order`, at every length
    /// from 1 to 100 bytes, for random bytes, all ones, zero, and the group order and its
    /// neighbours in the low word.
    #[test]
    fn entropy_reduces_as_ark_reduces_it() {
        let mut r = TestRng(51);
        let n = ScalarField::MODULUS.to_bytes_be();
        for len in 1..=100usize {
            let mut cases = vec![vec![0u8; len], vec![0xff; len]];
            let mut b = vec![0u8; len];
            for x in b.iter_mut() {
                *x = r.u64() as u8;
            }
            cases.push(b);
            if len >= 32 {
                for d in [-1i8, 0, 1] {
                    let mut b = vec![0u8; len];
                    b[len - 32..].copy_from_slice(&n);
                    b[len - 1] = b[len - 1].wrapping_add_signed(d);
                    cases.push(b);
                }
            }
            for b in cases {
                assert_eq!(
                    ark_fs(&reduce_entropy(&b)),
                    ScalarField::from_be_bytes_mod_order(&b),
                    "{len} bytes {b:02x?}"
                );
            }
        }
    }

    fn be(x: &ScalarField) -> [u8; 32] {
        x.into_bigint().to_bytes_be().try_into().unwrap()
    }

    /// A key is valid in `[1, n)`: 0, `n`, `n + 1`, `p` and `2^256 - 1` are refused; 1 and
    /// `n - 1` are accepted with their value.
    #[test]
    fn key_bytes_are_valid_from_1_to_n_minus_1() {
        let n = ScalarField::MODULUS.to_bytes_be();
        let mut n1 = n.clone();
        n1[31] += 1;
        let p = crate::ct::test_support::BaseField::MODULUS.to_bytes_be();
        for b in [vec![0u8; 32], n.clone(), n1, p, vec![0xff; 32]] {
            let mut s = SecretScalar::new(Fs::ZERO);
            let ok = scalar_from_bytes_be(&b.clone().try_into().unwrap(), &mut s);
            assert_eq!(ok, 0, "{b:02x?}");
            // an invalid key is not kept: the out-parameter is wiped
            let mut s = SecretScalar::new(Fs::ONE);
            assert!(key_from_bytes_be(&b.try_into().unwrap(), &mut TestRng(1), &mut s).is_none());
            assert_eq!(s.expose().montgomery(), [0; 4]);
        }
        for x in [ScalarField::from(1u64), -ScalarField::from(1u64)] {
            let mut s = SecretScalar::new(Fs::ZERO);
            let ok = scalar_from_bytes_be(&be(&x), &mut s);
            assert_eq!(ok, !0);
            assert_eq!(ark_fs(s.expose()), x);
        }
    }

    /// The public key is `x G` (arkworks' multiplication), whatever the RNG, and key
    /// construction makes no heap copy.
    #[test]
    fn key_construction_gives_x_g() {
        let mut r = TestRng(52);
        for _ in 0..4 {
            let x = r.field::<ScalarField>();
            let want = (StarkCurve::GENERATOR * x).into_affine();
            let bytes = be(&x);
            let mut s = SecretScalar::new(Fs::ZERO);
            let (y, n) = allocations(|| key_from_bytes_be(&bytes, &mut r, &mut s).unwrap());
            assert_eq!(n, 0);
            assert_eq!(ark_fs(s.expose()), x);
            assert_eq!(ark_affine(&y), want);
            for word in [0u64, 1, u64::MAX] {
                let y = key_from_bytes_be(&be(&x), &mut ConstRng(word), &mut s).unwrap();
                assert_eq!(ark_affine(&y), want);
            }
        }
        let (_, n) = allocations(|| reduce_entropy(&[0x5a; 64]));
        assert_eq!(n, 0);
    }

    /// Key generation reduces 64 bytes from the RNG mod `n` and gives `x G`; the RNG's next
    /// words only blind. An RNG of zeros gives the key 0: `None`.
    #[test]
    fn key_generation_reduces_64_bytes() {
        for word in [1u64, 0x0123_4567_89ab_cdef, u64::MAX] {
            let want = ScalarField::from_be_bytes_mod_order(&[word.to_le_bytes(); 8].concat());
            let mut x = SecretScalar::new(Fs::ZERO);
            let y = key_from_rng(&mut ConstRng(word), &mut x).unwrap();
            assert_eq!(ark_fs(x.expose()), want);
            assert_eq!(ark_affine(&y), (StarkCurve::GENERATOR * want).into_affine());
        }
        let mut x = SecretScalar::new(Fs::ZERO);
        assert!(key_from_rng(&mut ConstRng(0), &mut x).is_none());
        let (_, n) = allocations(|| key_from_rng(&mut TestRng(53), &mut x).unwrap());
        assert_eq!(n, 0);
        assert_eq!(x.expose().is_zero_mask(), 0);
    }

    /// The secret type prints nothing of its value, and dropping it wipes it (read back
    /// through `ManuallyDrop`); `zeroize` wipes it too.
    #[test]
    fn secrets_are_redacted_and_wiped() {
        fn zeroize_on_drop<T: ZeroizeOnDrop>() {}
        zeroize_on_drop::<SecretScalar>();
        let k = SecretScalar::new(Fs::from_canonical(&[5, 6, 7, 8]));
        assert_eq!(format!("{k:?}"), "SecretScalar(..)");
        assert_ne!(k.expose().montgomery(), [0; 4]);
        let mut k = core::mem::ManuallyDrop::new(k);
        // SAFETY: dropped once, then only read (an element of zero limbs is a valid value).
        unsafe { core::ptr::drop_in_place(&mut *k) };
        assert_eq!(k.expose().montgomery(), [0; 4]);
        let mut k = SecretScalar::new(Fs::ONE);
        k.zeroize();
        assert_eq!(k.expose().montgomery(), [0; 4]);
    }

    /// A `WipedBytes` is wiped when it is dropped (read back through `ManuallyDrop`).
    #[test]
    fn byte_buffers_are_wiped_when_dropped() {
        let mut b = core::mem::ManuallyDrop::new(WipedBytes([0xa5u8; 64]));
        // SAFETY: dropped once, then only read (bytes have no invalid values).
        unsafe { core::ptr::drop_in_place(&mut *b) };
        assert_eq!(b.0, [0u8; 64]);
    }

    #[test]
    fn wiping_zeroes() {
        let mut b = [0xa5u8; 40];
        wipe_bytes(&mut b);
        assert_eq!(b, [0u8; 40]);
        let mut l = [7u64; 4];
        wipe(&mut l);
        assert_eq!(l, [0; 4]);
        let mut x = Fs::ONE;
        x.wipe();
        assert_eq!(x.montgomery(), [0; 4]);
    }
}
