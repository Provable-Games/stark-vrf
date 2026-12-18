//! Constant-time arithmetic modulo the Stark prime `p` ([`Fp`]) and modulo the Stark curve's
//! group order `n` ([`Fs`]).
//!
//! An element is four 64-bit limbs, little-endian, in Montgomery form with `R = 2^256`, always
//! fully reduced. Every operation runs the same instructions on every value: no branch and no
//! memory index depends on an operand, and the final reductions select with masks (see
//! [`select`]). Multiplication relies on the CPU's 64x64 -> 128-bit multiply taking the same
//! time for every operand, as it does on current x86_64 cores, and on Arm cores with PSTATE.DIT
//! set (see [`super::dit`]). Both moduli are below 2^252, so the sum of two reduced values,
//! and a Montgomery product before its final subtraction, fit in four limbs.
//!
//! Values enter and leave as canonical integers (limbs or big-endian bytes); the Montgomery
//! form stays inside this module.

use core::marker::PhantomData;

#[cfg(test)]
use subtle::{Choice, ConstantTimeEq};

use super::secret::{wipe, wipe_bytes};

/// A modulus below 2^252.
pub(crate) trait Modulus: Copy {
    /// The modulus, little-endian limbs.
    const M: [u64; 4];
    /// `-M^-1 mod 2^64`.
    const M_INV: u64;
    /// `2^512 mod M`, to enter Montgomery form.
    const R2: [u64; 4];
}

/// The Stark prime `p = 2^251 + 17 * 2^192 + 1`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StarkP;
impl Modulus for StarkP {
    const M: [u64; 4] = [1, 0, 0, 0x0800000000000011];
    const M_INV: u64 = 0xffffffffffffffff;
    const R2: [u64; 4] = [
        0xfffffd737e000401,
        0x00000001330fffff,
        0xffffffffff6f8000,
        0x07ffd4ab5e008810,
    ];
}

/// The Stark curve's group order `n`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StarkN;
impl Modulus for StarkN {
    const M: [u64; 4] = [
        0x1e66a241adc64d2f,
        0xb781126dcae7b232,
        0xffffffffffffffff,
        0x0800000000000010,
    ];
    const M_INV: u64 = 0xbb6b3c4ce8bde631;
    const R2: [u64; 4] = [
        0x6021b3f1ea1c688d,
        0x509cf64d14ce60b9,
        0xbaf0ab4cf78bbabb,
        0x07d9e57c2333766e,
    ];
}

/// An element modulo `M`, in Montgomery form, always fully reduced. No `Debug`: elements
/// hold secrets (keys, nonces, points before release), and printing one would print them.
#[derive(Clone, Copy)]
pub(crate) struct Mont<M: Modulus>([u64; 4], PhantomData<M>);

/// Modulo the Stark prime: the curve's base field, and Poseidon's field (felts).
pub(crate) type Fp = Mont<StarkP>;
/// Modulo the group order: scalars.
pub(crate) type Fs = Mont<StarkN>;

#[inline(always)]
const fn mac(a: u64, b: u64, c: u64, carry: u64) -> (u64, u64) {
    let t = (a as u128) + (b as u128) * (c as u128) + (carry as u128);
    (t as u64, (t >> 64) as u64)
}

#[inline(always)]
const fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = (a as u128) + (b as u128) + (carry as u128);
    (t as u64, (t >> 64) as u64)
}

/// `a - b - borrow` and the new borrow (0 or 1).
#[inline(always)]
const fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let t = (a as u128).wrapping_sub((b as u128) + (borrow as u128));
    (t as u64, (t >> 127) as u64)
}

/// `if mask == !0 { a } else { b }` for a mask of all ones or all zeros, without a branch:
/// `b ^ ((a ^ b) & mask)`. `black_box` keeps the compiler from turning the mask back into a
/// branch: without it, the form `(a & mask) | (b & !mask)` compiled to branches in the
/// Poseidon permutation, on x86_64 and on aarch64. This form didn't, but nothing promises it.
#[inline(always)]
pub(crate) const fn select(mask: u64, a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mask = core::hint::black_box(mask);
    [
        b[0] ^ ((a[0] ^ b[0]) & mask),
        b[1] ^ ((a[1] ^ b[1]) & mask),
        b[2] ^ ((a[2] ^ b[2]) & mask),
        b[3] ^ ((a[3] ^ b[3]) & mask),
    ]
}

/// `x - M` if `x >= M`, else `x`, for `x < 2M`.
#[inline(always)]
const fn reduce_once<M: Modulus>(x: [u64; 4]) -> [u64; 4] {
    let (d0, b) = sbb(x[0], M::M[0], 0);
    let (d1, b) = sbb(x[1], M::M[1], b);
    let (d2, b) = sbb(x[2], M::M[2], b);
    let (d3, b) = sbb(x[3], M::M[3], b);
    // all ones when x < M: keep x
    select(0u64.wrapping_sub(b), x, [d0, d1, d2, d3])
}

/// The Montgomery product `a * b / 2^256 mod M` (CIOS), fully reduced, for `a * b < M * 2^256`:
/// for example `a < M` and `b < M`, or any `a < 2^256` and `b < M`.
#[inline(always)]
const fn mont_mul<M: Modulus>(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut t = [0u64; 6];
    let mut i = 0;
    while i < 4 {
        let mut carry = 0;
        let mut j = 0;
        while j < 4 {
            let (lo, hi) = mac(t[j], a[j], b[i], carry);
            t[j] = lo;
            carry = hi;
            j += 1;
        }
        let (lo, hi) = adc(t[4], carry, 0);
        t[4] = lo;
        t[5] = hi;
        let m = t[0].wrapping_mul(M::M_INV);
        let (_, mut carry) = mac(t[0], m, M::M[0], 0);
        let mut j = 1;
        while j < 4 {
            let (lo, hi) = mac(t[j], m, M::M[j], carry);
            t[j - 1] = lo;
            carry = hi;
            j += 1;
        }
        let (lo, hi) = adc(t[4], carry, 0);
        t[3] = lo;
        t[4] = t[5] + hi;
        i += 1;
    }
    // t < 2M < 2^253, so t[4] == 0.
    reduce_once::<M>([t[0], t[1], t[2], t[3]])
}

/// Parses up to 64 hex digits (no prefix); for constants. More digits fail to build (the
/// index leaves `out`).
const fn hex_limbs(s: &str) -> [u64; 4] {
    let b = s.as_bytes();
    let mut out = [0u64; 4];
    let mut i = 0;
    while i < b.len() {
        let c = b[b.len() - 1 - i];
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("not hex"),
        } as u64;
        out[i / 16] |= v << (4 * (i % 16));
        i += 1;
    }
    out
}

/// All ones if the integer `x` is below `M`, else 0.
#[inline(always)]
const fn below_mask<M: Modulus>(x: &[u64; 4]) -> u64 {
    let (_, b) = sbb(x[0], M::M[0], 0);
    let (_, b) = sbb(x[1], M::M[1], b);
    let (_, b) = sbb(x[2], M::M[2], b);
    let (_, b) = sbb(x[3], M::M[3], b);
    0u64.wrapping_sub(b)
}

/// The little-endian limbs of 32 big-endian bytes. Its buffer of the bytes is wiped.
#[inline]
fn be_limbs(b: &[u8; 32]) -> [u64; 4] {
    let mut x = [0u64; 4];
    let mut w = [0u8; 8];
    for (i, l) in x.iter_mut().enumerate() {
        w.copy_from_slice(&b[24 - 8 * i..32 - 8 * i]);
        *l = u64::from_be_bytes(w);
    }
    wipe_bytes(&mut w);
    x
}

impl<M: Modulus> Mont<M> {
    pub(crate) const ZERO: Self = Self([0; 4], PhantomData);
    pub(crate) const ONE: Self = Self::from_canonical_const(&[1, 0, 0, 0]);

    /// By reference, as every conversion of limbs here: no call makes another copy of a secret
    /// value.
    const fn from_canonical_const(x: &[u64; 4]) -> Self {
        Self(mont_mul::<M>(x, &M::R2), PhantomData)
    }

    /// A constant from hex digits (no `0x`), which must be below `M`.
    pub(crate) const fn from_hex(s: &str) -> Self {
        let x = hex_limbs(s);
        assert!(below_mask::<M>(&x) == !0, "constant not below the modulus");
        Self::from_canonical_const(&x)
    }

    /// `x mod M`, for any integer `x < 2^256` given as little-endian limbs: entering
    /// Montgomery form (`x * R2 / R`, with `R2 < M`) reduces it.
    #[inline]
    pub(crate) fn from_canonical(x: &[u64; 4]) -> Self {
        Self::from_canonical_const(x)
    }

    /// `x mod M` (see [`Mont::from_canonical`]), and a mask that is all ones if `x < M`.
    #[inline]
    pub(crate) fn from_canonical_checked(x: &[u64; 4]) -> (Self, u64) {
        (Self::from_canonical(x), below_mask::<M>(x))
    }

    /// The canonical little-endian limbs, in `[0, M)`.
    #[allow(
        clippy::wrong_self_convention,
        reason = "by reference, so that no call makes another copy of a secret value"
    )]
    #[inline]
    pub(crate) fn to_canonical(&self) -> [u64; 4] {
        mont_mul::<M>(&self.0, &[1, 0, 0, 0])
    }

    /// From Montgomery limbs, which must be below `M`.
    #[inline]
    pub(crate) const fn from_montgomery(limbs: [u64; 4]) -> Self {
        Self(limbs, PhantomData)
    }

    /// The Montgomery limbs, for tests that read a wiped value.
    #[cfg(test)]
    pub(crate) const fn montgomery(&self) -> [u64; 4] {
        self.0
    }

    #[inline]
    pub(crate) fn add(&self, o: &Self) -> Self {
        let (s0, c) = adc(self.0[0], o.0[0], 0);
        let (s1, c) = adc(self.0[1], o.0[1], c);
        let (s2, c) = adc(self.0[2], o.0[2], c);
        let (s3, _) = adc(self.0[3], o.0[3], c);
        Self(reduce_once::<M>([s0, s1, s2, s3]), PhantomData)
    }

    #[inline]
    pub(crate) fn sub(&self, o: &Self) -> Self {
        let (d0, b) = sbb(self.0[0], o.0[0], 0);
        let (d1, b) = sbb(self.0[1], o.0[1], b);
        let (d2, b) = sbb(self.0[2], o.0[2], b);
        let (d3, b) = sbb(self.0[3], o.0[3], b);
        // add M back when it went below zero
        let m = select(0u64.wrapping_sub(b), M::M, [0; 4]);
        let (r0, c) = adc(d0, m[0], 0);
        let (r1, c) = adc(d1, m[1], c);
        let (r2, c) = adc(d2, m[2], c);
        let (r3, _) = adc(d3, m[3], c);
        Self([r0, r1, r2, r3], PhantomData)
    }

    #[inline]
    pub(crate) fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline]
    pub(crate) fn double(&self) -> Self {
        self.add(self)
    }

    #[inline]
    pub(crate) const fn mul(&self, o: &Self) -> Self {
        Self(mont_mul::<M>(&self.0, &o.0), PhantomData)
    }

    #[inline]
    pub(crate) const fn square(&self) -> Self {
        self.mul(self)
    }

    /// `self^e` for a public exponent `e` (canonical little-endian limbs): square and
    /// multiply over all 256 bits, branching on the exponent's bits only. Never inlined, so
    /// that the assembly check can tell these branches, on a public value, from any other.
    #[inline(never)]
    pub(crate) const fn pow_public(&self, e: &[u64; 4]) -> Self {
        let mut acc = Self::ONE;
        let mut i = 256;
        while i != 0 {
            i -= 1;
            acc = acc.square();
            if (e[i / 64] >> (i % 64)) & 1 == 1 {
                acc = acc.mul(self);
            }
        }
        acc
    }

    /// `self^(M - 2)` (Fermat): the inverse for a prime `M`, and 0 for 0.
    pub(crate) fn invert(&self) -> Self {
        let (e0, b) = sbb(M::M[0], 2, 0);
        let (e1, b) = sbb(M::M[1], 0, b);
        let (e2, b) = sbb(M::M[2], 0, b);
        let (e3, _) = sbb(M::M[3], 0, b);
        self.pow_public(&[e0, e1, e2, e3])
    }

    /// `self^(2^k)`: `k` squarings, for a public `k`.
    pub(crate) fn pow2k(&self, k: usize) -> Self {
        let mut acc = *self;
        for _ in 0..k {
            acc = acc.square();
        }
        acc
    }

    /// All ones if `self == o`, else 0.
    #[inline]
    pub(crate) fn eq_mask(&self, o: &Self) -> u64 {
        self.sub(o).is_zero_mask()
    }

    /// All ones if `self`'s canonical value is odd, else 0: RFC 9380's `sgn0` for a prime
    /// field (section 4.1).
    #[inline]
    pub(crate) fn sgn0_mask(&self) -> u64 {
        let mut c = self.to_canonical();
        let bit = c[0] & 1;
        wipe(&mut c);
        0u64.wrapping_sub(bit)
    }

    /// All ones if `self == 0`, else 0.
    #[inline]
    pub(crate) fn is_zero_mask(&self) -> u64 {
        let x = self.0[0] | self.0[1] | self.0[2] | self.0[3];
        // x - 1 borrows into the high half only for x = 0
        ((x as u128).wrapping_sub(1) >> 64) as u64
    }

    /// Whether `self == o`, in constant time: every limb is compared, whatever the first
    /// difference. For the tests; the code uses [`Mont::eq_mask`].
    #[cfg(test)]
    pub(crate) fn ct_eq(&self, o: &Self) -> Choice {
        self.0[..].ct_eq(&o.0[..])
    }

    /// `if mask == !0 { a } else { b }`.
    #[inline]
    pub(crate) fn select(mask: u64, a: &Self, b: &Self) -> Self {
        Self(select(mask, a.0, b.0), PhantomData)
    }

    /// Swaps `a` and `b` when `mask` is all ones.
    #[inline]
    pub(crate) fn cswap(mask: u64, a: &mut Self, b: &mut Self) {
        let mask = core::hint::black_box(mask);
        for (x, y) in a.0.iter_mut().zip(b.0.iter_mut()) {
            let t = (*x ^ *y) & mask;
            *x ^= t;
            *y ^= t;
        }
    }

    /// The canonical big-endian bytes.
    #[allow(
        clippy::wrong_self_convention,
        reason = "by reference, so that no call makes another copy of a secret value"
    )]
    pub(crate) fn to_bytes_be(&self) -> [u8; 32] {
        let mut c = self.to_canonical();
        let mut out = [0u8; 32];
        for (i, l) in c.iter().enumerate() {
            out[24 - 8 * i..32 - 8 * i].copy_from_slice(&l.to_be_bytes());
        }
        wipe(&mut c);
        out
    }

    /// The big-endian integer `b` mod `M`, and a mask that is all ones if `b < M`. Any 32 bytes
    /// are accepted; the buffers it holds them in are wiped.
    pub(crate) fn from_bytes_be_checked(b: &[u8; 32]) -> (Self, u64) {
        let mut x = be_limbs(b);
        let out = Self::from_canonical_checked(&x);
        wipe(&mut x);
        out
    }

    /// Overwrites the element in a way the compiler keeps.
    pub(crate) fn wipe(&mut self) {
        wipe(&mut self.0);
    }
}

/// `v mod n` for a felt `v`, and a mask that is all ones if `v < n`. Since `p < 2n`, the
/// reduction is at most one subtraction of `n`, and it is masked. For the challenge `c`,
/// which multiplies the key as `c mod n`, for the nonce's range check, and for a proof's `s`.
pub(crate) fn fp_to_fs(v: &Fp) -> (Fs, u64) {
    let mut x = v.to_canonical();
    let out = Fs::from_canonical_checked(&x);
    wipe(&mut x);
    out
}

/// The felt with the integer value of the scalar `x` (`x < n < p`): to hash the key.
pub(crate) fn fs_to_fp(x: &Fs) -> Fp {
    let mut c = x.to_canonical();
    let out = Fp::from_canonical(&c);
    wipe(&mut c);
    out
}

/// `Z`, the non-square of the curve's simplified SWU map (RFC 9380, section 6.6.2): 19.
pub(crate) const SWU_Z: Fp = Fp::from_hex("13");

impl Fp {
    /// RFC 9380's `sqrt_ratio(u, v)` (Appendix F.2.1.1, the method for any field) with
    /// `Z` = [`SWU_Z`], in constant time: `(all ones, sqrt(u / v))` if `u / v` is a square,
    /// else `(0, sqrt(Z u / v))`, for `v != 0` (`u = 0` gives `(0, 0)`). Its loops run a fixed
    /// number of times (`p - 1 = 2^192 c2`, `c2 = 2^59 + 17`, gives 192 rounds), and each
    /// round's choice is a masked select: no branch and no memory index depends on `u` or
    /// `v`. Which of the two roots it returns is left open, as in the RFC; callers fix the
    /// sign.
    pub(crate) fn sqrt_ratio(u: &Fp, v: &Fp) -> (u64, Fp) {
        const C1: usize = 192;
        const C2: u64 = (1 << 59) + 17;
        const C3: u64 = C2 / 2; // (c2 - 1) / 2, as c2 is odd
        const C4: [u64; 4] = [!0, !0, !0, 0]; // 2^c1 - 1

        // Both powers depend only on the suite parameters. Evaluate them at compile time.
        const C6: Fp = SWU_Z.pow_public(&[C2, 0, 0, 0]);
        const C7: Fp = SWU_Z.pow_public(&[C2.div_ceil(2), 0, 0, 0]);
        let mut tv1 = C6;
        let mut tv2 = v.pow_public(&C4);
        let mut tv3 = tv2.square().mul(v);
        let mut tv5 = u.mul(&tv3).pow_public(&[C3, 0, 0, 0]).mul(&tv2);
        tv2 = tv5.mul(v);
        tv3 = tv5.mul(u);
        let mut tv4 = tv3.mul(&tv2);
        tv5 = tv4.pow2k(C1 - 1);
        let is_qr = tv5.eq_mask(&Fp::ONE);
        tv2 = tv3.mul(&C7);
        tv5 = tv4.mul(&tv1);
        tv3 = Fp::select(is_qr, &tv3, &tv2);
        tv4 = Fp::select(is_qr, &tv4, &tv5);
        for k in (2..=C1).rev() {
            tv5 = tv4.pow2k(k - 2);
            let e1 = tv5.eq_mask(&Fp::ONE);
            tv2 = tv3.mul(&tv1);
            tv1 = tv1.square();
            tv5 = tv4.mul(&tv1);
            tv3 = Fp::select(e1, &tv3, &tv2);
            tv4 = Fp::select(e1, &tv4, &tv5);
        }
        for t in [&mut tv1, &mut tv2, &mut tv4, &mut tv5] {
            t.wipe();
        }
        (is_qr, tv3)
    }
}

#[cfg(test)]
mod tests {
    use ark_ff::{BigInt, BigInteger, Field, One, PrimeField, Zero};
    use proptest::prelude::*;

    use super::*;
    use crate::ct::test_support::{ark_fp, ark_fs, fp, fs, BaseField, ScalarField, TestRng};

    fn edges<F: PrimeField>() -> Vec<F> {
        let mut v = vec![
            F::zero(),
            F::one(),
            -F::one(),
            F::from(2u64),
            -F::from(2u64),
            F::from(2u64).inverse().unwrap(),
        ];
        // values near 2^64, 2^128, 2^192 and 2^251
        for k in [64u64, 128, 192, 251] {
            let t = F::from(2u64).pow([k]);
            v.extend([t, t - F::one(), t + F::one(), -t]);
        }
        v
    }

    /// The 32 big-endian bytes of an integer below 2^256.
    fn be(x: &BigInt<4>) -> [u8; 32] {
        x.to_bytes_be().try_into().unwrap()
    }

    /// Every operation against arkworks, on edge values and random ones.
    fn check<M: Modulus, F: PrimeField<BigInt = BigInt<4>>>(
        to: impl Fn(&F) -> Mont<M>,
        from: impl Fn(&Mont<M>) -> F,
    ) {
        assert_eq!(M::M, F::MODULUS.0);
        let mut rng = TestRng(11);
        let mut vals = edges::<F>();
        vals.extend((0..60).map(|_| rng.field::<F>()));
        for a in &vals {
            let x = to(a);
            assert_eq!(from(&x), *a);
            assert_eq!(x.to_canonical(), a.into_bigint().0);
            assert_eq!(x.to_bytes_be(), be(&a.into_bigint()));
            assert_eq!(from(&Mont::<M>::from_canonical(&a.into_bigint().0)), *a);
            assert_eq!(from(&x.neg()), -*a);
            assert_eq!(from(&x.double()), a.double());
            assert_eq!(from(&x.square()), a.square());
            assert_eq!(from(&x.invert()), a.inverse().unwrap_or(F::zero()));
            assert_eq!(from(&x.pow2k(5)), a.pow([32u64]));
            let e = [0x1234_5678_9abc_def1, 7, 0, 1 << 63];
            assert_eq!(from(&x.pow_public(&e)), a.pow(e));
            assert_eq!(x.is_zero_mask() == !0, a.is_zero());
            assert_eq!(x.sgn0_mask() == !0, a.into_bigint().is_odd());
            for m in [x.is_zero_mask(), x.sgn0_mask()] {
                assert!(m == 0 || m == !0);
            }
            for b in vals.iter().step_by(7).chain([a]) {
                let y = to(b);
                assert_eq!(from(&x.add(&y)), *a + b);
                assert_eq!(from(&x.sub(&y)), *a - b);
                assert_eq!(from(&x.mul(&y)), *a * b);
                assert_eq!(bool::from(x.ct_eq(&y)), a == b);
                assert_eq!(x.eq_mask(&y), if a == b { !0 } else { 0 });
                assert_eq!(from(&Mont::select(!0, &x, &y)), *a);
                assert_eq!(from(&Mont::select(0, &x, &y)), *b);
                let (mut c, mut d) = (x, y);
                Mont::cswap(!0, &mut c, &mut d);
                assert_eq!((from(&c), from(&d)), (*b, *a));
                Mont::cswap(0, &mut c, &mut d);
                assert_eq!((from(&c), from(&d)), (*b, *a));
            }
        }
        assert_eq!(from(&Mont::<M>::ONE), F::one());
        assert_eq!(from(&Mont::<M>::ZERO), F::zero());
    }

    /// The zero test reads every limb: elements whose Montgomery form has zero limbs, or
    /// limbs that cancel in pairs, are not zero.
    #[test]
    fn only_zero_is_zero() {
        assert_eq!(Fp::ZERO.is_zero_mask(), !0);
        assert_eq!(Fs::ZERO.is_zero_mask(), !0);
        for l in [
            [1, 0, 0, 0],
            [0, 0, 0, 1],
            [0, 1 << 63, 0, 0],
            [5, 5, 0, 0],
            [0, 9, 9, 0],
            [0, 0, 9, 9],
            [7, 0, 7, 0],
        ] {
            assert_eq!(Fp::from_montgomery(l).is_zero_mask(), 0, "{l:?}");
            assert_eq!(Fs::from_montgomery(l).is_zero_mask(), 0, "{l:?}");
            assert_eq!(Fp::from_montgomery(l).eq_mask(&Fp::ZERO), 0, "{l:?}");
        }
    }

    #[test]
    fn matches_ark_modulo_p() {
        check::<StarkP, BaseField>(fp, ark_fp);
    }

    #[test]
    fn matches_ark_modulo_n() {
        check::<StarkN, ScalarField>(fs, ark_fs);
    }

    /// Integers at and around the byte boundaries: the modulus and its neighbours, `2M`, the
    /// other modulus, `2^251`, `2^252`, `2^255` and `2^256 - 1`. Each gives its value mod `M`,
    /// flagged below `M` exactly when it is.
    fn boundary_bytes() -> Vec<[u8; 32]> {
        let one = BigInt::<4>::from(1u64);
        let mut out = vec![];
        for m in [StarkP::M, StarkN::M] {
            let m = BigInt(m);
            let mut m2 = m;
            m2.mul2();
            for base in [m, m2] {
                let (mut lo, mut hi) = (base, base);
                lo.sub_with_borrow(&one);
                hi.add_with_carry(&one);
                out.extend([be(&lo), be(&base), be(&hi)]);
            }
        }
        for k in [251u32, 252, 255] {
            let mut t = BigInt::<4>::from(1u64);
            t <<= k;
            let mut lo = t;
            lo.sub_with_borrow(&one);
            out.extend([be(&lo), be(&t)]);
        }
        out.extend([[0u8; 32], [0xff; 32]]);
        out
    }

    fn check_bytes<M: Modulus, F: PrimeField<BigInt = BigInt<4>>>(
        b: &[u8; 32],
        from: impl Fn(&Mont<M>) -> F,
    ) {
        let (x, ok) = Mont::<M>::from_bytes_be_checked(b);
        assert_eq!(from(&x), F::from_be_bytes_mod_order(b), "{b:02x?}");
        let below = b.as_slice() < be(&F::MODULUS).as_slice();
        assert_eq!(ok, if below { !0 } else { 0 }, "{b:02x?}");
    }

    #[test]
    fn bytes_reduce_and_are_flagged_at_the_boundaries() {
        for b in boundary_bytes() {
            check_bytes::<StarkP, BaseField>(&b, ark_fp);
            check_bytes::<StarkN, ScalarField>(&b, ark_fs);
        }
    }

    /// Constants parse hex digits of either case to the same limbs: each letter alone, then
    /// every digit in one limb and across the limb boundary.
    #[test]
    fn hex_digits_parse_in_either_case() {
        for (i, (lower, upper)) in "abcdef".chars().zip("ABCDEF".chars()).enumerate() {
            let want = [10 + i as u64, 0, 0, 0];
            assert_eq!(hex_limbs(&lower.to_string()), want, "{lower}");
            assert_eq!(hex_limbs(&upper.to_string()), want, "{upper}");
        }
        assert_eq!(
            hex_limbs("0123456789ABCDEF"),
            [0x0123_4567_89ab_cdef, 0, 0, 0]
        );
        assert_eq!(
            hex_limbs("FEDCBA9876543210"),
            [0xfedc_ba98_7654_3210, 0, 0, 0]
        );
        let mixed = "aBcDeF0123456789FeDcBa9876543210";
        let want = [0xfedc_ba98_7654_3210, 0xabcd_ef01_2345_6789, 0, 0];
        assert_eq!(hex_limbs(mixed), want);
        assert_eq!(hex_limbs(&mixed.to_lowercase()), want);
        assert_eq!(hex_limbs(&mixed.to_uppercase()), want);
        let g = "1EF15C18599971B7BECED415A40F0C7DEACFD9B0D1819E03D723D8BC943CFCA";
        assert_eq!(
            Fp::from_hex(g).to_bytes_be(),
            Fp::from_hex(&g.to_lowercase()).to_bytes_be()
        );
    }

    /// A felt as a scalar: `v mod n`, flagged below `n`; and a scalar as the felt of the same
    /// integer.
    #[test]
    fn felts_and_scalars_convert_by_their_integer_value() {
        let mut rng = TestRng(14);
        let mut felts: Vec<[u8; 32]> = boundary_bytes()
            .into_iter()
            .filter(|b| b.as_slice() < be(&BaseField::MODULUS).as_slice())
            .collect();
        felts.extend((0..20).map(|_| be(&rng.field::<BaseField>().into_bigint())));
        for b in felts {
            let v = Fp::from_bytes_be_checked(&b).0;
            let (s, ok) = fp_to_fs(&v);
            assert_eq!(ark_fs(&s), ScalarField::from_be_bytes_mod_order(&b));
            let below = b.as_slice() < be(&ScalarField::MODULUS).as_slice();
            assert_eq!(ok, if below { !0 } else { 0 });
            assert_eq!(fs_to_fp(&s).to_bytes_be(), s.to_bytes_be());
        }
    }

    /// `sqrt_ratio` against arkworks: a root of `u / v` when it is a square, else of
    /// `Z u / v`, for random values (half of them squares), `u = 0`, and `v = 1`.
    #[test]
    fn sqrt_ratio_matches_ark() {
        let z = ark_fp(&SWU_Z);
        assert_eq!(z, BaseField::from(19u64));
        assert!(z.legendre().is_qnr());
        let mut rng = TestRng(13);
        let mut cases: Vec<(BaseField, BaseField)> =
            (0..24).map(|_| (rng.field(), rng.field())).collect();
        cases.extend([
            (BaseField::zero(), BaseField::from(5u64)),
            (BaseField::from(4u64), BaseField::one()),
            (BaseField::from(19u64), BaseField::one()),
            (-BaseField::one(), BaseField::one()),
        ]);
        let mut squares = 0;
        for (u, v) in cases {
            let (qr, y) = Fp::sqrt_ratio(&fp(&u), &fp(&v));
            let ratio = u / v;
            // 0 counts as a non-square, as in arkworks' `legendre`, and as the RFC's
            // algorithm gives it (y is 0 either way)
            let square = ratio.legendre().is_qr();
            assert_eq!(qr, if square { !0 } else { 0 }, "{u} / {v}");
            let want = if square { ratio } else { z * ratio };
            assert_eq!(ark_fp(&y).square(), want, "{u} / {v}");
            squares += usize::from(square);
        }
        assert!((6..=22).contains(&squares), "{squares} squares");
    }

    proptest! {
        /// Field operations on any 32 bytes (most of them above the modulus, so reduced),
        /// against arkworks, for both moduli.
        #[test]
        fn field_ops_match_ark_on_any_bytes(a in any::<[u8; 32]>(), b in any::<[u8; 32]>()) {
            let (x, y) = (Fp::from_bytes_be_checked(&a).0, Fp::from_bytes_be_checked(&b).0);
            let u = BaseField::from_be_bytes_mod_order(&a);
            let v = BaseField::from_be_bytes_mod_order(&b);
            prop_assert_eq!(ark_fp(&x), u);
            prop_assert_eq!(ark_fp(&x.add(&y)), u + v);
            prop_assert_eq!(ark_fp(&x.sub(&y)), u - v);
            prop_assert_eq!(ark_fp(&x.mul(&y)), u * v);
            prop_assert_eq!(ark_fp(&x.neg()), -u);
            let (x, y) = (Fs::from_bytes_be_checked(&a).0, Fs::from_bytes_be_checked(&b).0);
            let u = ScalarField::from_be_bytes_mod_order(&a);
            let v = ScalarField::from_be_bytes_mod_order(&b);
            prop_assert_eq!(ark_fs(&x), u);
            prop_assert_eq!(ark_fs(&x.add(&y)), u + v);
            prop_assert_eq!(ark_fs(&x.sub(&y)), u - v);
            prop_assert_eq!(ark_fs(&x.mul(&y)), u * v);
        }
    }
}
