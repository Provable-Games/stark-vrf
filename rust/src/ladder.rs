//! Scalar multiplication and inversion for secret scalars, in a fixed sequence of operations
//! that doesn't depend on the scalar's value.
//!
//! arkworks' `Affine * scalar` skips the scalar's leading zero bits and adds conditionally per
//! bit, and its field inversion is a binary extended Euclid: their running time depends on
//! the secret. Here instead:
//!
//! - **Montgomery ladder** over every bit of the scalar field's width, the same group
//!   operations for each bit, so neither the number of iterations nor the operations
//!   performed depend on the scalar;
//! - **complete addition formulas** (Renes, Costello and Batina 2016, Algorithm 1, for
//!   y^2 = x^3 + a*x + b in homogeneous projective coordinates): one formula for every pair
//!   of points, the identity and doubling included, with no branches;
//! - **constant-time conditional swaps** of the field elements' limbs (`subtle`);
//! - **inversion by Fermat's little theorem** (z^(p-2)), whose square-and-multiply branches
//!   only on the public exponent, for the final conversion to affine coordinates.
//!
//! This is not a fully constant-time implementation: the field arithmetic is arkworks'
//! (`ark-ff` Montgomery multiplication ends with a data-dependent conditional subtraction,
//! and so does `into_bigint`). It removes the scalar-dependent loop length and control flow,
//! the leak behind Minerva-style nonce-length attacks; README.md lists what remains.
//!
//! Secret scalars (the key and the nonce) are held in [`SecretScalar`], which only this
//! module can read: a point can be multiplied by one only through `mul`, so a revert to
//! arkworks' variable-time `point * scalar` does not compile.

use ark_ec::short_weierstrass::{Affine, SWCurveConfig};
use ark_ff::{BigInteger, Field, Fp, FpConfig, One, PrimeField, Zero};
use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

/// Constant-time conditional swap of two field elements.
pub trait CtSwap {
    /// Swaps `a` and `b` when `choice` is 1, in time independent of `choice`.
    fn ct_swap(a: &mut Self, b: &mut Self, choice: Choice);
}

impl<P: FpConfig<N>, const N: usize> CtSwap for Fp<P, N> {
    fn ct_swap(a: &mut Self, b: &mut Self, choice: Choice) {
        for i in 0..N {
            u64::conditional_swap(&mut (a.0).0[i], &mut (b.0).0[i], choice);
        }
    }
}

/// A secret scalar: a secret key or a nonce. Only this module reads it, so the only way to
/// multiply a point by it is `ladder::mul`, the fixed-sequence ladder.
///
/// arkworks multiplies `Affine * T` and `Projective * T` for any `T: Borrow<ScalarField>`,
/// in variable time. This type therefore has no `Borrow`, `AsRef`, `Deref`, `Clone`, `Copy`
/// or accessor, and its field is private: `h * sk`, `h * *sk` and `h * sk.0` don't compile.
/// It has no `Debug`, and it is wiped on drop.
///
/// It is public, but hidden from the docs, only so that the `compile_fail` doctest on
/// [`crate::SecretKey`] can name it.
///
/// ```
/// use stark_vrf::{ScalarField, SecretScalar};
/// let _k = SecretScalar::new(ScalarField::from(5u64));
/// ```
pub struct SecretScalar<F: Zeroize>(F);

impl<F: PrimeField> SecretScalar<F> {
    /// Takes `k`; the caller should wipe its own copy.
    pub fn new(k: F) -> Self {
        Self(k)
    }

    /// The proof's response `s = k + c * sk`, for the nonce `k`. This is arkworks' field
    /// arithmetic, which is not constant time (README.md, "Side channels").
    pub(crate) fn response(k: &Self, c: &F, sk: &Self) -> F {
        let mut c_sk = *c * sk.0;
        let s = k.0 + c_sk;
        c_sk.zeroize();
        s
    }
}

impl<F: Zeroize> Drop for SecretScalar<F> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// A point in homogeneous projective coordinates (X : Y : Z); the identity is (0 : 1 : 0).
struct Projective<F: Zeroize> {
    x: F,
    y: F,
    z: F,
}

impl<F: Field + CtSwap + Zeroize> Projective<F> {
    fn identity() -> Self {
        Self {
            x: F::zero(),
            y: F::one(),
            z: F::zero(),
        }
    }

    fn ct_swap(a: &mut Self, b: &mut Self, choice: Choice) {
        F::ct_swap(&mut a.x, &mut b.x, choice);
        F::ct_swap(&mut a.y, &mut b.y, choice);
        F::ct_swap(&mut a.z, &mut b.z, choice);
    }
}

impl<F: Zeroize> Drop for Projective<F> {
    fn drop(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

/// P + Q for any P and Q (equal, opposite or the identity included): Renes, Costello and
/// Batina, "Complete addition formulas for prime order elliptic curves" (2016), Algorithm 1.
fn add<C: SWCurveConfig>(
    p: &Projective<C::BaseField>,
    q: &Projective<C::BaseField>,
) -> Projective<C::BaseField> {
    let a = C::COEFF_A;
    let b3 = C::COEFF_B + C::COEFF_B + C::COEFF_B;
    let (x1, y1, z1) = (p.x, p.y, p.z);
    let (x2, y2, z2) = (q.x, q.y, q.z);
    let mut t0 = x1 * x2; // 1
    let mut t1 = y1 * y2; // 2
    let mut t2 = z1 * z2; // 3
    let mut t3 = x1 + y1; // 4
    let mut t4 = x2 + y2; // 5
    t3 *= t4; // 6
    t4 = t0 + t1; // 7
    t3 -= t4; // 8
    t4 = x1 + z1; // 9
    let mut t5 = x2 + z2; // 10
    t4 *= t5; // 11
    t5 = t0 + t2; // 12
    t4 -= t5; // 13
    t5 = y1 + z1; // 14
    let mut x3 = y2 + z2; // 15
    t5 *= x3; // 16
    x3 = t1 + t2; // 17
    t5 -= x3; // 18
    let mut z3 = a * t4; // 19
    x3 = b3 * t2; // 20
    z3 += x3; // 21
    x3 = t1 - z3; // 22
    z3 += t1; // 23
    let mut y3 = x3 * z3; // 24
    t1 = t0 + t0; // 25
    t1 += t0; // 26
    t2 *= a; // 27
    t4 *= b3; // 28
    t1 += t2; // 29
    t2 = t0 - t2; // 30
    t2 *= a; // 31
    t4 += t2; // 32
    t2 = t1 * t4; // 33
    y3 += t2; // 34
    t2 = t5 * t4; // 35
    x3 *= t3; // 36
    x3 -= t2; // 37
    t2 = t3 * t1; // 38
    z3 *= t5; // 39
    z3 += t2; // 40
    let r = Projective {
        x: x3,
        y: y3,
        z: z3,
    };
    t0.zeroize();
    t1.zeroize();
    t2.zeroize();
    t3.zeroize();
    t4.zeroize();
    t5.zeroize();
    r
}

/// 1 / z by Fermat's little theorem, z^(p - 2); zero for z = 0.
fn invert<F: PrimeField>(z: &F) -> F {
    let mut e = F::MODULUS;
    e.sub_with_borrow(&F::BigInt::from(2u64));
    z.pow(e)
}

/// k * P, with the same sequence of operations for every scalar k (see the module docs).
pub(crate) fn mul<C>(base: &Affine<C>, k: &SecretScalar<C::ScalarField>) -> Affine<C>
where
    C: SWCurveConfig,
    C::BaseField: PrimeField + CtSwap,
{
    let mut r0 = Projective::<C::BaseField>::identity();
    let mut r1 = if base.infinity {
        Projective::identity()
    } else {
        Projective {
            x: base.x,
            y: base.y,
            z: C::BaseField::one(),
        }
    };
    let mut bits = k.0.into_bigint();
    for i in (0..C::ScalarField::MODULUS_BIT_SIZE as usize).rev() {
        let bit = Choice::from(((bits.as_ref()[i / 64] >> (i % 64)) & 1) as u8);
        // (r0, r1) = bit ? (r0 + r1, 2 r1) : (2 r0, r0 + r1); r1 - r0 = P throughout.
        Projective::ct_swap(&mut r0, &mut r1, bit);
        r1 = add::<C>(&r0, &r1);
        r0 = add::<C>(&r0, &r0);
        Projective::ct_swap(&mut r0, &mut r1, bit);
    }
    bits.zeroize();
    if r0.z.is_zero() {
        // k * P is the identity: k = 0 mod n, or P is the identity.
        return Affine::identity();
    }
    let mut z_inv = invert(&r0.z);
    let out = Affine::new_unchecked(r0.x * z_inv, r0.y * z_inv);
    z_inv.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::{PrimeField, UniformRand};

    use super::*;
    use crate::{BaseField, ScalarField, StarkCurve};

    fn to_proj(p: &Affine<StarkCurve>) -> Projective<BaseField> {
        if p.infinity {
            Projective::identity()
        } else {
            Projective {
                x: p.x,
                y: p.y,
                z: BaseField::one(),
            }
        }
    }

    fn to_affine(p: &Projective<BaseField>) -> Affine<StarkCurve> {
        if p.z.is_zero() {
            Affine::identity()
        } else {
            let zi = p.z.inverse().unwrap();
            Affine::new(p.x * zi, p.y * zi)
        }
    }

    /// The complete formula equals arkworks' addition on generic points, doubling, P + (-P)
    /// and the identity on either side.
    #[test]
    fn complete_addition_matches_arkworks() {
        let mut rng = ark_std::test_rng();
        let g = StarkCurve::GENERATOR;
        let o = Affine::<StarkCurve>::identity();
        for _ in 0..200 {
            let p = (g * ScalarField::rand(&mut rng)).into_affine();
            let q = (g * ScalarField::rand(&mut rng)).into_affine();
            let cases = [(p, q), (p, p), (p, -p), (p, o), (o, q), (o, o)];
            for (a, b) in cases {
                let want = (a + b).into_affine();
                assert_eq!(
                    to_affine(&add::<StarkCurve>(&to_proj(&a), &to_proj(&b))),
                    want
                );
                // a projective representative with Z != 1 gives the same point
                let s = BaseField::rand(&mut rng);
                let mut pa = to_proj(&a);
                pa.x *= s;
                pa.y *= s;
                pa.z *= s;
                assert_eq!(to_affine(&add::<StarkCurve>(&pa, &to_proj(&b))), want);
            }
        }
    }

    #[test]
    fn ladder_matches_arkworks() {
        let mut rng = ark_std::test_rng();
        let g = StarkCurve::GENERATOR;
        let minus_one = -ScalarField::one();
        let mut scalars = vec![
            ScalarField::zero(),
            ScalarField::one(),
            ScalarField::from(2u64),
            minus_one,
            ScalarField::from(190u64),
            ScalarField::from(u64::MAX),
        ];
        for bits in [64u32, 128, 200, 250, 251] {
            // 2^bits - 1: a scalar with leading zeros and a run of ones
            let mut b = <ScalarField as PrimeField>::BigInt::from(1u64);
            b <<= bits;
            b.sub_with_borrow(&<ScalarField as PrimeField>::BigInt::from(1u64));
            scalars.push(ScalarField::from_bigint(b).unwrap());
        }
        for _ in 0..100 {
            scalars.push(ScalarField::rand(&mut rng));
        }
        let h = (g * ScalarField::rand(&mut rng)).into_affine();
        for k in scalars {
            let secret = SecretScalar::new(k);
            assert_eq!(mul(&g, &secret), (g * k).into_affine(), "k = {k}");
            assert_eq!(mul(&h, &secret), (h * k).into_affine(), "k = {k}");
        }
        let five = SecretScalar::new(ScalarField::from(5u64));
        assert!(mul(&Affine::<StarkCurve>::identity(), &five).is_zero());
    }

    #[test]
    fn fermat_inverse_matches_arkworks() {
        let mut rng = ark_std::test_rng();
        for _ in 0..100 {
            let z = BaseField::rand(&mut rng);
            assert_eq!(invert(&z), z.inverse().unwrap());
        }
        assert_eq!(invert(&BaseField::one()), BaseField::one());
        assert!(invert(&BaseField::zero()).is_zero());
    }

    #[test]
    fn ct_swap_swaps_only_on_one() {
        let (mut a, mut b) = (BaseField::from(3u64), BaseField::from(5u64));
        BaseField::ct_swap(&mut a, &mut b, Choice::from(0));
        assert_eq!((a, b), (BaseField::from(3u64), BaseField::from(5u64)));
        BaseField::ct_swap(&mut a, &mut b, Choice::from(1));
        assert_eq!((a, b), (BaseField::from(5u64), BaseField::from(3u64)));
    }
}
