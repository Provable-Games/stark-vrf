//! Scalar multiplication: a Montgomery ladder of fixed length over the complete addition
//! formula ([`Proj::add`]), with a masked conditional swap.
//!
//! For a secret scalar `k` (the key, a nonce), [`ct_mul`]
//! 1. blinds the scalar: `k' = k + r * n` for a fresh random odd 128-bit `r` (`n` the group
//!    order), so `k' * P = k * P` but the bits processed differ on every call. 128 bits, not
//!    64: `n` has a run of 64 one bits, and the attacks on blinded scalars with special-form
//!    orders (Schindler and Wiemers) need a blinding factor of fewer bits. They also need
//!    per-trace leakage of the scalar's bits, which the ladder does not give, so this is
//!    defence in depth;
//! 2. randomizes the projective coordinates of the input point: `(x l : y l : l)` for a random
//!    nonzero `l`;
//! 3. runs the ladder over a fixed 384 bits (`k + r n < 2^380`).
//!
//! So the ladder runs the same instructions, on the same memory, for every scalar and every
//! point, as far as the source can make it: the compiler must not turn the masks back into
//! branches (the field hides them from it with `black_box`, and the assembly check reads the
//! release build), and the CPU's 64-bit multiply must take the same time for every operand.
//! The blinding uses the RNG only for `r` and `l`: a broken RNG costs the blinding, never the
//! result, which does not depend on the RNG.
//!
//! For a public scalar (the verifier's `s` and `c`), [`mul_public`] runs the same ladder over
//! 252 bits, without blinding.

use rand_core::CryptoRng;

use super::field::{Fp, Fs, Modulus, StarkN};
use super::point::{Affine, Proj};
use super::secret::wipe;

/// The bits of a blinded scalar: `k + r n < 2^252 + 2^128 2^252 < 2^384`.
const LADDER_BITS: usize = 384;
/// The bits of a public scalar: any felt, below `p < 2^252`.
const PUBLIC_BITS: usize = 252;
/// Limbs of a ladder scalar.
const LIMBS: usize = LADDER_BITS / 64;

/// `k + r * n` as a 384-bit little-endian integer, from `k`'s canonical limbs and the two limbs
/// of `r`: schoolbook multiplication with fixed loops (the carries are added, never tested).
fn blind_scalar(k: &[u64; 4], r: &[u64; 2]) -> [u64; LIMBS] {
    let n = StarkN::M;
    let mut out = [0u64; LIMBS];
    out[..4].copy_from_slice(k);
    for (j, rj) in r.iter().enumerate() {
        let mut carry: u128 = 0;
        for i in 0..4 {
            let t = (out[i + j] as u128) + (n[i] as u128) * (*rj as u128) + carry;
            out[i + j] = t as u64;
            carry = t >> 64;
        }
        // out[4 + j] is 0 here (j = 0) or holds the first row's carry (j = 1), and the sum
        // stays below 2^384: no carry out of it.
        out[4 + j] = out[4 + j].wrapping_add(carry as u64);
    }
    out
}

/// A random odd 128-bit `r`, little-endian limbs: odd, so never 0, whatever the RNG returns.
fn blinding_factor<R: CryptoRng + ?Sized>(rng: &mut R) -> [u64; 2] {
    [rng.next_u64() | 1, rng.next_u64()]
}

/// A random nonzero `l` for the projective coordinates: 256 random bits reduced mod `p`, and
/// 1 in place of 0, chosen by a masked select rather than by drawing again, so that no RNG
/// output (all zeros included) can stall, panic or change the result.
fn projective_randomizer<R: CryptoRng + ?Sized>(rng: &mut R) -> Fp {
    let mut l = [
        rng.next_u64(),
        rng.next_u64(),
        rng.next_u64(),
        rng.next_u64(),
    ];
    let mut lambda = Fp::from_canonical(&l);
    wipe(&mut l);
    let out = Fp::select(lambda.is_zero_mask(), &Fp::ONE, &lambda);
    lambda.wipe();
    out
}

/// The Montgomery ladder over the low `BITS` bits of `kb`, from `(r0, r1) = (O, P)` to
/// `(kb P, (kb + 1) P)`, with a masked conditional swap. Never inlined, so that the assembly
/// check can read it: no conditional branch but the loop's counter.
#[inline(never)]
fn ladder<const BITS: usize>(kb: &[u64; LIMBS], r0: &mut Proj, r1: &mut Proj) {
    let mut swap = 0u64;
    for i in (0..BITS).rev() {
        let bit = (kb[i / 64] >> (i % 64)) & 1;
        Proj::cswap(0u64.wrapping_sub(swap ^ bit), r0, r1);
        swap = bit;
        *r1 = Proj::add(r0, r1);
        *r0 = Proj::add(r0, r0);
    }
    Proj::cswap(0u64.wrapping_sub(swap), r0, r1);
}

/// `k * p` for a secret scalar `k`: blinded, fixed-length and constant time (see the module
/// documentation). `None` only for `k = 0`. The variables that hold `k` and the blinding
/// values are wiped (see the module tree's documentation for what wiping covers).
pub(crate) fn ct_mul<R: CryptoRng + ?Sized>(p: &Affine, k: &Fs, rng: &mut R) -> Option<Affine> {
    let (out, identity) = ct_mul_masked(p, k, rng);
    if identity == !0 {
        None
    } else {
        Some(out)
    }
}

/// The blinding values of one multiplication by a secret scalar, `r` and `l` (see the module
/// documentation), wiped when dropped. Drawn apart from the multiplication, so that a caller
/// can draw all of its randomness before it derives anything from a secret: the RNG is the
/// caller's, and if it panics, nothing derived exists yet to be left unwiped.
pub(crate) struct Blinding {
    r: [u64; 2],
    lambda: Fp,
}

impl Blinding {
    /// Draws `r`, then `l`, from the RNG.
    pub(crate) fn draw<R: CryptoRng + ?Sized>(rng: &mut R) -> Blinding {
        Blinding {
            r: blinding_factor(rng),
            lambda: projective_randomizer(rng),
        }
    }
}

impl Blinding {
    /// Overwrites the values in place, in a way the compiler keeps. A `drop(b)` would move `b`
    /// first and wipe the copy, leaving the original where it was.
    pub(crate) fn wipe(&mut self) {
        wipe(&mut self.r);
        self.lambda.wipe();
    }
}

impl Drop for Blinding {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// [`ct_mul`] without a branch: the point, and a mask that is all ones if it is the identity
/// (then the point is `(0, 0)`, which is not on the curve), only for `k = 0`.
pub(crate) fn ct_mul_masked<R: CryptoRng + ?Sized>(
    p: &Affine,
    k: &Fs,
    rng: &mut R,
) -> (Affine, u64) {
    // All the randomness first: the RNG is the caller's, and if it panics, no buffer derived
    // from `k` exists yet to be left unwiped.
    let mut b = Blinding::draw(rng);
    ct_mul_blinded(p, k, &mut b)
}

/// [`ct_mul_masked`] with blinding values drawn beforehand, which it wipes in place once used
/// (by reference, so that no move leaves a copy behind; their `Drop` wipes them again, and
/// covers an unwinding caller).
pub(crate) fn ct_mul_blinded(p: &Affine, k: &Fs, b: &mut Blinding) -> (Affine, u64) {
    let mut kc = k.to_canonical();
    let mut kb = blind_scalar(&kc, &b.r);
    wipe(&mut kc);

    let mut r1 = Proj {
        x: p.x.mul(&b.lambda),
        y: p.y.mul(&b.lambda),
        z: b.lambda,
    };
    b.wipe();
    let mut r0 = Proj::IDENTITY;

    ladder::<LADDER_BITS>(&kb, &mut r0, &mut r1);
    wipe(&mut kb);
    r1.wipe();
    let out = r0.to_affine_masked();
    r0.wipe();
    out
}

/// `k * p` for a public `k`, any felt (its integer value, so `(k mod n) * p`), with the same
/// ladder and formula over 252 bits, without blinding. For the verifier, and the prover's
/// check of its own proof, where `k` is the proof's `s` or `c` before the proof is released:
/// so its copies here are wiped, as the prover's are.
pub(crate) fn mul_public(p: &Affine, k: &Fp) -> Proj {
    let mut c = k.to_canonical();
    let mut kb = [c[0], c[1], c[2], c[3], 0, 0];
    wipe(&mut c);
    let mut r0 = Proj::IDENTITY;
    let mut r1 = Proj::from_affine(p);
    ladder::<PUBLIC_BITS>(&kb, &mut r0, &mut r1);
    wipe(&mut kb);
    r1.wipe();
    r0
}

#[cfg(test)]
mod tests {
    use ark_ec::{short_weierstrass::SWCurveConfig, CurveGroup};
    use ark_ff::{BigInt, BigInteger, Field, PrimeField};
    use proptest::prelude::*;

    use super::*;
    use crate::ct::field::StarkP;
    use crate::ct::point::GENERATOR;
    use crate::ct::secret::reduce_entropy;
    use crate::ct::test_support::{
        affine, allocations, ark_affine, fp, fs, ArkAffine, BaseField, ConstRng, ScalarField,
        SeqRng, StarkCurve, TestRng,
    };

    fn ark_mul(p: &Affine, k: &ScalarField) -> ArkAffine {
        (ark_affine(p) * k).into_affine()
    }

    fn ark(p: Option<Affine>) -> ArkAffine {
        p.map_or(ArkAffine::identity(), |a| ark_affine(&a))
    }

    /// `2^k - d` as a scalar, for `k <= 251`.
    fn pow2_minus(k: u32, d: u64) -> ScalarField {
        ScalarField::from(2u64).pow([k as u64]) - ScalarField::from(d)
    }

    /// Scalars at the edges: small ones, `n - 1` and `n - 2` (bit 251 set), powers of two and
    /// their neighbours (long runs of zeros and of ones), and `kA = 2^252 - n` and `kA - 1`,
    /// for which `k + n` is `2^252` (one set bit) and `2^252 - 1` (252 set bits).
    fn edge_scalars() -> Vec<ScalarField> {
        let mut v: Vec<ScalarField> = [1u64, 2, 3, 4, 5, 190, u64::MAX]
            .map(ScalarField::from)
            .to_vec();
        v.extend([-ScalarField::from(1u64), -ScalarField::from(2u64)]);
        for k in [64u32, 128, 192, 250, 251] {
            v.extend([pow2_minus(k, 0), pow2_minus(k, 1)]);
        }
        let ka = ScalarField::from(2u64).pow([252u64]); // 2^252 mod n = 2^252 - n
        let mut sum = ka.into_bigint();
        sum.add_with_carry(&ScalarField::MODULUS);
        assert_eq!(sum, BigInt([0, 0, 0, 1 << 60]), "kA + n = 2^252");
        v.extend([ka, ka - ScalarField::from(1u64)]);
        v
    }

    /// The blinded ladder against arkworks, on `G` and on random points, for random and edge
    /// scalars, with blinding values from a random RNG.
    #[test]
    fn ct_mul_matches_ark() {
        let mut r = TestRng(31);
        let mut scalars = edge_scalars();
        scalars.extend((0..8).map(|_| r.field::<ScalarField>()));
        let h = affine(&(StarkCurve::GENERATOR * r.field::<ScalarField>()).into_affine());
        for k in &scalars {
            for p in [GENERATOR, h] {
                assert_eq!(ark(ct_mul(&p, &fs(k), &mut r)), ark_mul(&p, k), "k = {k}");
            }
        }
        // k = 0 gives the identity, which has no affine form
        assert!(ct_mul(&GENERATOR, &Fs::ZERO, &mut r).is_none());
    }

    /// The blinding never changes the result: random RNGs, and broken ones, give the same
    /// point, and none stalls. The broken ones return always 0 (no blinding: `r = 1` and
    /// `l = 1`), always 1 (`r = 2^64 + 1`), or all ones (the largest `r`, `2^128 - 1`, whose
    /// scalar has the most bits).
    #[test]
    fn the_rng_never_changes_the_result() {
        let mut r = TestRng(32);
        let h = affine(&(StarkCurve::GENERATOR * r.field::<ScalarField>()).into_affine());
        for k in [r.field::<ScalarField>(), -ScalarField::from(1u64)] {
            let want = ark_mul(&h, &k);
            let k = fs(&k);
            for seed in [1u64, 2] {
                assert_eq!(ark(ct_mul(&h, &k, &mut TestRng(seed))), want);
            }
            for word in [0u64, 1, u64::MAX] {
                assert_eq!(ark(ct_mul(&h, &k, &mut ConstRng(word))), want, "{word:#x}");
            }
        }
    }

    /// The unblinded ladder against arkworks for public scalars given as felts: any felt, at
    /// or above `n` too, multiplies as its value mod `n`. The edges include `p - 1` and
    /// `n - 1`, which have bit 251 set, `n` (the identity) and `n + 1`.
    #[test]
    fn mul_public_matches_ark() {
        let mut r = TestRng(33);
        let n = ScalarField::MODULUS;
        let mut felts: Vec<BaseField> = [0u64, 1, 2, 7].map(BaseField::from).to_vec();
        let n_felt = BaseField::from_bigint(n).unwrap();
        felts.extend([
            n_felt,
            n_felt + BaseField::from(1u64),
            n_felt - BaseField::from(1u64),
        ]);
        felts.extend([-BaseField::from(1u64), BaseField::from(2u64).pow([251u64])]);
        felts.extend((0..6).map(|_| r.field::<BaseField>()));
        let h = affine(&(StarkCurve::GENERATOR * r.field::<ScalarField>()).into_affine());
        for c in &felts {
            let k = ScalarField::from_le_bytes_mod_order(&c.into_bigint().to_bytes_le());
            for p in [GENERATOR, h] {
                assert_eq!(
                    ark(mul_public(&p, &fp(c)).to_affine()),
                    ark_mul(&p, &k),
                    "c = {c}"
                );
            }
        }
        assert!(mul_public(&GENERATOR, &fp(&n_felt)).to_affine().is_none());
    }

    /// The blinded scalar is `k + r n`: `k` modulo `n`, and the integer itself, at the
    /// extremes (`r` of 1 and of `2^128 - 1`, `k` of 0 and `n - 1`) and at random.
    #[test]
    fn the_blinded_scalar_is_k_plus_r_n() {
        let n = StarkN::M;
        let mut r = TestRng(34);
        let mut cases = vec![
            ([0u64; 4], [1u64, 0]),
            ([n[0] - 1, n[1], n[2], n[3]], [!0, !0]),
            ([5, 0, 0, 0], [1, 0]),
            ([5, 0, 0, 0], [1, 1]),
        ];
        for _ in 0..50 {
            let k = fs(&r.field::<ScalarField>()).to_canonical();
            cases.push((k, [r.u64() | 1, r.u64()]));
        }
        for (k, rr) in cases {
            let b = blind_scalar(&k, &rr);
            let bytes: Vec<u8> = b.iter().rev().flat_map(|l| l.to_be_bytes()).collect();
            assert_eq!(reduce_entropy(&bytes).to_canonical(), k, "k mod n");
            // r n + k, limb by limb, with u128 sums: the same integer
            let mut want = [0u128; 6];
            for (j, rj) in rr.iter().enumerate() {
                for i in 0..4 {
                    let p = (n[i] as u128) * (*rj as u128);
                    want[i + j] += p as u64 as u128;
                    want[i + j + 1] += p >> 64;
                }
            }
            for i in 0..4 {
                want[i] += k[i] as u128;
            }
            for i in 0..5 {
                want[i + 1] += want[i] >> 64;
                want[i] = want[i] as u64 as u128;
            }
            assert!(want[5] >> 64 == 0, "below 2^384");
            assert_eq!(b, want.map(|w| w as u64));
        }
        // r = 1 gives k + n in the low 5 limbs
        let b = blind_scalar(&[5, 0, 0, 0], &[1, 0]);
        assert_eq!(b, [n[0] + 5, n[1], n[2], n[3], 0, 0]);
        // An all-zero RNG gives r = 1, and the extreme scalars of the timing harness:
        // kA = 2^252 - n blinds to 2^252 (one set bit), kA - 1 to 2^252 - 1 (252 set bits).
        let r1 = blinding_factor(&mut ConstRng(0));
        let ka = fs(&ScalarField::from(2u64).pow([252u64])).to_canonical();
        assert_eq!(blind_scalar(&ka, &r1), [0, 0, 0, 1 << 60, 0, 0]);
        let kb = [ka[0] - 1, ka[1], ka[2], ka[3]];
        assert_eq!(blind_scalar(&kb, &r1), [!0, !0, !0, (1 << 60) - 1, 0, 0]);
    }

    /// The blinding factor is odd and takes 128 bits from the RNG: two fresh words per call,
    /// the first (the low limb) forced odd, the second (the high limb) as drawn, so 127 random
    /// bits.
    #[test]
    fn the_blinding_factor_is_odd() {
        assert_eq!(blinding_factor(&mut ConstRng(0)), [1, 0]);
        assert_eq!(blinding_factor(&mut ConstRng(2)), [3, 2]);
        assert_eq!(blinding_factor(&mut ConstRng(3)), [3, 3]);
        assert_eq!(blinding_factor(&mut ConstRng(u64::MAX)), [u64::MAX; 2]);

        // Distinct, even words, counted: a word used twice, a word skipped or the high limb
        // forced odd changes the factor; a call that draws other than two words changes the
        // count.
        struct Counter(u64);
        impl rand_core::TryRng for Counter {
            type Error = std::convert::Infallible;
            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                unreachable!("the blinding factor draws 64-bit words")
            }
            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                self.0 += 1;
                Ok(word(self.0))
            }
            fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
                unreachable!("the blinding factor draws 64-bit words")
            }
        }
        impl rand_core::TryCryptoRng for Counter {}
        fn word(i: u64) -> u64 {
            i.wrapping_mul(0x9e37_79b9_7f4a_7c16)
        }
        let mut rng = Counter(0);
        assert_eq!(blinding_factor(&mut rng), [word(1) | 1, word(2)]);
        assert_eq!(rng.0, 2);
        assert_eq!(blinding_factor(&mut rng), [word(3) | 1, word(4)]);
        assert_eq!(rng.0, 4);
        for i in 1..=4 {
            assert_eq!(word(i) & 1, 0, "the test's words are even");
        }
    }

    /// The projective randomizer is never 0: an all-zero RNG gives 1; other words give their
    /// 256 bits mod `p`.
    #[test]
    fn the_projective_randomizer_is_nonzero() {
        let bytes = |l: Fp| l.to_bytes_be();
        assert_eq!(
            bytes(projective_randomizer(&mut ConstRng(0))),
            bytes(Fp::ONE)
        );
        for w in [1u64, 2, u64::MAX] {
            let want = Fp::from_canonical(&[w; 4]);
            assert_eq!(bytes(projective_randomizer(&mut ConstRng(w))), bytes(want));
            assert_eq!(want.is_zero_mask(), 0);
        }
        let mut r = TestRng(37);
        for _ in 0..8 {
            assert_eq!(projective_randomizer(&mut r).is_zero_mask(), 0);
        }
        // draws of p and 2p (little-endian words) reduce to 0, and are replaced by 1
        let p = StarkP::M;
        let two_p = [2, 0, 0, p[3] << 1];
        for draw in [p, two_p] {
            let l = projective_randomizer(&mut SeqRng(draw.to_vec()));
            assert_eq!(bytes(l), bytes(Fp::ONE), "{draw:x?}");
        }
        // p + 2 reduces to 2, which is kept
        let l = projective_randomizer(&mut SeqRng(vec![3, 0, 0, p[3]]));
        assert_eq!(bytes(l), bytes(Fp::ONE.double()));
    }

    /// Blinding values are drawn `r` first, then `l`, and are wiped when dropped (read back
    /// through `ManuallyDrop`).
    #[test]
    fn blinding_values_are_drawn_in_order_and_wiped() {
        let b = Blinding::draw(&mut SeqRng(vec![2, 3, 4, 5, 6, 7]));
        assert_eq!(b.r, [3, 3]);
        assert_eq!(
            b.lambda.to_bytes_be(),
            Fp::from_canonical(&[4, 5, 6, 7]).to_bytes_be()
        );
        let mut b = core::mem::ManuallyDrop::new(b);
        // SAFETY: dropped once, then only read (zero limbs are valid values).
        unsafe { core::ptr::drop_in_place(&mut *b) };
        assert_eq!(b.r, [0; 2]);
        assert_eq!(b.lambda.montgomery(), [0; 4]);
    }

    /// The secret multiplication makes no heap copy.
    #[test]
    fn ct_mul_makes_no_heap_copy() {
        let k = fs(&TestRng(35).field::<ScalarField>());
        let mut r = TestRng(36);
        let (p, n) = allocations(|| ct_mul(&GENERATOR, &k, &mut r));
        assert_eq!(n, 0);
        assert!(p.is_some());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(12))]
        /// Any 32 bytes, reduced mod `n`, multiply `G` as arkworks multiplies it, blinded or not.
        #[test]
        fn ladders_match_ark_on_any_scalar(b in any::<[u8; 32]>(), seed in any::<u64>()) {
            let k = ScalarField::from_be_bytes_mod_order(&b);
            let want = ark_mul(&GENERATOR, &k);
            prop_assert_eq!(ark(ct_mul(&GENERATOR, &fs(&k), &mut TestRng(seed))), want);
            let felt = BaseField::from_be_bytes_mod_order(&k.into_bigint().to_bytes_be());
            prop_assert_eq!(ark(mul_public(&GENERATOR, &fp(&felt)).to_affine()), want);
        }
    }
}
