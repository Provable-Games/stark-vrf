//! The simplified SWU map of RFC 9380 (section 6.6.2) for the Stark curve (`A = 1`,
//! `Z = 19`), in constant time, with the canonical square-root hint of the suite's
//! specification (section 6.3).

use super::field::{Fp, SWU_Z};
use super::point::{Affine, B};

/// `map_to_curve_with_hint(u)` of the specification, section 6.2: the point `H =
/// map_to_curve(u)`, RFC 9380's `map_to_curve_simple_swu(u)` step for step, and the canonical
/// hint, the one value `h` for which the verifier's check `map_to_curve_checked(u, h)`
/// succeeds.
///
/// `u` is a hash of the public key and alpha. Alpha is secret until the proof is released (the
/// specification, section 16.6), and so are `u`, `H` and the hint: the map is constant time in
/// `u`, so that proving takes no time that depends on alpha's value. Like the other arithmetic,
/// it doesn't wipe its intermediate values; a caller wipes the values it returns. The
/// inversion is Fermat's ([`Fp::invert`]), the square root RFC
/// 9380's `sqrt_ratio` with fixed loops ([`Fp::sqrt_ratio`]), and the exceptional case
/// (`tv2 = 0`, only at `u = 0`), the choice between `x1` and `x2`, the sign of `y` and the
/// sign of the hint are masked selects.
///
/// - `y` gets the sign of `u` (`sgn0(y) == sgn0(u)`), as RFC 9380's steps 23 and 24 make it,
///   so which root `sqrt_ratio` returns does not matter.
/// - The hint is the root `y1` of `N / D` (or of `Z N / D`) with the sign that makes `y`'s
///   sign that of `u` with no flip: `y1` if the unflipped `y` already has `u`'s sign, else
///   `-y1`. In the first branch (`N / D` a square) it is `H.y`; in the second, `H.y / (tv1 u)`.
/// - `D` is never 0 (`tv4` is `Z`, or `-tv2` when `tv2 != 0`), and neither is `N = g(x1) D`,
///   since `x^3 + x + B` has no root (the curve has no point with `y = 0`).
pub(crate) fn map_to_curve_ct(u: &Fp) -> (Affine, Fp) {
    let MapParts {
        tv1,
        tv3,
        tv4,
        n,
        d,
    } = map_parts(u);
    let (gx1_square, y1) = Fp::sqrt_ratio(&n, &d);
    let y = Fp::select(gx1_square, &y1, &tv1.mul(u).mul(&y1));
    let xnum = Fp::select(gx1_square, &tv3, &tv1.mul(&tv3));
    let flip = y.sgn0_mask() ^ u.sgn0_mask();
    let hint = Fp::select(flip, &y1.neg(), &y1);
    let y = Fp::select(flip, &y.neg(), &y);
    let x = xnum.mul(&tv4.invert());
    (Affine { x, y }, hint)
}

/// The values of `map_parts(u)` (the specification, section 6.2), with `A = 1`: `x1 = tv3 /
/// tv4`, and `g(x1) = N / D`.
struct MapParts {
    tv1: Fp,
    tv3: Fp,
    tv4: Fp,
    n: Fp,
    d: Fp,
}

/// `map_parts(u)`, with a masked select for the exceptional case (`tv2 = 0`, only at `u = 0`).
#[inline(always)]
fn map_parts(u: &Fp) -> MapParts {
    let tv1 = SWU_Z.mul(&u.square());
    let tv2 = tv1.square().add(&tv1);
    let tv3 = B.mul(&tv2.add(&Fp::ONE));
    let tv4 = Fp::select(tv2.is_zero_mask(), &SWU_Z, &tv2.neg());
    let tv4_2 = tv4.square();
    let d = tv4_2.mul(&tv4);
    let n = tv3.square().add(&tv4_2).mul(&tv3).add(&B.mul(&d));
    MapParts {
        tv1,
        tv3,
        tv4,
        n,
        d,
    }
}

/// The result of [`map_to_curve_checked`]: the point, and masks that are all ones if the hint
/// fits the first branch (`gx1_square`) and if it is accepted.
pub(crate) struct Checked {
    pub(crate) point: Affine,
    /// For the tests (the vectors' branch); verify needs only `ok`.
    #[cfg(test)]
    pub(crate) gx1_square: u64,
    pub(crate) ok: u64,
}

/// The verifier's `map_to_curve_checked(u, h)` of the specification, section 6.2, with no
/// square root: `h` is accepted if `h^2 D` is `N` (the first branch) or `Z N` (the second),
/// and `y` then has `u`'s sign (the canonical-hint rule of section 6.3). The point is then
/// `map_to_curve(u)`.
///
/// Constant time in `u` and `h`, with masks for the branch and for the result, since the
/// prover's check of its own proof runs it on values not yet released (the specification,
/// section 16.6). When `ok` is 0 the point is meaningless, and the caller rejects it. The two
/// branches can't both fit: that would need `N = Z N`, and `N != 0`.
pub(crate) fn map_to_curve_checked(u: &Fp, h: &Fp) -> Checked {
    let MapParts {
        tv1,
        tv3,
        tv4,
        n,
        d,
    } = map_parts(u);
    let h2d = h.square().mul(&d);
    let first = h2d.eq_mask(&n);
    let second = h2d.eq_mask(&SWU_Z.mul(&n));
    let xnum = Fp::select(first, &tv3, &tv1.mul(&tv3));
    let y = Fp::select(first, h, &tv1.mul(u).mul(h));
    let same_sign = !(y.sgn0_mask() ^ u.sgn0_mask());
    Checked {
        point: Affine {
            x: xnum.mul(&tv4.invert()),
            y,
        },
        #[cfg(test)]
        gx1_square: first,
        ok: (first | second) & same_sign,
    }
}

#[cfg(test)]
mod tests {
    use ark_ec::hashing::{curve_maps::swu::SWUMap, map_to_curve_hasher::MapToCurve};
    use ark_ff::PrimeField;
    use proptest::prelude::*;

    use super::*;
    use crate::ct::point::ct_eq_point;
    use crate::ct::test_support::{allocations, ark_affine, fp, BaseField, StarkCurve, TestRng};

    fn hex(s: &str) -> Fp {
        Fp::from_hex(s.trim_start_matches("0x"))
    }

    fn same(a: &Affine, b: &Affine) -> bool {
        bool::from(ct_eq_point(a, b))
    }

    /// Whether `h` fits a branch of the checked map, whatever its sign: `h^2 D` is `N` or
    /// `Z N`.
    fn fits(u: &Fp, h: &Fp) -> bool {
        let MapParts { n, d, .. } = map_parts(u);
        let h2d = h.square().mul(&d);
        (h2d.eq_mask(&n) | h2d.eq_mask(&SWU_Z.mul(&n))) == !0
    }

    /// For `u`: the map gives arkworks' `SWUMap` point, the hint is accepted, and it is the
    /// only one: its negation fits the same branch but has the wrong sign, and `hint + 1`
    /// fits neither branch. Returns which branch held.
    fn check(u: &Fp) -> bool {
        let (h, hint) = map_to_curve_ct(u);
        let ark_u = BaseField::from_be_bytes_mod_order(&u.to_bytes_be());
        let want = SWUMap::<StarkCurve>::map_to_curve(ark_u).unwrap();
        assert_eq!(ark_affine(&h), want, "u = {ark_u}");
        let checked = map_to_curve_checked(u, &hint);
        assert_eq!(checked.ok, !0);
        assert!(same(&checked.point, &h));
        let first = checked.gx1_square == !0;
        let negated = map_to_curve_checked(u, &hint.neg());
        assert_eq!(negated.ok, 0);
        assert_eq!(negated.gx1_square, checked.gx1_square, "the same branch");
        assert!(fits(u, &hint.neg()), "rejected for its sign");
        assert_eq!(map_to_curve_checked(u, &hint.add(&Fp::ONE)).ok, 0);
        assert!(!fits(u, &hint.add(&Fp::ONE)));
        // In the first branch the hint is H.y itself; in the second, H.y / (Z u^2 u).
        let tv1 = SWU_Z.mul(&u.square());
        let y = if first { hint } else { tv1.mul(u).mul(&hint) };
        assert_eq!(y.to_bytes_be(), h.y.to_bytes_be());
        assert_eq!(h.on_curve_mask(), !0);
        first
    }

    /// Random inputs, where both branches occur with both signs of `u`, and the edges: `0`
    /// (the exceptional case), small values, and `p - 1`, `p - 2`, `p - 3`.
    #[test]
    fn the_map_is_arks_map_and_its_hint_is_unique() {
        let mut r = TestRng(41);
        let mut us: Vec<Fp> = (0..48).map(|_| fp(&r.field::<BaseField>())).collect();
        us.extend([0u64, 1, 2, 3, 19].map(|v| fp(&BaseField::from(v))));
        us.extend([1u64, 2, 3].map(|v| fp(&-BaseField::from(v))));
        // [first branch, second branch] x [u even, u odd]
        let mut seen = [[0usize; 2]; 2];
        for u in &us {
            let first = check(u);
            seen[usize::from(!first)][usize::from(u.sgn0_mask() == !0)] += 1;
        }
        assert!(seen.iter().flatten().all(|&c| c >= 5), "{seen:?}");
    }

    /// The example values of the specification, section 6.3: `u = 0`, `1` and `p - 1`.
    #[test]
    fn matches_the_specification_examples() {
        let rows = [
            (
                Fp::ZERO,
                "0x5d95446aef10e3447a04b4eb1a822555ed337ef3ac448378ac86908185d273",
                "0x24bb3d5004149f2aed90d719d5fb11bf941d9f4311d2565701e63b9657e4e1c",
                true,
                "0x24bb3d5004149f2aed90d719d5fb11bf941d9f4311d2565701e63b9657e4e1c",
            ),
            (
                Fp::ONE,
                "0x5af9b1dcf4ae09e95483ece31dee41cc2e10aa82dc954b78878be6345a4b3f9",
                "0x12e962bf3340164452af6d6e36e0f4421c8c9005d2b8ec8caff5b03332f26c5",
                false,
                "0x7a422d9e4610d9c1e9678c7f105cae8a3765b6bcf024ae225a1a6796e7bbead",
            ),
            (
                Fp::ONE.neg(),
                "0x5af9b1dcf4ae09e95483ece31dee41cc2e10aa82dc954b78878be6345a4b3f9",
                "0x6d169d40ccbfeacbad509291c91f0bbde3736ffa2d471373500a4fcccd0d93c",
                false,
                "0x7a422d9e4610d9c1e9678c7f105cae8a3765b6bcf024ae225a1a6796e7bbead",
            ),
        ];
        for (u, x, y, first, hint) in rows {
            let (h, got) = map_to_curve_ct(&u);
            assert!(same(
                &h,
                &Affine {
                    x: hex(x),
                    y: hex(y)
                }
            ));
            assert_eq!(got.to_bytes_be(), hex(hint).to_bytes_be());
            assert_eq!(check(&u), first);
        }
    }

    /// The map makes no heap copy.
    #[test]
    fn the_map_makes_no_heap_copy() {
        let u = fp(&TestRng(42).field::<BaseField>());
        let (_, n) = allocations(|| map_to_curve_ct(&u));
        assert_eq!(n, 0);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]
        /// Any felt maps as arkworks maps it, with a unique accepted hint.
        #[test]
        fn any_felt_maps_as_ark(b in any::<[u8; 32]>()) {
            check(&Fp::from_bytes_be_checked(&b).0);
        }
    }
}
