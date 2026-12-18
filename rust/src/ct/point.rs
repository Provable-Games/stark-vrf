//! Points of the Stark curve `y^2 = x^3 + x + B` over [`Fp`], with the complete addition
//! formula of Renes, Costello and Batina, "Complete addition formulas for prime order
//! elliptic curves" (2016), Algorithm 1, for `a = 1`: one formula for every pair of points,
//! equal ones, opposite ones and the identity included, with no branch.

#[cfg(test)]
use subtle::Choice;

use super::field::Fp;

/// The curve's `B` (the specification, section 2).
pub(crate) const B: Fp =
    Fp::from_hex("6f21413efbe40de150e596d72f7a8c5609ad26c15c915c1f4cdfcb99cee9e89");

/// `3 B`, for the addition formula.
const B3: Fp = Fp::from_hex("4d63c3bcf3ac2783f2b0c4858e6fa5021d07744415b4145de69f62cd6cbdb99");

/// The generator `G` (the specification, section 2).
pub(crate) const GENERATOR: Affine = Affine {
    x: Fp::from_hex("1ef15c18599971b7beced415a40f0c7deacfd9b0d1819e03d723d8bc943cfca"),
    y: Fp::from_hex("5668060aa49730b7be4801df46ec62de53ecd11abe43a32873000c36e8dc1f"),
};

/// A finite point `(x, y)` in affine coordinates. The type does not check that it is on the
/// curve: see [`Affine::on_curve_mask`]. The identity has no affine form. No `Debug`, as for
/// [`Fp`]: a point can be secret until the proof is released.
#[derive(Clone, Copy)]
pub(crate) struct Affine {
    pub(crate) x: Fp,
    pub(crate) y: Fp,
}

impl Affine {
    /// All ones if `y^2 = x^3 + x + B`, else 0. With cofactor 1, every such point generates
    /// the group (the specification, section 5).
    pub(crate) fn on_curve_mask(&self) -> u64 {
        let rhs = self.x.square().mul(&self.x).add(&self.x).add(&B);
        self.y.square().eq_mask(&rhs)
    }

    /// Overwrites the point in a way the compiler keeps.
    pub(crate) fn wipe(&mut self) {
        self.x.wipe();
        self.y.wipe();
    }
}

/// Whether `a == b`, in constant time: both coordinates are compared in full. For the tests.
#[cfg(test)]
pub(crate) fn ct_eq_point(a: &Affine, b: &Affine) -> Choice {
    a.x.ct_eq(&b.x) & a.y.ct_eq(&b.y)
}

/// A point in homogeneous projective coordinates `(X : Y : Z)`, `x = X / Z`, `y = Y / Z`; the
/// identity is `(0 : 1 : 0)`.
#[derive(Clone, Copy)]
pub(crate) struct Proj {
    pub(crate) x: Fp,
    pub(crate) y: Fp,
    pub(crate) z: Fp,
}

impl Proj {
    pub(crate) const IDENTITY: Proj = Proj {
        x: Fp::ZERO,
        y: Fp::ONE,
        z: Fp::ZERO,
    };

    /// `(x : y : 1)`.
    pub(crate) fn from_affine(p: &Affine) -> Proj {
        Proj {
            x: p.x,
            y: p.y,
            z: Fp::ONE,
        }
    }

    /// `p + q` for any `p` and `q`: Algorithm 1 of Renes, Costello and Batina, with `a = 1`.
    /// Never inlined, so that the assembly check can find it (the ladder calls it out of line
    /// anyway).
    #[inline(never)]
    pub(crate) fn add(p: &Proj, q: &Proj) -> Proj {
        let (x1, y1, z1, x2, y2, z2) = (&p.x, &p.y, &p.z, &q.x, &q.y, &q.z);
        let t0 = x1.mul(x2);
        let t1 = y1.mul(y2);
        let t2 = z1.mul(z2);
        let t3 = x1.add(y1).mul(&x2.add(y2)).sub(&t0.add(&t1));
        let t4 = x1.add(z1).mul(&x2.add(z2)).sub(&t0.add(&t2));
        let t5 = y1.add(z1).mul(&y2.add(z2)).sub(&t1.add(&t2));
        let z3 = B3.mul(&t2).add(&t4); // a * t4 + b3 * t2
        let x3 = t1.sub(&z3);
        let z3 = t1.add(&z3);
        let y3 = x3.mul(&z3);
        let t1 = t0.double().add(&t0).add(&t2); // 3 t0 + a * t2
        let t4 = B3.mul(&t4).add(&t0.sub(&t2)); // b3 * t4 + a * (t0 - a * t2)
        let y3 = y3.add(&t1.mul(&t4));
        let x3 = t3.mul(&x3).sub(&t5.mul(&t4));
        let z3 = t5.mul(&z3).add(&t3.mul(&t1));
        Proj {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `-p`.
    pub(crate) fn neg(&self) -> Proj {
        Proj {
            x: self.x,
            y: self.y.neg(),
            z: self.z,
        }
    }

    /// Swaps `a` and `b` when `mask` is all ones.
    pub(crate) fn cswap(mask: u64, a: &mut Proj, b: &mut Proj) {
        Fp::cswap(mask, &mut a.x, &mut b.x);
        Fp::cswap(mask, &mut a.y, &mut b.y);
        Fp::cswap(mask, &mut a.z, &mut b.z);
    }

    /// The affine point, or `None` for the identity. For the tests; the code uses
    /// [`Proj::to_affine_masked`].
    #[cfg(test)]
    #[allow(
        clippy::wrong_self_convention,
        reason = "by reference, so that no call makes another copy of a secret value"
    )]
    pub(crate) fn to_affine(&self) -> Option<Affine> {
        let (out, identity) = self.to_affine_masked();
        if identity == !0 {
            None
        } else {
            Some(out)
        }
    }

    /// The affine point, and a mask that is all ones if `self` is the identity, without a
    /// branch: the identity (`Z = 0`, which Fermat inverts to 0) gives `(0, 0)`, which is not
    /// a point of the curve (`B != 0`). For the verifier's checks, which the prover also runs
    /// on its own proof before releasing it.
    #[allow(
        clippy::wrong_self_convention,
        reason = "by reference, so that no call makes another copy of a secret value"
    )]
    pub(crate) fn to_affine_masked(&self) -> (Affine, u64) {
        let mut zi = self.z.invert();
        let out = Affine {
            x: self.x.mul(&zi),
            y: self.y.mul(&zi),
        };
        zi.wipe();
        (out, self.z.is_zero_mask())
    }

    /// Overwrites the point in a way the compiler keeps.
    pub(crate) fn wipe(&mut self) {
        self.x.wipe();
        self.y.wipe();
        self.z.wipe();
    }
}

#[cfg(test)]
mod tests {
    use ark_ec::{short_weierstrass::SWCurveConfig, CurveGroup};

    use super::*;
    use crate::ct::test_support::{
        affine, ark_affine, ark_fp, ArkAffine, BaseField, ScalarField, StarkCurve, TestRng,
    };

    fn proj(p: &ArkAffine) -> Proj {
        if p.infinity {
            Proj::IDENTITY
        } else {
            Proj::from_affine(&affine(p))
        }
    }

    fn ark(p: &Proj) -> ArkAffine {
        p.to_affine()
            .map_or(ArkAffine::identity(), |a| ark_affine(&a))
    }

    /// `(X s : Y s : Z s)`: another representative of the same point.
    fn scaled(p: &Proj, s: &Fp) -> Proj {
        Proj {
            x: p.x.mul(s),
            y: p.y.mul(s),
            z: p.z.mul(s),
        }
    }

    fn random_point(r: &mut TestRng) -> ArkAffine {
        (StarkCurve::GENERATOR * r.field::<ScalarField>()).into_affine()
    }

    #[test]
    fn the_constants_are_the_curve_s() {
        assert_eq!(ark_fp(&B), StarkCurve::COEFF_B);
        assert_eq!(ark_fp(&B3), StarkCurve::COEFF_B * BaseField::from(3u64));
        assert_eq!(ark_affine(&GENERATOR), StarkCurve::GENERATOR);
        assert_eq!(GENERATOR.on_curve_mask(), !0);
    }

    /// The complete formula equals arkworks' addition on generic points, doubling, P + (-P)
    /// and the identity on either side, for any projective representatives.
    #[test]
    fn complete_addition_matches_ark() {
        let mut r = TestRng(21);
        let o = ArkAffine::identity();
        for _ in 0..40 {
            let (p, q) = (random_point(&mut r), random_point(&mut r));
            for (a, b) in [(p, q), (p, p), (p, -p), (p, o), (o, q), (o, o)] {
                let want = (a + b).into_affine();
                assert_eq!(ark(&Proj::add(&proj(&a), &proj(&b))), want);
                let (s, t) = (Fp::from_bytes_be_checked(&r.bytes32()).0, Fp::ONE.double());
                assert_eq!(
                    ark(&Proj::add(&scaled(&proj(&a), &s), &scaled(&proj(&b), &t))),
                    want
                );
                assert_eq!(ark(&proj(&a).neg()), -a);
            }
        }
        // the identity has no affine form; any other representative converts
        assert!(Proj::IDENTITY.to_affine().is_none());
        let p = random_point(&mut r);
        assert_eq!(ark(&scaled(&proj(&p), &Fp::from_hex("7"))), p);
    }

    /// The curve equation check against arkworks': points, their negations, and pairs off the
    /// curve by one in either coordinate.
    #[test]
    fn on_curve_matches_ark() {
        let mut r = TestRng(22);
        for _ in 0..20 {
            let p = affine(&random_point(&mut r));
            let neg = Affine {
                x: p.x,
                y: p.y.neg(),
            };
            let bumped = [
                Affine {
                    x: p.x.add(&Fp::ONE),
                    y: p.y,
                },
                Affine {
                    x: p.x,
                    y: p.y.add(&Fp::ONE),
                },
            ];
            for a in [p, neg].iter().chain(&bumped) {
                let want = ark_affine(a).is_on_curve();
                assert_eq!(a.on_curve_mask(), if want { !0 } else { 0 });
            }
            assert_eq!(p.on_curve_mask(), !0);
            assert!(bumped.iter().all(|a| a.on_curve_mask() == 0));
        }
        let zero = Affine {
            x: Fp::ZERO,
            y: Fp::ZERO,
        };
        assert_eq!(zero.on_curve_mask(), 0);
    }

    /// The constant-time comparison agrees with `==`: equal points, points that differ in one
    /// limb of x or of y only.
    #[test]
    fn points_compare_in_constant_time_as_with_eq() {
        let mut r = TestRng(23);
        let p = affine(&random_point(&mut r));
        let g = GENERATOR;
        let mut cases = vec![(p, p), (p, g), (g, g)];
        for i in 0..4 {
            let mut l = p.x.montgomery();
            l[i] ^= 1;
            cases.push((
                p,
                Affine {
                    x: Fp::from_montgomery(l),
                    y: p.y,
                },
            ));
            let mut l = p.y.montgomery();
            l[i] ^= 1 << 58;
            cases.push((
                p,
                Affine {
                    x: p.x,
                    y: Fp::from_montgomery(l),
                },
            ));
        }
        for (i, (a, b)) in cases.iter().enumerate() {
            assert_eq!(
                bool::from(ct_eq_point(a, b)),
                ark_affine(a) == ark_affine(b),
                "case {i}"
            );
            assert!(bool::from(ct_eq_point(a, a)), "case {i}");
        }
    }

    /// The masked conversion: the identity, in any representative `(0 : y : 0)`, gives the
    /// mask and `(0, 0)`; any representative of another point gives the point and no mask.
    #[test]
    fn the_masked_conversion_flags_the_identity() {
        let mut r = TestRng(24);
        for o in [Proj::IDENTITY, scaled(&Proj::IDENTITY, &Fp::from_hex("5"))] {
            let (a, identity) = o.to_affine_masked();
            assert_eq!(identity, !0);
            assert_eq!(a.x.is_zero_mask() & a.y.is_zero_mask(), !0);
        }
        for _ in 0..4 {
            let p = random_point(&mut r);
            let s = Fp::from_bytes_be_checked(&r.bytes32()).0;
            let (a, identity) = scaled(&proj(&p), &s).to_affine_masked();
            assert_eq!(identity, 0);
            assert_eq!(ark_affine(&a), p);
        }
    }

    /// Wiping zeroes every coordinate.
    #[test]
    fn points_wipe() {
        let mut a = GENERATOR;
        a.wipe();
        assert_eq!((a.x.montgomery(), a.y.montgomery()), ([0; 4], [0; 4]));
        let mut p = Proj::from_affine(&GENERATOR);
        p.wipe();
        assert!([p.x, p.y, p.z].iter().all(|v| v.montgomery() == [0; 4]));
    }
}
