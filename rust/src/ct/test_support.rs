//! Test support: the arkworks definition of the Stark curve, the oracle of the tests, with
//! conversions through canonical bytes; deterministic RNGs; and a heap allocation counter.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::convert::Infallible;

use ark_ec::{
    hashing::curve_maps::swu::SWUConfig,
    short_weierstrass::{self, SWCurveConfig},
    CurveConfig,
};
use ark_ff::{BigInteger, Fp256, MontBackend, MontConfig, MontFp, PrimeField};
use rand_core::{TryCryptoRng, TryRng};

use super::field::{Fp, Fs};
use super::point::Affine;

#[derive(MontConfig)]
#[modulus = "3618502788666131213697322783095070105623107215331596699973092056135872020481"]
#[generator = "3"]
pub(crate) struct BaseFieldConfig;

#[derive(MontConfig)]
#[modulus = "3618502788666131213697322783095070105526743751716087489154079457884512865583"]
#[generator = "3"]
pub(crate) struct ScalarFieldConfig;

/// arkworks' field modulo `p`.
pub(crate) type BaseField = Fp256<MontBackend<BaseFieldConfig, 4>>;
/// arkworks' field modulo `n`.
pub(crate) type ScalarField = Fp256<MontBackend<ScalarFieldConfig, 4>>;
/// An arkworks point.
pub(crate) type ArkAffine = short_weierstrass::Affine<StarkCurve>;

/// The Stark curve, as arkworks defines a curve, with the simplified SWU map's `Z`.
pub(crate) struct StarkCurve;

impl CurveConfig for StarkCurve {
    const COFACTOR: &'static [u64] = &[1];
    const COFACTOR_INV: ScalarField = MontFp!("1");
    type BaseField = BaseField;
    type ScalarField = ScalarField;
}

impl SWCurveConfig for StarkCurve {
    const COEFF_A: BaseField = MontFp!("1");
    const COEFF_B: BaseField =
        MontFp!("3141592653589793238462643383279502884197169399375105820974944592307816406665");
    const GENERATOR: ArkAffine = ArkAffine {
        x: MontFp!("874739451078007766457464989774322083649278607533249481151382481072868806602"),
        y: MontFp!("152666792071518830868575557812948353041420400780739481342941381225525861407"),
        infinity: false,
    };
}

impl SWUConfig for StarkCurve {
    const ZETA: BaseField = MontFp!("19");
}

fn bytes32<F: PrimeField>(a: &F) -> [u8; 32] {
    a.into_bigint().to_bytes_be().try_into().unwrap()
}

pub(crate) fn fp(a: &BaseField) -> Fp {
    let (x, ok) = Fp::from_bytes_be_checked(&bytes32(a));
    assert_eq!(ok, !0);
    x
}

pub(crate) fn ark_fp(x: &Fp) -> BaseField {
    BaseField::from_be_bytes_mod_order(&x.to_bytes_be())
}

pub(crate) fn fs(a: &ScalarField) -> Fs {
    let (x, ok) = Fs::from_bytes_be_checked(&bytes32(a));
    assert_eq!(ok, !0);
    x
}

pub(crate) fn ark_fs(x: &Fs) -> ScalarField {
    ScalarField::from_be_bytes_mod_order(&x.to_bytes_be())
}

/// A finite arkworks point.
pub(crate) fn affine(p: &ArkAffine) -> Affine {
    assert!(!p.infinity);
    Affine {
        x: fp(&p.x),
        y: fp(&p.y),
    }
}

pub(crate) fn ark_affine(p: &Affine) -> ArkAffine {
    ArkAffine::new_unchecked(ark_fp(&p.x), ark_fp(&p.y))
}

/// A deterministic RNG (SplitMix64), for blinding values and random test inputs.
pub(crate) struct TestRng(pub(crate) u64);

impl TestRng {
    /// 64 random bytes reduced mod the field's modulus: a uniform element for tests.
    pub(crate) fn field<F: PrimeField>(&mut self) -> F {
        let mut b = [0u8; 64];
        self.try_fill_bytes(&mut b).unwrap();
        F::from_be_bytes_mod_order(&b)
    }

    pub(crate) fn u64(&mut self) -> u64 {
        self.try_next_u64().unwrap()
    }

    pub(crate) fn bytes32(&mut self) -> [u8; 32] {
        let mut b = [0u8; 32];
        self.try_fill_bytes(&mut b).unwrap();
        b
    }
}

impl TryRng for TestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.try_next_u64()? as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        Ok(z ^ (z >> 31))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(8) {
            let w = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for TestRng {}

/// A broken "RNG" that always returns the same word: blinding must not change any result,
/// whatever the RNG returns, and must never stall.
pub(crate) struct ConstRng(pub(crate) u64);

impl TryRng for ConstRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.0 as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self.0)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(8) {
            chunk.copy_from_slice(&self.0.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for ConstRng {}

/// An "RNG" that returns the given words in turn, then repeats them: to draw chosen values.
pub(crate) struct SeqRng(pub(crate) Vec<u64>);

impl TryRng for SeqRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.try_next_u64()? as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let w = self.0.remove(0);
        self.0.push(w);
        Ok(w)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(8) {
            let w = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for SeqRng {}

thread_local!(static ALLOCATIONS: Cell<usize> = const { Cell::new(0) });

/// Counts the heap allocations of the current thread (tests run on several).
struct Counting;

// SAFETY: forwards to the system allocator; the counter is a thread-local `Cell`.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let _ = ALLOCATIONS.try_with(|c| c.set(c.get() + 1));
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: the caller's contract, passed on.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// `f`'s result and the number of heap allocations it made.
pub(crate) fn allocations<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = ALLOCATIONS.with(Cell::get);
    let out = f();
    (out, ALLOCATIONS.with(Cell::get) - before)
}
