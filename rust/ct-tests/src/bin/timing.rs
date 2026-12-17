//! The time of the suite's operations, in release mode: prove and verify (alpha of 1 and of 8
//! felts), key construction and generation, and their parts: one blinded ladder, one public
//! ladder, `sqrt_ratio`, the map, the Poseidon permutation and a hash of 11 felts (the suite's
//! challenge: its domain-separation felt and ten coordinates, the specification's section 9).
//! The median of a few hundred runs each. Not a benchmark: a figure for the record. Usage:
//! `cargo run --release --bin timing`.

use std::hint::black_box;
use std::time::Instant;

#[allow(dead_code)]
#[path = "../../../src/ct/mod.rs"]
mod ct;

use ct::field::{Fp, Fs};
use ct::point::GENERATOR;
use ct::secret::SecretScalar;
use rand_core::{TryCryptoRng, TryRng};

struct SplitMix(u64);

impl TryRng for SplitMix {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.try_next_u64()? as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        Ok(z ^ (z >> 31))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let w = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        Ok(())
    }
}
impl TryCryptoRng for SplitMix {}

/// The median time of `f`, in microseconds, over `runs` runs.
fn median_us<O>(runs: usize, mut f: impl FnMut() -> O) -> f64 {
    for _ in 0..runs / 10 + 1 {
        black_box(f());
    }
    let mut t: Vec<f64> = (0..runs)
        .map(|_| {
            let t0 = Instant::now();
            black_box(f());
            t0.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    t.sort_by(f64::total_cmp);
    t[t.len() / 2]
}

fn main() {
    let mut r = SplitMix(7);
    let mut bytes = [0u8; 32];
    r.try_fill_bytes(&mut bytes).unwrap();
    bytes[0] &= 0x07;
    let k = Fs::from_bytes_be_checked(&bytes).0;
    let u = Fp::from_bytes_be_checked(&bytes).0;
    let key = k.to_bytes_be();
    let mut x = SecretScalar::new(Fs::ZERO);
    let y = ct::secret::key_from_bytes_be(&key, &mut r, &mut x).unwrap();
    let mut out = SecretScalar::new(Fs::ZERO);
    let alpha1 = [bytes];
    let alpha8 = [bytes; 8];
    let (p1, _) = ct::vrf::prove(&x, &y, &alpha1, &mut r).unwrap();
    let (p8, _) = ct::vrf::prove(&x, &y, &alpha8, &mut r).unwrap();
    let rows: [(&str, f64); 13] = [
        (
            "prove, alpha of 1 felt",
            median_us(300, || ct::vrf::prove(&x, &y, &alpha1, &mut r)),
        ),
        (
            "prove, alpha of 8 felts",
            median_us(300, || ct::vrf::prove(&x, &y, &alpha8, &mut r)),
        ),
        (
            "verify, alpha of 1 felt",
            median_us(300, || ct::vrf::verify(&y, &alpha1, &p1)),
        ),
        (
            "verify, alpha of 8 felts",
            median_us(300, || ct::vrf::verify(&y, &alpha8, &p8)),
        ),
        (
            "key generation (64 RNG bytes -> x, Y = x G)",
            median_us(300, || ct::secret::key_from_rng(&mut r, &mut out)),
        ),
        (
            "key construction (32 bytes -> x, Y = x G)",
            median_us(300, || {
                ct::secret::key_from_bytes_be(&key, &mut r, &mut out)
            }),
        ),
        (
            "ct_mul: one blinded 384-bit ladder",
            median_us(300, || ct::ladder::ct_mul(&GENERATOR, &k, &mut r)),
        ),
        (
            "mul_public: one 252-bit ladder, to affine",
            median_us(300, || {
                ct::ladder::mul_public(&GENERATOR, &u).to_affine_masked()
            }),
        ),
        (
            "sqrt_ratio",
            median_us(300, || Fp::sqrt_ratio(&u, &Fp::ONE)),
        ),
        (
            "map_to_curve_ct (with the hint)",
            median_us(300, || ct::map::map_to_curve_ct(&u)),
        ),
        ("Fp::invert", median_us(1000, || u.invert())),
        (
            "Poseidon permutation",
            median_us(3000, || {
                let mut s = [u, u, u];
                ct::poseidon::permute(&mut s);
                s
            }),
        ),
        (
            "Poseidon hash of 11 felts",
            median_us(3000, || {
                let mut h = ct::poseidon::Hasher::new();
                for _ in 0..11 {
                    h.update(&u);
                }
                h.finalize()
            }),
        ),
    ];
    for (name, us) in rows {
        println!("{name:<44} {us:>9.1} us");
    }
}
