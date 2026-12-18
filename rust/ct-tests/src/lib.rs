//! Entry points into the constant-time code for the assembly check
//! (`.github/scripts/ct-asm-check.sh`, which builds this library with `--emit asm`; it is never
//! run). Each `probe_*` function is unmangled and never inlined, so that its release assembly,
//! and that of everything it calls, can be found and read. `ct_asm_check.py` holds each one to
//! a rule:
//!
//! - **the ladders** (both instances of `ct::ladder::ladder`, from `probe_ct_mul` and
//!   `probe_mul_public`): one conditional branch, the loop's counter, and none in anything
//!   they call;
//! - **straight-line probes** (`probe_fp_*`, `probe_fs_*`, `probe_proj_add`): no conditional
//!   branch at all, in them or in anything they call;
//! - **loop probes** (`probe_permute`, `probe_sqrt_ratio`, `probe_invert`,
//!   `probe_map_to_curve`): backward conditional branches only (loop counters), in them and in
//!   anything they call, but for one forward branch each in `pow_public` (a bit of its public
//!   exponent) and `pow2k` (its public count of 0);
//! - **prove and key construction** (`probe_prove`, `probe_key_from_bytes`,
//!   `probe_key_from_rng`, the work under each DIT guard): only branches on public outcomes
//!   (an invalid key, a nonce out of range, a failed self-check) and loops over public lengths
//!   (alpha's, the key bytes' words), each budgeted with its reason;
//! - **the DIT wrappers** (`probe_dit_*`): on aarch64, the guarded work is called between the
//!   switch on and the switch off, and reaches neither switch;
//! - **the control** (`probe_branch_control`) branches on its argument: the check must find
//!   that branch, or it isn't reading what it means to.

#![allow(private_interfaces)]

#[allow(dead_code)]
#[path = "../../src/ct/mod.rs"]
mod ct;

use core::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};

use ct::field::{Fp, Fs};
use ct::point::{Affine, Proj};
use ct::secret::SecretScalar;
use ct::vrf::{Error, ProofParts};

/// An RNG for the probes, without branches: a counter.
pub struct ProbeRng(pub u64);

impl TryRng for ProbeRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.try_next_u64()? as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        Ok(self.0)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(8) {
            let w = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for ProbeRng {}

/// The blinded multiplication by a secret scalar, which runs the 384-bit ladder.
#[no_mangle]
#[inline(never)]
pub fn probe_ct_mul(p: &Affine, k: &Fs, rng: &mut ProbeRng) -> Option<Affine> {
    ct::ladder::ct_mul(p, k, rng)
}

/// The unblinded multiplication by a public scalar, which runs the 252-bit ladder.
#[no_mangle]
#[inline(never)]
pub fn probe_mul_public(p: &Affine, k: &Fp) -> Proj {
    ct::ladder::mul_public(p, k)
}

#[no_mangle]
#[inline(never)]
pub fn probe_proj_add(p: &Proj, q: &Proj) -> Proj {
    Proj::add(p, q)
}

#[no_mangle]
#[inline(never)]
pub fn probe_fp_mul(a: &Fp, b: &Fp) -> Fp {
    a.mul(b)
}

#[no_mangle]
#[inline(never)]
pub fn probe_fp_add(a: &Fp, b: &Fp) -> Fp {
    a.add(b)
}

#[no_mangle]
#[inline(never)]
pub fn probe_fp_sub(a: &Fp, b: &Fp) -> Fp {
    a.sub(b)
}

#[no_mangle]
#[inline(never)]
pub fn probe_fp_neg(a: &Fp) -> Fp {
    a.neg()
}

#[no_mangle]
#[inline(never)]
pub fn probe_fp_select(m: u64, a: &Fp, b: &Fp) -> Fp {
    Fp::select(m, a, b)
}

#[no_mangle]
#[inline(never)]
pub fn probe_fp_cswap(m: u64, a: &mut Fp, b: &mut Fp) {
    Fp::cswap(m, a, b)
}

/// The masks: zero, equality, `sgn0`.
#[no_mangle]
#[inline(never)]
pub fn probe_fp_masks(a: &Fp, b: &Fp) -> u64 {
    a.is_zero_mask() ^ a.eq_mask(b).rotate_left(1) ^ a.sgn0_mask().rotate_left(2)
}

/// Bytes to a field element and back, with the range mask.
#[no_mangle]
#[inline(never)]
pub fn probe_fp_bytes(b: &[u8; 32]) -> ([u8; 32], u64) {
    let (x, ok) = Fp::from_bytes_be_checked(b);
    (x.to_bytes_be(), ok)
}

#[no_mangle]
#[inline(never)]
pub fn probe_fs_mul(a: &Fs, b: &Fs) -> Fs {
    a.mul(b)
}

#[no_mangle]
#[inline(never)]
pub fn probe_fs_add(a: &Fs, b: &Fs) -> Fs {
    a.add(b)
}

/// A felt as a scalar (`c mod n`, the nonce's range check), and a scalar as a felt.
#[no_mangle]
#[inline(never)]
pub fn probe_fs_from_fp(v: &Fp, x: &Fs) -> (Fs, u64, Fp) {
    let (s, ok) = ct::field::fp_to_fs(v);
    (s, ok, ct::field::fs_to_fp(x))
}

/// A secret key's bytes to a scalar, into `x`, with its validity mask.
#[no_mangle]
#[inline(never)]
pub fn probe_fs_key_bytes(b: &[u8; 32], x: &mut SecretScalar) -> u64 {
    ct::secret::scalar_from_bytes_be(b, x)
}

#[no_mangle]
#[inline(never)]
pub fn probe_permute(s: &mut [Fp; 3]) {
    ct::poseidon::permute(s)
}

#[no_mangle]
#[inline(never)]
pub fn probe_sqrt_ratio(u: &Fp, v: &Fp) -> (u64, Fp) {
    Fp::sqrt_ratio(u, v)
}

#[no_mangle]
#[inline(never)]
pub fn probe_invert(a: &Fp) -> Fp {
    a.invert()
}

/// The map and the canonical hint's sign choice.
#[no_mangle]
#[inline(never)]
pub fn probe_map_to_curve(u: &Fp) -> (Affine, Fp) {
    ct::map::map_to_curve_ct(u)
}

/// Key construction from bytes, under its DIT guard: the range mask, then the blinded ladder.
#[no_mangle]
#[inline(never)]
pub fn probe_key_from_bytes(
    b: &[u8; 32],
    rng: &mut ProbeRng,
    x: &mut SecretScalar,
) -> Option<Affine> {
    ct::secret::key_from_bytes_be_guarded(b, rng, x)
}

/// Key generation, under its DIT guard: 64 bytes reduced mod `n`, then the blinded ladder.
#[no_mangle]
#[inline(never)]
pub fn probe_key_from_rng(rng: &mut ProbeRng, x: &mut SecretScalar) -> Option<Affine> {
    ct::secret::key_from_rng_guarded(rng, x)
}

/// Prove, under its DIT guard: hash to field, the map and its hint, the nonce, three blinded
/// ladders, the challenge, `s`, and the self-check (verify's checks, with two unblinded
/// ladders, the checked map and two masked conversions).
#[no_mangle]
#[inline(never)]
pub fn probe_prove(
    x: &SecretScalar,
    y: &Affine,
    alpha: &[[u8; 32]],
    rng: &mut ProbeRng,
) -> Result<(ProofParts, Fp), Error> {
    ct::vrf::prove_guarded(x, y, alpha, rng)
}

/// The DIT guards' wrappers, which the check holds to their order on aarch64: the switch on,
/// the guarded work, the switch off. Not held to a branch budget: they branch on CPU feature
/// detection.
#[no_mangle]
#[inline(never)]
pub fn probe_dit_prove(
    x: &SecretScalar,
    y: &Affine,
    alpha: &[[u8; 32]],
    rng: &mut ProbeRng,
) -> Result<(ProofParts, Fp), Error> {
    ct::vrf::prove(x, y, alpha, rng)
}

#[no_mangle]
#[inline(never)]
pub fn probe_dit_key_from_bytes(
    b: &[u8; 32],
    rng: &mut ProbeRng,
    x: &mut SecretScalar,
) -> Option<Affine> {
    ct::secret::key_from_bytes_be(b, rng, x)
}

#[no_mangle]
#[inline(never)]
pub fn probe_dit_key_from_rng(rng: &mut ProbeRng, x: &mut SecretScalar) -> Option<Affine> {
    ct::secret::key_from_rng(rng, x)
}

/// A control with a conditional branch on its argument: the check must find it, which shows
/// that it reads the assembly it means to.
#[no_mangle]
#[inline(never)]
pub fn probe_branch_control(x: u64) -> u64 {
    if core::hint::black_box(x) > 1000 {
        slow(x)
    } else {
        0
    }
}

#[inline(never)]
fn slow(x: u64) -> u64 {
    core::hint::black_box(x.wrapping_mul(x))
}

/// The DIT switch and the guard, to check their encoding (`msr dit, #1` and `#0`) on aarch64.
#[no_mangle]
#[inline(never)]
pub fn probe_dit() -> (bool, Option<bool>) {
    let _g = ct::dit::DitGuard::new();
    (ct::dit::enable_dit(), ct::dit::dit_enabled())
}
