//! An ECVRF on the Stark curve with Poseidon: the suite `ECVRF-STARK-POSEIDON-SSWU-V1`, whose
//! specification is `docs/SPEC.md` in the repository. Its proofs are for the Cairo verifier of
//! the same suite (the `stark_vrf` package of this repository), which returns the same output and the
//! same errors.
//!
//! - [`SecretKey`] holds the key, proves, and is wiped when dropped.
//! - [`verify`] checks a proof against a public key and returns the output, beta.
//! - [`Felt`], [`Point`] and [`Proof`] are the values at the boundary, laid out as the Cairo
//!   verifier's. With the `starknet-types-core` feature, off by default, `Felt` converts to and
//!   from starknet-types-core's `Felt` (`From`, both ways).
//!
//! ```
//! use stark_vrf::{verify, Felt, SecretKey};
//!
//! # fn main() -> Result<(), stark_vrf::Error> {
//! # let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
//! // `rng` is any cryptographically secure RNG (`rand_core::CryptoRng`).
//! let key = SecretKey::generate(&mut rng);
//! let alpha = [Felt::from(42u64)];
//! let (proof, beta) = key.prove(&alpha, &mut rng)?;
//! assert_eq!(verify(&key.public_key(), &alpha, &proof)?, beta);
//! # Ok(())
//! # }
//! ```
//!
//! **Side channels:** proving and key construction run in constant time in the key, the
//! nonce and alpha's value, with blinded scalar multiplications (the specification, section
//! 16.6). On aarch64 they set PSTATE.DIT for their duration where the CPU has it; see
//! [`enable_dit`]. That rests on assumptions the source can't enforce:
//!
//! - the CPU's 64x64 -> 128-bit multiplication and the other instructions used take a time
//!   that doesn't depend on their operands (on Arm, architecturally guaranteed only with DIT,
//!   which not every CPU has);
//! - the compiler keeps the masked selections as masks, not branches. The repository's
//!   assembly check reads its own release builds of the constant-time core on x86_64 and
//!   aarch64 Linux (the `ct-tests` probes): each function may have only the conditional
//!   branches of a reviewed budget, each for a public condition such as a loop counter. It
//!   counts branches without reading what they depend on, and it doesn't cover this crate's
//!   public wrappers or a dependent's build with another compiler, target or profile;
//! - wiping is best effort: the compiler's own copies of a secret (registers, spills) and the
//!   arithmetic's intermediate values stay in memory until overwritten.

mod ct;
#[cfg(test)]
mod differential;
mod felt;
#[cfg(feature = "starknet-types-core")]
mod starknet_types;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

use rand_core::CryptoRng;
use zeroize::ZeroizeOnDrop;

use ct::point::Affine;
use ct::secret::SecretScalar;
use ct::vrf::ProofParts;

pub use ct::vrf::Error;
pub use felt::Felt;

/// The result of this crate's operations.
pub type Result<T> = core::result::Result<T, Error>;

/// A point of the Stark curve in affine coordinates: a public key, or a proof's Gamma. Any
/// pair of felts; [`verify`] checks that it is on the curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Point {
    pub x: Felt,
    pub y: Felt,
}

impl Point {
    fn from_affine(a: &Affine) -> Point {
        Point {
            x: Felt::from_fp(&a.x),
            y: Felt::from_fp(&a.y),
        }
    }

    fn to_affine(self) -> Affine {
        Affine {
            x: self.x.to_fp(),
            y: self.y.to_fp(),
        }
    }
}

/// A proof `(Gamma, c, s, sqrt_ratio_hint)`: five felts, in the layout of the Cairo
/// verifier's `Proof` (the specification, section 5). The hint is a square root that saves
/// the verifier one; only the canonical one verifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Proof {
    pub gamma: Point,
    pub c: Felt,
    pub s: Felt,
    pub sqrt_ratio_hint: Felt,
}

impl Proof {
    fn from_parts(p: &ProofParts) -> Proof {
        Proof {
            gamma: Point::from_affine(&p.gamma),
            c: Felt::from_fp(&p.c),
            s: Felt::from_fp(&p.s),
            sqrt_ratio_hint: Felt::from_fp(&p.hint),
        }
    }

    fn to_parts(self) -> ProofParts {
        ProofParts {
            gamma: self.gamma.to_affine(),
            c: self.c.to_fp(),
            s: self.s.to_fp(),
            hint: self.sqrt_ratio_hint.to_fp(),
        }
    }
}

/// How many draws [`SecretKey::generate`] makes before it gives up on its RNG.
const GENERATE_DRAWS: usize = 4;

/// A secret key `x`, an integer in `[1, n)`, with its public key `Y = x G`, which is computed
/// once, when the key is made.
///
/// It can't be copied, cloned or printed: its `Debug` prints nothing of it. It is wiped when
/// dropped (`zeroize::ZeroizeOnDrop`), where it is dropped. The constructors build the key in
/// the value they return, which then takes one move into the caller's place; a move, by the
/// caller as by any Rust code, leaves the bytes it moved from. A caller that needs the key to
/// stay in one place, or off the stack, can box it.
///
/// ```compile_fail,E0277
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<stark_vrf::SecretKey>();
/// ```
///
/// ```compile_fail,E0277
/// fn needs_copy<T: Copy>() {}
/// needs_copy::<stark_vrf::SecretKey>();
/// ```
///
/// ```compile_fail,E0277
/// fn needs_display<T: std::fmt::Display>() {}
/// needs_display::<stark_vrf::SecretKey>();
/// ```
///
/// ```
/// # struct One;
/// # impl rand_core::TryRng for One {
/// #     type Error = core::convert::Infallible;
/// #     fn try_next_u32(&mut self) -> Result<u32, Self::Error> { Ok(1) }
/// #     fn try_next_u64(&mut self) -> Result<u64, Self::Error> { Ok(1) }
/// #     fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Self::Error> { d.fill(1); Ok(()) }
/// # }
/// # impl rand_core::TryCryptoRng for One {}
/// # let mut rng = One;
/// let mut bytes = [0u8; 32];
/// bytes[31] = 190;
/// let key = stark_vrf::SecretKey::from_bytes_be(&bytes, &mut rng).unwrap();
/// assert_eq!(format!("{key:?}"), "SecretKey(..)");
/// ```
pub struct SecretKey {
    x: SecretScalar,
    y: Affine,
}

impl SecretKey {
    /// A new key in `[1, n)`, statistically close to uniform, with a bias below `2^-260` (the
    /// specification, section 7): 64 bytes from `rng`, reduced mod `n`, and drawn again if that
    /// gives 0. `rng` must be cryptographically secure; it also blinds the computation of the
    /// public key.
    ///
    /// # Panics
    ///
    /// If 4 draws in a row reduce to 0, which a working RNG does with probability about
    /// `2^-1000`: the RNG is broken (for example, it returns only zeros).
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> SecretKey {
        let mut key = SecretKey::empty();
        for _ in 0..GENERATE_DRAWS {
            if let Some(y) = ct::secret::key_from_rng(rng, &mut key.x) {
                key.y = y;
                return key;
            }
        }
        panic!("the RNG gave {GENERATE_DRAWS} draws of 64 bytes that reduce to 0 mod n");
    }

    /// The key of 32 big-endian bytes, which must be an integer in `[1, n)`; else
    /// [`Error::InvalidSecretKey`]. `rng` only blinds the computation of the public key: the
    /// key is the same whatever it returns.
    ///
    /// Constant time in the key's value among valid keys. Whether the bytes are a valid key is
    /// not secret: an invalid key returns at once, without drawing from `rng` or computing a
    /// public key, so its time and its use of `rng` differ from a valid key's.
    pub fn from_bytes_be<R: CryptoRng + ?Sized>(
        bytes: &[u8; 32],
        rng: &mut R,
    ) -> Result<SecretKey> {
        let mut key = SecretKey::empty();
        key.y =
            ct::secret::key_from_bytes_be(bytes, rng, &mut key.x).ok_or(Error::InvalidSecretKey)?;
        Ok(key)
    }

    /// A key of 0, which the constructors fill in place: the secret scalar is computed into
    /// the key it ends in, not moved there (see the `ct` module's wiping rules).
    fn empty() -> SecretKey {
        SecretKey {
            x: SecretScalar::new(ct::field::Fs::ZERO),
            y: Affine {
                x: ct::field::Fp::ZERO,
                y: ct::field::Fp::ZERO,
            },
        }
    }

    /// The public key `Y = x G`, computed when the key was made.
    pub fn public_key(&self) -> Point {
        Point::from_affine(&self.y)
    }

    /// The proof for `alpha` and its output beta (the specification, section 11). The proof
    /// is checked with [`verify`] before it is returned ([`Error::SelfCheckFailed`] if it
    /// doesn't verify, which only a fault causes).
    ///
    /// Deterministic: the proof and beta are a function of the key and alpha. `rng` only
    /// blinds the scalar multiplications by the key and the nonce. In constant time in the
    /// key, the nonce and alpha's value (not its length), under the assumptions in the crate's
    /// documentation (Side channels).
    ///
    /// Errors: [`Error::NonceOutOfRange`] with probability about `2^-124.8` per input (being
    /// deterministic, `prove` then refuses this key and alpha every time; `verify` doesn't
    /// check how a nonce was made, so a proof made with another nonce would still verify), and
    /// [`Error::SelfCheckFailed`].
    pub fn prove<R: CryptoRng + ?Sized>(
        &self,
        alpha: &[Felt],
        rng: &mut R,
    ) -> Result<(Proof, Felt)> {
        let (p, beta) = ct::vrf::prove(&self.x, &self.y, alpha, rng)?;
        Ok((Proof::from_parts(&p), Felt::from_fp(&beta)))
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        // x wipes itself (`SecretScalar`)
        self.y.wipe();
    }
}

impl ZeroizeOnDrop for SecretKey {}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

/// Verifies `proof` for the public key `pk` and `alpha` (the specification, section 12), and
/// returns its output beta. The checks run in the specification's order, and the first that
/// fails is the error: [`Error::InvalidPublicKey`], [`Error::InvalidPoint`],
/// [`Error::InvalidScalar`], [`Error::InvalidHint`], then [`Error::ProofVerificationError`]: the
/// result of the suite's Cairo verifier, on every input. Never panics.
pub fn verify(pk: &Point, alpha: &[Felt], proof: &Proof) -> Result<Felt> {
    let beta = ct::vrf::verify(&pk.to_affine(), alpha, &proof.to_parts())?;
    Ok(Felt::from_fp(&beta))
}

/// Sets PSTATE.DIT (Arm's data-independent timing) on the calling thread and leaves it set,
/// for a caller that wants it for the whole thread: true if set, false where the CPU has no
/// FEAT_DIT or the target is not aarch64. Proving and key construction set it for their own
/// duration anyway, and restore it.
pub fn enable_dit() -> bool {
    ct::dit::enable_dit()
}
