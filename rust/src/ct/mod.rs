//! The constant-time core for the prover's secret values, and the arithmetic the verifier
//! shares with it:
//!
//! - [`field`]: arithmetic modulo `p` and modulo `n`, RFC 9380's `sqrt_ratio`, and Fermat
//!   inversion;
//! - [`poseidon`]: Starknet's Poseidon;
//! - [`point`]: the complete addition formula;
//! - [`ladder`]: the blinded Montgomery ladder for secret scalars, and the unblinded one for
//!   public scalars;
//! - [`map`]: the simplified SWU map with the canonical square-root hint;
//! - [`secret`]: the secret scalar type, wiping, and key construction;
//! - [`dit`]: Arm's data-independent timing;
//! - [`vrf`]: the suite on top of these: its hashes, prove and verify.
//!
//! The requirements are the suite specification's section 16.6 (and RFC 9380, section 10.3,
//! for the map): no branch and no memory index depends on a secret, scalar multiplications by
//! a secret are blinded, and secret temporaries are wiped and never copied to the heap.
//!
//! **What wiping covers:** the variables and buffers this code holds secrets in, wiped with
//! volatile writes ([`secret::wipe`]), so the compiler keeps them. The rules, for this module
//! and the crate's `SecretKey` (tests and the timing tools aside):
//!
//! 1. **Secret holders are never moved.** A holder is a type that is not `Copy` and wipes
//!    itself when dropped: [`secret::SecretScalar`], [`ladder::Blinding`],
//!    [`secret::WipedBytes`], [`poseidon::Hasher`] (and the crate's `SecretKey`). A move copies
//!    the value and leaves the place it moved from unwiped, since only the new place is
//!    dropped; so once a holder holds a secret, it is not taken or passed by value (no `self`,
//!    no argument, no `drop(x)`), not returned, and not destructured into new bindings. It is
//!    made in the place it stays in (a constructor's result bound once, or a zero value), lent
//!    by `&` and `&mut`, filled through out-parameters (a function that computes a secret
//!    scalar takes `&mut SecretScalar` and calls [`secret::SecretScalar::set`]), and finished
//!    in place by `&mut self` methods that wipe it, such as [`poseidon::Hasher::finalize`].
//! 2. **Plain values are wiped where the protocol code names them.** Secrets in `Copy` values
//!    (field elements, limbs, bytes, points, a proof not yet released) are computed, returned
//!    and passed by value, as arithmetic is. In the code that handles the secrets themselves
//!    (prove, the nonce, key construction, the setup and results of the scalar
//!    multiplications), every variable that holds one is wiped in place once used, but the
//!    value a function returns: its caller binds it to a variable, and wipes that. The
//!    arithmetic underneath (a field operation's limbs, a point addition's or a Poseidon
//!    round's intermediate sums, a ladder step, the map's intermediate values) doesn't wipe
//!    the locals of one operation: wiping them would cost more than the operations do, and
//!    they stay until overwritten, as the compiler's copies below do. What such an operation
//!    returns is wiped by its caller: prove wipes `u`, `H` and the hint, since alpha is secret
//!    until the proof is released (the specification, section 16.6).
//! 3. **Out of reach:** copies the compiler makes on its own: registers, stack spill slots, and
//!    the temporaries of expressions, such as a returned tuple before `let (a, b) = ...` binds
//!    its parts, or a return value built in the callee's frame and then copied to the caller's
//!    (Rust doesn't guarantee that such copies are elided). They stay until overwritten:
//!    wiping is best effort, as in any Rust library. A caller that needs more clears the stack
//!    itself.
//! 4. **The public API's boundary:** `SecretKey`'s constructors fill the key in place and
//!    return it, which takes one move into the caller's place: a function that returns an
//!    owned value can't avoid it. The crate doesn't move a key after that; where it lives is the
//!    caller's choice (a box keeps it in one place).
//!
//! The files of this module refer to each other only through `super::`, and to nothing else
//! of the crate, so that the timing harness and the assembly probe in `ct-tests/` can compile
//! them as they are.

pub(crate) mod dit;
pub(crate) mod field;
pub(crate) mod ladder;
pub(crate) mod map;
pub(crate) mod point;
pub(crate) mod poseidon;
pub(crate) mod secret;
#[cfg(test)]
pub(crate) mod test_support;
pub(crate) mod vrf;
