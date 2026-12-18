/// Why `verify` (or `hash_to_curve`) rejected its input (docs/SPEC.md, section 14.1). `verify`
/// runs its checks in the order of section 12, and the first that fails decides the variant.
#[derive(Copy, Drop, Debug, PartialEq)]
pub enum Error {
    /// The public key Y is not a point on the curve (step 1).
    InvalidPublicKey,
    /// The proof's Gamma is not a point on the curve (step 2).
    InvalidPoint,
    /// The proof's s is not below the group order n (step 3).
    InvalidScalar,
    /// The proof's `sqrt_ratio_hint` is not the canonical hint for this key and alpha
    /// (step 4). A proof for another key or alpha usually fails here.
    InvalidHint,
    /// U or V is the point at infinity, or the challenge c is not the hash of the transcript
    /// (steps 5 to 7).
    ProofVerificationError,
}
