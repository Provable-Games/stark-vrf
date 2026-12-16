use ark_ec::hashing::HashToCurveError;
use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error("couldn't map hash to curve: {0}")]
    HashToCurveError(HashToCurveError),
    #[error("couldn't verify proof")]
    ProofVerificationError,
    /// Zero, or not the secret key of the `ECVRF`'s public key.
    #[error("invalid secret key")]
    InvalidSecretKey,
    /// The identity, or not a point of the curve's prime-order group.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// Gamma is the identity or not a point of the curve's group, or U or V is the identity.
    #[error("invalid proof point")]
    InvalidPoint,
    /// A felt or a hash at or above the curve order where a scalar is needed, or a zero nonce
    /// (`prove`).
    #[error("value out of range for the scalar field")]
    ScalarOutOfRange,
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<HashToCurveError> for Error {
    fn from(value: HashToCurveError) -> Self {
        Self::HashToCurveError(value)
    }
}
