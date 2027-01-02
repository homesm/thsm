//! The crate's error type.

use core::fmt;

/// What went wrong in a cryptographic operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A length or parameter is outside what the function accepts (for example a CCM tag
    /// length other than 0, 4, 6, 8, 10, 12, 14 or 16, or an empty password).
    InvalidInput,
    /// Authentication failed: a CCM tag did not verify.
    AuthenticationFailed,
    /// A received elliptic-curve point is not on secp256r1, is the identity, or is not in the
    /// uncompressed form.
    InvalidPoint,
    /// A received scalar is not below the group order.
    InvalidScalar,
    /// A Schnorr zero-knowledge proof of EC-JPAKE did not verify.
    ProofFailed,
    /// A message is malformed: wrong length, trailing bytes, an unexpected field value.
    Decode,
    /// The operation is not possible in the current state (for example sending application
    /// data before the DTLS handshake completed, or EC-JPAKE rounds out of order).
    InvalidState,
    /// A bounded queue is full; try again after draining it.
    QueueFull,
    /// The operating system's random source could not be read.
    RandomUnavailable,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Error::InvalidInput => "invalid input",
            Error::AuthenticationFailed => "authentication failed",
            Error::InvalidPoint => "invalid elliptic-curve point",
            Error::InvalidScalar => "invalid scalar",
            Error::ProofFailed => "zero-knowledge proof did not verify",
            Error::Decode => "malformed message",
            Error::InvalidState => "invalid state",
            Error::QueueFull => "queue full",
            Error::RandomUnavailable => "random source unavailable",
        };
        f.write_str(text)
    }
}

impl std::error::Error for Error {}
