//! The single error type shared across MPP crates.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum MppError {
    #[error("unknown hash algorithm: {0}")]
    UnknownHashAlg(String),

    #[error("malformed digest string: {0}")]
    MalformedDigest(String),

    #[error("digest length mismatch for {alg}: expected {expected} bytes, got {got}")]
    BadDigestLength {
        alg: &'static str,
        expected: usize,
        got: usize,
    },

    #[error("unsupported signature algorithm: {0}")]
    UnsupportedSigAlg(String),

    #[error("canonicalization error: {0}")]
    Canon(String),

    #[error("serialization error: {0}")]
    Serde(String),

    #[error("signature verification failed")]
    BadSignature,

    #[error("invalid key material: {0}")]
    BadKey(String),

    #[error("content integrity check failed: digest does not match content")]
    IntegrityMismatch,

    #[error("input exceeds bounded limit: {what} ({got} > {limit})")]
    InputTooLarge {
        what: &'static str,
        got: usize,
        limit: usize,
    },

    #[error("malformed envelope: {0}")]
    MalformedEnvelope(String),
}
