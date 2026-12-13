//! # mpp-core
//!
//! Pure domain types for the MCP Provenance Protocol (MPP). No I/O, no crypto
//! implementation — only the vocabulary every other crate shares.
//!
//! See `../../docs/PROTOCOL_SEMANTICS.md` for the conceptual model these types encode.
//!
//! The central honesty invariant of MPP lives in [`Verdict`]: authenticity, integrity,
//! trust, freshness, completeness and consistency are **independent axes**, and there is
//! deliberately **no correctness axis** — MPP never asserts a transformation was performed
//! correctly or that a source told the truth.

#![forbid(unsafe_code)]

pub mod digest;
pub mod error;
pub mod id;
pub mod prov;
pub mod verdict;

pub use digest::{Digest, HashAlg};
pub use error::MppError;
pub use id::{ProvenanceId, SignerId};
pub use prov::Relation;
pub use verdict::{Axis, AxisState, TrustTier, Verdict};

/// The protocol version string embedded in every envelope (`mpp` field).
pub const PROTOCOL_VERSION: &str = "0.1";

/// Reverse-DNS `_meta` key under which an MPP envelope is carried on an MCP result.
///
/// The second label is neither `modelcontextprotocol` nor `mcp`, so per the MCP 2025-11-25
/// `_meta` rules this prefix is **not reserved** and is legal for third-party use.
pub const META_KEY: &str = "dev.mpp.v0/provenance";

/// Signature algorithm identifier carried in the JWS protected header (`alg`).
///
/// Algorithm-agile from day one (see `NOVELTY_HYPOTHESES.md` H-A6). Only [`SigAlg::EdDSA`]
/// is implemented in v0.1; post-quantum suites are reserved identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SigAlg {
    /// Ed25519 (RFC 8032), the v0.1 default and only implemented suite.
    EdDSA,
    /// ML-DSA-65 (FIPS 204). Reserved; not implemented in v0.1.
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    /// SLH-DSA (FIPS 205). Reserved; not implemented in v0.1.
    #[serde(rename = "SLH-DSA")]
    SlhDsa,
}

impl SigAlg {
    /// Whether this crate can actually produce/verify this algorithm in v0.1.
    pub fn is_implemented(self) -> bool {
        matches!(self, SigAlg::EdDSA)
    }
}
