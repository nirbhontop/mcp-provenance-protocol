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
/// v0.1 supports only Ed25519 (EdDSA). Post-quantum algorithms will be added as
/// separate variants when interoperable implementations and test vectors exist.
/// They are NOT reserved as enum variants — advertising unimplemented algorithms
/// is misleading and allows deserialization of unsupported envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SigAlg {
    /// Ed25519 (RFC 8032), the only implemented suite.
    EdDSA,
}

impl SigAlg {
    pub fn is_implemented(self) -> bool {
        matches!(self, SigAlg::EdDSA)
    }
}
