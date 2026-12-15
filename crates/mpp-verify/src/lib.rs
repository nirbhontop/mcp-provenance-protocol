//! # mpp-verify
//!
//! The MPP verification engine: trust policy evaluation, completeness analysis, consistency
//! detection, and full multi-axis verdict computation over a provenance graph.
//!
//! This crate takes a [`mpp_lineage::VerifiedGraph`] (structural + edge verification done)
//! and a [`TrustPolicy`], and produces per-node and whole-graph [`Verdict`]s with all six
//! axes evaluated.
//!
//! ## Trust tiers
//!
//! - **T0 Untrusted**: Unknown key, missing trust info, invalid signature, unverified provenance.
//! - **T1 Authenticated**: Signature verified, key in configured allowlist, envelope integrity ok.
//! - **T2 Verified provenance**: T1 + all ancestors resolved, parent digests verified, graph ok.

#![forbid(unsafe_code)]

pub mod completeness;
pub mod consistency;
pub mod policy;
pub mod verdict;

pub use completeness::{CompletenessResult, CompletenessState};
pub use consistency::ConsistencyResult;
pub use policy::{KeyEntry, KeyStatus, TrustPolicy};
pub use verdict::{GraphVerdict, NodeVerdict};
