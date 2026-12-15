//! # mpp-lineage
//!
//! The MPP lineage DAG engine: reconstructs a directed acyclic provenance graph from a set
//! of envelopes, verifies parent edges, detects structural problems (cycles, missing
//! parents, duplicates, disconnected components), and enforces configurable resource bounds.
//!
//! This crate is pure computation — no I/O, no network. A caller feeds it envelopes
//! (from `_meta`, a store, or a log) and gets back a verified [`ProvenanceGraph`].
//!
//! ## Design decisions
//!
//! - **Iterative algorithms only** — no recursion on untrusted graph dimensions.
//! - **Content-addressed nodes** — keyed by `pid` (which is `mpp:obj:<digest-hex>`).
//! - **Explicit gap nodes** — a missing parent is never silently ignored.
//! - **Bounded processing** — configurable limits on nodes, edges, depth, fan-in.

#![forbid(unsafe_code)]

pub mod dag;
pub mod error;
pub mod limits;
pub mod verify;

pub use dag::{GapKind, GraphNode, NodeKind, ProvenanceGraph};
pub use error::LineageError;
pub use limits::GraphLimits;
pub use verify::{EdgeResult, GraphVerification, VerifiedGraph};
