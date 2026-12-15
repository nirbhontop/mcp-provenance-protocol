//! Lineage-specific errors.

use mpp_core::MppError;
use std::fmt;

/// Errors that can occur during graph construction or verification.
#[derive(Debug)]
pub enum LineageError {
    /// A core/envelope-level error (canonicalization, parsing, etc.).
    Core(MppError),
    /// Graph exceeds a configured resource limit.
    LimitExceeded {
        what: &'static str,
        got: usize,
        limit: usize,
    },
    /// The graph contains a cycle (not a DAG).
    CycleDetected {
        /// PIDs involved in the cycle, in traversal order.
        cycle: Vec<String>,
    },
    /// Duplicate envelope: same PID with different content.
    DuplicateNode {
        pid: String,
    },
}

impl fmt::Display for LineageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LineageError::Core(e) => write!(f, "core error: {e}"),
            LineageError::LimitExceeded { what, got, limit } => {
                write!(f, "{what} exceeds limit: {got} > {limit}")
            }
            LineageError::CycleDetected { cycle } => {
                write!(f, "cycle detected: {}", cycle.join(" -> "))
            }
            LineageError::DuplicateNode { pid } => {
                write!(f, "duplicate node with different content: {pid}")
            }
        }
    }
}

impl std::error::Error for LineageError {}

impl From<MppError> for LineageError {
    fn from(e: MppError) -> Self {
        LineageError::Core(e)
    }
}
