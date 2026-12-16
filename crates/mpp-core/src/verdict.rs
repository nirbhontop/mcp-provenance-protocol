//! The multi-axis verification verdict — MPP's central honesty invariant.
//!
//! A verdict is **never** a single "trusted" boolean. Each axis answers a different,
//! independent question (see `PROTOCOL_SEMANTICS.md` §6). There is deliberately **no
//! correctness axis**: MPP cannot and must not assert a transformation was performed
//! correctly or that a source's data was true (`RESEARCH_GAP.md` §4, `THREAT_MODEL.md` §1).

use serde::{Deserialize, Serialize};

/// How much a verifier is willing to believe the *signer* of a claim, by policy.
///
/// Authenticity (a valid signature) is strictly separate from trust (is this signer
/// acceptable). A self-signed claim may be perfectly authentic yet sit at [`TrustTier::T0`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TrustTier {
    /// Unknown / self-signed key. Authenticity may hold; trust does not.
    T0Untrusted,
    /// Key is in a configured allowlist or resolved via `.well-known/mcp.json` (DNS+TLS).
    T1Known,
    /// Statement is additionally present in a trusted transparency (SCITT) log.
    T2Anchored,
}

/// The six independent axes of a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Axis {
    /// Do the bytes match the claimed content digest?
    Integrity,
    /// Is the signature valid for the claimed key?
    Authenticity,
    /// Is the signer acceptable under the active trust policy?
    Trust,
    /// Is the information current rather than authentic-but-stale?
    Freshness,
    /// Does lineage reach an origin with no gaps?
    Completeness,
    /// Do all statements about the same content agree on parentage?
    Consistency,
}

/// The state of one axis. `NotApplicable` keeps the verdict honest when an axis cannot be
/// evaluated (e.g. freshness on a derived object with no source timestamp).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AxisState {
    Pass,
    Fail {
        reason: String,
    },
    /// Evaluated, but the result is a graded value rather than pass/fail
    /// (e.g. completeness = 0.6, trust = T0).
    Degraded {
        reason: String,
    },
    NotApplicable,
}

impl AxisState {
    pub fn fail(reason: impl Into<String>) -> Self {
        AxisState::Fail {
            reason: reason.into(),
        }
    }
    pub fn degraded(reason: impl Into<String>) -> Self {
        AxisState::Degraded {
            reason: reason.into(),
        }
    }
    pub fn is_pass(&self) -> bool {
        matches!(self, AxisState::Pass)
    }
}

/// A full verdict for one object (or an aggregate over a lineage DAG).
///
/// Note the absence of any "correct" or "true" field. That absence is load-bearing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    pub integrity: AxisState,
    pub authenticity: AxisState,
    pub trust: AxisState,
    pub freshness: AxisState,
    pub completeness: AxisState,
    pub consistency: AxisState,
    /// The trust tier actually assigned to the signer.
    pub tier: TrustTier,
}

impl Verdict {
    /// Convenience predicate: did the cryptographic axes (integrity + authenticity) hold?
    /// This is NOT "is this true" — only "are the bytes intact and the signature valid".
    pub fn crypto_ok(&self) -> bool {
        self.integrity.is_pass() && self.authenticity.is_pass()
    }
}
