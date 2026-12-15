//! Full multi-axis verdict computation: per-node and whole-graph.

use crate::completeness::{evaluate_completeness, CompletenessResult, CompletenessState};
use crate::consistency::{evaluate_consistency, ConsistencyResult};
use crate::policy::TrustPolicy;
use mpp_core::{AxisState, TrustTier, Verdict};
use mpp_lineage::dag::NodeKind;
use mpp_lineage::verify::{GraphVerification, VerifiedGraph};
use std::collections::HashMap;

/// Per-node verdict with full trust evaluation.
#[derive(Debug, Clone)]
pub struct NodeVerdict {
    pub pid: String,
    pub verdict: Verdict,
}

/// Whole-graph verdict: aggregates per-node verdicts.
#[derive(Debug)]
pub struct GraphVerdict {
    /// Per-node verdicts, keyed by PID.
    pub nodes: HashMap<String, Verdict>,
    /// Graph-level completeness result.
    pub completeness: CompletenessResult,
    /// Graph-level consistency result.
    pub consistency: ConsistencyResult,
    /// The lowest trust tier found among present nodes.
    pub min_tier: TrustTier,
    /// Whether all cryptographic axes (integrity + authenticity) passed for all present nodes.
    pub all_crypto_ok: bool,
    /// Whether the graph has any gaps.
    pub has_gaps: bool,
}

impl GraphVerdict {
    /// Whether all present nodes achieved T2 (verified provenance).
    pub fn all_t2(&self) -> bool {
        self.nodes
            .values()
            .all(|v| v.tier >= TrustTier::T2Anchored)
    }

    /// Whether all present nodes achieved at least T1 (authenticated).
    pub fn all_t1(&self) -> bool {
        self.nodes.values().all(|v| v.tier >= TrustTier::T1Known)
    }
}

/// Compute the full multi-axis verdict for a verified graph under a trust policy.
///
/// This is the top-level verification function: `(verified_graph, policy) → GraphVerdict`.
/// It evaluates all six axes for every present node, plus graph-level completeness and
/// consistency.
///
/// ## Trust tier assignment
///
/// - **T0**: Key not in policy, key revoked, signature invalid, or integrity failed.
/// - **T1**: Key in policy as active, signature verified, integrity verified.
/// - **T2**: T1 requirements met AND all ancestors resolved with verified edges (complete
///   provenance). A node with any gap in its ancestry cannot reach T2.
pub fn evaluate(
    verified: &VerifiedGraph,
    policy: &TrustPolicy,
) -> GraphVerdict {
    let graph = &verified.graph;
    let gv = &verified.verification;

    // Compute completeness and consistency.
    let completeness = evaluate_completeness(graph);
    let consistency = evaluate_consistency(graph);

    let mut node_verdicts: HashMap<String, Verdict> = HashMap::new();

    for (pid, node) in &graph.nodes {
        if !matches!(node.kind, NodeKind::Present) {
            continue;
        }

        let envelope = match &node.envelope {
            Some(e) => e,
            None => continue,
        };

        // --- Integrity axis ---
        let integrity = gv
            .node_integrity
            .get(pid)
            .cloned()
            .unwrap_or(AxisState::degraded("integrity not evaluated"));

        // --- Authenticity axis ---
        let authenticity = gv
            .node_authenticity
            .get(pid)
            .cloned()
            .unwrap_or(AxisState::degraded("authenticity not evaluated"));

        // --- Trust axis (from policy) ---
        let kid = envelope
            .sig
            .as_ref()
            .map(|s| s.kid.as_str())
            .unwrap_or("");

        let (key_tier, _vk, trust_reason) = policy.evaluate_key(kid);

        let trust = match &trust_reason {
            Some(reason) => AxisState::fail(reason.clone()),
            None if key_tier >= TrustTier::T1Known => AxisState::Pass,
            None => AxisState::degraded("key is T0 (untrusted)"),
        };

        // --- Freshness axis ---
        let freshness = match &envelope.source {
            Some(s) if !s.source_version.is_empty() => AxisState::Pass,
            Some(_) => AxisState::degraded("source present but no version to check"),
            None => {
                // Derived objects: freshness is inherited, not directly applicable.
                AxisState::NotApplicable
            }
        };

        // --- Completeness axis (per-node) ---
        let comp_state = completeness.per_node.get(pid);
        let completeness_axis = match comp_state {
            Some(CompletenessState::Complete) | Some(CompletenessState::Origin) => AxisState::Pass,
            Some(CompletenessState::Incomplete { missing }) => {
                AxisState::degraded(format!("{} ancestor(s) missing", missing.len()))
            }
            Some(CompletenessState::Invalid { reason }) => AxisState::fail(reason.clone()),
            None => AxisState::degraded("completeness not evaluated"),
        };

        // --- Consistency axis (graph-level, applied per node) ---
        let consistency_axis = if consistency.consistent {
            AxisState::Pass
        } else {
            // Check if this node's content digest is involved in a conflict.
            let digest_str = envelope.object.content.digest.to_string();
            let involved = consistency
                .conflicts
                .iter()
                .any(|c| c.content_digest == digest_str);
            if involved {
                AxisState::fail("conflicting parentage claims for this content")
            } else {
                AxisState::Pass
            }
        };

        // --- Determine effective trust tier ---
        let tier = compute_tier(
            &integrity,
            &authenticity,
            key_tier,
            &completeness_axis,
            &all_edges_ok_for_node(pid, gv),
        );

        node_verdicts.insert(
            pid.clone(),
            Verdict {
                integrity,
                authenticity,
                trust,
                freshness,
                completeness: completeness_axis,
                consistency: consistency_axis,
                tier,
            },
        );
    }

    let min_tier = node_verdicts
        .values()
        .map(|v| v.tier)
        .min()
        .unwrap_or(TrustTier::T0Untrusted);

    let all_crypto_ok = node_verdicts.values().all(|v| v.crypto_ok());

    GraphVerdict {
        nodes: node_verdicts,
        completeness,
        consistency,
        min_tier,
        all_crypto_ok,
        has_gaps: graph.has_gaps(),
    }
}

/// Determine the trust tier for a node based on its axes.
fn compute_tier(
    integrity: &AxisState,
    authenticity: &AxisState,
    key_tier: TrustTier,
    completeness: &AxisState,
    edges_ok: &bool,
) -> TrustTier {
    // T0: crypto failed or key not trusted.
    if !integrity.is_pass() || !authenticity.is_pass() {
        return TrustTier::T0Untrusted;
    }
    if key_tier < TrustTier::T1Known {
        return TrustTier::T0Untrusted;
    }

    // T1: crypto ok, key trusted.
    // T2 requires additionally: completeness ok and all edges verified.
    if completeness.is_pass() && *edges_ok && key_tier >= TrustTier::T1Known {
        // For T2, we'd also need SCITT anchoring. For now, the highest we assign
        // without anchoring is T1 for nodes with known keys, T2 only if the key is
        // enrolled at T2.
        if key_tier >= TrustTier::T2Anchored {
            return TrustTier::T2Anchored;
        }
    }

    TrustTier::T1Known
}

/// Check whether all edges FROM this node (its parent references) passed verification.
fn all_edges_ok_for_node(pid: &str, gv: &GraphVerification) -> bool {
    gv.edges
        .iter()
        .filter(|e| e.child_pid == pid)
        .all(|e| e.digest_match == Some(true))
}
