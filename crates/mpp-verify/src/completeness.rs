//! Completeness evaluation: does lineage reach origins with no gaps?

use mpp_lineage::dag::{NodeKind, ProvenanceGraph};
use std::collections::{HashSet, VecDeque};

/// The completeness state of a single node's lineage.
#[derive(Debug, Clone, PartialEq)]
pub enum CompletenessState {
    /// All ancestors resolve to origins (no gaps). Complete according to declared deps.
    Complete,
    /// At least one ancestor is a gap node (missing envelope).
    Incomplete {
        /// PIDs of the gap nodes in this node's ancestry.
        missing: Vec<String>,
    },
    /// A dependency cannot be resolved (e.g., reference contradicts signed information).
    Invalid { reason: String },
    /// The node is an origin (no parents to verify completeness against).
    Origin,
}

/// Completeness result for the whole graph.
#[derive(Debug, Clone)]
pub struct CompletenessResult {
    /// Per-node completeness state.
    pub per_node: std::collections::HashMap<String, CompletenessState>,
    /// Fraction of present (non-gap) nodes whose lineage is complete.
    /// Range [0.0, 1.0]. 1.0 means all present nodes trace to origins with no gaps.
    pub score: f64,
    /// Total present (non-gap) nodes.
    pub total_present: usize,
    /// Present nodes with complete lineage.
    pub complete_count: usize,
    /// Present nodes with incomplete lineage (gaps in ancestry).
    pub incomplete_count: usize,
}

/// Evaluate completeness for every node in the graph.
///
/// A node is **complete** if every path from it to a root reaches only present nodes
/// (no gap nodes in its ancestry). A node is **incomplete** if any ancestor is a gap.
/// An origin node (no parents, present) is trivially complete.
pub fn evaluate_completeness(graph: &ProvenanceGraph) -> CompletenessResult {
    let mut per_node = std::collections::HashMap::new();
    let gap_set: HashSet<&str> = graph.gaps.iter().map(|s| s.as_str()).collect();

    for (pid, node) in &graph.nodes {
        if matches!(node.kind, NodeKind::Gap(_)) {
            // Gap nodes don't get completeness evaluated — they are the gaps.
            continue;
        }

        if node.parent_pids.is_empty() {
            // Origin node.
            per_node.insert(pid.clone(), CompletenessState::Origin);
            continue;
        }

        // BFS up ancestry looking for gap nodes.
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        let mut missing = Vec::new();

        for ppid in &node.parent_pids {
            queue.push_back(ppid.as_str());
        }

        while let Some(current) = queue.pop_front() {
            if !visited.insert(current) {
                continue;
            }
            if gap_set.contains(current) {
                missing.push(current.to_string());
                continue;
            }
            if let Some(ancestor) = graph.nodes.get(current) {
                for ppid in &ancestor.parent_pids {
                    queue.push_back(ppid.as_str());
                }
            }
        }

        if missing.is_empty() {
            per_node.insert(pid.clone(), CompletenessState::Complete);
        } else {
            per_node.insert(pid.clone(), CompletenessState::Incomplete { missing });
        }
    }

    let total_present = per_node.len();
    let complete_count = per_node
        .values()
        .filter(|s| matches!(s, CompletenessState::Complete | CompletenessState::Origin))
        .count();
    let incomplete_count = per_node
        .values()
        .filter(|s| matches!(s, CompletenessState::Incomplete { .. }))
        .count();

    let score = if total_present == 0 {
        1.0
    } else {
        complete_count as f64 / total_present as f64
    };

    CompletenessResult {
        per_node,
        score,
        total_present,
        complete_count,
        incomplete_count,
    }
}
