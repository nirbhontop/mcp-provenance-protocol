//! Consistency detection: do multiple envelopes about the same content agree on parentage?

use mpp_lineage::dag::ProvenanceGraph;
use std::collections::HashMap;

/// A consistency conflict: two nodes claim different parentage for the same content digest.
#[derive(Debug, Clone)]
pub struct Conflict {
    /// The content digest that both nodes describe.
    pub content_digest: String,
    /// PIDs of the conflicting nodes.
    pub pids: Vec<String>,
    /// Description of what differs.
    pub detail: String,
}

/// Consistency result for the graph.
#[derive(Debug, Clone)]
pub struct ConsistencyResult {
    /// Whether the graph is fully consistent (no conflicts).
    pub consistent: bool,
    /// Detected conflicts, if any.
    pub conflicts: Vec<Conflict>,
}

/// Check consistency: if two envelopes describe the same content digest, do they agree
/// on parentage?
///
/// In MPP v0.1, PIDs are content-addressed (`mpp:obj:<digest-hex>`), so two envelopes with
/// the same PID have the same content digest. If they also have the same PID, graph
/// construction already rejects them as duplicates. But in future versions with per-claim
/// PIDs, or if envelopes with different PIDs share a content digest, we need to detect
/// conflicting parentage claims.
///
/// For v0.1, this checks whether any content digest appears in multiple envelopes with
/// different parent sets.
pub fn evaluate_consistency(graph: &ProvenanceGraph) -> ConsistencyResult {
    // Group nodes by content digest.
    let mut by_digest: HashMap<String, Vec<String>> = HashMap::new();

    for node in graph.nodes.values() {
        if let Some(env) = &node.envelope {
            let digest_str = env.object.content.digest.to_string();
            by_digest
                .entry(digest_str)
                .or_default()
                .push(node.pid.clone());
        }
    }

    let mut conflicts = Vec::new();

    for (digest, pids) in &by_digest {
        if pids.len() <= 1 {
            continue;
        }

        // Compare parentage of all nodes with this digest.
        let mut parent_sets: Vec<(String, Vec<String>)> = Vec::new();
        for pid in pids {
            if let Some(node) = graph.nodes.get(pid) {
                let mut parents: Vec<String> = node.parent_pids.clone();
                parents.sort();
                parent_sets.push((pid.clone(), parents));
            }
        }

        // Check if all parent sets are identical.
        let first_parents = &parent_sets[0].1;
        for (pid, parents) in &parent_sets[1..] {
            if parents != first_parents {
                conflicts.push(Conflict {
                    content_digest: digest.clone(),
                    pids: pids.clone(),
                    detail: format!(
                        "conflicting parentage: {} has parents {:?}, {} has parents {:?}",
                        parent_sets[0].0, first_parents, pid, parents
                    ),
                });
                break;
            }
        }
    }

    ConsistencyResult {
        consistent: conflicts.is_empty(),
        conflicts,
    }
}
