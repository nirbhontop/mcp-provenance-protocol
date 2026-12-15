//! Edge verification and graph-level verification results.

use crate::dag::{NodeKind, ProvenanceGraph};
use mpp_core::AxisState;
use mpp_crypto::VerifyingKey;
use mpp_envelope::Envelope;
use serde_json::Value;
use std::collections::HashMap;

/// Result of verifying one parent edge.
#[derive(Debug, Clone)]
pub struct EdgeResult {
    /// PID of the child.
    pub child_pid: String,
    /// PID of the parent.
    pub parent_pid: String,
    /// Whether the parent envelope was found.
    pub parent_found: bool,
    /// Whether the parent's content digest matches the edge's declared digest.
    pub digest_match: Option<bool>,
    /// Human-readable detail if verification failed.
    pub detail: Option<String>,
}

/// Full graph verification results.
#[derive(Debug)]
pub struct GraphVerification {
    /// Per-edge verification results.
    pub edges: Vec<EdgeResult>,
    /// Per-node authenticity (signature verified against provided key).
    pub node_authenticity: HashMap<String, AxisState>,
    /// Per-node integrity (content matches declared digest).
    pub node_integrity: HashMap<String, AxisState>,
    /// Number of edges that passed all checks.
    pub edges_passed: usize,
    /// Number of edges that failed.
    pub edges_failed: usize,
    /// Number of edges where the parent was missing (gap).
    pub edges_missing_parent: usize,
}

/// A verified provenance graph: the graph plus its verification results.
#[derive(Debug)]
pub struct VerifiedGraph {
    pub graph: ProvenanceGraph,
    pub verification: GraphVerification,
}

/// Context needed to verify a graph: content values and verifying keys for each node.
pub struct VerificationContext {
    /// Structured content for each PID (needed for integrity verification).
    pub content: HashMap<String, Value>,
    /// Verifying key for each PID (looked up by kid from the envelope's sig).
    pub keys: HashMap<String, VerifyingKey>,
}

impl VerificationContext {
    pub fn new() -> Self {
        VerificationContext {
            content: HashMap::new(),
            keys: HashMap::new(),
        }
    }

    /// Register content for a PID.
    pub fn add_content(&mut self, pid: impl Into<String>, value: Value) -> &mut Self {
        self.content.insert(pid.into(), value);
        self
    }

    /// Register a verifying key for a PID.
    pub fn add_key(&mut self, pid: impl Into<String>, key: VerifyingKey) -> &mut Self {
        self.keys.insert(pid.into(), key);
        self
    }
}

impl Default for VerificationContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Verify all edges and nodes in a provenance graph.
///
/// For each edge (child → parent):
/// 1. Check that the parent node exists (not a gap).
/// 2. If parent has an envelope, verify that the edge's declared `content_digest`
///    matches the parent envelope's actual content digest.
///
/// For each present node:
/// 1. Verify signature (authenticity) if a key is provided.
/// 2. Verify content integrity if content is provided.
pub fn verify_graph(
    graph: &ProvenanceGraph,
    ctx: &VerificationContext,
) -> GraphVerification {
    let mut edges = Vec::new();
    let mut edges_passed = 0usize;
    let mut edges_failed = 0usize;
    let mut edges_missing_parent = 0usize;

    // Verify each edge.
    for node in graph.nodes.values() {
        let envelope = match &node.envelope {
            Some(e) => e,
            None => continue, // Gap nodes have no outgoing edges to verify.
        };

        if let Some(transform) = &envelope.transform {
            for parent_edge in &transform.parents {
                let parent_pid = parent_edge.pid.as_str();
                let parent_node = graph.nodes.get(parent_pid);

                match parent_node {
                    None => {
                        // Should not happen (build creates gaps), but handle defensively.
                        edges_missing_parent += 1;
                        edges.push(EdgeResult {
                            child_pid: node.pid.clone(),
                            parent_pid: parent_pid.to_string(),
                            parent_found: false,
                            digest_match: None,
                            detail: Some("parent node not in graph".into()),
                        });
                    }
                    Some(pn) if matches!(pn.kind, NodeKind::Gap(_)) => {
                        edges_missing_parent += 1;
                        edges.push(EdgeResult {
                            child_pid: node.pid.clone(),
                            parent_pid: parent_pid.to_string(),
                            parent_found: false,
                            digest_match: None,
                            detail: Some("parent is a gap node (envelope unavailable)".into()),
                        });
                    }
                    Some(pn) => {
                        // Parent present. Verify that the edge's content_digest matches
                        // the parent envelope's declared content digest.
                        let parent_env = pn.envelope.as_ref().unwrap();
                        let edge_digest = &parent_edge.content_digest;
                        let parent_digest = &parent_env.object.content.digest;

                        if edge_digest == parent_digest {
                            edges_passed += 1;
                            edges.push(EdgeResult {
                                child_pid: node.pid.clone(),
                                parent_pid: parent_pid.to_string(),
                                parent_found: true,
                                digest_match: Some(true),
                                detail: None,
                            });
                        } else {
                            edges_failed += 1;
                            edges.push(EdgeResult {
                                child_pid: node.pid.clone(),
                                parent_pid: parent_pid.to_string(),
                                parent_found: true,
                                digest_match: Some(false),
                                detail: Some(format!(
                                    "edge declares digest {} but parent has {}",
                                    edge_digest, parent_digest
                                )),
                            });
                        }
                    }
                }
            }
        }
    }

    // Verify per-node authenticity and integrity.
    let mut node_authenticity: HashMap<String, AxisState> = HashMap::new();
    let mut node_integrity: HashMap<String, AxisState> = HashMap::new();

    for node in graph.nodes.values() {
        let envelope = match &node.envelope {
            Some(e) => e,
            None => continue,
        };

        // Authenticity: verify signature if key provided.
        let auth = if let Some(vk) = ctx.keys.get(&node.pid) {
            envelope.verify_authenticity(vk)
        } else {
            AxisState::degraded("no verifying key provided for this node")
        };
        node_authenticity.insert(node.pid.clone(), auth);

        // Integrity: verify content digest if content provided.
        let integ = if let Some(content) = ctx.content.get(&node.pid) {
            envelope.verify_integrity(content)
        } else {
            AxisState::degraded("no content provided for integrity check")
        };
        node_integrity.insert(node.pid.clone(), integ);
    }

    GraphVerification {
        edges,
        node_authenticity,
        node_integrity,
        edges_passed,
        edges_failed,
        edges_missing_parent,
    }
}

/// Build and verify a graph in one step.
pub fn build_and_verify(
    envelopes: Vec<Envelope>,
    limits: &crate::limits::GraphLimits,
    ctx: &VerificationContext,
) -> Result<VerifiedGraph, crate::error::LineageError> {
    let graph = ProvenanceGraph::build(envelopes, limits)?;
    let verification = verify_graph(&graph, ctx);
    Ok(VerifiedGraph {
        graph,
        verification,
    })
}
