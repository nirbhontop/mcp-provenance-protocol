//! Configurable resource bounds for graph processing.

/// Hard limits enforced during graph construction and verification.
///
/// These protect the verifier against adversarial inputs (extremely deep, wide, or large
/// graphs). All values are checked before allocation, not after.
#[derive(Debug, Clone, Copy)]
pub struct GraphLimits {
    /// Maximum number of nodes (envelopes + gap nodes) in the graph.
    pub max_nodes: usize,
    /// Maximum total edges (parent references) in the graph.
    pub max_edges: usize,
    /// Maximum depth of the DAG (longest path from any root to any terminal).
    pub max_depth: usize,
    /// Maximum parents per node.
    pub max_parents_per_node: usize,
}

impl Default for GraphLimits {
    fn default() -> Self {
        GraphLimits {
            max_nodes: 10_000,
            max_edges: 100_000,
            max_depth: 1_000,
            max_parents_per_node: 100,
        }
    }
}

impl GraphLimits {
    /// Tight limits suitable for testing or constrained environments.
    pub fn tight() -> Self {
        GraphLimits {
            max_nodes: 100,
            max_edges: 500,
            max_depth: 50,
            max_parents_per_node: 10,
        }
    }
}
