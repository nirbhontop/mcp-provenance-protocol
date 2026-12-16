//! The provenance DAG: construction from envelopes, structural analysis.

use crate::error::LineageError;
use crate::limits::GraphLimits;
use mpp_envelope::Envelope;
use std::collections::{HashMap, HashSet, VecDeque};

/// What kind of node this is in the graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeKind {
    /// A real envelope was provided for this node.
    Present,
    /// A gap: the node was referenced as a parent but no envelope was available.
    Gap(GapKind),
}

/// Why a gap node exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GapKind {
    /// Parent PID referenced but envelope not provided to the verifier.
    Absent,
    /// Envelope present but unsigned.
    Unsigned,
    /// Known to exist but no MPP envelope (non-participating server).
    NonParticipating,
}

/// A node in the provenance graph.
#[derive(Debug, Clone)]
pub struct GraphNode {
    /// The provenance ID (PID) of this node.
    pub pid: String,
    /// What kind of node.
    pub kind: NodeKind,
    /// The envelope, if present.
    pub envelope: Option<Envelope>,
    /// PIDs of parent nodes (edges point child → parent).
    pub parent_pids: Vec<String>,
    /// PIDs of child nodes (reverse edges).
    pub child_pids: Vec<String>,
}

/// A reconstructed provenance DAG.
///
/// Nodes are keyed by PID. Gap nodes are created automatically for referenced-but-missing
/// parents. The graph is guaranteed acyclic after construction (cycle detection runs
/// during `build`).
#[derive(Debug)]
pub struct ProvenanceGraph {
    /// All nodes, keyed by PID.
    pub nodes: HashMap<String, GraphNode>,
    /// PIDs of root nodes (no parents — origins or top-level gaps).
    pub roots: Vec<String>,
    /// PIDs of terminal nodes (no children — the final outputs).
    pub terminals: Vec<String>,
    /// Total edge count.
    pub edge_count: usize,
    /// Maximum depth found.
    pub max_depth: usize,
    /// PIDs of gap nodes.
    pub gaps: Vec<String>,
    /// Disconnected components (each is a set of PIDs).
    pub components: Vec<Vec<String>>,
}

impl ProvenanceGraph {
    /// Build a provenance graph from a set of envelopes, enforcing `limits`.
    ///
    /// This is the main entry point. It:
    /// 1. Indexes envelopes by PID.
    /// 2. Creates gap nodes for missing parents.
    /// 3. Builds forward (child→parent) and reverse (parent→child) edges.
    /// 4. Detects cycles (iterative topological sort).
    /// 5. Computes roots, terminals, depth, and connected components.
    pub fn build(envelopes: Vec<Envelope>, limits: &GraphLimits) -> Result<Self, LineageError> {
        // Step 1: Index envelopes by PID, check for duplicates and node limit.
        let mut nodes: HashMap<String, GraphNode> = HashMap::new();
        let mut total_edges: usize = 0;

        for env in envelopes {
            let pid = env.pid.as_str().to_string();

            if nodes.contains_key(&pid) {
                return Err(LineageError::DuplicateNode { pid });
            }

            let parent_pids: Vec<String> = env
                .transform
                .as_ref()
                .map(|t| {
                    t.parents
                        .iter()
                        .map(|p| p.pid.as_str().to_string())
                        .collect()
                })
                .unwrap_or_default();

            // Check per-node parent limit.
            if parent_pids.len() > limits.max_parents_per_node {
                return Err(LineageError::LimitExceeded {
                    what: "parents per node",
                    got: parent_pids.len(),
                    limit: limits.max_parents_per_node,
                });
            }

            total_edges += parent_pids.len();
            if total_edges > limits.max_edges {
                return Err(LineageError::LimitExceeded {
                    what: "total edges",
                    got: total_edges,
                    limit: limits.max_edges,
                });
            }

            nodes.insert(
                pid.clone(),
                GraphNode {
                    pid: pid.clone(),
                    kind: NodeKind::Present,
                    envelope: Some(env),
                    parent_pids,
                    child_pids: Vec::new(),
                },
            );

            if nodes.len() > limits.max_nodes {
                return Err(LineageError::LimitExceeded {
                    what: "nodes",
                    got: nodes.len(),
                    limit: limits.max_nodes,
                });
            }
        }

        // Step 2: Create gap nodes for missing parents.
        let mut gaps = Vec::new();
        let missing: Vec<String> = {
            let mut m = Vec::new();
            for node in nodes.values() {
                for ppid in &node.parent_pids {
                    if !nodes.contains_key(ppid) {
                        m.push(ppid.clone());
                    }
                }
            }
            m.sort();
            m.dedup();
            m
        };

        for ppid in missing {
            if nodes.len() >= limits.max_nodes {
                return Err(LineageError::LimitExceeded {
                    what: "nodes (including gaps)",
                    got: nodes.len() + 1,
                    limit: limits.max_nodes,
                });
            }
            gaps.push(ppid.clone());
            nodes.insert(
                ppid.clone(),
                GraphNode {
                    pid: ppid,
                    kind: NodeKind::Gap(GapKind::Absent),
                    envelope: None,
                    parent_pids: Vec::new(),
                    child_pids: Vec::new(),
                },
            );
        }

        // Step 3: Build reverse edges (parent→child).
        let pids: Vec<String> = nodes.keys().cloned().collect();
        for pid in &pids {
            let parent_pids = nodes[pid].parent_pids.clone();
            for ppid in parent_pids {
                if let Some(parent) = nodes.get_mut(&ppid) {
                    parent.child_pids.push(pid.clone());
                }
            }
        }

        // Step 4: Cycle detection via iterative Kahn's algorithm (topological sort).
        let mut in_degree: HashMap<&str, usize> = HashMap::new();
        for (pid, node) in &nodes {
            in_degree.insert(pid.as_str(), node.parent_pids.len());
        }

        let mut queue: VecDeque<&str> = VecDeque::new();
        for (&pid, &deg) in &in_degree {
            if deg == 0 {
                queue.push_back(pid);
            }
        }

        let mut sorted_count = 0usize;
        let mut topo_order: Vec<String> = Vec::new();
        while let Some(pid) = queue.pop_front() {
            sorted_count += 1;
            topo_order.push(pid.to_string());
            if let Some(node) = nodes.get(pid) {
                for child_pid in &node.child_pids {
                    if let Some(deg) = in_degree.get_mut(child_pid.as_str()) {
                        *deg -= 1;
                        if *deg == 0 {
                            queue.push_back(child_pid.as_str());
                        }
                    }
                }
            }
        }

        if sorted_count != nodes.len() {
            // Cycle exists. Find nodes not in the topological order.
            let sorted_set: HashSet<&str> = topo_order.iter().map(|s| s.as_str()).collect();
            let cycle_members: Vec<String> = nodes
                .keys()
                .filter(|pid| !sorted_set.contains(pid.as_str()))
                .cloned()
                .collect();
            return Err(LineageError::CycleDetected {
                cycle: cycle_members,
            });
        }

        // Step 5: Compute depth (longest path from any root). Iterative BFS on topo order.
        let mut depth: HashMap<&str, usize> = HashMap::new();
        for pid in &topo_order {
            // Roots have depth 0. Each child's depth = max(parent depths) + 1.
            let d = {
                let node = &nodes[pid.as_str()];
                if node.parent_pids.is_empty() {
                    0
                } else {
                    node.parent_pids
                        .iter()
                        .filter_map(|ppid| depth.get(ppid.as_str()))
                        .max()
                        .copied()
                        .unwrap_or(0)
                        + 1
                }
            };
            depth.insert(pid.as_str(), d);
        }

        let max_depth = depth.values().copied().max().unwrap_or(0);
        if max_depth > limits.max_depth {
            return Err(LineageError::LimitExceeded {
                what: "graph depth",
                got: max_depth,
                limit: limits.max_depth,
            });
        }

        // Step 6: Identify roots and terminals.
        let roots: Vec<String> = nodes
            .values()
            .filter(|n| n.parent_pids.is_empty())
            .map(|n| n.pid.clone())
            .collect();

        let terminals: Vec<String> = nodes
            .values()
            .filter(|n| n.child_pids.is_empty())
            .map(|n| n.pid.clone())
            .collect();

        // Step 7: Connected components (undirected BFS).
        let components = compute_components(&nodes);

        Ok(ProvenanceGraph {
            nodes,
            roots,
            terminals,
            edge_count: total_edges,
            max_depth,
            gaps,
            components,
        })
    }

    /// Get all ancestor PIDs of a node (iterative BFS up the parent edges).
    pub fn ancestors(&self, pid: &str) -> Vec<String> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        if let Some(node) = self.nodes.get(pid) {
            for ppid in &node.parent_pids {
                queue.push_back(ppid.as_str());
            }
        }
        while let Some(current) = queue.pop_front() {
            if visited.insert(current.to_string()) {
                if let Some(node) = self.nodes.get(current) {
                    for ppid in &node.parent_pids {
                        queue.push_back(ppid.as_str());
                    }
                }
            }
        }
        visited.into_iter().collect()
    }

    /// Get all descendant PIDs of a node (iterative BFS down the child edges).
    pub fn descendants(&self, pid: &str) -> Vec<String> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        if let Some(node) = self.nodes.get(pid) {
            for cpid in &node.child_pids {
                queue.push_back(cpid.as_str());
            }
        }
        while let Some(current) = queue.pop_front() {
            if visited.insert(current.to_string()) {
                if let Some(node) = self.nodes.get(current) {
                    for cpid in &node.child_pids {
                        queue.push_back(cpid.as_str());
                    }
                }
            }
        }
        visited.into_iter().collect()
    }

    /// Whether the graph is fully connected (single component).
    pub fn is_connected(&self) -> bool {
        self.components.len() <= 1
    }

    /// Whether there are any gap nodes (incomplete provenance).
    pub fn has_gaps(&self) -> bool {
        !self.gaps.is_empty()
    }
}

/// Compute connected components via iterative undirected BFS.
fn compute_components(nodes: &HashMap<String, GraphNode>) -> Vec<Vec<String>> {
    let mut visited: HashSet<&str> = HashSet::new();
    let mut components = Vec::new();

    for pid in nodes.keys() {
        if visited.contains(pid.as_str()) {
            continue;
        }
        let mut component = Vec::new();
        let mut queue = VecDeque::new();
        queue.push_back(pid.as_str());
        while let Some(current) = queue.pop_front() {
            if !visited.insert(current) {
                continue;
            }
            component.push(current.to_string());
            if let Some(node) = nodes.get(current) {
                for ppid in &node.parent_pids {
                    queue.push_back(ppid.as_str());
                }
                for cpid in &node.child_pids {
                    queue.push_back(cpid.as_str());
                }
            }
        }
        components.push(component);
    }

    components
}
