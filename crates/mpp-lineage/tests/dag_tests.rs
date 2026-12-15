//! Tests for the provenance DAG: construction, structural analysis, edge verification,
//! bounded processing, and adversarial inputs.

use mpp_core::HashAlg;
use mpp_crypto::SigningKey;
use mpp_envelope::{Envelope, ParentEdge, SourceInfo, Transform};
use mpp_lineage::dag::{GapKind, NodeKind};
use mpp_lineage::limits::GraphLimits;
use mpp_lineage::verify::{build_and_verify, VerificationContext};
use mpp_lineage::ProvenanceGraph;
use serde_json::json;

fn source() -> SourceInfo {
    SourceInfo {
        origin_id: "test-origin".into(),
        source_version: "v1".into(),
        observed_at: "2026-12-15T00:00:00Z".into(),
    }
}

fn sign(env: &mut Envelope, sk: &SigningKey) {
    env.sign(sk).unwrap();
}

/// Build a simple origin envelope.
fn origin(sk: &SigningKey, content: &serde_json::Value) -> Envelope {
    let mut env =
        Envelope::origin(content, "application/json", source(), HashAlg::Blake3).unwrap();
    sign(&mut env, sk);
    env
}

/// Build a derived envelope with given parents.
fn derived(
    sk: &SigningKey,
    content: &serde_json::Value,
    parents: Vec<(&Envelope, &serde_json::Value)>,
) -> Envelope {
    let parent_edges: Vec<ParentEdge> = parents
        .iter()
        .map(|(env, _)| ParentEdge {
            pid: env.pid.clone(),
            content_digest: env.object.content.digest.clone(),
            relation: mpp_core::Relation::WasDerivedFrom,
            field: None,
            parent_field: None,
        })
        .collect();

    let transform = Transform {
        descriptor: "test-transform".into(),
        actor: sk.signer_id(),
        performed_at: "2026-12-15T00:00:01Z".into(),
        parents: parent_edges,
    };

    let mut env =
        Envelope::derived(content, "application/json", transform, HashAlg::Blake3).unwrap();
    sign(&mut env, sk);
    env
}

// === Basic graph construction ===

#[test]
fn single_origin_builds_graph() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let content = json!({"data": "hello"});
    let env = origin(&sk, &content);

    let graph = ProvenanceGraph::build(vec![env.clone()], &GraphLimits::default()).unwrap();

    assert_eq!(graph.nodes.len(), 1);
    assert_eq!(graph.roots.len(), 1);
    assert_eq!(graph.terminals.len(), 1);
    assert_eq!(graph.edge_count, 0);
    assert_eq!(graph.max_depth, 0);
    assert!(!graph.has_gaps());
    assert!(graph.is_connected());
}

#[test]
fn linear_chain_a_to_b_to_c() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let ca = json!({"step": "a"});
    let cb = json!({"step": "b"});
    let cc = json!({"step": "c"});

    let a = origin(&sk, &ca);
    let b = derived(&sk, &cb, vec![(&a, &ca)]);
    let c = derived(&sk, &cc, vec![(&b, &cb)]);

    let graph = ProvenanceGraph::build(vec![a, b, c], &GraphLimits::default()).unwrap();

    assert_eq!(graph.nodes.len(), 3);
    assert_eq!(graph.roots.len(), 1);
    assert_eq!(graph.terminals.len(), 1);
    assert_eq!(graph.edge_count, 2);
    assert_eq!(graph.max_depth, 2);
    assert!(!graph.has_gaps());
}

#[test]
fn multi_parent_derivation() {
    // D derives from both A and B (the core MPP use case).
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let ca = json!({"issue": 42});
    let cb = json!({"classification": "high"});
    let cd = json!({"assessment": "critical", "issue": 42, "priority": "high"});

    let a = origin(&sk, &ca);
    let b = origin(&sk, &cb);
    let d = derived(&sk, &cd, vec![(&a, &ca), (&b, &cb)]);

    let graph = ProvenanceGraph::build(vec![a, b, d.clone()], &GraphLimits::default()).unwrap();

    assert_eq!(graph.nodes.len(), 3);
    assert_eq!(graph.roots.len(), 2); // A and B are both roots
    assert_eq!(graph.terminals.len(), 1); // D is the only terminal
    assert_eq!(graph.edge_count, 2);
    assert_eq!(graph.max_depth, 1);

    // D's node should have 2 parents
    let d_node = &graph.nodes[d.pid.as_str()];
    assert_eq!(d_node.parent_pids.len(), 2);
}

#[test]
fn diamond_graph() {
    // A -> B -> D, A -> C -> D (diamond shape).
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let ca = json!({"a": 1});
    let cb = json!({"b": 2});
    let cc = json!({"c": 3});
    let cd = json!({"d": 4});

    let a = origin(&sk, &ca);
    let b = derived(&sk, &cb, vec![(&a, &ca)]);
    let c = derived(&sk, &cc, vec![(&a, &ca)]);
    let d = derived(&sk, &cd, vec![(&b, &cb), (&c, &cc)]);

    let graph = ProvenanceGraph::build(vec![a, b, c, d], &GraphLimits::default()).unwrap();

    assert_eq!(graph.nodes.len(), 4);
    assert_eq!(graph.roots.len(), 1);
    assert_eq!(graph.terminals.len(), 1);
    assert_eq!(graph.edge_count, 4);
    assert_eq!(graph.max_depth, 2);
    assert!(graph.is_connected());
}

// === Gap detection ===

#[test]
fn missing_parent_creates_gap() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let ca = json!({"a": 1});
    let cb = json!({"b": 2});

    let a = origin(&sk, &ca);
    let b = derived(&sk, &cb, vec![(&a, &ca)]);

    // Only provide B, not A — A becomes a gap.
    let graph = ProvenanceGraph::build(vec![b], &GraphLimits::default()).unwrap();

    assert_eq!(graph.nodes.len(), 2); // B + gap for A
    assert!(graph.has_gaps());
    assert_eq!(graph.gaps.len(), 1);

    let gap_node = &graph.nodes[&graph.gaps[0]];
    assert!(matches!(gap_node.kind, NodeKind::Gap(GapKind::Absent)));
}

// === Cross-operator edges ===

#[test]
fn cross_operator_multi_parent() {
    // Two different signers produce origins; a third derives from both.
    let sk1 = SigningKey::from_seed(&[1u8; 32]);
    let sk2 = SigningKey::from_seed(&[2u8; 32]);
    let sk3 = SigningKey::from_seed(&[3u8; 32]);

    let ca = json!({"from": "operator1"});
    let cb = json!({"from": "operator2"});
    let cd = json!({"merged": true});

    let a = origin(&sk1, &ca);
    let b = origin(&sk2, &cb);
    let d = derived(&sk3, &cd, vec![(&a, &ca), (&b, &cb)]);

    let graph = ProvenanceGraph::build(vec![a, b, d], &GraphLimits::default()).unwrap();

    assert_eq!(graph.nodes.len(), 3);
    assert!(!graph.has_gaps());
}

// === Traversal ===

#[test]
fn ancestors_and_descendants() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let ca = json!({"a": 1});
    let cb = json!({"b": 2});
    let cc = json!({"c": 3});

    let a = origin(&sk, &ca);
    let b = derived(&sk, &cb, vec![(&a, &ca)]);
    let c = derived(&sk, &cc, vec![(&b, &cb)]);

    let a_pid = a.pid.as_str().to_string();
    let b_pid = b.pid.as_str().to_string();
    let c_pid = c.pid.as_str().to_string();

    let graph = ProvenanceGraph::build(vec![a, b, c], &GraphLimits::default()).unwrap();

    // C's ancestors should be B and A.
    let c_ancestors = graph.ancestors(&c_pid);
    assert_eq!(c_ancestors.len(), 2);
    assert!(c_ancestors.contains(&a_pid));
    assert!(c_ancestors.contains(&b_pid));

    // A's descendants should be B and C.
    let a_descendants = graph.descendants(&a_pid);
    assert_eq!(a_descendants.len(), 2);
    assert!(a_descendants.contains(&b_pid));
    assert!(a_descendants.contains(&c_pid));

    // A has no ancestors.
    assert_eq!(graph.ancestors(&a_pid).len(), 0);
    // C has no descendants.
    assert_eq!(graph.descendants(&c_pid).len(), 0);
}

// === Edge verification ===

#[test]
fn edge_verification_passes_for_valid_graph() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let vk = sk.verifying_key();
    let ca = json!({"a": 1});
    let cb = json!({"b": 2});

    let a = origin(&sk, &ca);
    let b = derived(&sk, &cb, vec![(&a, &ca)]);

    let a_pid = a.pid.as_str().to_string();
    let b_pid = b.pid.as_str().to_string();

    let mut ctx = VerificationContext::new();
    ctx.add_content(&a_pid, ca);
    ctx.add_content(&b_pid, cb);
    ctx.add_key(&a_pid, vk.clone());
    ctx.add_key(&b_pid, vk);

    let result = build_and_verify(vec![a, b], &GraphLimits::default(), &ctx).unwrap();

    assert_eq!(result.verification.edges_passed, 1);
    assert_eq!(result.verification.edges_failed, 0);
    assert_eq!(result.verification.edges_missing_parent, 0);

    // All nodes should have passing authenticity and integrity.
    for state in result.verification.node_authenticity.values() {
        assert!(state.is_pass());
    }
    for state in result.verification.node_integrity.values() {
        assert!(state.is_pass());
    }
}

#[test]
fn edge_verification_detects_digest_mismatch() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let ca = json!({"a": 1});
    let cb = json!({"b": 2});

    let a = origin(&sk, &ca);

    // Manually create B with a WRONG parent digest.
    let wrong_digest = mpp_core::Digest::new(mpp_core::HashAlg::Blake3, vec![0xFFu8; 32]).unwrap();
    let transform = Transform {
        descriptor: "bad-edge".into(),
        actor: sk.signer_id(),
        performed_at: "2026-12-15T00:00:01Z".into(),
        parents: vec![ParentEdge {
            pid: a.pid.clone(),
            content_digest: wrong_digest,
            relation: mpp_core::Relation::WasDerivedFrom,
            field: None,
            parent_field: None,
        }],
    };
    let mut b = Envelope::derived(&cb, "application/json", transform, HashAlg::Blake3).unwrap();
    sign(&mut b, &sk);

    let ctx = VerificationContext::new();
    let result = build_and_verify(vec![a, b], &GraphLimits::default(), &ctx).unwrap();

    assert_eq!(result.verification.edges_failed, 1);
    assert_eq!(result.verification.edges_passed, 0);
}

#[test]
fn edge_verification_reports_missing_parent() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let ca = json!({"a": 1});
    let cb = json!({"b": 2});

    let a = origin(&sk, &ca);
    let b = derived(&sk, &cb, vec![(&a, &ca)]);

    // Only provide B — A is a gap.
    let ctx = VerificationContext::new();
    let result = build_and_verify(vec![b], &GraphLimits::default(), &ctx).unwrap();

    assert_eq!(result.verification.edges_missing_parent, 1);
    assert_eq!(result.verification.edges_passed, 0);
}

// === Adversarial: bounds enforcement ===

#[test]
fn rejects_too_many_nodes() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let limits = GraphLimits {
        max_nodes: 2,
        ..GraphLimits::default()
    };

    let envs: Vec<Envelope> = (0..3)
        .map(|i| origin(&sk, &json!({"n": i})))
        .collect();

    let result = ProvenanceGraph::build(envs, &limits);
    assert!(matches!(
        result,
        Err(mpp_lineage::LineageError::LimitExceeded { what: "nodes", .. })
    ));
}

#[test]
fn rejects_too_many_parents_per_node() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let limits = GraphLimits {
        max_parents_per_node: 1,
        ..GraphLimits::default()
    };

    let ca = json!({"a": 1});
    let cb = json!({"b": 2});
    let cc = json!({"c": 3});

    let a = origin(&sk, &ca);
    let b = origin(&sk, &cb);
    // C has 2 parents but limit is 1.
    let c = derived(&sk, &cc, vec![(&a, &ca), (&b, &cb)]);

    let result = ProvenanceGraph::build(vec![a, b, c], &limits);
    assert!(matches!(
        result,
        Err(mpp_lineage::LineageError::LimitExceeded {
            what: "parents per node",
            ..
        })
    ));
}

#[test]
fn rejects_excessive_depth() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let limits = GraphLimits {
        max_depth: 2,
        ..GraphLimits::default()
    };

    // Build a chain of depth 3: A -> B -> C -> D.
    let ca = json!({"n": 0});
    let cb = json!({"n": 1});
    let cc = json!({"n": 2});
    let cd = json!({"n": 3});

    let a = origin(&sk, &ca);
    let b = derived(&sk, &cb, vec![(&a, &ca)]);
    let c = derived(&sk, &cc, vec![(&b, &cb)]);
    let d = derived(&sk, &cd, vec![(&c, &cc)]);

    let result = ProvenanceGraph::build(vec![a, b, c, d], &limits);
    assert!(matches!(
        result,
        Err(mpp_lineage::LineageError::LimitExceeded {
            what: "graph depth",
            ..
        })
    ));
}

// === Adversarial: duplicate detection ===

#[test]
fn rejects_duplicate_pid() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let content = json!({"same": "content"});
    let env = origin(&sk, &content);

    // Two envelopes with the same PID (same content = same content-addressed PID).
    let result = ProvenanceGraph::build(vec![env.clone(), env], &GraphLimits::default());
    assert!(matches!(
        result,
        Err(mpp_lineage::LineageError::DuplicateNode { .. })
    ));
}

// === Connected components ===

#[test]
fn disconnected_graph_detected() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let ca = json!({"a": 1});
    let cb = json!({"b": 2});

    // Two independent origins — disconnected.
    let a = origin(&sk, &ca);
    let b = origin(&sk, &cb);

    let graph = ProvenanceGraph::build(vec![a, b], &GraphLimits::default()).unwrap();

    assert!(!graph.is_connected());
    assert_eq!(graph.components.len(), 2);
}

// === The full "README example" graph ===

#[test]
fn readme_example_full_graph() {
    // A (GitHub Issue) -> B (Parsed) -> C (Classified), {B, C} -> D (Assessment) -> E (Response)
    let sk_github = SigningKey::from_seed(&[10u8; 32]);
    let sk_parser = SigningKey::from_seed(&[20u8; 32]);
    let sk_clf = SigningKey::from_seed(&[30u8; 32]);
    let sk_assess = SigningKey::from_seed(&[40u8; 32]);
    let sk_agent = SigningKey::from_seed(&[50u8; 32]);

    let ca = json!({"issue": 42, "title": "Widget overheats", "state": "open"});
    let cb = json!({"parsed_issue": 42, "labels": ["bug", "hardware"]});
    let cc = json!({"priority": "high", "confidence": 0.92});
    let cd = json!({"assessment": "critical hardware bug", "issue": 42, "priority": "high"});
    let ce = json!({"response": "We'll investigate the overheating issue immediately."});

    let a = origin(&sk_github, &ca);
    let b = derived(&sk_parser, &cb, vec![(&a, &ca)]);
    let c = derived(&sk_clf, &cc, vec![(&b, &cb)]);
    let d = derived(&sk_assess, &cd, vec![(&b, &cb), (&c, &cc)]); // multi-parent!
    let e = derived(&sk_agent, &ce, vec![(&d, &cd)]);

    let a_pid = a.pid.as_str().to_string();
    let d_pid = d.pid.as_str().to_string();
    let e_pid = e.pid.as_str().to_string();

    let mut ctx = VerificationContext::new();
    ctx.add_content(&a.pid.0, ca)
        .add_key(&a.pid.0, sk_github.verifying_key());
    ctx.add_content(&b.pid.0, cb)
        .add_key(&b.pid.0, sk_parser.verifying_key());
    ctx.add_content(&c.pid.0, cc)
        .add_key(&c.pid.0, sk_clf.verifying_key());
    ctx.add_content(&d.pid.0, cd)
        .add_key(&d.pid.0, sk_assess.verifying_key());
    ctx.add_content(&e.pid.0, ce)
        .add_key(&e.pid.0, sk_agent.verifying_key());

    let result =
        build_and_verify(vec![a, b, c, d, e], &GraphLimits::default(), &ctx).unwrap();

    let g = &result.graph;
    assert_eq!(g.nodes.len(), 5);
    assert_eq!(g.roots.len(), 1); // A
    assert_eq!(g.terminals.len(), 1); // E
    assert_eq!(g.edge_count, 5); // A->B, B->C, B->D, C->D, D->E
    assert_eq!(g.max_depth, 4); // A(0) -> B(1) -> C(2) -> D(3) -> E(4)
    assert!(!g.has_gaps());
    assert!(g.is_connected());

    // Verify D has 2 parents.
    assert_eq!(g.nodes[&d_pid].parent_pids.len(), 2);

    // Verify all edges passed.
    assert_eq!(result.verification.edges_passed, 5);
    assert_eq!(result.verification.edges_failed, 0);
    assert_eq!(result.verification.edges_missing_parent, 0);

    // Verify all authenticity/integrity passed.
    for state in result.verification.node_authenticity.values() {
        assert!(state.is_pass(), "authenticity should pass: {:?}", state);
    }
    for state in result.verification.node_integrity.values() {
        assert!(state.is_pass(), "integrity should pass: {:?}", state);
    }

    // E's ancestors should be all 4 other nodes.
    let e_ancestors = g.ancestors(&e_pid);
    assert_eq!(e_ancestors.len(), 4);

    // A's descendants should be all 4 other nodes.
    let a_descendants = g.descendants(&a_pid);
    assert_eq!(a_descendants.len(), 4);
}
