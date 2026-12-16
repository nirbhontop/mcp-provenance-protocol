//! Adversarial test suite: attacks against the lineage DAG and verification engine.
//! Covers the 20 attack classes specified in the protocol requirements.

use mpp_core::{AxisState, Digest, HashAlg, Relation};
use mpp_crypto::SigningKey;
use mpp_envelope::{Envelope, Limits, ParentEdge, SourceInfo, Transform};
use mpp_lineage::dag::ProvenanceGraph;
use mpp_lineage::limits::GraphLimits;
use mpp_lineage::verify::{build_and_verify, VerificationContext};
use serde_json::json;

fn source() -> SourceInfo {
    SourceInfo {
        origin_id: "test".into(),
        source_version: "v1".into(),
        observed_at: "2026-12-15T00:00:00Z".into(),
    }
}

fn sign(env: &mut Envelope, sk: &SigningKey) {
    env.sign(sk).unwrap();
}

fn origin(sk: &SigningKey, content: &serde_json::Value) -> Envelope {
    let mut env = Envelope::origin(content, "application/json", source(), HashAlg::Blake3).unwrap();
    sign(&mut env, sk);
    env
}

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
            relation: Relation::WasDerivedFrom,
            field: None,
            parent_field: None,
        })
        .collect();
    let transform = Transform {
        descriptor: "test".into(),
        actor: sk.signer_id(),
        performed_at: "2026-12-15T00:00:01Z".into(),
        parents: parent_edges,
    };
    let mut env =
        Envelope::derived(content, "application/json", transform, HashAlg::Blake3).unwrap();
    sign(&mut env, sk);
    env
}

// === 1. Invalid signatures ===

#[test]
fn adv_01_invalid_signature_detected() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let content = json!({"x": 1});
    let mut env = origin(&sk, &content);

    // Corrupt the JWS signature.
    if let Some(sig) = env.sig.as_mut() {
        sig.jws = "AAAA..BBBB".into();
    }

    let vk = sk.verifying_key();
    let auth = env.verify_authenticity(&vk);
    assert!(matches!(auth, AxisState::Fail { .. }));
}

// === 2. Modified content after signing ===

#[test]
fn adv_02_modified_content_detected() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let content = json!({"x": 1});
    let env = origin(&sk, &content);

    let tampered = json!({"x": 2});
    let integ = env.verify_integrity(&tampered);
    assert!(matches!(integ, AxisState::Fail { .. }));
}

// === 3. Modified parent references ===

#[test]
fn adv_03_modified_parent_reference_detected() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let ca = json!({"a": 1});
    let cb = json!({"b": 2});

    let a = origin(&sk, &ca);

    // Create B with a fake parent digest.
    let fake_digest = Digest::new(HashAlg::Blake3, vec![0xDE; 32]).unwrap();
    let transform = Transform {
        descriptor: "attack".into(),
        actor: sk.signer_id(),
        performed_at: "2026-12-15T00:00:01Z".into(),
        parents: vec![ParentEdge {
            pid: a.pid.clone(),
            content_digest: fake_digest,
            relation: Relation::WasDerivedFrom,
            field: None,
            parent_field: None,
        }],
    };
    let mut b = Envelope::derived(&cb, "application/json", transform, HashAlg::Blake3).unwrap();
    sign(&mut b, &sk);

    let ctx = VerificationContext::new();
    let result = build_and_verify(vec![a, b], &GraphLimits::default(), &ctx).unwrap();
    assert_eq!(result.verification.edges_failed, 1);
}

// === 4. Missing ancestors ===

#[test]
fn adv_04_missing_ancestors_create_gaps() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let ca = json!({"a": 1});
    let cb = json!({"b": 2});

    let a = origin(&sk, &ca);
    let b = derived(&sk, &cb, vec![(&a, &ca)]);

    // Only provide B.
    let result = build_and_verify(
        vec![b],
        &GraphLimits::default(),
        &VerificationContext::new(),
    )
    .unwrap();
    assert!(result.graph.has_gaps());
    assert_eq!(result.verification.edges_missing_parent, 1);
}

// === 5. Cyclic graphs ===

#[test]
fn adv_05_cyclic_graph_rejected() {
    // Manually construct envelopes that form a cycle: A->B, B->A.
    let sk = SigningKey::from_seed(&[1u8; 32]);

    // Create fake PIDs that reference each other.
    let pid_a = "mpp:obj:aaaa".to_string();
    let pid_b = "mpp:obj:bbbb".to_string();
    let fake_digest_a = Digest::new(HashAlg::Blake3, vec![0xAA; 32]).unwrap();
    let fake_digest_b = Digest::new(HashAlg::Blake3, vec![0xBB; 32]).unwrap();

    // A references B as parent.
    let transform_a = Transform {
        descriptor: "cycle-a".into(),
        actor: sk.signer_id(),
        performed_at: "2026-12-15T00:00:00Z".into(),
        parents: vec![ParentEdge {
            pid: mpp_core::ProvenanceId::new(&pid_b),
            content_digest: fake_digest_b.clone(),
            relation: Relation::WasDerivedFrom,
            field: None,
            parent_field: None,
        }],
    };
    let mut env_a = Envelope::derived(
        &json!({"a": 1}),
        "application/json",
        transform_a,
        HashAlg::Blake3,
    )
    .unwrap();
    // Override the auto-generated PID.
    env_a.pid = mpp_core::ProvenanceId::new(&pid_a);
    sign(&mut env_a, &sk);

    // B references A as parent.
    let transform_b = Transform {
        descriptor: "cycle-b".into(),
        actor: sk.signer_id(),
        performed_at: "2026-12-15T00:00:00Z".into(),
        parents: vec![ParentEdge {
            pid: mpp_core::ProvenanceId::new(&pid_a),
            content_digest: fake_digest_a,
            relation: Relation::WasDerivedFrom,
            field: None,
            parent_field: None,
        }],
    };
    let mut env_b = Envelope::derived(
        &json!({"b": 2}),
        "application/json",
        transform_b,
        HashAlg::Blake3,
    )
    .unwrap();
    env_b.pid = mpp_core::ProvenanceId::new(&pid_b);
    sign(&mut env_b, &sk);

    let result = ProvenanceGraph::build(vec![env_a, env_b], &GraphLimits::default());
    assert!(matches!(
        result,
        Err(mpp_lineage::LineageError::CycleDetected { .. })
    ));
}

// === 6. Duplicate nodes ===

#[test]
fn adv_06_duplicate_nodes_rejected() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let content = json!({"x": 1});
    let env = origin(&sk, &content);
    let result = ProvenanceGraph::build(vec![env.clone(), env], &GraphLimits::default());
    assert!(matches!(
        result,
        Err(mpp_lineage::LineageError::DuplicateNode { .. })
    ));
}

// === 7. Conflicting parent claims ===
// (Tested at the mpp-verify level via consistency checks)

// === 8. Revoked keys ===
// (Tested in mpp-verify/tests/verify_tests.rs)

// === 9. Unknown keys ===

#[test]
fn adv_09_unknown_key_no_authenticity() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let other_vk = SigningKey::from_seed(&[2u8; 32]).verifying_key();
    let content = json!({"x": 1});
    let env = origin(&sk, &content);

    // Verify with wrong key.
    let auth = env.verify_authenticity(&other_vk);
    assert!(matches!(auth, AxisState::Fail { .. }));
}

// === 10. Key substitution ===

#[test]
fn adv_10_key_substitution_detected() {
    // Attacker signs with their key but tries to present it as another's.
    let victim_sk = SigningKey::from_seed(&[1u8; 32]);
    let attacker_sk = SigningKey::from_seed(&[2u8; 32]);
    let content = json!({"secret": "data"});

    // Attacker signs.
    let env = origin(&attacker_sk, &content);

    // Verifier uses victim's key — kid mismatch detected before signature math.
    let auth = env.verify_authenticity(&victim_sk.verifying_key());
    assert!(matches!(auth, AxisState::Fail { .. }));
}

// === 11. Malformed canonical JSON ===

#[test]
fn adv_11_malformed_json_rejected() {
    let result = Envelope::from_json_slice(b"not json at all", &Limits::default());
    assert!(result.is_err());

    let result = Envelope::from_json_slice(b"{\"mpp\": \"0.1\"}", &Limits::default());
    assert!(result.is_err()); // Missing required fields.
}

// === 12. Unicode edge cases (JCS) ===

#[test]
fn adv_12_unicode_content_digest_stable() {
    let sk = SigningKey::from_seed(&[1u8; 32]);

    // Content with Unicode.
    let content = json!({"emoji": "🔥", "cjk": "日本語", "rtl": "عربي"});
    let env = origin(&sk, &content);

    // Verify integrity with same content (different key order shouldn't matter).
    let reordered = json!({"rtl": "عربي", "emoji": "🔥", "cjk": "日本語"});
    assert!(env.verify_integrity(&reordered).is_pass());

    // Different Unicode content should fail.
    let different = json!({"emoji": "🔥", "cjk": "中文", "rtl": "عربي"});
    assert!(matches!(
        env.verify_integrity(&different),
        AxisState::Fail { .. }
    ));
}

// === 13. Oversized envelopes ===

#[test]
fn adv_13_oversized_envelope_rejected() {
    let tiny = Limits {
        max_envelope_bytes: 10,
        ..Limits::default()
    };
    let result = Envelope::from_json_slice(b"{\"mpp\":\"0.1\",\"long\":\"data\"}", &tiny);
    assert!(result.is_err());
}

// === 14. Extremely deep graphs ===

#[test]
fn adv_14_deep_graph_bounded() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let limits = GraphLimits {
        max_depth: 5,
        ..GraphLimits::default()
    };

    // Build a chain of depth 6.
    let mut envs = Vec::new();
    let c0 = json!({"n": 0});
    envs.push(origin(&sk, &c0));

    for i in 1..=6 {
        let prev_content = json!({"n": i - 1});
        let content = json!({"n": i});
        let prev = &envs[i - 1];
        envs.push(derived(&sk, &content, vec![(prev, &prev_content)]));
    }

    let result = ProvenanceGraph::build(envs, &limits);
    assert!(matches!(
        result,
        Err(mpp_lineage::LineageError::LimitExceeded {
            what: "graph depth",
            ..
        })
    ));
}

// === 15. Extremely wide graphs ===

#[test]
fn adv_15_wide_graph_bounded() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let limits = GraphLimits {
        max_parents_per_node: 3,
        ..GraphLimits::default()
    };

    // Create 4 origins.
    let origins: Vec<(serde_json::Value, Envelope)> = (0..4)
        .map(|i| {
            let c = json!({"origin": i});
            let e = origin(&sk, &c);
            (c, e)
        })
        .collect();

    // Create a node with 4 parents (exceeds limit of 3).
    let parent_edges: Vec<ParentEdge> = origins
        .iter()
        .map(|(_, e)| ParentEdge {
            pid: e.pid.clone(),
            content_digest: e.object.content.digest.clone(),
            relation: Relation::WasDerivedFrom,
            field: None,
            parent_field: None,
        })
        .collect();

    let transform = Transform {
        descriptor: "wide".into(),
        actor: sk.signer_id(),
        performed_at: "2026-12-15T00:00:01Z".into(),
        parents: parent_edges,
    };
    let mut wide = Envelope::derived(
        &json!({"wide": true}),
        "application/json",
        transform,
        HashAlg::Blake3,
    )
    .unwrap();
    sign(&mut wide, &sk);

    let mut all: Vec<Envelope> = origins.into_iter().map(|(_, e)| e).collect();
    all.push(wide);

    let result = ProvenanceGraph::build(all, &limits);
    assert!(matches!(
        result,
        Err(mpp_lineage::LineageError::LimitExceeded {
            what: "parents per node",
            ..
        })
    ));
}

// === 16. Resource-exhaustion attempts ===

#[test]
fn adv_16_node_count_limit_enforced() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let limits = GraphLimits {
        max_nodes: 5,
        ..GraphLimits::default()
    };

    let envs: Vec<Envelope> = (0..6).map(|i| origin(&sk, &json!({"n": i}))).collect();

    let result = ProvenanceGraph::build(envs, &limits);
    assert!(matches!(
        result,
        Err(mpp_lineage::LineageError::LimitExceeded { what: "nodes", .. })
    ));
}

// === 17. Invalid trust-policy versions ===
// (Tested at mpp-verify level)

// === 18. Partial provenance disclosure ===

#[test]
fn adv_18_partial_disclosure_detected() {
    // A -> B -> C, but only B and C are provided. A is a gap.
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let ca = json!({"a": 1});
    let cb = json!({"b": 2});
    let cc = json!({"c": 3});

    let a = origin(&sk, &ca);
    let b = derived(&sk, &cb, vec![(&a, &ca)]);
    let c = derived(&sk, &cc, vec![(&b, &cb)]);

    // Withhold A.
    let result = build_and_verify(
        vec![b, c],
        &GraphLimits::default(),
        &VerificationContext::new(),
    )
    .unwrap();

    assert!(result.graph.has_gaps());
    assert_eq!(result.graph.gaps.len(), 1);
    assert_eq!(result.verification.edges_missing_parent, 1);
}

// === 19. Conflicting provenance roots ===

#[test]
fn adv_19_disconnected_components_detected() {
    // Two independent origin chains — no connection.
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let a = origin(&sk, &json!({"chain": "A"}));
    let b = origin(&sk, &json!({"chain": "B"}));

    let graph = ProvenanceGraph::build(vec![a, b], &GraphLimits::default()).unwrap();
    assert!(!graph.is_connected());
    assert_eq!(graph.components.len(), 2);
}

// === 20. Cross-implementation disagreement ===
// (Tested via the TypeScript conformance suite — shared vectors, identical results)
