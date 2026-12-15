//! Full verification engine tests: trust policy, completeness, consistency, verdict.

use mpp_core::{AxisState, HashAlg, TrustTier};
use mpp_crypto::SigningKey;
use mpp_envelope::{Envelope, ParentEdge, SourceInfo, Transform};
use mpp_lineage::limits::GraphLimits;
use mpp_lineage::verify::{build_and_verify, VerificationContext};
use mpp_verify::policy::{KeyEntry, KeyStatus, TrustPolicy};
use mpp_verify::verdict::evaluate;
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
    let mut env =
        Envelope::origin(content, "application/json", source(), HashAlg::Blake3).unwrap();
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
            relation: mpp_core::Relation::WasDerivedFrom,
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

fn enroll(policy: &mut TrustPolicy, sk: &SigningKey, identity: &str, tier: TrustTier) {
    policy.enroll(KeyEntry {
        kid: sk.kid(),
        identity: identity.into(),
        tier,
        verifying_key: sk.verifying_key(),
        status: KeyStatus::Active,
    });
}

// === T0: Unknown key ===

#[test]
fn unknown_key_gets_t0() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let content = json!({"x": 1});
    let env = origin(&sk, &content);

    let mut ctx = VerificationContext::new();
    ctx.add_content(&env.pid.0, content)
        .add_key(&env.pid.0, sk.verifying_key());

    let verified = build_and_verify(vec![env], &GraphLimits::default(), &ctx).unwrap();

    // Empty policy — no keys enrolled.
    let policy = TrustPolicy::new(1);
    let result = evaluate(&verified, &policy);

    assert_eq!(result.min_tier, TrustTier::T0Untrusted);
    for v in result.nodes.values() {
        assert_eq!(v.tier, TrustTier::T0Untrusted);
        assert!(v.crypto_ok()); // Crypto is fine, trust is not.
        assert!(matches!(v.trust, AxisState::Fail { .. }));
    }
}

// === T1: Known key ===

#[test]
fn known_key_gets_t1() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let content = json!({"x": 1});
    let env = origin(&sk, &content);

    let mut ctx = VerificationContext::new();
    ctx.add_content(&env.pid.0, content)
        .add_key(&env.pid.0, sk.verifying_key());

    let verified = build_and_verify(vec![env], &GraphLimits::default(), &ctx).unwrap();

    let mut policy = TrustPolicy::new(1);
    enroll(&mut policy, &sk, "test-origin", TrustTier::T1Known);

    let result = evaluate(&verified, &policy);

    assert_eq!(result.min_tier, TrustTier::T1Known);
    for v in result.nodes.values() {
        assert_eq!(v.tier, TrustTier::T1Known);
        assert!(v.trust.is_pass());
    }
}

// === T2: Verified provenance (complete graph, T2 key) ===

#[test]
fn complete_graph_with_t2_key_gets_t2() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let ca = json!({"a": 1});
    let cb = json!({"b": 2});

    let a = origin(&sk, &ca);
    let b = derived(&sk, &cb, vec![(&a, &ca)]);

    let mut ctx = VerificationContext::new();
    ctx.add_content(&a.pid.0, ca)
        .add_key(&a.pid.0, sk.verifying_key());
    ctx.add_content(&b.pid.0, cb)
        .add_key(&b.pid.0, sk.verifying_key());

    let verified = build_and_verify(vec![a, b], &GraphLimits::default(), &ctx).unwrap();

    let mut policy = TrustPolicy::new(1);
    enroll(&mut policy, &sk, "test", TrustTier::T2Anchored);

    let result = evaluate(&verified, &policy);

    // B's lineage is complete (traces to A with no gaps) and key is T2.
    for v in result.nodes.values() {
        assert_eq!(v.tier, TrustTier::T2Anchored);
        assert!(v.completeness.is_pass());
    }
    assert!(result.all_t2());
    assert!(result.all_crypto_ok);
    assert!(!result.has_gaps);
}

// === Incomplete provenance degrades completeness ===

#[test]
fn missing_parent_degrades_completeness() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let ca = json!({"a": 1});
    let cb = json!({"b": 2});

    let a = origin(&sk, &ca);
    let b = derived(&sk, &cb, vec![(&a, &ca)]);

    // Only provide B — A is a gap.
    let mut ctx = VerificationContext::new();
    ctx.add_content(&b.pid.0, cb.clone())
        .add_key(&b.pid.0, sk.verifying_key());

    let verified = build_and_verify(vec![b.clone()], &GraphLimits::default(), &ctx).unwrap();

    let mut policy = TrustPolicy::new(1);
    enroll(&mut policy, &sk, "test", TrustTier::T2Anchored);

    let result = evaluate(&verified, &policy);

    // B's completeness should be degraded (missing parent A).
    let b_verdict = &result.nodes[&b.pid.0];
    assert!(!b_verdict.completeness.is_pass());
    assert!(matches!(b_verdict.completeness, AxisState::Degraded { .. }));

    // Even with T2 key, missing parent prevents T2.
    // B gets T1 because crypto is ok and key is known, but completeness fails for T2.
    assert_eq!(b_verdict.tier, TrustTier::T1Known);
    assert!(result.has_gaps);
}

// === Revoked key ===

#[test]
fn revoked_key_gets_t0() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let content = json!({"x": 1});
    let env = origin(&sk, &content);

    let mut ctx = VerificationContext::new();
    ctx.add_content(&env.pid.0, content)
        .add_key(&env.pid.0, sk.verifying_key());

    let verified = build_and_verify(vec![env], &GraphLimits::default(), &ctx).unwrap();

    let mut policy = TrustPolicy::new(1);
    enroll(&mut policy, &sk, "test", TrustTier::T1Known);
    policy.revoke(&sk.kid(), None, "compromised".into());

    let result = evaluate(&verified, &policy);

    assert_eq!(result.min_tier, TrustTier::T0Untrusted);
    for v in result.nodes.values() {
        assert_eq!(v.tier, TrustTier::T0Untrusted);
        assert!(matches!(v.trust, AxisState::Fail { .. }));
    }
}

// === Key rotation ===

#[test]
fn rotated_key_gets_t0() {
    let sk_old = SigningKey::from_seed(&[1u8; 32]);
    let sk_new = SigningKey::from_seed(&[2u8; 32]);
    let content = json!({"x": 1});
    let env = origin(&sk_old, &content);

    let mut ctx = VerificationContext::new();
    ctx.add_content(&env.pid.0, content)
        .add_key(&env.pid.0, sk_old.verifying_key());

    let verified = build_and_verify(vec![env], &GraphLimits::default(), &ctx).unwrap();

    let mut policy = TrustPolicy::new(1);
    enroll(&mut policy, &sk_old, "old", TrustTier::T1Known);
    policy.rotate(
        &sk_old.kid(),
        KeyEntry {
            kid: sk_new.kid(),
            identity: "new".into(),
            tier: TrustTier::T1Known,
            verifying_key: sk_new.verifying_key(),
            status: KeyStatus::Active,
        },
        "2026-12-15T00:00:00Z".into(),
    );

    let result = evaluate(&verified, &policy);

    // Old key is rotated, so T0.
    assert_eq!(result.min_tier, TrustTier::T0Untrusted);
}

// === Cross-operator full graph ===

#[test]
fn cross_operator_full_verdict() {
    let sk1 = SigningKey::from_seed(&[1u8; 32]);
    let sk2 = SigningKey::from_seed(&[2u8; 32]);
    let sk3 = SigningKey::from_seed(&[3u8; 32]);

    let ca = json!({"from": "op1"});
    let cb = json!({"from": "op2"});
    let cd = json!({"merged": true});

    let a = origin(&sk1, &ca);
    let b = origin(&sk2, &cb);
    let d = derived(&sk3, &cd, vec![(&a, &ca), (&b, &cb)]);

    let mut ctx = VerificationContext::new();
    ctx.add_content(&a.pid.0, ca)
        .add_key(&a.pid.0, sk1.verifying_key());
    ctx.add_content(&b.pid.0, cb)
        .add_key(&b.pid.0, sk2.verifying_key());
    ctx.add_content(&d.pid.0, cd)
        .add_key(&d.pid.0, sk3.verifying_key());

    let verified =
        build_and_verify(vec![a, b, d], &GraphLimits::default(), &ctx).unwrap();

    let mut policy = TrustPolicy::new(1);
    enroll(&mut policy, &sk1, "operator1", TrustTier::T1Known);
    enroll(&mut policy, &sk2, "operator2", TrustTier::T1Known);
    enroll(&mut policy, &sk3, "operator3", TrustTier::T1Known);

    let result = evaluate(&verified, &policy);

    assert!(result.all_t1());
    assert!(result.all_crypto_ok);
    assert!(!result.has_gaps);
    assert!(result.consistency.consistent);
    assert_eq!(result.completeness.score, 1.0);
}

// === One untrusted ancestor lowers the graph ===

#[test]
fn one_untrusted_ancestor_lowers_graph_tier() {
    let sk1 = SigningKey::from_seed(&[1u8; 32]);
    let sk2 = SigningKey::from_seed(&[2u8; 32]);

    let ca = json!({"a": 1});
    let cb = json!({"b": 2});

    let a = origin(&sk1, &ca);
    let b = derived(&sk2, &cb, vec![(&a, &ca)]);

    let mut ctx = VerificationContext::new();
    ctx.add_content(&a.pid.0, ca)
        .add_key(&a.pid.0, sk1.verifying_key());
    ctx.add_content(&b.pid.0, cb)
        .add_key(&b.pid.0, sk2.verifying_key());

    let verified =
        build_and_verify(vec![a, b], &GraphLimits::default(), &ctx).unwrap();

    // Only enroll sk2, not sk1 — A is untrusted.
    let mut policy = TrustPolicy::new(1);
    enroll(&mut policy, &sk2, "b-operator", TrustTier::T1Known);

    let result = evaluate(&verified, &policy);

    // A is T0 (unknown key), B is T1 (known key).
    // Graph min tier is T0.
    assert_eq!(result.min_tier, TrustTier::T0Untrusted);
    assert!(!result.all_t1());
}

// === Completeness score ===

#[test]
fn completeness_score_reflects_gaps() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let ca = json!({"a": 1});
    let cb = json!({"b": 2});
    let cc = json!({"c": 3});

    let a = origin(&sk, &ca);
    let b = derived(&sk, &cb, vec![(&a, &ca)]);
    // C derives from A (provided) — but we won't provide A.
    let c_origin_missing = origin(&sk, &cc);
    let c = derived(&sk, &json!({"d": 4}), vec![(&c_origin_missing, &cc)]);

    // Provide: a, b (complete chain), c (missing parent c_origin_missing).
    let mut ctx = VerificationContext::new();
    ctx.add_content(&a.pid.0, ca)
        .add_key(&a.pid.0, sk.verifying_key());
    ctx.add_content(&b.pid.0, cb)
        .add_key(&b.pid.0, sk.verifying_key());
    ctx.add_content(&c.pid.0, json!({"d": 4}))
        .add_key(&c.pid.0, sk.verifying_key());

    let verified =
        build_and_verify(vec![a, b, c], &GraphLimits::default(), &ctx).unwrap();

    let policy = TrustPolicy::new(1);
    let result = evaluate(&verified, &policy);

    // A and B are complete (origin + complete chain). C is incomplete.
    // Score should be 2/3.
    assert!(result.completeness.score > 0.6 && result.completeness.score < 0.7);
    assert_eq!(result.completeness.complete_count, 2);
    assert_eq!(result.completeness.incomplete_count, 1);
}
