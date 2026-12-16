//! Phase 3 acceptance test: produce and verify a single signed origin envelope end to end,
//! and confirm the crypto axes fail on tampering (Challenge D) and forgery.

use mpp_core::{AxisState, HashAlg};
use mpp_crypto::SigningKey;
use mpp_envelope::{Envelope, Limits, SourceInfo};
use serde_json::json;

fn sample_source() -> SourceInfo {
    SourceInfo {
        origin_id: "github.com/acme/widgets#issue/42".into(),
        source_version: "etag:\"abc123\"".into(),
        observed_at: "2026-12-13T10:00:00Z".into(),
    }
}

fn sample_content() -> serde_json::Value {
    json!({
        "issue": 42,
        "title": "Widget overheats",
        "labels": ["bug", "hardware"],
        "state": "open"
    })
}

#[test]
fn origin_envelope_signs_and_verifies() {
    let sk = SigningKey::from_seed(&[42u8; 32]);
    let content = sample_content();

    let mut env = Envelope::origin(
        &content,
        "application/json",
        sample_source(),
        HashAlg::Blake3,
    )
    .unwrap();
    env.sign(&sk).unwrap();

    // Serialize, then parse back under bounded limits (round-trip through the wire form).
    let wire = env.to_json().unwrap();
    let parsed = Envelope::from_json_slice(wire.as_bytes(), &Limits::default()).unwrap();
    assert_eq!(
        parsed, env,
        "envelope must round-trip through JSON unchanged"
    );

    let vk = sk.verifying_key();
    let verdict = parsed.object_verdict(&vk, &content);

    assert!(
        verdict.integrity.is_pass(),
        "integrity: {:?}",
        verdict.integrity
    );
    assert!(
        verdict.authenticity.is_pass(),
        "authenticity: {:?}",
        verdict.authenticity
    );
    assert!(
        verdict.freshness.is_pass(),
        "freshness should pass (version present)"
    );
    // Honesty: axes needing the DAG/policy are NOT claimed here.
    assert_eq!(verdict.trust, AxisState::NotApplicable);
    assert_eq!(verdict.completeness, AxisState::NotApplicable);
    assert_eq!(verdict.consistency, AxisState::NotApplicable);
    assert!(verdict.crypto_ok());
}

#[test]
fn reserialized_content_still_verifies_integrity() {
    // JCS means key order / whitespace must not matter (Challenge D: detect real changes,
    // not cosmetic ones).
    let sk = SigningKey::from_seed(&[7u8; 32]);
    let content = sample_content();
    let mut env = Envelope::origin(
        &content,
        "application/json",
        sample_source(),
        HashAlg::Blake3,
    )
    .unwrap();
    env.sign(&sk).unwrap();

    // Same data, different key order and whitespace.
    let reordered = json!({
        "state": "open",
        "labels": ["bug", "hardware"],
        "title": "Widget overheats",
        "issue": 42
    });
    assert!(env.verify_integrity(&reordered).is_pass());
}

#[test]
fn tampered_content_fails_integrity() {
    let sk = SigningKey::from_seed(&[7u8; 32]);
    let content = sample_content();
    let mut env = Envelope::origin(
        &content,
        "application/json",
        sample_source(),
        HashAlg::Blake3,
    )
    .unwrap();
    env.sign(&sk).unwrap();

    let altered = json!({
        "issue": 42,
        "title": "Widget overheats",
        "labels": ["bug", "hardware"],
        "state": "closed"   // changed value
    });
    assert!(matches!(
        env.verify_integrity(&altered),
        AxisState::Fail { .. }
    ));
    // The signature over the envelope is still valid — integrity is a separate axis from
    // authenticity. This separation is the point.
    assert!(env.verify_authenticity(&sk.verifying_key()).is_pass());
}

#[test]
fn tampered_envelope_field_fails_authenticity() {
    let sk = SigningKey::from_seed(&[7u8; 32]);
    let content = sample_content();
    let mut env = Envelope::origin(
        &content,
        "application/json",
        sample_source(),
        HashAlg::Blake3,
    )
    .unwrap();
    env.sign(&sk).unwrap();

    // Attacker edits a signed field (the origin) but keeps the old signature.
    if let Some(s) = env.source.as_mut() {
        s.origin_id = "github.com/evil/fork#issue/42".into();
    }
    assert!(matches!(
        env.verify_authenticity(&sk.verifying_key()),
        AxisState::Fail { .. }
    ));
}

#[test]
fn forged_signer_fails_authenticity() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let attacker_vk = SigningKey::from_seed(&[2u8; 32]).verifying_key();
    let content = sample_content();
    let mut env = Envelope::origin(
        &content,
        "application/json",
        sample_source(),
        HashAlg::Blake3,
    )
    .unwrap();
    env.sign(&sk).unwrap();

    // Verifying against the wrong key must fail.
    assert!(matches!(
        env.verify_authenticity(&attacker_vk),
        AxisState::Fail { .. }
    ));
}

#[test]
fn oversized_envelope_rejected() {
    let tiny = Limits {
        max_envelope_bytes: 10,
        ..Limits::default()
    };
    let sk = SigningKey::from_seed(&[7u8; 32]);
    let mut env = Envelope::origin(
        &sample_content(),
        "application/json",
        sample_source(),
        HashAlg::Blake3,
    )
    .unwrap();
    env.sign(&sk).unwrap();
    let wire = env.to_json().unwrap();
    assert!(Envelope::from_json_slice(wire.as_bytes(), &tiny).is_err());
}
