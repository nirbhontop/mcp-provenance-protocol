//! Pin the conformance vector. Any change to canonicalization, signing input, or the
//! schema that alters the committed vector will fail here — which is exactly when the TS
//! SDK (Phase 5) and any third-party implementation must be updated in lockstep.

use mpp_core::HashAlg;
use mpp_crypto::SigningKey;
use mpp_envelope::{Envelope, Limits, SourceInfo};
use serde_json::json;

const VECTOR: &str = include_str!("../vectors/origin_v0_1.json");

fn rebuild() -> Envelope {
    let sk = SigningKey::from_seed(&[0u8; 32]);
    let content = json!({
        "issue": 42,
        "title": "Widget overheats",
        "labels": ["bug", "hardware"],
        "state": "open"
    });
    let source = SourceInfo {
        origin_id: "github.com/acme/widgets#issue/42".into(),
        source_version: "etag:\"abc123\"".into(),
        observed_at: "2026-12-13T10:00:00Z".into(),
    };
    let mut env = Envelope::origin(&content, "application/json", source, HashAlg::Blake3).unwrap();
    env.sign(&sk).unwrap();
    env
}

#[test]
fn committed_vector_matches_deterministic_rebuild() {
    let committed = Envelope::from_json_slice(VECTOR.as_bytes(), &Limits::default()).unwrap();
    let rebuilt = rebuild();
    assert_eq!(
        committed, rebuilt,
        "conformance vector drifted from deterministic output; update vectors/ and all SDKs together"
    );
}

#[test]
fn committed_vector_verifies() {
    let committed = Envelope::from_json_slice(VECTOR.as_bytes(), &Limits::default()).unwrap();
    // The vector is signed by the all-zero seed key; re-derive its verifying key.
    let vk = SigningKey::from_seed(&[0u8; 32]).verifying_key();
    assert!(committed.verify_authenticity(&vk).is_pass());
    // kid in the signature must equal the key's RFC 7638 thumbprint.
    assert_eq!(committed.sig.as_ref().unwrap().kid, vk.kid());
}

#[test]
fn signed_bytes_are_pinned() {
    // The exact JCS signed view is the interop contract. Pin its hex so a canonicalization
    // regression is caught even if the signature machinery changes.
    let env = rebuild();
    let bytes = env.signed_bytes().unwrap();
    let hex = mpp_crypto::digest(HashAlg::Blake3, &bytes).hex();
    assert_eq!(
        hex, "0f41134c4387da360d1e2ebdffcc69f039cb906bb99101252b44af2dd61bce21",
        "signed-view canonicalization drifted; this is the cross-language interop contract"
    );
}
