//! Tests that consume shared conformance vectors from conformance/vectors/.
//! These same vectors are consumed by the TypeScript SDK — both must agree.

use mpp_core::HashAlg;
use mpp_crypto::SigningKey;
use mpp_envelope::{content_digest, jcs_bytes, Envelope, Limits};
use serde_json::Value;
use std::fs;

fn load_vector(name: &str) -> Value {
    let manifest = env!("CARGO_MANIFEST_DIR");
    // Go up two levels from crates/mpp-envelope to workspace root.
    let ws = std::path::Path::new(manifest)
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let path = ws.join("conformance").join("vectors").join(name);
    let data = fs::read_to_string(&path).unwrap_or_else(|e| panic!("load {}: {e}", path.display()));
    serde_json::from_str(&data).unwrap()
}

#[test]
fn origin_vector_verifies() {
    let v = load_vector("origin_v0_1.json");
    let seed_hex = v["seed_hex"].as_str().unwrap();
    let seed_bytes = hex::decode(seed_hex).unwrap();
    let sk = SigningKey::from_seed(seed_bytes.as_slice().try_into().unwrap());
    let vk = sk.verifying_key();

    let env: Envelope = serde_json::from_value(v["envelope"].clone()).unwrap();
    let content: Value = v["content"].clone();

    assert!(env.verify_authenticity(&vk).is_pass());
    assert!(env.verify_integrity(&content).is_pass());
    assert_eq!(env.sig.as_ref().unwrap().kid, v["kid"].as_str().unwrap());
}

#[test]
fn derived_vector_both_verify() {
    let v = load_vector("derived_v0_1.json");

    let sk_a = SigningKey::from_seed(&hex_seed(&v["seed_a_hex"]));
    let sk_b = SigningKey::from_seed(&hex_seed(&v["seed_b_hex"]));

    let env_a: Envelope = serde_json::from_value(v["envelope_a"].clone()).unwrap();
    let env_b: Envelope = serde_json::from_value(v["envelope_b"].clone()).unwrap();

    assert!(env_a.verify_authenticity(&sk_a.verifying_key()).is_pass());
    assert!(env_a.verify_integrity(&v["content_a"]).is_pass());

    assert!(env_b.verify_authenticity(&sk_b.verifying_key()).is_pass());
    assert!(env_b.verify_integrity(&v["content_b"]).is_pass());

    // Parent edge digest matches
    let parent_edge = &env_b.transform.as_ref().unwrap().parents[0];
    assert_eq!(parent_edge.pid, env_a.pid);
    assert_eq!(parent_edge.content_digest, env_a.object.content.digest);
}

#[test]
fn multi_parent_vector_verifies() {
    let v = load_vector("multi_parent_v0_1.json");
    let seeds: Vec<[u8; 32]> = v["seeds_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| hex_seed(s))
        .collect();
    let keys: Vec<SigningKey> = seeds.iter().map(|s| SigningKey::from_seed(s)).collect();

    let envelopes: Vec<Envelope> = v["envelopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| serde_json::from_value(e.clone()).unwrap())
        .collect();

    let contents: Vec<&Value> = v["contents"].as_array().unwrap().iter().collect();

    for (i, env) in envelopes.iter().enumerate() {
        assert!(
            env.verify_authenticity(&keys[i].verifying_key()).is_pass(),
            "envelope {i} authenticity failed"
        );
        assert!(
            env.verify_integrity(contents[i]).is_pass(),
            "envelope {i} integrity failed"
        );
    }

    // Check multi-parent edges on envelope[2]
    let transform = envelopes[2].transform.as_ref().unwrap();
    assert_eq!(transform.parents.len(), 2);
    assert_eq!(transform.parents[0].pid, envelopes[0].pid);
    assert_eq!(transform.parents[1].pid, envelopes[1].pid);
}

#[test]
fn invalid_vector_tampered_content_fails() {
    let v = load_vector("invalid_v0_1.json");
    let env: Envelope = serde_json::from_value(v["valid_envelope"].clone()).unwrap();
    let tampered: Value = v["tampered_content"].clone();

    assert!(!env.verify_integrity(&tampered).is_pass());
}

#[test]
fn invalid_vector_bad_signature_fails() {
    let v = load_vector("invalid_v0_1.json");
    let sk = SigningKey::from_seed(&hex_seed(&v["seed_hex"]));
    let env: Envelope = serde_json::from_value(v["invalid_signature_envelope"].clone()).unwrap();

    assert!(!env.verify_authenticity(&sk.verifying_key()).is_pass());
}

#[test]
fn invalid_vector_wrong_kid_fails() {
    let v = load_vector("invalid_v0_1.json");
    // The wrong_kid envelope has been modified to claim a different kid.
    // Verify with a key whose kid matches the *claimed* kid — it should still fail
    // because the signature was produced by a different key.
    let other_sk = SigningKey::from_seed(&[99u8; 32]);
    let env: Envelope = serde_json::from_value(v["wrong_kid_envelope"].clone()).unwrap();

    assert!(!env.verify_authenticity(&other_sk.verifying_key()).is_pass());
}

#[test]
fn canonicalization_vectors_match() {
    let v = load_vector("canonicalization_v0_1.json");
    let cases = v["cases"].as_object().unwrap();

    for (name, case) in cases {
        let input = &case["input"];
        let expected_jcs = case["jcs_utf8"].as_str().unwrap();
        let expected_blake3 = case["blake3"].as_str().unwrap();

        let jcs = jcs_bytes(input).unwrap();
        let jcs_str = String::from_utf8(jcs.clone()).unwrap();
        assert_eq!(jcs_str, expected_jcs, "JCS mismatch for {name}");

        let digest = mpp_crypto::digest(HashAlg::Blake3, &jcs);
        assert_eq!(
            digest.to_string(),
            expected_blake3,
            "BLAKE3 mismatch for {name}"
        );
    }
}

fn hex_seed(v: &Value) -> [u8; 32] {
    let s = v.as_str().unwrap();
    let bytes = hex::decode(s).unwrap();
    bytes.as_slice().try_into().unwrap()
}
