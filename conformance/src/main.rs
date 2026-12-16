//! Conformance vector generator.
//!
//! Run: cargo run --example generate_vectors
//! Outputs: conformance/vectors/*.json
//!
//! These vectors are consumed by both Rust and TypeScript test suites.
//! Neither implementation is authoritative — both must produce identical outputs.

use mpp_core::{HashAlg, Relation};
use mpp_crypto::SigningKey;
use mpp_envelope::{Envelope, ParentEdge, SourceInfo, Transform};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;

fn main() {
    let out = "conformance/vectors";
    fs::create_dir_all(out).unwrap();

    generate_origin_vector(out);
    generate_derived_vector(out);
    generate_multi_parent_vector(out);
    generate_cross_signer_graph(out);
    generate_invalid_vectors(out);
    generate_canonicalization_vectors(out);

    eprintln!("Generated conformance vectors in {out}/");
}

fn generate_origin_vector(out: &str) {
    let seed = [0u8; 32];
    let sk = SigningKey::from_seed(&seed);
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

    let vector = json!({
        "description": "Signed origin envelope with known seed [0;32]",
        "seed_hex": "0000000000000000000000000000000000000000000000000000000000000000",
        "kid": sk.kid(),
        "content": content,
        "envelope": serde_json::to_value(&env).unwrap(),
        "signed_bytes_blake3": format!("{}", mpp_crypto::digest(HashAlg::Blake3, &env.signed_bytes().unwrap())),
    });

    fs::write(
        format!("{out}/origin_v0_1.json"),
        serde_json::to_string_pretty(&vector).unwrap(),
    )
    .unwrap();
}

fn generate_derived_vector(out: &str) {
    let seed_a = [0u8; 32];
    let seed_b = [1u8; 32];
    let sk_a = SigningKey::from_seed(&seed_a);
    let sk_b = SigningKey::from_seed(&seed_b);

    // Origin from server A
    let content_a = json!({"source": "data-from-A", "value": 100});
    let source = SourceInfo {
        origin_id: "server-a/data/1".into(),
        source_version: "v1".into(),
        observed_at: "2026-12-13T10:00:00Z".into(),
    };
    let mut env_a =
        Envelope::origin(&content_a, "application/json", source, HashAlg::Blake3).unwrap();
    env_a.sign(&sk_a).unwrap();

    // Derived by server B
    let content_b = json!({"derived": true, "from": "data-from-A", "result": "classified"});
    let transform = Transform {
        descriptor: "classify".into(),
        actor: sk_b.signer_id(),
        performed_at: "2026-12-13T10:01:00Z".into(),
        parents: vec![ParentEdge {
            pid: env_a.pid.clone(),
            content_digest: env_a.object.content.digest.clone(),
            relation: Relation::WasDerivedFrom,
            field: None,
            parent_field: None,
        }],
    };
    let mut env_b =
        Envelope::derived(&content_b, "application/json", transform, HashAlg::Blake3).unwrap();
    env_b.sign(&sk_b).unwrap();

    let vector = json!({
        "description": "Single-parent derived envelope: B derives from A, different signers",
        "seed_a_hex": "0000000000000000000000000000000000000000000000000000000000000000",
        "seed_b_hex": "0101010101010101010101010101010101010101010101010101010101010101",
        "kid_a": sk_a.kid(),
        "kid_b": sk_b.kid(),
        "content_a": content_a,
        "content_b": content_b,
        "envelope_a": serde_json::to_value(&env_a).unwrap(),
        "envelope_b": serde_json::to_value(&env_b).unwrap(),
    });

    fs::write(
        format!("{out}/derived_v0_1.json"),
        serde_json::to_string_pretty(&vector).unwrap(),
    )
    .unwrap();
}

fn generate_multi_parent_vector(out: &str) {
    let seeds: Vec<[u8; 32]> = (0..3u8).map(|i| [i; 32]).collect();
    let keys: Vec<SigningKey> = seeds.iter().map(|s| SigningKey::from_seed(s)).collect();

    // Two independent origins
    let content_1 = json!({"source": "github", "issue": 42});
    let content_2 = json!({"source": "jira", "ticket": "PROJ-99"});

    let src1 = SourceInfo {
        origin_id: "github.com/issue/42".into(),
        source_version: "v1".into(),
        observed_at: "2026-12-13T10:00:00Z".into(),
    };
    let src2 = SourceInfo {
        origin_id: "jira.example.com/PROJ-99".into(),
        source_version: "v3".into(),
        observed_at: "2026-12-13T10:00:30Z".into(),
    };

    let mut env_1 =
        Envelope::origin(&content_1, "application/json", src1, HashAlg::Blake3).unwrap();
    env_1.sign(&keys[0]).unwrap();

    let mut env_2 =
        Envelope::origin(&content_2, "application/json", src2, HashAlg::Blake3).unwrap();
    env_2.sign(&keys[1]).unwrap();

    // Derived from both
    let content_3 = json!({"merged": true, "from_github": 42, "from_jira": "PROJ-99"});
    let transform = Transform {
        descriptor: "merge".into(),
        actor: keys[2].signer_id(),
        performed_at: "2026-12-13T10:02:00Z".into(),
        parents: vec![
            ParentEdge {
                pid: env_1.pid.clone(),
                content_digest: env_1.object.content.digest.clone(),
                relation: Relation::WasDerivedFrom,
                field: None,
                parent_field: None,
            },
            ParentEdge {
                pid: env_2.pid.clone(),
                content_digest: env_2.object.content.digest.clone(),
                relation: Relation::WasDerivedFrom,
                field: None,
                parent_field: None,
            },
        ],
    };
    let mut env_3 =
        Envelope::derived(&content_3, "application/json", transform, HashAlg::Blake3).unwrap();
    env_3.sign(&keys[2]).unwrap();

    let vector = json!({
        "description": "Multi-parent: env_3 derives from env_1 (github) + env_2 (jira), three signers",
        "seeds_hex": seeds.iter().map(|s| hex::encode(s)).collect::<Vec<_>>(),
        "kids": keys.iter().map(|k| k.kid()).collect::<Vec<_>>(),
        "contents": [&content_1, &content_2, &content_3],
        "envelopes": [
            serde_json::to_value(&env_1).unwrap(),
            serde_json::to_value(&env_2).unwrap(),
            serde_json::to_value(&env_3).unwrap(),
        ],
    });

    fs::write(
        format!("{out}/multi_parent_v0_1.json"),
        serde_json::to_string_pretty(&vector).unwrap(),
    )
    .unwrap();
}

fn generate_cross_signer_graph(out: &str) {
    // 5-node graph, 5 different signers (the README example)
    let seeds: Vec<[u8; 32]> = (0..5u8).map(|i| [i; 32]).collect();
    let keys: Vec<SigningKey> = seeds.iter().map(|s| SigningKey::from_seed(s)).collect();

    let content_a = json!({"node": "A", "data": "github issue #42"});
    let content_b = json!({"node": "B", "data": "classified priority"});
    let content_c = json!({"node": "C", "data": "jira ticket PROJ-99"});
    let content_d = json!({"node": "D", "data": "merged report from A+C"});
    let content_e = json!({"node": "E", "data": "final summary from B+D"});

    let mut env_a = Envelope::origin(
        &content_a,
        "application/json",
        SourceInfo {
            origin_id: "github".into(),
            source_version: "v1".into(),
            observed_at: "2026-12-13T10:00:00Z".into(),
        },
        HashAlg::Blake3,
    )
    .unwrap();
    env_a.sign(&keys[0]).unwrap();

    let mut env_b = Envelope::derived(
        &content_b,
        "application/json",
        Transform {
            descriptor: "classify".into(),
            actor: keys[1].signer_id(),
            performed_at: "2026-12-13T10:01:00Z".into(),
            parents: vec![ParentEdge {
                pid: env_a.pid.clone(),
                content_digest: env_a.object.content.digest.clone(),
                relation: Relation::WasDerivedFrom,
                field: None,
                parent_field: None,
            }],
        },
        HashAlg::Blake3,
    )
    .unwrap();
    env_b.sign(&keys[1]).unwrap();

    let mut env_c = Envelope::origin(
        &content_c,
        "application/json",
        SourceInfo {
            origin_id: "jira".into(),
            source_version: "v3".into(),
            observed_at: "2026-12-13T10:00:30Z".into(),
        },
        HashAlg::Blake3,
    )
    .unwrap();
    env_c.sign(&keys[2]).unwrap();

    let mut env_d = Envelope::derived(
        &content_d,
        "application/json",
        Transform {
            descriptor: "merge".into(),
            actor: keys[3].signer_id(),
            performed_at: "2026-12-13T10:02:00Z".into(),
            parents: vec![
                ParentEdge {
                    pid: env_a.pid.clone(),
                    content_digest: env_a.object.content.digest.clone(),
                    relation: Relation::WasDerivedFrom,
                    field: None,
                    parent_field: None,
                },
                ParentEdge {
                    pid: env_c.pid.clone(),
                    content_digest: env_c.object.content.digest.clone(),
                    relation: Relation::WasDerivedFrom,
                    field: None,
                    parent_field: None,
                },
            ],
        },
        HashAlg::Blake3,
    )
    .unwrap();
    env_d.sign(&keys[3]).unwrap();

    let mut env_e = Envelope::derived(
        &content_e,
        "application/json",
        Transform {
            descriptor: "summarize".into(),
            actor: keys[4].signer_id(),
            performed_at: "2026-12-13T10:03:00Z".into(),
            parents: vec![
                ParentEdge {
                    pid: env_b.pid.clone(),
                    content_digest: env_b.object.content.digest.clone(),
                    relation: Relation::WasDerivedFrom,
                    field: None,
                    parent_field: None,
                },
                ParentEdge {
                    pid: env_d.pid.clone(),
                    content_digest: env_d.object.content.digest.clone(),
                    relation: Relation::WasDerivedFrom,
                    field: None,
                    parent_field: None,
                },
            ],
        },
        HashAlg::Blake3,
    )
    .unwrap();
    env_e.sign(&keys[4]).unwrap();

    let vector = json!({
        "description": "5-node cross-signer DAG: A(origin)→B(classify), C(origin)→D(merge←A), B+D→E(summarize)",
        "seeds_hex": seeds.iter().map(|s| hex::encode(s)).collect::<Vec<_>>(),
        "kids": keys.iter().map(|k| k.kid()).collect::<Vec<_>>(),
        "contents": {
            "A": content_a, "B": content_b, "C": content_c, "D": content_d, "E": content_e
        },
        "envelopes": {
            "A": serde_json::to_value(&env_a).unwrap(),
            "B": serde_json::to_value(&env_b).unwrap(),
            "C": serde_json::to_value(&env_c).unwrap(),
            "D": serde_json::to_value(&env_d).unwrap(),
            "E": serde_json::to_value(&env_e).unwrap(),
        },
    });

    fs::write(
        format!("{out}/cross_signer_graph_v0_1.json"),
        serde_json::to_string_pretty(&vector).unwrap(),
    )
    .unwrap();
}

fn generate_invalid_vectors(out: &str) {
    let sk = SigningKey::from_seed(&[0u8; 32]);

    let content = json!({"valid": true});
    let source = SourceInfo {
        origin_id: "test".into(),
        source_version: "v1".into(),
        observed_at: "2026-12-13T10:00:00Z".into(),
    };
    let mut env = Envelope::origin(
        &content,
        "application/json",
        source.clone(),
        HashAlg::Blake3,
    )
    .unwrap();
    env.sign(&sk).unwrap();

    // 1. Tampered content
    let tampered_content = json!({"valid": false});

    // 2. Invalid signature (flip a byte)
    let mut bad_sig_env = env.clone();
    if let Some(ref mut sig) = bad_sig_env.sig {
        let mut jws_chars: Vec<char> = sig.jws.chars().collect();
        let last = jws_chars.len() - 1;
        jws_chars[last] = if jws_chars[last] == 'A' { 'B' } else { 'A' };
        sig.jws = jws_chars.into_iter().collect();
    }

    // 3. Wrong kid
    let other_sk = SigningKey::from_seed(&[99u8; 32]);
    let mut wrong_kid_env = env.clone();
    if let Some(ref mut sig) = wrong_kid_env.sig {
        sig.kid = other_sk.kid();
    }

    let vector = json!({
        "description": "Invalid vectors for negative testing",
        "valid_envelope": serde_json::to_value(&env).unwrap(),
        "valid_content": content,
        "tampered_content": tampered_content,
        "invalid_signature_envelope": serde_json::to_value(&bad_sig_env).unwrap(),
        "wrong_kid_envelope": serde_json::to_value(&wrong_kid_env).unwrap(),
        "kid": sk.kid(),
        "seed_hex": "0000000000000000000000000000000000000000000000000000000000000000",
    });

    fs::write(
        format!("{out}/invalid_v0_1.json"),
        serde_json::to_string_pretty(&vector).unwrap(),
    )
    .unwrap();
}

fn generate_canonicalization_vectors(out: &str) {
    // Test cases that exercise JCS edge cases
    let cases: Vec<(&str, Value)> = vec![
        ("empty_object", json!({})),
        ("empty_array", json!([])),
        ("nested", json!({"z": 1, "a": {"c": 3, "b": 2}})),
        ("unicode", json!({"café": "naïve", "日本語": "テスト"})),
        (
            "numbers",
            json!({"zero": 0, "neg_zero": 0.0, "pi": 3.141592653589793, "large": 1e20}),
        ),
        (
            "escapes",
            json!({"tab": "\t", "newline": "\n", "quote": "\"", "backslash": "\\"}),
        ),
        ("null_value", json!({"key": null})),
        ("bool_values", json!({"t": true, "f": false})),
    ];

    let mut results: BTreeMap<String, Value> = BTreeMap::new();
    for (name, value) in &cases {
        let jcs = mpp_envelope::jcs_bytes(value).unwrap();
        let digest = mpp_crypto::digest(HashAlg::Blake3, &jcs);
        results.insert(
            name.to_string(),
            json!({
                "input": value,
                "jcs_utf8": String::from_utf8(jcs).unwrap(),
                "blake3": digest.to_string(),
            }),
        );
    }

    let vector = json!({
        "description": "JCS canonicalization edge cases with BLAKE3 digests",
        "cases": results,
    });

    fs::write(
        format!("{out}/canonicalization_v0_1.json"),
        serde_json::to_string_pretty(&vector).unwrap(),
    )
    .unwrap();
}
