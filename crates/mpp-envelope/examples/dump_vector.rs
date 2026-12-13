//! Deterministically emit the canonical conformance vector to stdout.
//! Run: `cargo run -p mpp-envelope --example dump_vector`

use mpp_core::HashAlg;
use mpp_crypto::SigningKey;
use mpp_envelope::{Envelope, SourceInfo};
use serde_json::json;

fn main() {
    let sk = SigningKey::from_seed(&[0u8; 32]); // fixed seed → reproducible across languages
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

    // Pretty-print for human review; the SIGNED bytes are JCS of the signed view, not this.
    println!("{}", serde_json::to_string_pretty(&env).unwrap());
}
