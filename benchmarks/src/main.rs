//! MPP measurement workbench.
//!
//! This is not a mockup. It builds the worked GitHub-issue lineage DAG from the brief as
//! **real signed envelopes under five distinct operator keys**, reconstructs the lineage
//! from the envelopes alone, verifies every object and every cross-operator edge, runs five
//! adversarial scenarios, and times the core cryptographic operations over many iterations.
//!
//! Every number printed and written to `benchmarks/results/phase3.json` is produced by the
//! code at run time. Nothing is hand-entered. Run:
//!
//! ```text
//! cargo run -p mpp-bench --release
//! ```

use mpp_core::{AxisState, HashAlg, ProvenanceId, Relation};
use mpp_crypto::{digest as hash_bytes, SigningKey, VerifyingKey};
use mpp_envelope::{Envelope, ParentEdge, SourceInfo, Transform};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// One node in the workbench DAG: the envelope, the content it describes, and the key that
/// signed it (so the verifier can be given exactly what a third party would collect).
struct Node {
    env: Envelope,
    content: Value,
    vk: VerifyingKey,
    operator: &'static str,
}

/// Build the worked example:
/// A GitHub issue (origin) → Issue Parser → {Priority Classifier, Structured data} →
/// Final Assessment (multi-parent) → Agent Response. Five operators, five keys.
fn build_dag() -> Vec<Node> {
    let k_github = SigningKey::from_seed(&[1u8; 32]);
    let k_parser = SigningKey::from_seed(&[2u8; 32]);
    let k_classifier = SigningKey::from_seed(&[3u8; 32]);
    let k_assessor = SigningKey::from_seed(&[4u8; 32]);
    let k_responder = SigningKey::from_seed(&[5u8; 32]);

    let alg = HashAlg::Blake3;
    let mut nodes = Vec::new();

    // A — origin issue
    let a_content = json!({
        "issue": 42, "title": "Widget overheats under load",
        "body": "Device hits 95C after 10 minutes.", "labels": ["bug"], "state": "open"
    });
    let mut a = Envelope::origin(
        &a_content,
        "application/json",
        SourceInfo {
            origin_id: "github.com/acme/widgets#issue/42".into(),
            source_version: "etag:\"a1b2c3\"".into(),
            observed_at: "2026-12-13T10:00:00Z".into(),
        },
        alg,
    )
    .unwrap();
    a.sign(&k_github).unwrap();
    let a_digest = a.object.content.digest.clone();
    let a_pid = a.pid.clone();
    nodes.push(Node {
        env: a,
        content: a_content,
        vk: k_github.verifying_key(),
        operator: "github",
    });

    // B — structured issue data, derived from A
    let b_content = json!({
        "id": 42, "summary": "Thermal failure under sustained load",
        "component": "power", "reproducible": true
    });
    let mut b = Envelope::derived(
        &b_content,
        "application/json",
        Transform {
            descriptor: "issue-parse".into(),
            actor: k_parser.signer_id(),
            performed_at: "2026-12-13T10:00:03Z".into(),
            parents: vec![edge(&a_pid, &a_digest)],
        },
        alg,
    )
    .unwrap();
    b.sign(&k_parser).unwrap();
    let b_digest = b.object.content.digest.clone();
    let b_pid = b.pid.clone();
    nodes.push(Node {
        env: b,
        content: b_content,
        vk: k_parser.verifying_key(),
        operator: "parser",
    });

    // C — priority classification, derived from B
    let c_content = json!({ "priority": "high", "confidence": "0.82", "basis": "thermal+safety" });
    let mut c = Envelope::derived(
        &c_content,
        "application/json",
        Transform {
            descriptor: "priority-classification".into(),
            actor: k_classifier.signer_id(),
            performed_at: "2026-12-13T10:00:05Z".into(),
            parents: vec![edge(&b_pid, &b_digest)],
        },
        alg,
    )
    .unwrap();
    c.sign(&k_classifier).unwrap();
    let c_digest = c.object.content.digest.clone();
    let c_pid = c.pid.clone();
    nodes.push(Node {
        env: c,
        content: c_content,
        vk: k_classifier.verifying_key(),
        operator: "classifier",
    });

    // D — final assessment, derived from BOTH B and C (multi-parent, cross-operator)
    let d_content = json!({
        "assessment": "Escalate: high-priority thermal safety defect",
        "recommended_action": "halt-shipments"
    });
    let mut d = Envelope::derived(
        &d_content,
        "application/json",
        Transform {
            descriptor: "final-assessment".into(),
            actor: k_assessor.signer_id(),
            performed_at: "2026-12-13T10:00:08Z".into(),
            parents: vec![edge(&b_pid, &b_digest), edge(&c_pid, &c_digest)],
        },
        alg,
    )
    .unwrap();
    d.sign(&k_assessor).unwrap();
    let d_digest = d.object.content.digest.clone();
    let d_pid = d.pid.clone();
    nodes.push(Node {
        env: d,
        content: d_content,
        vk: k_assessor.verifying_key(),
        operator: "assessor",
    });

    // E — agent response, derived from D
    let e_content = json!({ "message": "This issue is high priority; shipments should halt." });
    let mut e = Envelope::derived(
        &e_content,
        "application/json",
        Transform {
            descriptor: "agent-response".into(),
            actor: k_responder.signer_id(),
            performed_at: "2026-12-13T10:00:10Z".into(),
            parents: vec![edge(&d_pid, &d_digest)],
        },
        alg,
    )
    .unwrap();
    e.sign(&k_responder).unwrap();
    nodes.push(Node {
        env: e,
        content: e_content,
        vk: k_responder.verifying_key(),
        operator: "responder",
    });

    nodes
}

fn edge(pid: &ProvenanceId, digest: &mpp_core::Digest) -> ParentEdge {
    ParentEdge {
        pid: pid.clone(),
        content_digest: digest.clone(),
        relation: Relation::WasDerivedFrom,
        field: None,
        parent_field: None,
    }
}

/// Result of reconstructing + verifying the DAG from the collected envelopes.
struct Reconstruction {
    objects: usize,
    edges: usize,
    multi_parent_nodes: usize,
    integrity_ok: usize,
    authenticity_ok: usize,
    edges_bound: usize, // edge.content_digest matches the referenced parent's digest
    edges_dangling: usize, // referenced parent not present (a gap)
    edges_mismatch: usize, // parent present but digest disagrees (tamper)
}

/// The core lineage-verification principle, implemented inline here (prefiguring
/// `mpp-lineage`): from a bag of envelopes + their contents + signer keys, check each
/// object's integrity and authenticity, then check that every parent edge binds the exact
/// content digest of the parent it names.
fn reconstruct(nodes: &[Node]) -> Reconstruction {
    let by_pid: HashMap<&str, &Node> = nodes.iter().map(|n| (n.env.pid.as_str(), n)).collect();

    let mut r = Reconstruction {
        objects: nodes.len(),
        edges: 0,
        multi_parent_nodes: 0,
        integrity_ok: 0,
        authenticity_ok: 0,
        edges_bound: 0,
        edges_dangling: 0,
        edges_mismatch: 0,
    };

    for n in nodes {
        if n.env.verify_integrity(&n.content).is_pass() {
            r.integrity_ok += 1;
        }
        if n.env.verify_authenticity(&n.vk).is_pass() {
            r.authenticity_ok += 1;
        }
        if let Some(t) = &n.env.transform {
            if t.parents.len() >= 2 {
                r.multi_parent_nodes += 1;
            }
            for e in &t.parents {
                r.edges += 1;
                match by_pid.get(e.pid.as_str()) {
                    None => r.edges_dangling += 1,
                    Some(parent) => {
                        if parent.env.object.content.digest == e.content_digest {
                            r.edges_bound += 1;
                        } else {
                            r.edges_mismatch += 1;
                        }
                    }
                }
            }
        }
    }
    r
}

/// Percentile helpers over nanosecond samples.
fn pct(sorted: &[u128], p: f64) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx]
}

fn time_ns<F: FnMut()>(iters: usize, mut f: F) -> Vec<u128> {
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t = Instant::now();
        f();
        samples.push(t.elapsed().as_nanos());
    }
    samples.sort_unstable();
    samples
}

fn summarize(name: &str, s: &[u128]) -> Value {
    let median = pct(s, 0.5);
    let p99 = pct(s, 0.99);
    let min = *s.first().unwrap();
    let mean = (s.iter().sum::<u128>() / s.len() as u128) as f64;
    println!(
        "  {name:<28} n={:<7} min={:>7.2}us  median={:>7.2}us  mean={:>7.2}us  p99={:>7.2}us",
        s.len(),
        min as f64 / 1000.0,
        median as f64 / 1000.0,
        mean / 1000.0,
        p99 as f64 / 1000.0
    );
    json!({
        "n": s.len(),
        "min_us": min as f64 / 1000.0,
        "median_us": median as f64 / 1000.0,
        "mean_us": mean / 1000.0,
        "p99_us": p99 as f64 / 1000.0
    })
}

fn git_short() -> String {
    std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".into())
}

fn main() {
    let commit = git_short();
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    println!(
        "MPP workbench — commit {commit}, {}/{} , {cpus} logical CPUs, unix {now}\n",
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    // ---- 1. Build and verify the worked DAG (the working principle, for real) ----
    println!("[1] Worked lineage DAG (GitHub issue → parse → classify → assess → respond)");
    let nodes = build_dag();
    let r = reconstruct(&nodes);
    let operators: Vec<&str> = nodes.iter().map(|n| n.operator).collect();
    println!("  operators (distinct keys): {}", operators.join(" → "));
    println!(
        "  objects={}  edges={}  multi_parent_nodes={}",
        r.objects, r.edges, r.multi_parent_nodes
    );
    println!(
        "  integrity_ok={}/{}  authenticity_ok={}/{}",
        r.integrity_ok, r.objects, r.authenticity_ok, r.objects
    );
    println!(
        "  edges_bound={}  dangling={}  mismatch={}",
        r.edges_bound, r.edges_dangling, r.edges_mismatch
    );
    let dag_clean = r.integrity_ok == r.objects
        && r.authenticity_ok == r.objects
        && r.edges_bound == r.edges
        && r.multi_parent_nodes >= 1;
    println!("  => clean multi-parent cross-operator DAG verified: {dag_clean}\n");

    // ---- 2. Adversarial scenarios (tamper must be DETECTED, never silently accepted) ----
    println!("[2] Adversarial scenarios");
    let mut scenarios = serde_json::Map::new();

    // 2a. Modify a mid-DAG source (B's content) after the fact.
    {
        let mut nodes = build_dag();
        nodes[1].content =
            json!({ "id": 42, "summary": "TAMPERED", "component": "power", "reproducible": true });
        let integrity_b = nodes[1].env.verify_integrity(&nodes[1].content);
        let detected = matches!(integrity_b, AxisState::Fail { .. });
        println!("  modified-source(B): integrity fails = {detected}");
        scenarios.insert(
            "modified_source".into(),
            json!({ "tamper_detected": detected }),
        );
    }

    // 2b. Forge a signature: re-sign D's envelope with the wrong (attacker) key.
    {
        let mut nodes = build_dag();
        let attacker = SigningKey::from_seed(&[99u8; 32]);
        nodes[3].env.sign(&attacker).unwrap(); // attacker signs, but verifier holds assessor's key
        let auth = nodes[3].env.verify_authenticity(&nodes[3].vk);
        let detected = matches!(auth, AxisState::Fail { .. });
        println!("  forged-signature(D): authenticity fails under real key = {detected}");
        scenarios.insert(
            "forged_signature".into(),
            json!({ "tamper_detected": detected }),
        );
    }

    // 2c. Missing parent: drop B; D's edge to B becomes a dangling gap.
    {
        let mut nodes = build_dag();
        nodes.remove(1); // remove B
        let r = reconstruct(&nodes);
        let detected = r.edges_dangling >= 1;
        println!(
            "  missing-parent(remove B): dangling edges detected = {detected} ({} dangling)",
            r.edges_dangling
        );
        scenarios.insert(
            "missing_parent".into(),
            json!({ "dangling_edges": r.edges_dangling, "detected": detected }),
        );
    }

    // 2d. Tamper propagation: re-sign B over new content so its digest changes; D's pinned
    //     edge to the OLD B digest now mismatches the new B.
    {
        let mut nodes = build_dag();
        let k_parser = SigningKey::from_seed(&[2u8; 32]);
        let new_b_content =
            json!({ "id": 42, "summary": "altered", "component": "power", "reproducible": false });
        let mut new_b = Envelope::derived(
            &new_b_content,
            "application/json",
            nodes[1].env.transform.clone().unwrap(),
            HashAlg::Blake3,
        )
        .unwrap();
        new_b.sign(&k_parser).unwrap();
        nodes[1].env = new_b;
        nodes[1].content = new_b_content;
        let r = reconstruct(&nodes);
        // D's edge still references the OLD b_pid/digest; the new B has a different pid, so
        // D's edge to old B now dangles (parent id changed) — tamper is visible either way.
        let detected = r.edges_dangling + r.edges_mismatch >= 1;
        println!("  tamper-propagation(re-sign B): downstream edge breaks = {detected} (dangling={}, mismatch={})", r.edges_dangling, r.edges_mismatch);
        scenarios.insert("tamper_propagation".into(), json!({ "dangling": r.edges_dangling, "mismatch": r.edges_mismatch, "detected": detected }));
    }

    // 2e. Reordered records: shuffle the envelope bag; reconstruction is order-independent.
    {
        let mut nodes = build_dag();
        nodes.reverse();
        let r = reconstruct(&nodes);
        let stable = r.edges_bound == r.edges && r.integrity_ok == r.objects;
        println!("  reordered-records(reverse bag): reconstruction stable = {stable}");
        scenarios.insert(
            "reordered_records".into(),
            json!({ "reconstruction_stable": stable }),
        );
    }
    println!();

    // ---- 3. Timing the core operations (real, many iterations) ----
    println!("[3] Core operation latency");
    let sk = SigningKey::from_seed(&[7u8; 32]);
    let vk = sk.verifying_key();
    let content = json!({
        "issue": 42, "title": "Widget overheats under load",
        "body": "Device hits 95C after 10 minutes.", "labels": ["bug","hardware"], "state": "open"
    });
    let base = Envelope::origin(
        &content,
        "application/json",
        SourceInfo {
            origin_id: "github.com/acme/widgets#issue/42".into(),
            source_version: "etag:\"a1b2c3\"".into(),
            observed_at: "2026-12-13T10:00:00Z".into(),
        },
        HashAlg::Blake3,
    )
    .unwrap();
    let mut signed = base.clone();
    signed.sign(&sk).unwrap();

    let n = 20_000;
    let sign_s = time_ns(n, || {
        let mut e = base.clone();
        e.sign(&sk).unwrap();
    });
    let auth_s = time_ns(n, || {
        let _ = signed.verify_authenticity(&vk);
    });
    let integ_s = time_ns(n, || {
        let _ = signed.verify_integrity(&content);
    });

    let payload = mpp_envelope::jcs_bytes(&content).unwrap();
    let digest_s = time_ns(n, || {
        let _ = hash_bytes(HashAlg::Blake3, &payload);
    });

    let t_sign = summarize("sign (origin envelope)", &sign_s);
    let t_auth = summarize("verify_authenticity", &auth_s);
    let t_integ = summarize("verify_integrity", &integ_s);
    let t_digest = summarize("blake3 content digest", &digest_s);
    println!();

    // ---- 4. Size / overhead ----
    println!("[4] Size & overhead");
    let content_bytes = serde_json::to_vec(&content).unwrap().len();
    let envelope_bytes = signed.to_json().unwrap().len();
    let signed_view_bytes = signed.signed_bytes().unwrap().len();
    println!("  content={content_bytes}B  envelope={envelope_bytes}B  signed_view={signed_view_bytes}B  overhead={}B", envelope_bytes as i64 - content_bytes as i64);
    println!();

    // ---- 5. Write machine-readable results ----
    let results = json!({
        "schema": "mpp-bench/phase3",
        "generated_unix": now,
        "commit": commit,
        "platform": { "os": std::env::consts::OS, "arch": std::env::consts::ARCH, "logical_cpus": cpus },
        "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        "dag": {
            "objects": r.objects, "edges": r.edges, "multi_parent_nodes": r.multi_parent_nodes,
            "integrity_ok": r.integrity_ok, "authenticity_ok": r.authenticity_ok,
            "edges_bound": r.edges_bound, "verified_clean": dag_clean
        },
        "scenarios": scenarios,
        "latency": { "iterations": n, "sign": t_sign, "verify_authenticity": t_auth,
                     "verify_integrity": t_integ, "blake3_content_digest": t_digest },
        "size_bytes": { "content": content_bytes, "envelope": envelope_bytes,
                        "signed_view": signed_view_bytes, "overhead": envelope_bytes as i64 - content_bytes as i64 }
    });
    let out = "benchmarks/results/phase3.json";
    std::fs::write(out, serde_json::to_string_pretty(&results).unwrap()).unwrap();
    println!("[5] Wrote {out}");

    assert!(dag_clean, "worked DAG must verify clean");
}
