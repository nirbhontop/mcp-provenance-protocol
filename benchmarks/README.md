# MPP measurement workbench

Real measurements of the MPP Phase 3 core. Every number is produced at run time by
`src/main.rs`; nothing is hand-entered (project rule: never manufacture benchmark results).

## Run

```sh
cargo run -p mpp-bench --release
```

It prints a report and writes machine-readable results to
[`results/phase3.json`](results/phase3.json).

## What it actually measures

1. **Worked lineage DAG.** Builds the brief's GitHub-issue workflow —
   `issue → parse → classify → assess → respond` — as **five real signed envelopes under
   five distinct operator keys**, with the Final Assessment deriving from **two** parents
   (multi-parent, cross-operator). Reconstructs the DAG from the envelopes alone and checks
   every object's integrity + authenticity and that every parent edge binds the exact
   content digest of the parent it names.
2. **Five adversarial scenarios**, each of which must be *detected*: modified source,
   forged signature, missing parent (dangling edge), tamper propagation (re-signing a
   mid-DAG node breaks downstream edges), and reordered records (reconstruction is
   order-independent).
3. **Latency** of sign / verify-authenticity / verify-integrity / content-digest over
   20,000 iterations each (min, median, mean, p99).
4. **Size & overhead** of an envelope vs. the content it describes.

## Scope & honesty caveats

- This exercises the **Phase 3 core** (`mpp-core`, `mpp-crypto`, `mpp-envelope`) plus an
  **inline** lineage-binding check that prefigures `mpp-lineage`. The standalone
  `mpp-lineage` / `mpp-verify` crates and the full trust-policy engine are **not yet built**
  (Phases 4+), so no trust/completeness/consistency axis is measured here.
- It is **not** the full experimental suite from the brief (≥10 simulated servers, ≥100
  multi-hop workflows). That is a Phase 6 deliverable. This is a single-process workbench
  that proves the core operations are real and the tamper properties hold.
- Latencies are wall-clock on one machine, release profile, and include envelope
  (de)serialization; they are not a controlled microbenchmark. The platform, commit, and
  CPU count are stamped into every results file.
- Ed25519 verification dominates latency; `ed25519-dalek` verification is intentionally not
  the fastest-possible path. Batch verification is a future optimization.
