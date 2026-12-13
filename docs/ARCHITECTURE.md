# MPP Architecture (DRAFT for review — v0.1)

> Initial architecture for review, per brief §5 (which invites changing the proposed
> structure if research establishes a better one). Rationale for each deviation is given.
> No production code is written yet.

---

## 1. Shape of the system

```
          ┌─────────────────────────────────────────────────────────┐
          │                    Rust protocol core                    │
          │                                                          │
  types ──┤  mpp-core  ─ ids, digests, errors, PROV mapping, policy   │
          │     │        types (pure, no I/O)                        │
          │     ▼                                                    │
  schema ─┤  mpp-envelope ─ (de)serialize, JCS canon, JSON-Schema,    │
          │     │            safe/bounded parsing                    │
          │     ▼                                                    │
  crypto ─┤  mpp-crypto  ─ BLAKE3 digests, Ed25519 (alg-agile) sign/  │
          │     │           verify, JWS, kid/thumbprint               │
          │     ▼                                                    │
 lineage ─┤  mpp-lineage ─ DAG build from envelopes, multi-parent,    │
          │     │           gap nodes, completeness, field edges     │
          │     ▼                                                    │
  verify ─┤  mpp-verify  ─ multi-axis verdict, trust-policy engine     │
          │     │           (pure: (envelopes,policy)→verdict)        │
          │     ▼                                                    │
 storage ─┤  mpp-storage ─ SQLite store + in-repo mock anchor log      │
          │                 (SCITT interface stub)                   │
          └─────────────────────────────────────────────────────────┘
                 │ FFI / napi / wasm (TBD)        │ CLI
                 ▼                                ▼
   packages/typescript-sdk  ─────────►  apps/mpp-cli (inspect/verify)
                 │
                 ▼
   packages/mcp-adapter  ─ middleware: inject envelope on tool results,
                            extract on tool inputs, detect non-participation
                 │
                 ▼
   apps/provenance-explorer  ─ React DAG visualizer (reads verify output)

   benchmarks/  ─ ≥10 simulated MCP servers, ≥100 multi-hop workflows,
                  10 adversarial scenario classes, machine-readable results
```

---

## 2. Crate responsibilities (Rust core)

| Crate | Responsibility | Key types | Depends on | Notes vs. brief |
|---|---|---|---|---|
| **mpp-core** | Pure domain types: `ProvenanceId`, `Digest`, `HashAlg`, `SignerId`, PROV relations, `TrustTier`, `Verdict`, error enum. No I/O, no crypto. | `Digest`, `Verdict`, `Policy` | — | **Merged `mpp-core`+policy types here** rather than a separate crate; policy *types* are pure, the *engine* lives in verify. |
| **mpp-envelope** | Envelope (de)serialization; **JCS** canonicalization; JSON-Schema validation; **bounded/safe parsing** (size, depth caps). | `Envelope`, `SignedView`, `CanonBytes` | core | Safe-parsing lives here (threat §10). |
| **mpp-crypto** | Content hashing (**BLAKE3** native, SHA-256 interop via multihash tag); signing/verify (**Ed25519** first, alg-agile trait for ML-DSA later); compact JWS; `kid`=RFC 7638 thumbprint. Wraps vetted libs only. | `Hasher`, `Signer`, `Verifier`, `KeyId` | core | Minimal deps; one audited impl per primitive. |
| **mpp-lineage** | Build the DAG from a set of envelopes; multi-parent edges; typed **gap nodes**; **completeness** metric; optional **field-level** edges (feature `field-edges`). | `LineageGraph`, `Node`, `Edge`, `Gap` | core, envelope, crypto | Field edges behind a feature flag (semantics §Q3). |
| **mpp-verify** | The **deterministic** verdict: integrity/authenticity/trust/freshness/completeness/consistency axes; **trust-policy engine** (T0/T1/T2); aggregation over multi-parent. Pure `(graph, policy) → Verdict`. | `PolicyEngine`, `Verdict`, `Axis` | core, lineage, crypto | No network, no LLM. Key *resolution* is an injected trait, not baked in. |
| **mpp-storage** | SQLite-backed envelope/graph store; content-addressed lookup; **SCITT anchor interface** + in-repo **mock transparency log** for tests/benchmarks. | `Store`, `AnchorLog` | core, envelope | Real SCITT deferred (semantics §Q4). |
| **mpp-mcp** | Rust-side helpers to read/write envelopes in MCP `_meta`; shared with the adapter via FFI/wasm. | `MetaCodec` | core, envelope | — |

**Deviations from the brief's proposed crate list (with reasons):**
- Dropped a standalone **`mpp-verify`/`mpp-lineage` split? No — kept both** (they're the
  core contribution; keeping them separate keeps `verify` a pure function of `lineage`).
- **Folded policy types into `mpp-core`**, policy *engine* into `mpp-verify` — avoids an
  abstraction with no behavior (brief §9: "avoid unnecessary abstractions").
- Everything else matches the brief.

---

## 3. TypeScript / integration layer

| Package | Responsibility | Notes |
|---|---|---|
| **packages/typescript-sdk** | Create/verify envelopes from TS; mirrors the Rust types. **Cross-verifies Rust-produced envelopes in CI** (obsigna's 3-language-CI discipline — a proven way to keep a spec honest). Binding mechanism (napi-rs vs. wasm) is Q: lean **wasm** for portability. | Conformance vectors shared with Rust. |
| **packages/mcp-adapter** | MCP middleware: on a tool *result*, compute digest + sign + attach envelope to `_meta`; on a tool *input*, extract parent envelope(s) and thread them as `parents[]`; **detect non-participation** (result without MPP `_meta`). Works with the official MCP TS SDK. | This is the "exchange between independent servers" mechanism (success §10). |

---

## 4. Apps

- **apps/mpp-cli** (Rust): `mpp verify <envelopes>`, `mpp inspect <store>`, `mpp graph
  --dot`, `mpp keygen`. The "provenance graph inspection CLI" (brief §6.12). Deterministic,
  scriptable, machine-readable output.
- **apps/provenance-explorer** (React+TS): renders the lineage DAG, color-codes verdict
  axes per node (integrity/trust/freshness/completeness), highlights gaps and conflicts.
  Reads `mpp-verify` JSON output; **no backend trust** (visualization only).

---

## 5. Benchmarks (brief §7) — architecture

```
benchmarks/
  servers/        ≥10 simulated MCP servers (origin, parser, classifier,
                  transformer, analytics, aggregator, ...), each MPP-capable
                  or deliberately non-participating
  workflows/      ≥100 multi-hop workflow definitions (DAG shapes incl.
                  multi-parent, deep chains, wide fan-in)
  scenarios/      10 adversarial classes: normal, modified-source, forged-sig,
                  missing-parent, invalid-chain, stale-version, multi-source,
                  partial-MPP, malicious-server, reordered-records
  harness/        deterministic runner (seeded), baseline (MCP-only) vs MPP
  results/        machine-readable JSON + methodology; NEVER hand-edited
  metrics:        provenance completeness, lineage reconstruction accuracy,
                  tamper-detection rate, false-verification rate,
                  verification latency, storage overhead, network overhead,
                  compatibility overhead
```
Results are generated by the harness only; `results/` is build output, not source (brief
§7: "Never manufacture benchmark results").

---

## 6. Repository layout

```
mpp/
  Cargo.toml              # workspace
  crates/
    mpp-core/  mpp-envelope/  mpp-crypto/  mpp-lineage/
    mpp-verify/  mpp-storage/  mpp-mcp/
  packages/
    typescript-sdk/  mcp-adapter/
  apps/
    mpp-cli/  provenance-explorer/
  research/     # PRIOR_ART, RELATED_WORK, RESEARCH_GAP, NOVELTY_HYPOTHESES, PROTOCOL_COMPARISON
  docs/         # PROTOCOL_SEMANTICS, THREAT_MODEL, ARCHITECTURE, (later) SPEC + conformance vectors
  benchmarks/
  examples/     # the worked GitHub-issue example end to end
```

---

## 7. Build / phase order (maps to brief §9)

1. **Phase 3 (next, after review):** `mpp-core` + `mpp-envelope` + `mpp-crypto` with the
   schema, JCS, BLAKE3, Ed25519, and **conformance vectors** — the minimum to produce and
   verify a single signed origin envelope. Tests + limitations doc.
2. **Phase 4:** `mpp-lineage` + `mpp-verify` — DAG, multi-parent, gaps, multi-axis verdict,
   trust policy. The worked example green end-to-end.
3. **Phase 5:** `typescript-sdk` + `mcp-adapter` + cross-language CI; `mpp-cli`.
4. **Phase 6:** `benchmarks` (10 servers / 100 workflows / 10 scenarios) + `explorer`.
5. **Phase 7:** `SPEC.md` normative + docs + release.

Each phase: explain decisions, list unresolved assumptions, write tests, document
limitations, no gratuitous abstractions, no LLM dependency (brief §9).

---

## 8. Key technical decisions carried from research (for review)

- **BLAKE3** native content hashing (speed; tree-hashing enables future sub-object proofs),
  SHA-256 via multihash tag for interop. (RESEARCH_GAP A4)
- **JCS (RFC 8785)** canonicalization — ecosystem majority; pin number/Unicode rules + adversarial vectors. (A2, THREAT §4)
- **Ed25519 first, algorithm-agile trait** for ML-DSA/SLH-DSA. (H-A6)
- **Envelope in `_meta`** under non-reserved reverse-DNS prefix; no MCP spec change. (H-A1)
- **SCITT anchoring = optional T2 tier**; mock log in-repo for v0.1. (H-A7, Q4)
- **Pure, deterministic `verify`**; key resolution injected, not assumed. (H-D3)
- **Cross-language conformance CI** (Rust ↔ TS) as the spec's correctness anchor. (obsigna lesson)
