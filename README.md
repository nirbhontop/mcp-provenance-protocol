# MCP Provenance Protocol (MPP)

> An original, open-source protocol proposal for **verifiable data lineage across
> independent Model Context Protocol (MCP) servers and AI-agent workflows.**

**🌐 Website: https://nirbhontop.github.io/mcp-provenance-protocol/** — abstract, the
prior-art gap, working principle, measured readings, architecture, and references.

> **Status: Phases 1–4 complete.** Research, design, crypto+envelope core, **lineage DAG
> engine, trust-policy engine, completeness verification, TypeScript SDK, and adversarial
> test suite** are all implemented and tested. **73 passing tests** (61 Rust + 12 TypeScript)
> across 5 Rust crates and an independent TypeScript SDK, with **cross-language conformance
> verified** (Rust signatures verify in TypeScript, identical digests and JCS output).
> See [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) for the honest ledger.

MPP is **not** another MCP server, AI wrapper, observability dashboard, logging system, or
generic crypto-verification tool. It occupies a specific, evidenced gap: a **signed,
content-addressed, MCP-native provenance envelope** that expresses **multi-parent data
derivation across independently operated servers**, lets a **third party reconstruct the
multi-hop lineage DAG**, represents **missing/partial lineage as first-class**, and applies
an **explicit multi-axis trust policy** — while deliberately **never equating authenticity
with truthfulness**.

## The problem (in one picture)

```
GitHub Issue ──▶ Issue Parser ──▶ Structured Issue Data ──┬─▶ Priority Classifier ──┐
                                                          │                         ▼
                                                          └──────────────▶ Final Assessment ──▶ Agent Response
```
Logging records that these calls *happened*. It does **not** preserve verifiable lineage of
the *information* — that the Final Assessment is the unaltered derivative of **both** the
original issue **and** the classification, signed by whoever produced each step, checkable
by someone who ran none of it. That is what MPP preserves.

## What's implemented

### Rust crates (5)

| Crate | Description | Tests |
|---|---|---|
| `mpp-core` | Digests, ids, PROV relations, multi-axis verdict types | 3 |
| `mpp-crypto` | BLAKE3/SHA-256, Ed25519 detached JWS, RFC 7638 key ids | 8 |
| `mpp-envelope` | Schema, JCS canonicalization, bounded parsing, sign/verify | 9 |
| `mpp-lineage` | **DAG reconstruction, edge verification, cycle/gap/component detection, bounded processing** | 32 |
| `mpp-verify` | **Trust policy (enroll/revoke/rotate), completeness, consistency, full 6-axis verdict** | 9 |

### TypeScript SDK (`ts-sdk/`)

Independent implementation (no Rust FFI) using `@noble/ed25519` and `@noble/hashes`:
- Envelope creation, signing, verification
- JCS canonicalization (RFC 8785)
- BLAKE3 / SHA-256 content digests
- **12 cross-language conformance tests** — shared vector, identical outputs

### Key capabilities

- ✅ **Multi-parent DAG reconstruction** from arbitrary envelope sets
- ✅ **Cryptographic parent-edge verification** (digest binding)
- ✅ **Gap node creation** for missing parents (never silent)
- ✅ **Cycle, duplicate, disconnected component detection**
- ✅ **Configurable resource bounds** (nodes, edges, depth, fan-in)
- ✅ **Trust policy engine** with key enrollment, revocation, rotation
- ✅ **T0/T1/T2 trust tier assignment** based on policy + graph completeness
- ✅ **Completeness scoring** reflecting gap proportion
- ✅ **Consistency detection** for conflicting parentage claims
- ✅ **Full 6-axis verdict** (integrity, authenticity, trust, freshness, completeness, consistency)
- ✅ **16-class adversarial test suite**
- ✅ **Cross-language interoperability** verified

## What's here (read in this order)

**Research (Phase 1):**
1. [`research/PRIOR_ART.md`](research/PRIOR_ART.md) — every implementation/spec examined (MCP SEPs, IETF drafts, ~18 repos, 6 papers), with the action-receipt-vs-data-lineage distinction.
2. [`research/RELATED_WORK.md`](research/RELATED_WORK.md) — PROV, IFC (FIDES/CaMeL), transparency logs, C2PA, OTel — what transfers and what doesn't.
3. [`research/RESEARCH_GAP.md`](research/RESEARCH_GAP.md) — the gap decomposed into 8 checkable sub-gaps + explicit non-goals.
4. [`research/NOVELTY_HYPOTHESES.md`](research/NOVELTY_HYPOTHESES.md) — every claim graded [1]–[5] against prior art, with a falsification plan.
5. [`research/PROTOCOL_COMPARISON.md`](research/PROTOCOL_COMPARISON.md) — feature matrix + "why not just use PROV/OTel/MCP?".

**Design (Phase 2):**
6. [`docs/PROTOCOL_SEMANTICS.md`](docs/PROTOCOL_SEMANTICS.md) — the provenance envelope, lineage DAG, and multi-axis verdict.
7. [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — the nine Critical Research Challenges as adversaries, with residual-risk ledger.
8. [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Rust crates, TS SDK/adapter, CLI, explorer, benchmarks.

**Implementation analysis (Phase 4):**
9. [`docs/implementation-gap-analysis.md`](docs/implementation-gap-analysis.md) — audit of what existed vs. what was needed.
10. [`docs/verification-matrix.md`](docs/verification-matrix.md) — every guarantee mapped to implementation, tests, and limitations.
11. [`docs/prior-art-and-differentiation.md`](docs/prior-art-and-differentiation.md) — honest comparison with W3C PROV, C2PA, SCITT, OTel.

## The honest headline

Every **primitive** MPP uses (Ed25519, JCS, content hashing, JWS, SCITT anchoring, PROV
vocabulary) is reused and claimed as nobody's invention. The **differentiated contribution**
is the *composition in the MCP data-flow domain*: signed, multi-parent, cross-operator,
third-party-reconstructable data lineage with first-class partiality and an explicit trust
policy. This is graded `[4] potentially differentiated` and will be confirmed or demoted by
the benchmark — never asserted as "first of its kind" without the evidence in `research/`.

## What MPP will never claim

Transformation correctness · source truthfulness · flow prevention · identity issuance ·
completeness against a lying omitter · anything requiring an LLM to verify. See
`research/RESEARCH_GAP.md` §4 and `docs/THREAT_MODEL.md` §11.

## Quick start

```bash
# Run all Rust tests (61 tests)
cargo test

# Run TypeScript conformance tests (12 tests)
cd ts-sdk && npm install && npm test
```

## What's next (Phases 5–7)

- MCP integration middleware (client/server adapters)
- Two-server + third-party verifier demonstration
- SCITT anchoring integration
- Large-graph benchmarks (10k+ nodes)
- Normative specification with MUST/SHOULD/MAY
- Property-based / fuzz testing

## License

Apache-2.0
