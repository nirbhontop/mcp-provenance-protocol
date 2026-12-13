# MCP Provenance Protocol (MPP)

> An original, open-source protocol proposal for **verifiable data lineage across
> independent Model Context Protocol (MCP) servers and AI-agent workflows.**

**🌐 Website: https://nirbhontop.github.io/mcp-provenance-protocol/** — abstract, the
prior-art gap, working principle, measured readings, architecture, and references.

> **Status: Phases 1–3 complete.** Research + design reviewed; the crypto + envelope core
> (`mpp-core`, `mpp-crypto`, `mpp-envelope`) is implemented with 20 passing tests, a
> committed conformance vector, and a real measurement workbench (`mpp-bench`). The lineage
> DAG, trust-policy engine, TypeScript SDK, and the full adversarial benchmark suite are
> Phases 4–7. See [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) for the honest ledger.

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

## What's here (read in this order)

**Research (Phase 1):**
1. [`research/PRIOR_ART.md`](research/PRIOR_ART.md) — every implementation/spec examined (MCP SEPs, IETF drafts, ~18 repos, 6 papers), with the action-receipt-vs-data-lineage distinction.
2. [`research/RELATED_WORK.md`](research/RELATED_WORK.md) — PROV, IFC (FIDES/CaMeL), transparency logs, C2PA, OTel — what transfers and what doesn't.
3. [`research/RESEARCH_GAP.md`](research/RESEARCH_GAP.md) — the gap decomposed into 8 checkable sub-gaps + explicit non-goals.
4. [`research/NOVELTY_HYPOTHESES.md`](research/NOVELTY_HYPOTHESES.md) — every claim graded [1]–[5] against prior art, with a falsification plan.
5. [`research/PROTOCOL_COMPARISON.md`](research/PROTOCOL_COMPARISON.md) — feature matrix + "why not just use PROV/OTel/MCP?".

**Design (Phase 2, for review):**
6. [`docs/PROTOCOL_SEMANTICS.md`](docs/PROTOCOL_SEMANTICS.md) — the provenance envelope, lineage DAG, and multi-axis verdict.
7. [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — the nine Critical Research Challenges as adversaries, with residual-risk ledger.
8. [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Rust crates, TS SDK/adapter, CLI, explorer, benchmarks.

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

## Planned stack (Phase 3+)

Rust core (`mpp-core/envelope/crypto/lineage/verify/storage/mcp`) · TypeScript SDK +
MCP adapter · SQLite store · **BLAKE3** content integrity · **Ed25519** signatures
(algorithm-agile) · JSON Schema · React provenance explorer. Deterministic, LLM-free
verification. Reproducible benchmarks (≥10 servers, ≥100 workflows, 10 adversarial classes).

## License

Intended open source (license TBD before first code release — likely Apache-2.0).
