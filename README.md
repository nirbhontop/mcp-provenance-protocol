# MCP Provenance Protocol (MPP)

> Signed, content-addressed, multi-parent data lineage across independent MCP servers.

**Website:** https://nirbhontop.github.io/mcp-provenance-protocol/

**Status:** 80 passing tests (68 Rust + 12 TypeScript), 6 Rust crates + independent TypeScript SDK, shared conformance vectors, CI on every push. See [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) for the honest ledger and [`research/WHY_MPP.md`](research/WHY_MPP.md) for the adversarial protocol necessity analysis.

## What MPP is

A **composition protocol** — Ed25519, JCS, BLAKE3, JWS, and W3C PROV vocabulary, specified for MCP data lineage. It invents no cryptographic primitives. The contribution is pinning the specific decisions needed for cross-implementation interoperability: content-addressed envelopes, multi-parent DAG semantics, explicit completeness, and trust tier separation.

## The problem

```
GitHub Issue ──▶ Classifier ──▶ Priority ──┬─▶ Merger ──┐
                                           │            ▼
Jira Ticket ───────────────────────────────┘    Final Report ──▶ Agent
```

Logging records that these calls *happened*. It does **not** preserve verifiable lineage of the *information* — that the Final Report is the unaltered derivative of **both** the original issue **and** the Jira ticket, signed by whoever produced each step, checkable by someone who ran none of it. That is what MPP preserves.

## Implementation

| Crate | Tests | What it does |
|---|---|---|
| `mpp-core` | 3 | Digests, identifiers, PROV relations, trust tiers, 6-axis verdict |
| `mpp-crypto` | 8 | BLAKE3/SHA-256, Ed25519 detached JWS, RFC 7638 key ids |
| `mpp-envelope` | 16 | Schema, JCS canonicalization, bounded parsing, sign/verify, conformance vectors |
| `mpp-lineage` | 32 | DAG reconstruction, edge verification, cycle/gap/component detection, 16 adversarial |
| `mpp-verify` | 9 | Trust policy, completeness scoring, consistency detection, 6-axis verdict |
| `ts-sdk` | 12 | Independent TypeScript implementation, cross-language conformance |

### Key capabilities

- Multi-parent DAG reconstruction from arbitrary envelope sets
- Cryptographic parent-edge verification (content digest binding)
- Gap node creation for missing parents (never silent)
- Cycle, duplicate, disconnected component detection
- Configurable resource bounds (nodes, edges, depth, fan-in)
- Trust policy engine with key enrollment, revocation, rotation
- T0/T1/T2 trust tier assignment based on policy + graph completeness
- Completeness scoring reflecting gap proportion
- Consistency detection for conflicting parentage claims
- Full 6-axis verdict (integrity, authenticity, trust, freshness, completeness, consistency)
- 16-class adversarial test suite
- 6 shared conformance vector files consumed by both Rust and TypeScript
- `#![forbid(unsafe_code)]` on every crate

## Quick start

```bash
# Generate shared conformance vectors
cargo run -p mpp-conformance

# Run all 68 Rust tests
cargo test

# Run 12 TypeScript conformance tests
cd ts-sdk && npm install && npm test

# Run the measurement workbench
cargo run -p mpp-bench --release
```

## Documentation

| Document | What it covers |
|---|---|
| [`research/WHY_MPP.md`](research/WHY_MPP.md) | Adversarial analysis: should MPP exist? Attempts to replace it with existing standards. |
| [`research/IMPLEMENTATION_GAP_ANALYSIS.md`](research/IMPLEMENTATION_GAP_ANALYSIS.md) | Brutally honest audit of every feature's implementation status. |
| [`docs/PROTOCOL_SEMANTICS.md`](docs/PROTOCOL_SEMANTICS.md) | The provenance envelope, lineage DAG, and multi-axis verdict. |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Nine critical research challenges as adversaries, with residual-risk ledger. |
| [`docs/prior-art-and-differentiation.md`](docs/prior-art-and-differentiation.md) | Comparison with W3C PROV, C2PA, SCITT, OpenTelemetry. |
| [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) | What is delivered, what is not, what remains honest. |

## What MPP will never claim

Transformation correctness. Source truthfulness. Flow prevention. Identity issuance. Completeness against a lying omitter. Anything requiring an LLM to verify.

A signature over a lie is a valid signature over a lie. The verdict says who asserted what, not whether the assertion is true.

## What's next

- MCP integration middleware (client/server adapters)
- Two-server + third-party verifier demonstration
- SCITT anchoring integration
- Large-graph benchmarks (10k+ nodes)
- Property-based / fuzz testing
- TypeScript DAG and trust evaluation

## License

Apache-2.0
