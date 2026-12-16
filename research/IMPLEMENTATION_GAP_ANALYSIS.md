# Implementation Gap Analysis

> Conducted 2026-12-15 against commit `0e9ed5b`. Every claim verified by reading source, running tests, and inspecting outputs.

## Methodology

Each feature is classified as:

- **IMPLEMENTED** — Code exists, tests pass, behavior matches specification.
- **PARTIALLY IMPLEMENTED** — Core logic exists but incomplete coverage, missing edge cases, or untested paths.
- **SPECIFICATION ONLY** — Described in documentation but no implementation exists.
- **NOT IMPLEMENTED** — Not present in code or documentation in actionable form.
- **UNSAFE / INCORRECT** — Implementation exists but has correctness, security, or logic errors.

A type definition, enum variant, or reserved identifier is NOT sufficient for IMPLEMENTED.

---

## 1. Core Data Model (`mpp-core`)

| Feature | Status | Evidence |
|---|---|---|
| Digest type (`alg:hex` format) | **IMPLEMENTED** | `digest.rs`: FromStr, Display, serde, 3 tests |
| HashAlg (Blake3, Sha256) | **IMPLEMENTED** | Enum with tag(), len_bytes() |
| ProvenanceId wrapper | **IMPLEMENTED** | `id.rs`: newtype with serde |
| SignerId wrapper | **IMPLEMENTED** | `id.rs`: newtype with serde |
| Relation enum (WasDerivedFrom, Used, InputTo) | **IMPLEMENTED** | `prov.rs`: with IRI accessors |
| TrustTier (T0, T1, T2) | **IMPLEMENTED** | `verdict.rs`: Ord-derived enum |
| Verdict (6-axis) | **IMPLEMENTED** | `verdict.rs`: all axes present |
| AxisState (Pass, Fail, Degraded, NotApplicable) | **IMPLEMENTED** | With reason strings |
| SigAlg enum | **PARTIALLY IMPLEMENTED** | EdDSA implemented; ML-DSA-65, SLH-DSA listed as variants but `is_implemented()` returns false. These should not exist as variants — they advertise support that doesn't exist. |
| PROTOCOL_VERSION | **IMPLEMENTED** | "0.1" constant |
| META_KEY | **IMPLEMENTED** | "dev.mpp.v0/provenance" |

### Issues found:

- `SigAlg` enum contains `MlDsa65` and `SlhDsa` variants. The spec says "Reserved post-quantum identifiers must remain explicitly unsupported until actual interoperable implementations and test vectors exist." Having them as enum variants with serde support means they can be deserialized. They should be removed or the deserializer should reject them.

## 2. Cryptographic Primitives (`mpp-crypto`)

| Feature | Status | Evidence |
|---|---|---|
| BLAKE3 digest | **IMPLEMENTED** | Known-vector test passes |
| SHA-256 digest | **IMPLEMENTED** | Known-vector test passes |
| Ed25519 signing (RFC 8032) | **IMPLEMENTED** | Via `ed25519-dalek`, roundtrip test |
| Ed25519 verification | **IMPLEMENTED** | Tampered payload correctly rejected |
| Detached JWS format | **IMPLEMENTED** | `header..signature`, rejects non-detached |
| JWK thumbprint (RFC 7638) | **IMPLEMENTED** | `jwk.rs`, stability test |
| Algorithm confusion prevention | **IMPLEMENTED** | Verifier checks `alg == EdDSA`, rejects others |
| Key substitution prevention | **IMPLEMENTED** | `kid` checked against verifying key |
| `jku`/`x5u`/`jwk` header ignored | **IMPLEMENTED** | Only `alg` and `kid` read from header |
| Signing input determinism | **IMPLEMENTED** | Pinned test vector (`signed_bytes_are_pinned`) |
| Domain separation | **NOT IMPLEMENTED** | No domain prefix in signed bytes. Signing input is `BASE64URL(header).BASE64URL(JCS(envelope))` with no context binding. A valid signature over an envelope could potentially be confused with a signature over non-envelope data that happens to have the same encoding. Low risk in practice due to JWS structure, but a protocol gap. |
| Replay handling | **SPECIFICATION ONLY** | Threat model discusses it; no nonce, counter, or mandatory anchor. Freshness axis exists but relies on self-asserted timestamps. |

### Issues found:

- **No `unsafe` code** — `#![forbid(unsafe_code)]` is set. Good.
- **Constant-time comparison**: `verify_digest` uses `==` on `Digest` structs. Comment says "digests are public, so timing is not sensitive." This is correct — digest comparison is not a timing-sensitive operation since digests are freely shared.
- **Key generation**: Uses `OsRng` from `rand_core`. Correct.
- **ed25519-dalek version**: Should be audited for known issues. Currently using the crate correctly.

## 3. Envelope (`mpp-envelope`)

| Feature | Status | Evidence |
|---|---|---|
| Envelope struct (all fields) | **IMPLEMENTED** | `model.rs`: complete with serde |
| Origin envelope construction | **IMPLEMENTED** | `Envelope::origin()`, tested |
| Derived envelope construction | **IMPLEMENTED** | `Envelope::derived()`, tested |
| JCS canonicalization | **IMPLEMENTED** | Via `serde_jcs`, tested against pinned vector |
| Signed-view computation | **IMPLEMENTED** | Removes `sig` and `anchor`, then JCS |
| Signing | **IMPLEMENTED** | `sign()` method, fills `sig` |
| Authenticity verification | **IMPLEMENTED** | `verify_authenticity()`, tested |
| Integrity verification | **IMPLEMENTED** | `verify_integrity()`, tested |
| Text-arm verification | **IMPLEMENTED** | `verify_text()`, but NOT tested |
| Bounded parsing | **IMPLEMENTED** | `Limits` struct, `from_json_slice()`, size-rejection test |
| Object verdict (partial) | **IMPLEMENTED** | Honestly marks unresolvable axes as NotApplicable |
| Field-level edges | **PARTIALLY IMPLEMENTED** | Schema has `field` and `parent_field` on `ParentEdge`; no verification logic exercises them |
| SCITT anchor | **SPECIFICATION ONLY** | `Anchor` struct exists with `Option<String>` SCITT field; no verification, no receipt parsing |
| Multi-format (CBOR, etc.) | **NOT IMPLEMENTED** | JSON only |

### Issues found:

- `text_digest` verification has no test coverage.
- `field`/`parent_field` on `ParentEdge` are modeled but unused — creates the impression that field-level provenance works when it does not.

## 4. Lineage DAG Engine (`mpp-lineage`)

| Feature | Status | Evidence |
|---|---|---|
| DAG construction from envelopes | **IMPLEMENTED** | `ProvenanceGraph::build()`, 16 tests |
| Multi-parent edges | **IMPLEMENTED** | Tested in `multi_parent_derivation`, `diamond_graph` |
| Stable PIDs | **IMPLEMENTED** | Content-addressed `mpp:obj:<hex>` |
| Gap node creation | **IMPLEMENTED** | Absent, Unsigned, NonParticipating variants |
| Cycle detection (Kahn's) | **IMPLEMENTED** | Iterative, tested |
| Duplicate detection | **IMPLEMENTED** | Returns `DuplicateNode` error |
| Bounded graph traversal | **IMPLEMENTED** | `GraphLimits`: max_nodes, max_edges, max_depth, max_parents |
| Ancestors/descendants BFS | **IMPLEMENTED** | Iterative, tested |
| Connected components | **IMPLEMENTED** | Undirected BFS |
| Root/terminal detection | **IMPLEMENTED** | Computed during build |
| Edge verification (digest match) | **IMPLEMENTED** | `verify_graph()` checks every edge |
| Node authenticity verification | **IMPLEMENTED** | Per-node signature check |
| Node integrity verification | **IMPLEMENTED** | Per-node content digest check |
| Orphaned-record detection | **PARTIALLY IMPLEMENTED** | Disconnected components are detected, but there's no explicit "orphan" classification |
| Conflicting-record detection | **PARTIALLY IMPLEMENTED** | Consistency module exists but is separate (in `mpp-verify`) |
| Maximum serialized graph size | **NOT IMPLEMENTED** | No aggregate size limit on the graph as a whole |

### Issues found:

- **Gap nodes created for absent parents are always `GapKind::Absent`** — the `Unsigned` and `NonParticipating` variants exist but are never created by `ProvenanceGraph::build()`. They can only be set manually. This means the system cannot distinguish WHY a parent is missing, which is a claimed feature.
- **No serialized graph size limit** — individual envelopes are bounded, but nothing prevents building a graph that consumes arbitrary memory from many small envelopes.

## 5. Trust Evaluation (`mpp-verify`)

| Feature | Status | Evidence |
|---|---|---|
| Trust policy (key registry) | **IMPLEMENTED** | `TrustPolicy`: enroll, revoke, rotate |
| Key status tracking | **IMPLEMENTED** | Active, Revoked, Rotated |
| T0/T1/T2 tier assignment | **IMPLEMENTED** | `compute_tier()` with correct logic |
| Completeness evaluation | **IMPLEMENTED** | BFS up ancestry, scores |
| Consistency evaluation | **IMPLEMENTED** | Groups by content digest, checks parent agreement |
| Graph verdict (aggregate) | **IMPLEMENTED** | `evaluate()` → `GraphVerdict` |
| Key validity period | **NOT IMPLEMENTED** | No `not_before`/`not_after` on keys |
| Key rotation (graceful) | **PARTIALLY IMPLEMENTED** | Status changes to `Rotated` but old key's validity window is not tracked |
| Policy compliance (configurable rules) | **NOT IMPLEMENTED** | Hardcoded logic only |
| Freshness evaluation (policy-bound) | **PARTIALLY IMPLEMENTED** | Checks if `source_version` exists; does not evaluate against a freshness policy or time window |
| Evidence availability | **NOT IMPLEMENTED** | No mechanism to report what evidence was provided vs. expected |
| Parent trust propagation | **IMPLEMENTED** | `one_untrusted_ancestor_lowers_graph_tier` test confirms |
| Conflicting key identities | **NOT IMPLEMENTED** | Same kid enrolled twice just overwrites |

### Issues found:

- **TrustPolicy has no Debug impl** because `VerifyingKey` doesn't derive Debug. This makes debugging trust evaluation difficult.
- **Freshness is superficial**: checking `source_version.is_empty()` is not freshness evaluation. Real freshness requires comparing `observed_at` against a policy time window.
- **No key expiration**: keys are either Active, Revoked, or Rotated — there's no temporal validity window.

## 6. TypeScript SDK (`ts-sdk/`)

| Feature | Status | Evidence |
|---|---|---|
| JCS canonicalization | **IMPLEMENTED** | Independent implementation in `canon.ts` |
| Content digest (BLAKE3, SHA-256) | **IMPLEMENTED** | Via `@noble/hashes` |
| Ed25519 signing | **IMPLEMENTED** | Via `@noble/ed25519` |
| Ed25519 verification | **IMPLEMENTED** | Detached JWS with kid check |
| JWK thumbprint (RFC 7638) | **IMPLEMENTED** | Matches Rust output |
| Origin envelope construction | **IMPLEMENTED** | `createOriginEnvelope()` |
| Derived envelope construction | **IMPLEMENTED** | `createDerivedEnvelope()` |
| Signing/verification | **IMPLEMENTED** | With cross-language conformance tests |
| Cross-language conformance | **PARTIALLY IMPLEMENTED** | 12 tests against one shared vector; both languages verify the same origin envelope. But: only one vector, no derived envelopes, no multi-parent, no adversarial cases. |
| Lineage reconstruction | **NOT IMPLEMENTED** | No DAG engine in TypeScript |
| Trust verdict interpretation | **NOT IMPLEMENTED** | Types exist but no evaluation logic |
| Parent reference validation | **NOT IMPLEMENTED** | No edge verification |
| Envelope from JSON parsing | **IMPLEMENTED** | `envelopeFromJson()` with size limit |

### Issues found:

- **TypeScript SDK cannot reconstruct or verify a provenance graph** — it can only sign and verify individual envelopes. For a "cross-implementation interoperability" claim, this is a significant gap.
- **Conformance vectors are not shared in a language-neutral format** — both implementations read a JSON file, but there's only one file, and the TS tests derive expected values from constants rather than loading them from a shared fixture.
- **No adversarial TypeScript tests** — all tests use happy-path inputs.

## 7. Conformance Vectors

| Feature | Status | Evidence |
|---|---|---|
| Shared vector format | **PARTIALLY IMPLEMENTED** | `vectors/origin_v0_1.json` exists in both locations |
| Origin envelope vector | **IMPLEMENTED** | One vector, verified by both languages |
| Derived envelope vector | **NOT IMPLEMENTED** | No derived envelope fixture |
| Multi-parent graph vector | **NOT IMPLEMENTED** | No multi-parent fixture |
| Cross-signer vector | **NOT IMPLEMENTED** | No cross-signer fixture |
| Invalid signature vector | **NOT IMPLEMENTED** | No negative test vectors |
| Canonicalization edge cases | **NOT IMPLEMENTED** | No Unicode, float, or ordering edge case vectors |
| Cross-generation testing | **NOT IMPLEMENTED** | Rust generates → TS verifies only via shared file; TS generates → Rust verifies does not happen |

## 8. MCP Integration

| Feature | Status | Evidence |
|---|---|---|
| MCP server middleware | **NOT IMPLEMENTED** | No MCP server code exists |
| Two-server demo | **NOT IMPLEMENTED** | No demo exists |
| `_meta` envelope transport | **SPECIFICATION ONLY** | `META_KEY` constant defined but never used in an MCP context |
| Legacy server behavior | **SPECIFICATION ONLY** | Documented in threat model but no code handles it |
| Cross-server provenance | **NOT IMPLEMENTED** | Benchmarks simulate it with in-process code, not actual MCP calls |

## 9. Security / Adversarial Testing

| Feature | Status | Evidence |
|---|---|---|
| Adversarial test suite | **PARTIALLY IMPLEMENTED** | 16 adversarial tests in `mpp-lineage/tests/adversarial.rs` |
| Invalid signatures | **IMPLEMENTED** | Test exists |
| Modified content | **IMPLEMENTED** | Test exists |
| Modified parent references | **IMPLEMENTED** | Test exists |
| Missing ancestors | **IMPLEMENTED** | Test exists |
| Cyclic graphs | **IMPLEMENTED** | Test exists |
| Duplicate nodes | **IMPLEMENTED** | Test exists |
| Unknown keys | **IMPLEMENTED** | Test exists |
| Key substitution | **IMPLEMENTED** | Test exists |
| Malformed JSON | **IMPLEMENTED** | Test exists |
| Unicode edge cases | **IMPLEMENTED** | Test exists |
| Oversized envelopes | **IMPLEMENTED** | Test exists |
| Deep graph bounds | **IMPLEMENTED** | Test exists |
| Wide graph bounds | **IMPLEMENTED** | Test exists |
| Resource exhaustion | **IMPLEMENTED** | Test exists (bounds enforced) |
| Partial disclosure | **IMPLEMENTED** | Test exists |
| Disconnected components | **IMPLEMENTED** | Test exists |
| Replay attacks | **NOT IMPLEMENTED** | No test |
| Clock manipulation | **NOT IMPLEMENTED** | No test |
| Trust policy downgrade | **NOT IMPLEMENTED** | No test |
| Equivocation | **NOT IMPLEMENTED** | No test |
| Graph poisoning | **NOT IMPLEMENTED** | No test |
| Property-based testing | **NOT IMPLEMENTED** | No proptest/quickcheck tests |
| Fuzz testing | **NOT IMPLEMENTED** | No fuzz targets |
| Threat model → test mapping | **NOT IMPLEMENTED** | Threat model exists but does not reference specific tests |

## 10. Benchmarks

| Feature | Status | Evidence |
|---|---|---|
| Signing benchmark | **PARTIALLY IMPLEMENTED** | `benchmarks/src/main.rs` times operations but uses wall-clock `Instant` with no statistical rigor |
| Verification benchmark | **PARTIALLY IMPLEMENTED** | Same |
| DAG reconstruction benchmark | **PARTIALLY IMPLEMENTED** | Same |
| Large graph benchmarks | **NOT IMPLEMENTED** | Only tests with 5-node graph |
| Memory consumption | **NOT IMPLEMENTED** | Not measured |
| Comparison with alternatives | **NOT IMPLEMENTED** | No baseline comparison |
| Reproducible methodology | **NOT IMPLEMENTED** | No environment recording, no statistical analysis, no warmup handling |
| Published results | **NOT IMPLEMENTED** | `benchmarks/results/.gitkeep` exists but no results committed |

## 11. Documentation

| Feature | Status | Evidence |
|---|---|---|
| README accuracy | **PARTIALLY IMPLEMENTED** | Claims 73 tests, 5 crates — accurate. Claims "research-grade" — overclaim. |
| Protocol specification | **PARTIALLY IMPLEMENTED** | `PROTOCOL_SEMANTICS.md` exists but is incomplete |
| Architecture docs | **IMPLEMENTED** | `ARCHITECTURE.md` exists, mostly accurate |
| Threat model | **IMPLEMENTED** | Thorough and honest, but missing test cross-references |
| Limitations ledger | **IMPLEMENTED** | `LIMITATIONS.md` updated for Phase 4 |
| Prior art comparison | **PARTIALLY IMPLEMENTED** | Exists but is favorable rather than adversarial |
| Getting started guide | **NOT IMPLEMENTED** | No quick-start for integrators |

## 12. Build / CI

| Feature | Status | Evidence |
|---|---|---|
| Workspace builds | **IMPLEMENTED** | `cargo build` succeeds |
| All tests pass | **IMPLEMENTED** | 61 Rust tests pass |
| `#![forbid(unsafe_code)]` | **PARTIALLY IMPLEMENTED** | Set on `mpp-envelope` and `mpp-crypto`; not on `mpp-lineage` or `mpp-verify` |
| Clippy clean | **UNTESTED** | Not run as part of audit; no CI config for Rust linting |
| Format check | **UNTESTED** | No CI config for `cargo fmt` |
| GitHub Actions CI | **PARTIALLY IMPLEMENTED** | Only `pages.yml` for site deployment; no test CI |
| Dependency audit | **NOT IMPLEMENTED** | No `cargo-audit` integration |
| TypeScript CI | **NOT IMPLEMENTED** | No CI for `npm test` |

---

## Priority Risk Assessment

### Critical (blocks credibility):

1. **No MCP integration** — The protocol claims to be MCP-native but has zero MCP code. This is the single largest credibility gap.
2. **TypeScript SDK has no DAG/trust verification** — Cross-implementation interoperability is claimed but only covers envelope-level operations.
3. **No cross-generation conformance testing** — TS → Rust verification path doesn't exist.
4. **No CI** — Tests exist but nothing runs them on push.

### High (weakens technical claims):

5. **GapKind variants are dead code** — `Unsigned` and `NonParticipating` are never created programmatically.
6. **Post-quantum algorithm variants should be removed** — Their presence in `SigAlg` is premature advertising.
7. **Freshness evaluation is cosmetic** — Checking for a non-empty string is not freshness verification.
8. **No key validity periods** — Makes key lifecycle claims hollow.
9. **Conformance vectors are minimal** — One origin envelope is insufficient for interoperability confidence.

### Medium (limits rigor):

10. **No property-based or fuzz testing** — Adversarial tests are hand-written and may miss edge cases.
11. **Benchmarks lack statistical rigor** — Wall-clock timing with no analysis.
12. **Prior art analysis is not adversarial** — Doesn't seriously attempt to replace MPP with existing standards.
13. **`text_digest` verification is untested**.
14. **Field-level edges are dead schema** — Modeled but exercised nowhere.

---

## Summary

The implementation is **genuine** — this is not a documentation-only project. The cryptographic layer is correct, the DAG engine works, trust evaluation is structurally sound, and cross-language conformance covers the basic case.

However, the implementation is **incomplete relative to its claims**:

- It claims MCP integration but has none.
- It claims cross-implementation interoperability but only at the envelope level.
- It claims key lifecycle management but has no temporal validity.
- It models features (field-level edges, GapKind variants, post-quantum algs) that have no exercising code.

The honest description of this project: **a well-implemented provenance envelope library with a DAG verifier, not yet a protocol with real-world MCP integration or full cross-language verification.**
