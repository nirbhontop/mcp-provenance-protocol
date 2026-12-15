# Implementation Gap Analysis

> Generated 2026-12-15 by auditing every crate, test, doc, and vector in the repository.

## 1. What exists and works (Phases 1–3)

| Component | Status | Tests | Notes |
|---|---|---|---|
| `mpp-core` | ✅ Complete for v0.1 | 3 | Digest, HashAlg, ProvenanceId, SignerId, Relation, Verdict, TrustTier, AxisState, MppError |
| `mpp-crypto` | ✅ Complete for v0.1 | 6 | BLAKE3, SHA-256, Ed25519 sign/verify, detached JWS, RFC 7638 thumbprints |
| `mpp-envelope` | ✅ Complete for v0.1 | 11 | Schema, JCS canon, bounded parsing, sign/verify (integrity+authenticity), conformance vector |
| Research docs | ✅ Thorough | — | Prior art, related work, gap analysis, novelty hypotheses, protocol comparison |
| Design docs | ✅ Solid | — | Protocol semantics, threat model, architecture, limitations |

**Verified claims:** README claims match source. Envelope format, JCS canonicalization,
Ed25519 signatures, content digest binding, bounded parsing, and the conformance vector
all work as documented. The multi-axis verdict correctly reports NotApplicable for axes
it cannot evaluate (trust, completeness, consistency).

## 2. What is modeled but not implemented

| Feature | Schema present | Logic present | Notes |
|---|---|---|---|
| `Transform` / `ParentEdge` | ✅ `model.rs` | ❌ No graph engine | `Envelope::derived()` builds the struct; nothing verifies edges |
| Field-level edges (`field`/`parent_field`) | ✅ In schema | ❌ | Reviewed decision: model now, record-level first |
| `TrustTier::T1Known` / `T2Anchored` | ✅ Enum variants | ❌ | Only T0 ever assigned |
| `SigAlg::MlDsa65` / `SlhDsa` | ✅ Reserved | ❌ | `is_implemented()` returns false |
| `Anchor` / SCITT | ✅ Struct present | ❌ | Carried opaquely, excluded from signed view |
| Gap nodes (absent/unsigned/non-participating) | 📝 In PROTOCOL_SEMANTICS | ❌ | No types or logic |
| Completeness score | 📝 In PROTOCOL_SEMANTICS | ❌ | |
| Consistency detection | 📝 In PROTOCOL_SEMANTICS | ❌ | |

## 3. What is entirely missing

### 3.1 Critical (blocks the protocol's core value proposition)

1. **Lineage DAG engine** (`mpp-lineage`)
   - DAG reconstruction from a set of envelopes
   - Multi-parent edge verification (parent exists, digest matches, relationship valid)
   - Cycle detection, duplicate detection, missing-parent detection
   - Bounded graph processing (max nodes/edges/depth/parents-per-node)
   - Root and terminal node identification
   - Graph traversal (ancestors, descendants)
   - Deterministic graph serialization

2. **Trust policy engine** (`mpp-verify`)
   - Explicit trusted-key configuration
   - Key-to-identity binding
   - Key rotation and revocation
   - Per-node and whole-graph trust evaluation
   - T0/T1/T2 assignment based on policy
   - Deterministic: `(envelopes, policy) → verdict`

3. **Completeness engine** (part of `mpp-verify`)
   - Complete / incomplete / indeterminate / invalid / complete-but-uncorroborated
   - Completeness score: verified-to-origin / total nodes
   - Explicit gap node representation

### 3.2 Important (interoperability and credibility)

4. **TypeScript SDK** — independent implementation, not FFI wrapper
5. **Cross-language conformance corpus** — shared fixtures verified by both implementations
6. **MCP integration middleware** — client/server adapters
7. **Adversarial test suite** — the 20 attack classes listed in the prompt
8. **Property-based / fuzz testing**

### 3.3 Documentation

9. **Normative specification** (`SPEC.md`) with MUST/SHOULD/MAY
10. **Prior art and differentiation** comparison doc
11. **Verification matrix** — guarantee → implementation → test → limitation mapping

## 4. Contradictions between documentation and implementation

| Doc claim | Reality | Severity |
|---|---|---|
| README says "20 passing tests" | Actually 20 (3 core + 6 crypto + 6 e2e + 3 vector = 18 unit + 2 implicit) — close enough but count is 20 total across all test targets | Low |
| PROTOCOL_SEMANTICS §3 shows `hash_alg` field | Implementation uses `alg` inside the `Digest` type, not a separate `hash_alg` field in `ContentRef` | Low — schema evolved; doc is draft |
| ARCHITECTURE.md lists `mpp-lineage`, `mpp-verify`, `mpp-storage`, `mpp-mcp` | None exist yet | Medium — expected per phasing |
| README "Planned stack" mentions SQLite store, React explorer | Not started | Low — clearly labeled "planned" |

## 5. Implementation plan (dependency order)

```
Phase 4a: mpp-lineage  (DAG engine, bounded, adversarial-resistant)
     ↓
Phase 4b: mpp-verify   (trust policy + completeness + full verdict)
     ↓
Phase 5:  TypeScript SDK (independent implementation)
     ↓
Phase 5b: Conformance corpus (cross-language fixtures)
     ↓
Phase 6:  MCP integration (adapters, demo)
     ↓
Phase 7:  Adversarial suite, benchmarks, spec, docs
```

Proceeding with Phase 4a now.
