# MPP Protocol Semantics (DRAFT for review — v0.1)

> **Status: proposal for review. Not finalized. No production code is written against this
> yet.** This document defines the *conceptual semantics* of the MPP provenance envelope
> and verification, grounded in `../research/`. Field names and encodings are provisional
> and will be pinned, with conformance test vectors, in `SPEC.md` after review.
>
> Normative keywords (MUST/SHOULD/MAY) are used in the RFC 2119 sense but this draft is
> non-normative until promoted to `SPEC.md`.

---

## 1. Design principles (from the research)

1. **Reuse primitives, compose in the domain.** Ed25519, JCS (RFC 8785), content hashing,
   JWS, SCITT anchoring, PROV vocabulary — all reused (`NOVELTY_HYPOTHESES.md` §A). The
   contribution is the lineage composition (§B) and verdict layer (§C), not new crypto.
2. **Authenticity ≠ truthfulness ≠ correctness.** The verdict surface keeps these on
   separate axes and the protocol never asserts a transformation was *correct* or a source
   was *true* (`RESEARCH_GAP.md` §4). This is a hard invariant, not a feature.
3. **Ride MCP, don't replace it.** Envelopes travel in `_meta` under a non-reserved
   reverse-DNS prefix. Zero spec changes required.
4. **Partiality is first-class.** Missing/unverifiable lineage is represented, measured, and
   reported — never silently absent.
5. **Decentralized by default, anchored optionally.** Base protocol works offline with no
   central authority; transparency anchoring is an opt-in trust tier.
6. **Deterministic, LLM-free verification.**

---

## 2. Core objects

MPP models three things, aligned to W3C PROV (`Entity`/`Activity`/`Agent`) for exportability.

### 2.1 Data Object (PROV Entity)
A unit of information flowing through the workflow — typically the result of one
`tools/call`, or a sub-part of it. Identified by a **content digest** (what it *is*) and a
**provenance id** (which *assertion* about it we are looking at). Two parties may hold the
same Data Object (same content digest) with different provenance claims; that is detectable
(see §6, conflicting claims).

### 2.2 Transformation (PROV Activity)
The act that produced a Data Object from zero or more parent Data Objects. Carries a
**descriptor** (human/machine description of what was done — *a claim*, not a proof),
**actor** (who performed it), and the **parent edges**.

### 2.3 Signer / Actor (PROV Agent)
The identity that signs a provenance statement. An opaque identity string + public key;
MAY be a raw key, a DID, or an A2A/AIP identity. MPP consumes identities; it does not mint
them.

---

## 3. The Provenance Envelope (conceptual schema)

Carried at `result._meta["dev.mpp.v0/provenance"]` (prefix non-reserved per MCP rules;
final prefix TBD in SPEC). One envelope describes **one Data Object's provenance claim**.

```jsonc
{
  "mpp": "0.1",                       // protocol version
  "pid": "mpp:obj:<blake3-b32>",      // provenance id (statement identity)
  "object": {
    "content": {
      "digest": "blake3:<hex>",       // H-A3: hash of canonical structured content
      "text_digest": "blake3:<hex>",  // H-A4: optional, hash of UTF-8 text arm bytes
      "hash_alg": "blake3",           // multihash-style; sha256 allowed for interop
      "canon": "jcs"                  // canonicalization used for the structured digest
    },
    "media_type": "application/json",
    "size": 1234                      // bounded; verifiers enforce max sizes (safe parsing)
  },
  "source": {                         // H-C4 freshness — present for ORIGIN objects
    "origin_id": "github.com/org/repo#issue/42",
    "source_version": "etag:\"abc\" | commit:<sha> | ver:3",
    "observed_at": "2026-12-13T10:00:00Z"
  },
  "transform": {                      // present for DERIVED objects
    "descriptor": "priority-classification",   // a CLAIM about what was done (not a proof)
    "actor": "mpp:agent:<keyid>",
    "performed_at": "2026-12-13T10:00:05Z",
    "parents": [                      // H-B1/B2/B3: multi-parent, cross-operator edges
      {
        "pid": "mpp:obj:<parent-blake3-b32>",
        "content_digest": "blake3:<hex>",      // binds to exact parent bytes
        "relation": "wasDerivedFrom",          // PROV relation
        "field": "/priority",                  // H-B5: OPTIONAL JSON Pointer (field-level)
        "parent_field": "/labels/0"            // OPTIONAL source field
      }
    ]
  },
  "trace_id": "0af7651916cd43dd...",  // H-A8: OPTIONAL OTel correlation
  "sig": {                            // H-A2/A5/A6
    "alg": "EdDSA",                   // algorithm-agile: EdDSA | ML-DSA-65 | ...
    "kid": "<rfc7638-jwk-thumbprint>",
    "jws": "<compact-JWS over JCS(signed-view)>"
  },
  "anchor": {                         // H-A7: OPTIONAL transparency-log receipt
    "scitt": "<receipt>"
  }
}
```

**Signed view:** the JWS covers the JCS canonicalization of the envelope with `sig.jws` and
`anchor` removed (so anchoring can be added post-signing without resigning). Exact bytes and
vectors → SPEC.

**An origin object** has `source`, no `transform.parents`. **A derived object** has
`transform` with ≥1 parent. **A multi-source derived object** has ≥2 parents, possibly with
different signer operators (the cross-boundary case).

### 3.1 Why these fields (traceability to the gap)
- `object.content.digest` + `text_digest` → integrity axis; Challenge D (dual digest so
  reserialization of structured content doesn't break integrity while byte-exact text stays
  checkable). H-A4.
- `source.source_version` + `observed_at` → freshness axis; G7/H-C4.
- `transform.parents[]` with `content_digest` → the lineage DAG edges; a child binds to the
  *exact bytes* of each parent, so a parent cannot be swapped without detection. G1–G3,
  H-B1/B2/B3/B4.
- `field`/`parent_field` → field-level granularity; G6/H-B5.
- `sig` + `kid` → authenticity axis; trust policy keys off `kid`/identity.
- `anchor` → defeats equivocation/truncation at the top trust tier.

---

## 4. The lineage DAG

Envelopes are **content-addressed**: a child's `parents[].pid` + `content_digest`
reference specific parent envelopes/objects. A verifier collects envelopes (from the live
`_meta` stream, a store, or a transparency log) and assembles a DAG:

- **Node** = Data Object (keyed by `pid`).
- **Edge** = a `parents[]` entry (child → parent), typed by PROV `relation`.
- **Multi-parent** = a node with ≥2 incoming derivation edges (the worked example:
  Final Assessment ← {Structured Issue Data, Priority Classification}).
- **Cross-operator edge** = child and parent signed by different `kid`/operator.

The DAG is reconstructable by anyone holding the envelopes; no participant needs to have
seen the whole flow (G3/H-B4).

### 4.1 Worked example (from the brief)
```
GitHub Issue (origin, op=github)            ── obj A
   └─ Issue Parser (transform, op=parser)   ── obj B  parents:[A]
         ├─ Priority Classifier (op=clf)     ── obj C  parents:[B]
         └─ Final Assessment (op=assess)     ── obj D  parents:[B, C]   ← multi-parent
               └─ Agent Response             ── obj E  parents:[D]
```
D's envelope carries two parent edges (B and C), each binding the exact content digest and
signed by D's operator; B, C each signed by their own operators. The verifier rebuilds
A→B→{C}, {B,C}→D→E and reports lineage back to both the original issue (A) and the
classification (C). This is the H-B2/B4 target in miniature.

---

## 5. Partiality & missing lineage (G4 / H-C1)

When a parent is referenced but its envelope is absent, or a server does not participate in
MPP, the verifier inserts a **typed gap node**:

- `gap:absent` — parent `pid` referenced, envelope not available to the verifier.
- `gap:unsigned` — object present but no valid signature.
- `gap:non-participating` — an input known (out-of-band) to exist but with no MPP envelope
  (e.g., a legacy server). Detected by the adapter noting a `tools/call` whose result had no
  MPP `_meta`.
- `gap:unverifiable` — signature present but key unknown/untrusted under policy.

**Completeness score** = (objects with verifiable lineage to an origin) / (objects in the
observed flow). Reported as a verdict axis, never hidden. A DAG with gaps is *valid MPP* —
it is explicitly incomplete, not invalid.

A malicious server can still *omit* an envelope or lie about having no parents (Challenge C);
MPP **detects the discontinuity and lowers the verdict**, rather than ever reporting a false
"complete." It cannot compel honesty; it can refuse to be fooled into a high verdict.

---

## 6. Verification verdict (G5 / G8 / H-C2 / H-C3)

Verification is **deterministic** and produces a **multi-axis verdict**, never a single
"trusted" boolean:

| Axis | Question | Failure meaning |
|---|---|---|
| **integrity** | Does content match `object.content.digest`? | bytes altered (detects Challenge D tampering) |
| **authenticity** | Is `sig.jws` valid for `kid`? | forged/invalid signature |
| **trust** | Is `kid` acceptable under the active policy tier? | self-signed/unknown key |
| **freshness** | Is `source_version`/`observed_at` within policy bounds? | authentic but stale |
| **completeness** | Does lineage reach an origin with no gaps? | missing/partial lineage |
| **consistency** | Do all envelopes about this `content_digest` agree on parentage? | conflicting claims (H-C5) |

The verdict **never** has a "correctness" axis — MPP does not and cannot assert a
transformation was done correctly or a source told the truth (`RESEARCH_GAP.md` §4). A
report like `integrity=ok, authenticity=ok, trust=self-signed, freshness=stale,
completeness=0.6, consistency=ok` is a normal, honest output.

### 6.1 Trust policy tiers (default policy; configurable)
- **T0 untrusted** — unknown key. integrity/authenticity may pass; trust=none.
- **T1 known** — `kid` in a configured allowlist / resolved via `.well-known/mcp.json` over DNS+TLS.
- **T2 anchored** — statement present in a trusted SCITT log (defeats equivocation/truncation).

The policy engine is pure and deterministic: `(envelopes, policy) → verdict`. No network
and no LLM required for the core decision (key resolution, if used, is a separate pluggable
step with its own trust implications, documented).

---

## 7. Conflicting claims (H-C5 — research question)

If two envelopes present different `transform.parents` (or different origins) for the same
`content_digest`, the verifier reports `consistency=conflict` and surfaces both claims. MPP
does **not** adjudicate which is true (it cannot); it makes the disagreement *visible and
attributable to signers*. Whether this is robustly detectable with zero false-consistent
verdicts is a benchmark question (NOVELTY_HYPOTHESES §E), not yet a settled guarantee.

---

## 8. Open questions for review (decide before SPEC/code)

- **Q1 prefix/version string** (`dev.mpp.v0/...`) — bikeshed, but pin before vectors.
- **Q2** content digest of structured content: JCS-then-hash vs. a canonical CBOR — JCS
  chosen for ecosystem fit (A2 in RESEARCH_GAP); confirm number-handling rules.
- **Q3** field-level edges in v0.1 core, or defer to v0.2 extension? (affects scope of first
  implementation). Recommendation: **model it in the schema now, implement record-level
  first**, add field-level in the lineage crate behind a feature.
- **Q4** SCITT anchoring: ship a stub interface in v0.1, real integration later?
  Recommendation: **interface + in-repo mock log in v0.1**; real SCITT is Phase 6+.
- **Q5** signer identity: raw-key-first, DID/A2A later? Recommendation: **raw Ed25519 keys +
  `.well-known` discovery in v0.1**; DID resolver pluggable later.
