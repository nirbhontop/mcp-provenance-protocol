# RESEARCH_GAP.md — The gap MPP addresses, decomposed

> Derived from `PRIOR_ART.md` and `RELATED_WORK.md`. This file states the gap precisely,
> decomposes it into independently checkable sub-gaps, and — per the assignment —
> grades each against prior art so no claim is made without evidence.
> Investigation date 2026-12-13.

---

## 1. One-paragraph statement

Existing systems record **what an agent did** (action receipts, execution attestations,
delegation chains) or track **how data flows inside one runtime** (IFC labels), but no
deployed or specified system provides a **compact, signed, MCP-native data-provenance
envelope** that lets an **independently operated** downstream MCP server reference the
**specific upstream output(s)** that produced each of its inputs — **possibly several
parents, across organizational trust boundaries** — such that a **third-party verifier**
can reconstruct the resulting **multi-hop derivation DAG**, **explicitly represent where
lineage is missing or unverifiable**, and apply an **explicit trust policy** that
distinguishes self-signed, unknown, and externally-anchored claims — **without confusing
authenticity with truthfulness.**

---

## 2. Why this gap is real (not imagined)

Three independent lines of evidence, all dated 2026:

1. **The MCP community keeps arriving at the edge and stopping.** Every integrity proposal
   (#3471, #3354, #2787, #2704, SEP-1766) is action/receipt-centric; cross-tool/cross-agent
   *data* handoff lineage is explicitly *deferred*, *out of scope*, or *non-guaranteed* in
   each. Maintainers route them to IGs; none is in the spec.
2. **A competitor's own census** (`provenant` #168) enumerates ~15 receipt/log projects —
   **all linear-chained or single-call, none multi-parent cross-server data lineage.**
3. **The academic survey** "From Agent Traces to Trust" (2606.04990, cs.CR, v6 Oct 2026)
   lists as **open problems**: "unified lineage across the workflow," "claim-level and
   semantic provenance," "memory and multi-agent provenance," and "trace assurance and
   attested provenance" — and finds the reviewed systems "do not establish tamper-evident
   or attested guarantees."

The closest existing artifacts bound the gap tightly from two sides:
- **`draft-emirdag-scitt`** reaches furthest toward lineage but stops at **one
  `parent_record_id` and one linear chain per `agent_id`**, with tool-call input/output
  hashes that **do not point to the upstream record that produced the input**.
- **`jardenberg/verifiable-mcp`** is the right *envelope* (signed, in `_meta`, with
  freshness) but has **no cross-server parent edges at all**.

MPP = emirdag's lineage ambition + verifiable-mcp's envelope + the multi-parent
cross-server DAG that neither has.

---

## 3. The gap, decomposed into sub-gaps (each independently verifiable)

| # | Sub-gap | Closest prior art | What it stops short of | MPP target |
|---|---|---|---|---|
| **G1** | **Multi-parent lineage** — an output referencing *several* upstream outputs as distinct parents | C2PA ingredients (media only); PROV `wasDerivedFrom` (no crypto/wire) | No MCP/agent system does signed multi-parent edges on the wire | First-class `parents[]`, each a signed reference to a specific upstream object digest |
| **G2** | **Cross-server / cross-trust-boundary edges** — parent produced by a *different operator* | emirdag (single agent_id chain); agor PR (one hop, no id) | Linkage stays within one signer/agent/runtime | Edges whose parent and child are signed by *different* keys/operators |
| **G3** | **Third-party DAG reconstruction** — a verifier who ran none of the steps rebuilds the graph | receipts are per-signer logs; IFC graphs are in-runtime | No portable artifact a non-participant can assemble into a DAG | Content-addressed envelopes that compose into a DAG by digest references |
| **G4** | **Explicit partiality** — representing *missing / non-participating / unverifiable* lineage as first-class, not absence | verifiable-mcp ("unsigned = anomaly"); everything else treats gaps as silence | Missing lineage is invisible or implicit | Typed "lineage gap" nodes; completeness is a *measured, reported* property |
| **G5** | **Explicit trust policy over claim provenance** — self-signed vs known-key vs externally-anchored treated differently *by the verifier* | SCITT (anchoring only); trust roots = origin/DNS in verifiable-mcp | No policy layer distinguishing *who asserted* a lineage claim and how much that buys | Trust tiers + deterministic policy engine; verdict is explicit, never "trusted by default" |
| **G6** | **Granularity choice** — record-level *and* field/claim-level edges | database where/why-provenance (theory); C2PA (asset-level) | Agent systems hash whole responses; no field-level derivation in MCP | Support both response-level and field-level (JSON Pointer) parent edges |
| **G7** | **Freshness as verifiable property** — distinguishing authentic-but-stale from current | verifiable-mcp (`dataset_version`,`last_updated`); emirdag timestamps | Freshness fields exist but are not tied into verification/trust verdicts | `source_version` + freshness in the signed payload, surfaced in the verdict |
| **G8** | **Adversarial-honest about truthfulness** — the protocol never implies a signed claim is *correct* | #3354 is careful here; most others blur it | Many systems market "verified" meaning "signed" | Verdicts separate `integrity`, `authenticity`, `freshness`, `completeness`, `trust` axes; *correctness* is explicitly out of protocol scope |

A system that delivers **G1–G8 together, in MCP, verifiably by a third party** does not
exist. Each ingredient exists somewhere (graded in `NOVELTY_HYPOTHESES.md`); the
composition is the contribution.

---

## 4. Explicit non-goals (what MPP is NOT, to keep the gap honest)

MPP does **not** attempt — and must never claim — any of:

- **Transformation correctness.** A signature proves *who asserted* a transformation
  description, never that the transformation was *done correctly* (Challenge A). Proving
  computation integrity is #3354's ZK/TEE territory; MPP can *carry* such a proof as an
  optional attestation but does not provide one.
- **Source truthfulness.** MPP proves a value *came from* a claimed source; it cannot prove
  the source's data was *true* (Challenge C). An honest server can faithfully relay a lie.
- **Prevention / enforcement.** MPP is evidence, not a firewall. Blocking a flow is IFC's
  job (CaMeL/FIDES); MPP can *inform* such a decision but does not make it.
- **Identity issuance.** MPP consumes identities (DID/A2A/AIP/raw keys); it does not mint
  them.
- **Completeness guarantees from untrusted parties.** MPP can *detect and report* missing
  lineage (G4) but cannot force a malicious server to tell the truth about what it omitted
  (Challenge C); it degrades to an explicit, lower-trust verdict rather than a false
  "complete."
- **A new transport.** MPP rides MCP `_meta`; it is not a replacement protocol.
- **An LLM dependency.** All integrity/lineage/trust verification is deterministic and
  works with no model API (assignment §6). LLM assistance is optional interpretation only.

These non-goals are not modesty — they are the precise boundary that separates a
*defensible* protocol from the overclaiming the assignment warns against. Each maps to a
"Critical Research Challenge" (§4 of the brief) and is addressed concretely in
`../docs/THREAT_MODEL.md`.

---

## 5. Success criteria mapped to sub-gaps

The assignment's Definition of Success (§10) maps cleanly onto the sub-gaps, which keeps
the project falsifiable:

| Success criterion (brief §10) | Sub-gap(s) | How measured (see `../benchmarks/`) |
|---|---|---|
| Independent MCP servers exchange provenance | G2 | adapter round-trips envelopes through `_meta` across ≥10 simulated servers |
| Verifier reconstructs multi-hop lineage | G1, G3 | lineage reconstruction accuracy over 100 workflows |
| Altered provenance records detected | integrity axis, G8 | tamper-detection rate (modified source, forged sig, reordered records) |
| Missing lineage explicitly represented | G4 | provenance completeness score; gap nodes present where expected |
| Untrusted claims not auto-trusted | G5, G8 | false-verification rate under malicious-server scenarios = 0 for integrity-forgery |
| Reproducible benchmark results | — | machine-readable results + methodology, deterministic seeds |
| Differentiation from PROV/OTel/MCP documented | all | `PROTOCOL_COMPARISON.md` |
| Another dev can implement from the spec | — | normative spec in `../docs/SPEC.md` + conformance vectors |

---

## 6. Open assumptions carried into design (to be resolved, not hidden)

- **A1 (granularity default):** Is response-level the right *default* with field-level opt-in, or should field-level be mandatory for "derived claim" outputs? Leaning response-level default + field-level opt-in (G6); to be validated against the benchmark's field-level tamper scenarios.
- **A2 (canonicalization):** JCS (RFC 8785) for ecosystem fit vs. a custom form (Sahu's argument: JCS number edge-cases). Leaning **JCS** with explicit number-handling rules and test vectors; revisit if float round-tripping bites.
- **A3 (anchoring):** Is SCITT anchoring *optional tier* enough for the equivocation threat, or must the base protocol mandate some freshness anchor? Leaning optional-tier (keep base offline-capable); equivocation is a documented residual risk at the lowest trust tier.
- **A4 (content hash):** BLAKE3 (speed, tree-hashing for future sub-object proofs) as native, SHA-256 for interop. Multihash-style tagging so both coexist. To confirm no ecosystem blocker forces SHA-256-only.
- **A5 (hash of what, exactly):** For structured content, hash the **JCS of `structuredContent`** (stable) plus, separately, the **UTF-8 bytes of any text arm** (verifiable-mcp's dual digest) — so reserialization doesn't break integrity while byte-exact text is still checkable. This is Challenge D's crux and must be pinned in the spec with vectors.

These assumptions are surfaced now (per the brief's "identify unresolved assumptions") and
tracked to resolution in design review before production code.
