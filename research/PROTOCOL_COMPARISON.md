# PROTOCOL_COMPARISON.md — MPP vs. existing systems

> Head-to-head feature matrices against the systems most likely to be confused with MPP,
> plus the explicit "why not just use X?" answers the assignment's Definition of Success
> (§10) demands for W3C PROV, OpenTelemetry, and existing MCP functionality.
> Investigation date 2026-12-13. Grades reference `NOVELTY_HYPOTHESES.md`.

Legend: ✔ = yes / native · ◑ = partial / adjacent-domain / in-runtime-only · ✘ = no / out of scope · n/a = not applicable

---

## 1. Master feature matrix

| Capability | **MPP (target)** | W3C PROV-O | OTel GenAI/MCP | MCP base | emirdag-SCITT | verifiable-mcp | obsigna | AIP | C2PA | FIDES/CaMeL |
|---|---|---|---|---|---|---|---|---|---|---|
| Signed, integrity-checked records | ✔ | ✘ | ✘ | ✘ | ✔ | ✔ | ✔ | ✔ | ✔ | ✘ |
| Carried natively in MCP `_meta` | ✔ | ✘ | ◑ (trace ctx) | ✔ (the carrier) | ✘ | ✔ | ◑ (proxy) | ◑ | ✘ | ✘ |
| **Data-object** (not action) centric | ✔ | ✔ | ✘ (calls) | ✘ | ◑ (hashes) | ✔ | ✘ (actions) | ✘ (tokens) | ✔ (assets) | ◑ (values) |
| **Multi-parent** derivation | ✔ (H-B2 [4]) | ✔ (model) | ✘ | ✘ | ✘ (1 parent) | ✘ | ✘ | ✘ | ✔ (media) | ◑ (DFG) |
| **Cross-operator** lineage edges | ✔ (H-B3 [4]) | ◑ (no crypto) | ✘ | ✘ | ✘ (1 chain/agent) | ✘ | ✘ | ◑ (delegation) | ◑ | ✘ |
| 3rd-party **DAG reconstruction** | ✔ (H-B4 [4]) | ◑ | ✘ | ✘ | ◑ (via log) | ✘ | ✘ | ✘ | ◑ | ✘ |
| Field/claim-level edges | ✔ (H-B5 [4]) | ◑ | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ | ◑ |
| **Explicit missing/partial** lineage | ✔ (H-C1 [4]) | ✘ | ✘ | ✘ | ✘ | ◑ (binary) | ✘ | ✘ | ✘ | ✘ |
| **Explicit trust policy** (tiers) | ✔ (H-C2 [4]) | ✘ | ✘ | ◑ (distrust rule) | ◑ (TS indep.) | ◑ (origin) | ◑ | ✔ (policy) | ◑ | ✔ (policy) |
| **Multi-axis verdict** (integ/auth/fresh/complete/trust) | ✔ (H-C2 [4]) | ✘ | ✘ | ✘ | ✘ | ◑ | ◑ | ◑ | ◑ | ◑ |
| **Freshness** as verifiable property | ✔ (H-C4 [3]) | ✘ | ✘ | ◑ (`lastModified`) | ◑ (ts) | ✔ | ◑ | ◑ (exp) | ◑ | ✘ |
| Refuses authenticity≡truth | ✔ (H-C3 [3]) | n/a | n/a | n/a | ◑ | ◑ | ◑ | ◑ | ◑ | ✔ |
| Transparency-log anchoring | ✔ opt (H-A7) | ✘ | ✘ | ✘ | ✔ | ◑ (ext) | ◑ (paid) | ◑ | ◑ | ✘ |
| Algorithm agility / PQ | ✔ (H-A6) | n/a | n/a | n/a | ◑ | ✘ (EdDSA pin) | ◑ | ✘ (Ed only) | ◑ | n/a |
| Works with **no LLM API** | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✘ (needs LLMs) |
| Prevents/enforces flows | ✘ (non-goal) | ✘ | ✘ | ◑ (human gate) | ✘ | ✘ | ✘ | ◑ (authz) | ✘ | ✔ |
| Proves transformation **correct** | ✘ (non-goal) | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ |

The column of ✔s unique to MPP clusters exactly on the **lineage-structure (H-B\*)** and
**partiality/trust-verdict (H-C\*)** rows — the [4] claims. Every other MPP ✔ is shared
(reused), confirming the honest picture: **MPP is novel in composition, not primitives.**

---

## 2. "Why not just use W3C PROV?"

PROV is MPP's **data model**, reused and exported to — not a competitor.

- PROV gives the DAG vocabulary (`Entity`/`Activity`/`Agent`, `wasDerivedFrom`) and
  multi-parent derivation. MPP's graph is PROV-exportable (H-D2).
- PROV gives **no**: signatures, content integrity, freshness verification, wire protocol
  for independently operated services, missing-lineage semantics, trust policy, or any
  notion that an asserter might be untrusted. Every PROV statement is equally authoritative.
- **Answer:** MPP = PROV's derivation DAG + cryptographic integrity + a trust/verdict layer
  + partiality + an MCP `_meta` wire format. Use PROV to *interchange and visualize* MPP
  graphs; use MPP to *produce and verify* them across a trust boundary.

## 3. "Why not just use OpenTelemetry?"

OTel records **execution history**; MPP records **verifiable data lineage** — the exact
distinction the assignment draws.

- OTel traces calls (`execute_tool`, `mcp.session.id`); span links relate *calls*. Tool
  args/results are Opt-In and **unsigned, unhashed**. No integrity, no lineage, no trust.
- A trace tells you *a call happened*; it cannot tell you *this value is the unaltered
  derivative of that specific upstream value*, nor detect tampering, nor survive a
  malicious participant.
- **Answer:** complementary. MPP carries an optional `trace_id` so a provenance DAG can be
  joined to a trace. OTel answers "what ran when"; MPP answers "where did this data come
  from and can I trust the claim." Recording execution history ≠ preserving verifiable
  lineage (brief §1).

## 4. "Why not just use existing MCP functionality?"

- MCP base has **no** provenance/signing/integrity — only *distrust* guidance ("treat tool
  output as untrusted," "validate before passing to LLM"). It provides the `_meta` carrier
  and nothing to put in it.
- The active MCP integrity proposals (#3471/#3354/#2787/#2704/SEP-1766) are **action
  receipts / execution attestation / digest pinning** — and each explicitly defers or
  excludes cross-server *data* lineage (see PRIOR_ART §2). None is in the spec.
- **Answer:** MPP fills the deferred/out-of-scope slot *on top of* MCP, using the sanctioned
  `_meta` extension point, aligned with (not competing against) the receipt proposals — MPP
  can even *carry* a #3471-style receipt or a #3354 execution proof as an attachment to a
  lineage edge.

## 5. "Why not just use emirdag-SCITT / obsigna / verifiable-mcp?" (closest neighbors)

- **emirdag-SCITT**: richest record, but **one `parent_record_id`, one linear chain per
  `agent_id`**; tool-call hashes don't point to the producing upstream record; no
  multi-parent, no cross-operator DAG. MPP adds exactly those (H-B2/B3/B4). MPP reuses its
  SCITT anchoring idea.
- **obsigna**: strong engineering (3-language CI cross-verification), but **strictly linear**
  ("concurrent streams cannot be represented in one chain"); cross-chain refs only for
  delegation/reversal; no upstream-data edges. MPP borrows its VC/JCS discipline.
- **verifiable-mcp**: the right **envelope** (signed, in `_meta`, freshness-first) with
  **zero cross-server parent edges**. MPP is, loosely, "verifiable-mcp's envelope + a
  lineage DAG + a trust-verdict/partiality layer."

## 6. "Why not FIDES / CaMeL / NeuroTaint (IFC)?"

Different problem (control vs. evidence), different locus (one runtime vs. cross-server),
different output (in-memory labels/graphs vs. portable signed envelopes), and they **require
LLMs** whereas MPP verification is LLM-free. They *prevent* bad flows now; MPP lets a third
party *verify* lineage later. Composable, not substitutable (RELATED_WORK §2).

## 7. "Why not AIP / A2A card signing?"

Identity/authorization ("who may act, on whose authority") vs. data provenance ("where did
this value come from"). AIP's own finding — no surveyed system binds *outcomes* to
authorization chains — is adjacent to, not the same as, MPP's data-lineage target. MPP
*consumes* AIP/A2A/DID identities as signer identities and can reference an authorization
token on an edge.

---

## 8. One-line positioning

> **MPP is to cross-server MCP *data* what SCITT is to single-issuer *statements* and what
> C2PA is to *media assets*: a signed, multi-parent, third-party-verifiable provenance
> layer — occupying the cross-operator, multi-parent, partiality-aware, trust-policied slot
> that every neighboring system leaves explicitly open.**
