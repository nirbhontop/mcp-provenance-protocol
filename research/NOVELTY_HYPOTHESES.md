# NOVELTY_HYPOTHESES.md — Graded novelty claims

> Per the assignment: for every novelty claim, classify it as one of —
> **[1] Already implemented**, **[2] Already proposed in a spec**,
> **[3] Partially addressed by existing systems**, **[4] Potentially differentiated
> contribution**, **[5] Unverified hypothesis requiring investigation**.
>
> No claim that "MPP is first of its kind" is made anywhere without the evidence recorded
> in `PRIOR_ART.md`. Where the honest grade is [1], [2], or [3], we say so and reuse rather
> than reinvent. Investigation date 2026-12-13.

---

## Legend

- **[1] Already implemented** — shipped somewhere; MPP reuses, claims nothing.
- **[2] Already proposed** — in a spec/draft but not necessarily shipped; MPP aligns.
- **[3] Partially addressed** — exists in adjacent form/domain; MPP extends or recombines.
- **[4] Potentially differentiated** — no prior art does *this specific thing in this
  domain*; the defensible contribution, pending peer scrutiny.
- **[5] Unverified** — plausible but not yet evidenced or tested; a research question.

Each hypothesis lists the closest prior art that forces its grade.

---

## A. Primitives and envelope mechanics — mostly [1]/[2], reuse

| # | Claim | Grade | Closest prior art / reason |
|---|---|---|---|
| H-A1 | Signed envelope carried in MCP `result._meta` under a reverse-DNS prefix | **[1]** | `jardenberg/verifiable-mcp` does exactly this; MCP spec sanctions it. **Reuse.** |
| H-A2 | Ed25519 signature over RFC 8785 (JCS)-canonicalized JSON | **[1]** | verifiable-mcp, obsigna, emirdag, #3354, #2787 all do this. **Reuse.** |
| H-A3 | Content integrity via content hash of result | **[1]** | Everyone hashes content (SHA-256). MPP uses **BLAKE3** natively — the *algorithm* choice is minor ([3] at most: BLAKE3-for-agent-provenance is uncommon but not novel). **Reuse pattern.** |
| H-A4 | Dual digest: JCS(`structuredContent`) + UTF-8 bytes of text arm | **[3]** | verifiable-mcp has `payload_digest` + `content_digest`. MPP generalizes to MCP's structured/text duality explicitly. **Extend.** |
| H-A5 | Key discovery via `/.well-known/mcp.json`; `kid` = JWK thumbprint | **[1]** | verifiable-mcp. **Reuse.** |
| H-A6 | Algorithm agility incl. PQ (ML-DSA/SLH-DSA) named in envelope | **[2]** | #3471 proposes PQ-agile; Asqav/AgentProvenance default ML-DSA. MPP aligns. **Reuse.** |
| H-A7 | Optional transparency anchoring via SCITT | **[2]** | SCITT RFC 9943; `draft-emirdag-scitt` profiles it for agents. MPP targets it as optional tier. **Reuse/align.** |
| H-A8 | Optional OTel `trace_id` correlation in envelope | **[1]** | OTel MCP semconv propagates trace context in `_meta`. **Reuse for correlation only.** |

**Honest summary of Section A:** none of MPP's *cryptographic or envelope* mechanics are
novel, and we claim none. This is deliberate — reusing settled primitives is how the
*composition* stays defensible.

---

## B. Lineage structure — the core, [3]→[4]

| # | Claim | Grade | Closest prior art / reason |
|---|---|---|---|
| H-B1 | A provenance record references its **parent data object(s)** by content digest | **[3]** | emirdag `parent_record_id` (single, record-level, same chain); obsigna `previous_receipt_hash` (linear). PROV `wasDerivedFrom` (model, no crypto). MPP's **by-content-digest, data-object (not action) reference** is an extension. |
| H-B2 | **Multiple** parents per object (true multi-parent derivation) on a signed wire | **[4]** | C2PA `ingredients` is the only multi-parent prior art, and it is media-file-scoped, not MCP/JSON-wire. No MCP/agent system does signed multi-parent edges. **Differentiated for this domain.** |
| H-B3 | Parent edges whose parent and child are signed by **different operators** (cross-trust-boundary edges) | **[4]** | All examined chains are single-signer/single-agent (emirdag explicitly one chain per `agent_id`; Sahu "forks/merges across signers out of scope"). agor stamps one hop with no crypto. **Differentiated.** |
| H-B4 | Third party reconstructs a **multi-hop DAG** from independently-collected, content-addressed envelopes | **[4]** | Receipts are per-signer logs; IFC graphs are in-runtime and unsigned. No portable artifact composes into a cross-server DAG by digest. **Differentiated** (pending H-B2/B3). |
| H-B5 | **Field/claim-level** parent edges (JSON Pointer into structured content) alongside record-level | **[4]** for agents / **[3]** overall | Database where/why-provenance is the theoretical ancestor; C2PA is asset-level. No agent/MCP system attaches field-level derivation. **Differentiated in domain**, grounded in older theory. |

**This section is the heart of MPP's claim.** H-B2, H-B3, H-B4 together — *signed,
multi-parent, cross-operator, third-party-reconstructable data lineage in MCP* — is the
primary [4]. It is a composition claim, and we will seek to falsify it (see §E).

---

## C. Partiality, trust, and verdict semantics — [3]→[4]

| # | Claim | Grade | Closest prior art / reason |
|---|---|---|---|
| H-C1 | **Missing / non-participating lineage represented as typed first-class nodes**, not absence | **[4]** | verifiable-mcp flags unsigned as an "anomaly" (binary); emirdag/others treat gaps as silence. Explicit typed gap nodes + a *completeness score* as a protocol output is not done elsewhere. **Differentiated.** |
| H-C2 | **Explicit trust policy** engine distinguishing self-signed / known-key / externally-anchored, yielding a **multi-axis verdict** (integrity, authenticity, freshness, completeness, trust) | **[4]** | SCITT gives anchoring; verifiable-mcp pins origin trust; none separates the verdict into independent axes with a policy over claim provenance. **Differentiated.** |
| H-C3 | Protocol-level refusal to equate **authenticity with truthfulness/correctness** (verdict never says "correct") | **[3]** | #3354 is explicitly careful (proves execution integrity, "not that the program is right"). MPP generalizes this discipline to the whole verdict surface. **Align/extend; not solely ours.** |
| H-C4 | **Freshness** folded into the verdict (authentic-but-stale ≠ current) | **[3]** | verifiable-mcp has freshness *fields*; MPP ties them into a verdict axis + trust policy. **Extend.** |
| H-C5 | Conflicting provenance claims about the same object surfaced as a detectable, reportable condition | **[5]** | No examined system handles two parties asserting different parentage for the same digest. Plausible (digest disagreement is detectable) but **untested** — a research question for the benchmark's malicious-server + conflicting-claim scenarios. |

---

## D. Integration & ecosystem — [1]/[2]

| # | Claim | Grade | Reason |
|---|---|---|---|
| H-D1 | MCP middleware/adapter injects & extracts envelopes transparently | **[2]/[3]** | agor PR, svayatta/agent-custody (gateway), verifiable-mcp endpoints show the pattern; MPP's is lineage-aware. **Extend.** |
| H-D2 | Lossless export to W3C PROV-O | **[3]** | AgentProvenance claims PROV-O; PROV-AGENT maps agents→PROV. MPP ensures its DAG is PROV-exportable. **Align.** |
| H-D3 | Deterministic, LLM-free verification | **[1]** | All crypto verification is deterministic by nature. **Baseline, not novel.** |

---

## E. Falsification plan (how each [4] could be proven wrong)

A [4] is only defensible if we actively try to demote it. For each:

- **H-B2/B3/B4 (multi-parent cross-server DAG):** demoted to [3] if, during continued
  search, any shipped or specified MCP/agent system is found doing signed multi-parent
  cross-operator data edges. *Search already covers MCP SEPs, IETF, a competitor census,
  and the cs.CR survey; none found. Re-run search at spec-publish time.* Also demoted if
  the benchmark shows the DAG cannot be reconstructed from `_meta`-carried envelopes in
  realistic partial-participation conditions.
- **H-B5 (field-level edges):** demoted to [3] if it reduces to ordinary where-provenance
  with no new wire/verification mechanism, or demoted in *value* if the benchmark shows
  field-level edges add overhead without improving tamper-detection or completeness.
- **H-C1 (typed gap nodes + completeness score):** demoted if it collapses to
  verifiable-mcp's binary signed/unsigned once implemented; validated only if the
  completeness score meaningfully discriminates partial-participation scenarios.
- **H-C2 (multi-axis verdict + policy):** demoted if the axes are not independent in
  practice (e.g., freshness never diverges from authenticity in the benchmark), or if a
  single "trust tier" captures all useful behavior.
- **H-C5 (conflicting claims):** this starts at [5]; it is promoted to [4] only if the
  benchmark demonstrates detection with zero false "complete/consistent" verdicts under
  conflicting-claim scenarios, and otherwise stays [5] or is dropped.

**Discipline:** any claim that cannot be demonstrated in the benchmark (assignment §7) is
reported at its *tested* grade, and benchmark results are never manufactured (§7, §8).

---

## F. The single defensible headline (stated carefully)

> MPP's differentiated contribution (grade **[4]**, composition-level, pending peer
> scrutiny and benchmark confirmation) is: **a signed, content-addressed, MCP-native
> provenance envelope that expresses multi-parent data derivation across independently
> operated servers, lets a third party reconstruct the multi-hop lineage DAG, represents
> missing/partial lineage as first-class, and applies an explicit multi-axis trust policy —
> while deliberately never equating authenticity with truthfulness.**

Every *primitive* in that sentence is [1]/[2]/[3] and reused. The *composition in the MCP
data-flow domain* is the [4]. We will state it exactly this way in the paper and the spec,
and nowhere claim more.
