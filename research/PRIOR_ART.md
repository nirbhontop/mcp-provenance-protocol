# PRIOR_ART.md — Implementations and specifications examined

> Scope: this file catalogs **things that exist and were examined** — specifications,
> IETF drafts, academic systems with code, and open-source repositories — relevant to
> provenance, lineage, and verifiable tool results in MCP / AI-agent workflows.
> It records *what each actually does*, with emphasis on the distinction that matters
> for MPP: **per-call receipts / execution attestation** vs. **cross-server data lineage**.
>
> Investigation date: 2026-12-13. Each entry notes whether it was read as verbatim
> primary source or summarized. Where a claim rests on a model-extracted summary of a
> truncated page it is marked *(summary)* and should be re-verified before being relied on.

---

## 0. How to read this file

For every system below we record four things the MPP assignment demands we not conflate:

1. **Granularity** — does it attach evidence to a *tool call* (an action), or to a *data object* (a value that flows onward)?
2. **Linkage** — does a record reference *the previous action by the same agent* (a linear hash chain), or *the upstream data object(s) that produced its inputs* (a lineage DAG, possibly multi-parent, possibly cross-server)?
3. **Cryptography** — hashing, signatures, canonicalization, transparency log.
4. **Trust model** — what authenticity buys you, and what it explicitly does *not* (truthfulness, completeness, correctness).

The recurring finding, stated once here and evidenced throughout: **the existing
ecosystem overwhelmingly builds *linear, single-signer action receipts* or *single-call
execution attestations*. Cross-server data lineage with multiple parents (a DAG whose
edges cross trust boundaries) is named as an open problem but not built.**

---

## 1. MCP specification (base protocol)

**Source (verbatim):** `modelcontextprotocol.io/specification/2025-11-25/server/tools`,
`/basic`, and the `draft` changelog.

### What exists
- `CallToolResult` carries `content[]` (text / image / audio / `resource_link` / embedded `resource`), `structuredContent` (a JSON object of server-produced result data), and `isError`. Tool *execution* errors are reported in-band with `isError: true`; protocol errors are JSON-RPC errors.
- `outputSchema` on a `Tool` is optional; servers **MUST** return structured results conforming to it, clients **SHOULD** validate.
- **`_meta`** is the protocol's official extension point: "reserved by MCP to allow clients and servers to attach additional metadata to their interactions." Key format = optional reverse-DNS prefix + required name. Prefixes whose second label is `modelcontextprotocol` or `mcp` are **reserved**; `com.example.mcp/` is explicitly *not* reserved. Implementations may add their own prefixed keys. `_meta` appears on request `params` and on results (the draft changelog restores it on several param/result types).
- Content blocks support `annotations`: `audience`, `priority`, `lastModified`.

### What does NOT exist
- **No signing, no content integrity, no provenance, no lineage.** None is defined anywhere in the base spec.
- Security guidance is entirely about *distrust*: "clients **MUST** consider tool annotations to be untrusted unless they come from trusted servers"; "Validate tool results before passing to LLM"; "Log tool usage for audit purposes"; human-in-the-loop SHOULD gate invocations. Nothing tells a *downstream* server how to know where its input came from.

### Relevance to MPP
`_meta` with a `com.example.mcp/`-style prefix is the **sanctioned, forward-compatible
carrier** for an MPP envelope on both requests and results. MPP does not need a spec
change to ride the wire. This is the single most important enabling fact for the design.

---

## 2. MCP SEPs / proposals touching integrity & attestation

All examined on GitHub, 2026-12-13. **None accepted into the spec.** Maintainer
(`localden`) consistently redirects proposals to Working/Interest Groups on Discord before
a SEP PR, and several were closed on that basis.

| Ref | Title | What it binds | Linkage | Crypto | Status |
|---|---|---|---|---|---|
| **#3471** | Verifiable tamper-evident receipts for tool calls | digest of tool name+args+result (content can stay private) | **none** in proposal; a *commenter's* third-party format `governed-run-v2` adds `parent_receipt_id`/`parent_receipt_hash`/`chain_depth` | alg-agile, names ML-DSA (FIPS 204), SLH-DSA (FIPS 205); JCS implied | **Closed** "completed" 2026-10-31 (→ Discord IG first) |
| **#3354** | Verifiable MCP: ZK proofs / TEE attestations on `tools/call` results | *execution integrity* — which program ran on which inputs → which output. Explicitly NOT that program is correct or inputs true | **none** (parent/child a stated *non*-guarantee); `inputAttestations` check input *truth* (oracle/TLSNotary), not lineage | `inputCommitment=sha256(salt‖JCS(args))`, `outputCommitment=sha256(JCS(content))`; proof formats pluggable (Groth16, UltraHonk, risc0, ezkl, tee-nitro); JCS RFC 8785 | **Closed** 2026-09-22 *(summary)* |
| **#2787** | SEP-2787 Tool call attestation | signed envelope in `_meta` binding intent, agent id, tool, args → audit trail (EU AI Act Art. 12 motivation) | per-call request attestation; correlation IDs (session/run/turn, parent/child *agent*) added in thread *(summary)* — agent lineage, not data lineage | HS256/ES256/RS256; JCS RFC 8785 w/ IEEE-754 float rejection | **Closed, not merged** |
| **#2704** | Standard audit context for AI-initiated invocations | client-asserted `_meta.turnId`, `userIntent`, `invocationReason`, `model.name` | `turnId` groups a turn; per-decision parent reference proposed but **deferred** | none | Discussion, **closed** |
| **SEP-1766** | Digest-pinned tool versioning | SHA-256 `digest` per tool *version* in `tools/list` (`name`,`semanticVersion`,`digest`,`commit`) | **none** — static integrity of the *tool code*, not runtime data | SHA-256 over canonical archive; later draft: SHA-256 over RFC 8785 of Tool object minus `_meta` | **Closed** "completed" 2026-06-24 |

**Takeaway:** the MCP community is actively working the *action-receipt / execution-attestation*
problem and has explicitly flagged cross-tool/cross-agent handoff lineage as *out of scope*
or *deferred* in every case. The data-lineage DAG is a visible, unfilled hole directly
adjacent to active work — the strongest possible evidence that it is a real gap, not an
imagined one.

---

## 3. IETF drafts (individual, not endorsed)

### 3.1 `draft-sahu-agent-action-receipts-01` — Signed, Hash-Chained Action Receipts
- Per-action JSON receipt, NDJSON append. Fields: `step_id`, `action_id`, `params`, `success`, `ts_ms`, `public_key`, `signature`, optional `seq`, `actor`, `prev_hash`.
- Ed25519 detached sig; **custom compact-JSON** signed form that *explicitly rejects JCS*; `prev_hash` = SHA-256 of previous line's exact octets.
- **Linkage: linear only.** One signer per log. "Forks and merges across signers are out of scope." No upstream-data references.
- Trust: tamper-*evidence* not -proofing; compromised signer forges consistently; tail truncation undetectable without anchored head assertion.

### 3.2 `draft-emirdag-scitt-ai-agent-execution-01` — AI Agent Execution Profile of SCITT
- Richest existing record. `AgentInteractionRecord` (AIR) = COSE_Sign1 (ES256) per "Material Action"; operator = Issuer; independent **Evidence Custodian** runs a SCITT transparency log.
- ~30 fields incl. `input_hash`, `outcome_hash`, `tool_calls[]` (each `{tool_id, input_hash, output_hash, is_write, ...}`), `delegation_chain`, `intent_attestation`, **`parent_record_id`** (single optional UUID), `workflow_id`, `trace_id`, `external_refs[]`, `reasoning_hash`.
- Payload RFC 8785 JCS in a CBOR bstr; `chain_hash = SHA-256(content_hash ‖ prev_chain_hash ‖ action_timestamp_ms ‖ agent_id)`.
- **Linkage: single parent + linear chain per `agent_id`.** `tool_calls` hash inputs/outputs but **no pointer to which upstream record produced an input.** Multi-parent DAG not defined.
- Trust: transparency service MUST be independent of issuer or guarantees are void; issuer+custodian collusion undetectable; does not establish records are *accurate*.

**This is the closest existing design to MPP** and the most important baseline: it proves
the community is reaching for lineage (`parent_record_id`, `workflow_id`, per-call
input/output hashes) but stops at **one parent and one linear chain per agent**, with no
mechanism to say "this field of my output derives from *that specific output* of *that
other server*."

### 3.3 `draft-sahu` / `draft-emirdag` adjacency
Both are single-issuer, action-centric. Neither models a data object that is consumed by
an independently operated downstream server and carries its parentage forward.

---

## 4. Open-source repositories (examined directly)

### 4.1 `jardenberg/verifiable-mcp` (MIT, ~3★, experimental)
**The closest open-source match to "signed MCP envelope."**
- Envelope in `result._meta["org.jardenberg/verifiable-mcp"]`: `spec`, `alg` (EdDSA), `kid`, `signed` wrapper, `jws`. Signed wrapper = `{iat, payload, payload_digest, content_digest, provenance}`.
- Provenance fields: `server_operator`, `canonical_origin`, `canonical_url`, `dataset_version`, `last_updated`, exactly one of `license`/`legal_basis`/`rights`. **Freshness is first-class** (`dataset_version`, `last_updated`).
- SHA-256 over RFC 8785 JCS; compact JWS EdDSA; `kid` = RFC 7638 JWK thumbprint; `typ: verifiable-mcp+jws`.
- Keys via server card at `/.well-known/mcp.json` (`alg`, `kid`, `previous_kids`, `jwks`); trust root = origin (DNS+TLS). **No revocation, no timestamping.**
- **Linkage: NONE across servers.** A `publishers[]` array lists multiple sources *within one response*; that is not a chain across servers. No `parent`/`derived-from`.
- Non-participation: "No key → serve unsigned"; unsigned from a signing server = visible anomaly.

MPP should **borrow its envelope-in-`_meta` placement, JCS+EdDSA+JWS choices, the
`.well-known` key discovery, and especially its freshness fields**, and **add the thing it
lacks: cross-server parent edges.**

### 4.2 `agent-receipts/obsigna` (spec MIT, code Apache-2.0, ~23★, 1384 commits; Go/TS/Python cross-verify in CI)
- W3C Verifiable Credential (`type: AgentReceipt`) per action. Rich subject: `action` (incl. `parameters_hash`, `target`, `risk_level`), `intent` (`conversation_hash`, `reasoning_hash`), `outcome` (`state_change.before_hash/after_hash`, `response_hash`), `delegation` (`parent_chain_id`, `parent_receipt_id`), `chain` (`chain_id`, `sequence`, `previous_receipt_hash`, `terminal`).
- SHA-256 over RFC 8785; Ed25519Signature2020 over canonical receipt minus `proof`.
- **Linkage: strictly linear.** Spec §3.2: "concurrent streams cannot be represented in one chain." Cross-chain refs only for *delegation* and *reversal*. **No reference from a receipt to the upstream data object that produced an input.**
- Trust: client-side signing ⇒ anyone with code exec in the agent forges; daemon-held key is the stronger mode; tail truncation undetected without anchoring.

### 4.3 Competitive map (`JaredKlopstein/provenant` issue #168, "research", closed 2026-11-08)
A curated census of the receipt/tamper-evident-log space. Projects named (one-liners condensed):
- **Provenant** — Ed25519 + SHA-256 hash-chained receipts; paid RFC 3161 anchoring.
- **Agent Receipts / Obsigna** — W3C VC envelope, Ed25519, hash chain (see 4.2).
- **svayatta/agent-custody** — MCP gateway: Cedar policy eval → signed receipt into a Merkle log.
- **PipeLab Pipelock** — agent firewall emitting Ed25519 decision receipts.
- **nolabs-ai/nono** — kernel sandbox, tamper-evident session record, Sigstore/Rekor anchoring.
- **Action State EvidenceBook** — COSE inclusion-proof receipts over RFC 9162 Merkle log.
- **ProofTrail** — Python decorator → Merkle proof per tool call.
- **answerproof** — RAG answer receipts.
- **SafeReceipt** — on-chain intent-vs-execution record.
- **Asqav** — third-party action signer, ML-DSA-65 default.
- **ExecLayer / SovereignClaw** — authority receipts bound to pre-execution policy decision.
- **AI Identity** — hash-chained HMAC audit; DSSE+ECDSA P-256 session attestations.
- **Weilliptic Receipts** — quorum-attested action log on a chain.
- **draft-emirdag-scitt** / **draft-sahu** (see §3).
- **Sello** (arXiv 2606.04193, see §5).

**Every single entry is action/receipt-centric and either linear-chained or
single-call.** Not one models a multi-parent, cross-server *data* lineage DAG. This census,
compiled by a competitor, is independent corroboration of the gap.

### 4.4 Others
- **`SRP-alohamora/AgentProvenance`** (GPL-3.0, 0★, mostly vision doc): routes telemetry to Langfuse/OpenLineage/etc.; claims a W3C PROV-O DAG (Agent/Activity/Entity, `entities_used`/`entities_generated`) and ML-DSA-65 + Merkle attestation. **Does not say how lineage crosses MCP servers**; canonicalization unspecified; implementation largely absent.
- **`preset-io/agor` PR #2893** (merged, TypeScript): stamps `<agor_prompt_provenance>` on relayed prompts. One hop, origin only, "No origin_task_id," no crypto. Proof that even production systems stop at a single hop.
- **`Hari-Thopte/Decision-Archaeology-Agent`** (MIT, hackathon): decisions as provenance subgraphs over MCP with SHA-256 Merkle-root tamper detection. Graph-shaped but internal to one server/agent, not cross-server exchange.

---

## 5. Academic systems (with code where noted)

| Paper | System | Mechanism | Crypto | Scope | Lineage? |
|---|---|---|---|---|---|
| 2606.04990 (survey) | — | taxonomy of "execution provenance"; 9 relations incl. *Derive/Use/Generate* | names "attested" category only | review of 71 works | **states cross-agent & unified-workflow lineage as OPEN problems**; reviewed systems lack tamper-evident/attested traces |
| 2611.06585 | germline execution | per-call ephemeral forks; IFC by destination clearance | Ed25519 over TUF-style release metadata (baseline only) | single runtime, authors' own corpus | no — IFC, not lineage records |
| 2505.23643 | **FIDES** / CaMeL-style | confidentiality+integrity labels propagated in planner; deterministic policy engine | **none** (labels are in-runtime metadata) | **single agent runtime** | no cross-server records |
| 2503.18813 | **CaMeL** | privileged vs quarantined LLM; Python interpreter tracks data-flow graph; capabilities per value | **none** (interpreter-enforced) | **single agent runtime**; multi-party policies = future work | in-runtime DFG, not portable/signed |
| 2604.23374 | **NeuroTaint** | offline auditor builds Dynamic Context Provenance Graph; semantic taint (canary/LCS/embedding) | none (canary ≠ signature) | single runtime; cross-session within one framework | graph, but not signed/cross-org |
| 2603.24775 | **AIP** | Invocation-Bound Capability Tokens; Biscuit chained blocks; completion block w/ `result_hash` | **Ed25519 + SHA-256**; identity doc self-signed over RFC 8785 | **designed multi-org**, tested localhost only | **delegation/authorization chain**, not *data* lineage; result hash self-reported, uncountersigned |
| 2606.04193 | **Sello** | receiver-attested confidential receipts; service signs & HPKE-seals to owner; witness-cosigned Merkle log | COSE_Sign1 Ed25519 over HPKE-sealed CBOR; SHA-256 in/out hashes | per-call | **no parent references at all** |

**Cross-cutting academic finding:** labels/IFC systems (FIDES, CaMeL, NeuroTaint) track
flow *inside one agent runtime* and emit **no portable, signed, cross-server artifact**.
Crypto systems (AIP, Sello, germline) sign *actions / delegation / releases*, **not a data
object's multi-parent derivation across independent servers.** The survey (2606.04990)
names the exact MPP target — "unified lineage across the workflow," "claim-level and
semantic provenance," "memory and multi-agent provenance," "trace assurance and attested
provenance" — as **open problems**.

---

## 6. Standards / frameworks reused as building blocks (not competitors)

- **W3C PROV / PROV-O** — `Entity`/`Activity`/`Agent`, `wasDerivedFrom`, `wasGeneratedBy`, `used`, `wasAttributedTo`. The correct *conceptual vocabulary* for a multi-parent DAG. Not cryptographic, not wire-efficient, not MCP-aware. MPP's data model should be PROV-mappable (for interop/export) while being a compact signed wire format.
- **W3C PROV is a model, not a protocol** — no signing, no freshness semantics, no partial-participation handling, no trust policy. MPP fills exactly those.
- **OpenTelemetry GenAI/MCP semconv** (Development status): `mcp.method.name`, `mcp.session.id`, `gen_ai.operation.name=execute_tool`, `gen_ai.tool.call.arguments/result` (Opt-In). Trace context propagates in `params._meta` (traceparent/tracestate/baggage); **span links relate calls, not data.** No content hashes, no lineage, no integrity. OTel is *complementary observability*, not provenance; MPP envelopes can carry `trace_id` for correlation.
- **in-toto / SLSA** — in-toto `Statement{subject[].digest, predicateType}`; SLSA provenance is a predicate. Software **supply-chain** build provenance, single-issuer attestation. Right shape (subject-by-digest), wrong domain (build artifacts, not runtime data flow across servers). Useful as a format analogy.
- **C2PA** — content manifests with **hard binding** (cryptographic hash over asset bytes, mandatory) and **soft binding** (watermark/fingerprint for recovery after metadata stripping); `ingredients` as `componentOf`/`inputTo`. **C2PA has the multi-parent-ingredient idea and the hard/soft binding distinction MPP needs** — but for media assets, with a manifest embedded in/attached to a file, not for ephemeral JSON tool results crossing MCP servers. The `inputTo` (material given to a generative model) relation is directly analogous to MPP's agent-consumption edge.
- **IETF SCITT (RFC 9943)** — architecture for single-issuer signed-statement transparency; COSE statements, append-only Merkle log, receipts, generalizes Certificate Transparency; deliberately does not assume consistency across services. **MPP's optional transparency-anchoring layer should target SCITT** rather than reinvent it.
- **C2PA soft binding / RFC 3161 / RFC 9162 / RFC 7515 (JWS) / RFC 8785 (JCS) / RFC 7638 (JWK thumbprint)** — reusable primitives.

---

## 7. Consolidated gap statement (evidence-based)

Across **5 standards/frameworks, 5 MCP proposals, 2 IETF drafts, ~18 repositories, and 6
academic systems**, the consistent shape is:

- **Granularity:** action/tool-call or whole-response. (C2PA is the lone multi-ingredient exception, for media.)
- **Linkage:** linear hash chain per single signer/agent (Sahu, obsigna, emirdag, Provenant…), OR single-call attestation (Sello, #3354, #3471), OR *authorization/delegation* chain (AIP), OR in-runtime data-flow graph that is never serialized/signed (FIDES, CaMeL, NeuroTaint).
- **Nobody ships:** a compact, signed, MCP-native **data-provenance envelope** carried in `_meta` that lets an independently operated downstream server reference the **specific upstream output(s)** that produced its input — **multiple parents, across trust boundaries** — such that a third-party verifier can reconstruct the **multi-hop DAG**, detect **missing/partial** participation explicitly, and apply an **explicit trust policy** distinguishing self-signed / unknown / externally-anchored claims.

That composite — **cross-server, multi-parent, field-or-record-granular, signed data
lineage in MCP, with first-class partiality and an explicit trust policy** — is the MPP
target. Each *ingredient* exists somewhere; the *composition in this domain* does not.

See `RESEARCH_GAP.md` for the precise gap decomposition and `NOVELTY_HYPOTHESES.md` for
the per-claim novelty grading against this prior art.
