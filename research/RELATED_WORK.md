# RELATED_WORK.md — Conceptual foundations and research literature

> Companion to `PRIOR_ART.md`. Where PRIOR_ART catalogs *implementations and specs to
> compare against or reuse*, this file situates MPP in the *research traditions* it draws
> on, and explains which ideas transfer, which do not, and why. Investigation date
> 2026-12-13.

---

## 1. Data provenance & lineage (the parent tradition)

### W3C PROV / PROV-O
The canonical model. Three core types — **Entity** (a thing: a data object, a document),
**Activity** (something that acts on entities over time), **Agent** (bears responsibility)
— and relations: `wasGeneratedBy`, `used`, `wasDerivedFrom`, `wasAttributedTo`,
`wasAssociatedWith`, `wasInformedBy`. Lineage is a DAG; multi-parent derivation
(`wasDerivedFrom` to several entities) is native.

**What transfers:** the vocabulary and the DAG shape. An MPP data object = PROV Entity; an
MPP transformation = Activity; the signer = Agent; MPP parent edges = `wasDerivedFrom`.
MPP envelopes should be **losslessly exportable to PROV-O** so existing provenance tooling
(graph stores, visualizers, SPARQL) can consume MPP data.

**What does not transfer:** PROV is a *model and serialization* (PROV-N, PROV-JSON,
PROV-O/RDF), **not a protocol**. It specifies nothing about:
- cryptographic integrity or signatures,
- *freshness* (version/staleness) as a verifiable property,
- how provenance travels *on a live wire between independently operated services*,
- what a verifier does when provenance is **missing** or when **two parties disagree**,
- trust (every PROV statement is equally "true"; there is no notion of an untrusted asserter).

MPP is, in one sentence, **"PROV's derivation DAG, made into a signed, partial-tolerant,
trust-policied wire protocol for MCP."** PROV is the ancestor, not the competitor.

### Scientific-workflow provenance (OpenLineage, Marquez, PROV-AGENT, Flowcept)
Mature lineage capture for data pipelines/ETL and, recently, agent workflows
(PROV-AGENT, arXiv 2509.13978, adapts PROV to agent runs). These assume a **cooperative,
single-operator environment** — one orchestrator sees every step and records it centrally.
Integrity and adversarial participants are out of scope; the threat model is *accidental*
data-quality loss, not *malicious* servers. MPP's decentralization (no central
orchestrator is trusted; each server signs its own claims; verifier reconstructs from
pieces) is the departure.

### Database provenance theory (why/how/where-provenance; provenance semirings)
Green–Karvounarakis–Tannen semiring provenance and the why/how/where distinction inform
MPP's **granularity** question (Challenge I): *where-provenance* ("which source location
did this value come from") maps to field-level parent edges; *why-provenance* ("which
inputs justified this output") maps to record-level multi-parent edges. MPP does not need
the full algebra, but the distinction justifies supporting **both record-level and
field-level** edges rather than picking one.

---

## 2. Information-flow control for agents (the adjacent, non-overlapping tradition)

**FIDES** (2505.23643), **CaMeL** (2503.18813), **NeuroTaint** (2604.23374),
**germline execution** (2611.06585).

These track how data flows *inside one agent runtime* and *prevent* bad flows (egress of
secrets, injection-driven actions) — CaMeL with a privileged/quarantined LLM split and a
capability-tracking interpreter; FIDES with confidentiality/integrity labels and a policy
engine; NeuroTaint as an offline semantic-taint auditor; germline by running each call in
destination-scoped forks.

**Relationship to MPP — complementary, not competing, and the distinction is load-bearing:**
- IFC answers *"should this flow be allowed, now, inside my runtime?"* (a **control**
  question, **prevention**, enforced by the trusted orchestrator over data it fully sees).
- MPP answers *"where did this value come from, across servers I don't control, and can I
  verify that claim after the fact?"* (a **provenance/attestation** question, **evidence**,
  verifiable by a third party over data no single party saw in full).
- Crucially, **none of these systems emit a portable, signed, cross-server artifact.**
  Their graphs/labels live and die inside the runtime. MPP could *feed* an IFC engine
  (provenance as an integrity-label source) and an IFC engine could *populate* MPP edges,
  but they solve different halves. The survey (§3) classifies both under "execution
  provenance" yet notes the attested/portable half is unbuilt.

---

## 3. Trust, attestation & transparency (the cryptographic tradition)

- **Digital signatures (Ed25519, RFC 8032):** authenticity + integrity + non-repudiation of a *statement*. The field's universal first move. MPP uses Ed25519 for statement signing.
- **Canonicalization (RFC 8785 JCS):** the near-universal choice for "sign JSON deterministically" (verifiable-mcp, obsigna, emirdag, #3354, #2787 all use it). Sahu is the lone dissenter with a custom form. MPP uses **JCS** for interoperability, with a documented reason (see DESIGN notes / Challenge D).
- **Content addressing (BLAKE3, SHA-256):** a hash *names* an immutable byte sequence; equal hash ⇒ equal bytes (collision-resistance assumed). This is **integrity**, and nothing more — it says content is unchanged, not that it is *correct*, *fresh*, or *truthfully attributed*. The assignment's insistence on this distinction is well-founded and is the central honesty constraint of the whole design. MPP uses **BLAKE3** for content digests (fast, keyed/derived modes available, tree-hashing enables future sub-object proofs) while interoperating with SHA-256 where ecosystems demand it.
- **Transparency logs (Certificate Transparency → SCITT/RFC 9943, Trillian, Rekor, RFC 9162):** append-only Merkle logs give *consistency* and *inclusion* proofs — "this statement was publicly logged at time T and the log never retracted it." This defeats **equivocation** (showing different histories to different parties) and **tail truncation**, which plain hash chains cannot. MPP treats transparency anchoring as an **optional trust tier** (SCITT-targeted), not a core requirement, so the base protocol works offline and decentralized.
- **DSSE / COSE / JWS envelopes:** standard signed-payload wrappers. MPP uses a **JWS-style detached-ish signature over JCS** (aligning with verifiable-mcp and the JOSE ecosystem) and keeps an eye on COSE for CBOR deployments and SCITT compatibility.
- **Post-quantum agility (ML-DSA/FIPS 204, SLH-DSA/FIPS 205):** several proposals (#3471, Asqav, AgentProvenance) default to or allow PQ signatures. MPP must be **algorithm-agile** from day one (signature suite named in the envelope), even if the reference implementation ships Ed25519 first.

---

## 4. Content & supply-chain provenance (format analogies)

- **C2PA** (content credentials): the richest *multi-parent* prior art outside databases.
  Manifests carry **ingredients** (`componentOf` for assets built from assets; `inputTo`
  for material fed to a generative model) and distinguish **hard binding** (mandatory
  cryptographic hash over the asset bytes) from **soft binding** (perceptual
  watermark/fingerprint for recovering a manifest after metadata is stripped). The
  ingredient model is a direct analogy for MPP parent edges, and the hard/soft distinction
  maps onto MPP's problem of **detecting modification of structured content consistently**
  (Challenge D) vs. **re-associating provenance with content that was reserialized or
  partially transformed**. C2PA assumes a *file* that carries its manifest; MPP's objects
  are *ephemeral JSON on a wire*, so MPP needs the hard binding but replaces "embed in
  file" with "carry in `_meta` and/or anchor by digest."
- **in-toto / SLSA:** `Statement{subject[].digest, predicateType, predicate}`; single-issuer build/release attestation. Shape analogy (subject-by-digest, typed predicate) but a different domain. MPP's transformation descriptor is predicate-like.
- **SPDX / CycloneDX (SBOM) & "TBOM" (MCP discussion #2189):** bills of materials for software components / tool definitions. Supply-chain of the *tooling*, orthogonal to runtime *data* lineage, but conceptually adjacent (SEP-1766 digest-pinning lives here).

---

## 5. Agent identity & delegation (the authorization tradition)

**AIP** (2603.24775) and A2A agent-card signing (JWS over the card; JACS provenance
extension) address *who is acting and on whose authority* — delegation chains, capability
attenuation (Biscuit), identity documents self-signed over JCS. AIP's own survey finding is
telling: **"OAuth authenticates the final hop but provides no record of the authorization
chain,"** and it found no surveyed solution binding *outcomes* to authorization chains.

**Relationship to MPP:** identity/delegation answers *"is this actor allowed to act?"*;
MPP answers *"where did this data come from?"*. They compose: an MPP signer identity can be
an AIP/A2A/DID identity, and an MPP transformation edge can *reference* an authorization
token. MPP does not reinvent identity; it **consumes** it and focuses on the data-lineage
layer that identity protocols explicitly leave open.

---

## 6. Observability (the correlation tradition)

OpenTelemetry GenAI/MCP semconv (Development) traces *calls*: spans, `execute_tool`,
`mcp.session.id`, trace context propagated via `params._meta` (traceparent/tracestate).
**Span links relate calls, not data; no content hashes, no integrity, no lineage.** OTel is
*complementary*: MPP envelopes carry an optional `trace_id` so provenance graphs and trace
graphs can be joined, but a trace is a record of *execution history* — exactly what the
assignment correctly says is **not** verifiable data lineage.

---

## 7. What the literature establishes for MPP

1. **The vocabulary is settled** (PROV): entities, activities, agents, multi-parent derivation. Reuse, don't reinvent; stay PROV-exportable.
2. **The crypto primitives are settled** (Ed25519/JCS/content-hash/Merkle/SCITT, PQ-agile). Reuse, don't reinvent.
3. **The adjacent control problem is being actively solved** (IFC) and is **disjoint** from the attestation problem — and its outputs are **not portable or signed**.
4. **The attestation problem is being actively solved at the wrong granularity** (per-action receipts, linear chains, single-call proofs) — the community keeps arriving at the edge of cross-server data lineage and marking it *out of scope / deferred / open*.
5. Therefore MPP's contribution is **not a new primitive** but a **new composition in a
   specific domain**: binding content hashes into a *multi-parent, cross-server derivation
   DAG*, carried in MCP `_meta`, with *explicit partiality* and an *explicit trust policy*,
   verifiable by a third party — the piece every tradition above leaves for someone else.

Precise, graded novelty claims are in `NOVELTY_HYPOTHESES.md`; the head-to-head feature
matrix is in `PROTOCOL_COMPARISON.md`; the decomposed gap is in `RESEARCH_GAP.md`.
