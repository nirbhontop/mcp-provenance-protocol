# Should MPP Exist? An Adversarial Analysis

> Written as a protocol researcher attempting to prove MPP unnecessary.
> The goal is to find the strongest existing combination that replaces MPP.
> If MPP provides no meaningful advantage, the recommendation is abandonment.

## 1. What problem does MPP claim to solve?

MPP claims to provide **cryptographically verifiable multi-party data provenance** for MCP (Model Context Protocol) tool interactions. Specifically:

- When an AI agent calls multiple MCP servers in sequence, each producing and transforming data, MPP tracks which data came from where.
- Each step is signed by its operator.
- A third-party verifier can reconstruct the full derivation DAG and verify every step.
- Missing steps are explicitly represented, not silently accepted.

The core scenario: Agent calls Server A (GitHub), gets an issue. Calls Server B (classifier), which derives a priority. Calls Server C (reporter), which merges both outputs. A human wants to know: where did each piece of this report come from, and can they trust it?

## 2. Attempt 1: Replace MPP with W3C PROV + JWS

### What W3C PROV provides:

- A well-established data model for provenance (Entity, Activity, Agent).
- Relations: `wasDerivedFrom`, `used`, `wasGeneratedBy`, `wasAttributedTo`.
- Serializations: PROV-JSON, PROV-N, PROV-O (RDF).
- Extensive academic and industry adoption.

### What's missing:

- **No signatures.** PROV describes provenance; it doesn't authenticate it. Any party can assert any PROV statement.
- **No content binding.** PROV entities are identified by URIs, not content digests. You can't verify that the content hasn't changed.
- **No transport mechanism for MCP.** PROV would need to be serialized and embedded in MCP results.

### Can we fix it with JWS?

Yes, partially:
1. Serialize PROV-JSON for each provenance statement.
2. Sign it with JWS (RFC 7515).
3. Embed the signed PROV-JSON in MCP `_meta`.

**Problems with this approach:**

- **PROV entities don't bind to content by digest.** We'd need to add a content-digest extension, which is non-standard PROV.
- **No standard for multi-parent content-addressed DAGs in PROV.** PROV supports derivation, but the common pattern is activity-centric (Activity used Entity and generated Entity), not edge-centric with content binding.
- **JWS signing input is not specified for PROV.** We'd need to define canonicalization (PROV-JSON key order is not guaranteed), signed-view semantics, and kid conventions.
- **We'd end up reinventing MPP's envelope inside PROV.** The resulting "PROV profile" would need: content digests, signed views, detached JWS, key identification, trust tiers, completeness semantics — essentially everything MPP already does, but mapped onto PROV's vocabulary.

**Verdict: PROV is the right vocabulary (and MPP uses it), but it's not a protocol. Using PROV as the base requires building everything MPP builds, plus the PROV mapping overhead.**

## 3. Attempt 2: Replace MPP with SCITT

### What SCITT provides:

- Signed statements (claims) registered on a transparency log.
- Receipts proving inclusion and consistency.
- COSE-based signing.
- Strong non-equivocation guarantees.
- IETF standards track.

### What's missing for the MCP provenance use case:

- **SCITT is log-centric, not graph-centric.** A SCITT claim is a standalone signed statement. There is no built-in concept of "this claim was derived from these other claims" with content-binding edges.
- **No multi-parent derivation model.** SCITT receipts prove a claim was logged; they don't express that claim C was derived from claims A and B with specific content bindings.
- **No DAG reconstruction.** A SCITT verifier checks individual receipts. Reconstructing a provenance DAG from SCITT claims requires an application-layer protocol — which is what MPP is.
- **SCITT requires a log operator.** MPP's T0/T1 tiers work without any log. SCITT's value proposition depends on the log existing and being trusted.
- **COSE vs. JWS.** SCITT uses COSE; MCP is JSON-native. Not a dealbreaker, but adds translation.

### Can we build MPP as a SCITT profile?

Partially. We could:
1. Define MPP envelopes as SCITT claims.
2. Use SCITT receipts for T2 anchoring (MPP already plans this).
3. Add parent-edge metadata as SCITT claim extensions.

**Problems:**

- The derivation graph would be an application-level construct on top of SCITT. SCITT doesn't understand parent edges; it just logs opaque claims. The verifier would still need to parse MPP-structured claims and reconstruct the DAG.
- SCITT adds infrastructure requirements (log operator, receipt verification) that may be disproportionate for MCP tool chains where T0/T1 trust is sufficient.
- **We'd be using SCITT as a transport for MPP-structured content, not replacing MPP.**

**Verdict: SCITT is a strong complement to MPP (for T2 anchoring), but it doesn't replace the graph construction, edge verification, or completeness evaluation that MPP provides. MPP should use SCITT, not become SCITT.**

## 4. Attempt 3: Replace MPP with OpenTelemetry

### What OTel provides:

- Distributed tracing with spans and trace context.
- Parent-child span relationships.
- Attributes on spans.
- Mature ecosystem, wide adoption.

### Why this doesn't work:

- **OTel traces operations, not data.** A span represents "Server B spent 200ms classifying," not "this JSON object was derived from that JSON object by Server B."
- **No content binding.** Spans don't hash the data they process.
- **No signatures.** Anyone who can emit spans can assert any trace.
- **No provenance graph.** OTel's span tree is temporal (parent = calling span), not data-derivation (parent = input data object).
- **Wrong abstraction level.** OTel answers "what happened during the request?" MPP answers "where did this data come from?"

**Verdict: OTel is irrelevant to data provenance. It solves a completely different problem. MPP uses `trace_id` for OTel correlation, which is the correct relationship.**

## 5. Attempt 4: Replace MPP with C2PA

### What C2PA provides:

- Content authenticity for digital media.
- Manifests with assertions and claim signatures.
- Ingredient relationships (this photo was derived from that photo).
- Hardware binding (secure capture).
- Active adoption in media/journalism.

### Why this is the closest competitor:

- C2PA has signed manifests (like MPP envelopes).
- C2PA has ingredient relationships (like MPP parent edges).
- C2PA has content binding via hashes.
- C2PA has trust models.

### Why C2PA doesn't work for MCP:

- **C2PA is asset-centric, not record-centric.** It assumes you're tracking the lifecycle of a media file (image, video, document). MCP produces structured JSON records, not files.
- **C2PA manifests are embedded in the asset.** The provenance travels with the file (JUMBF boxes in JPEG, etc.). MCP results are transient JSON — there's nowhere to embed a C2PA manifest.
- **C2PA doesn't support multi-parent DAGs from independent operators.** C2PA's ingredient model is primarily single-asset-chain (photo → edited photo → cropped photo). An output derived from 3 independent MCP servers calling 5 tools is not a natural fit.
- **C2PA's trust model assumes verified hardware/software.** C2PA trust is built on "this camera's secure element signed the capture." MCP servers are arbitrary software with self-generated keys.
- **C2PA is massive.** The spec runs to hundreds of pages. Implementing C2PA compliance for JSON records would be wildly disproportionate.

**Verdict: C2PA solves the same conceptual problem (content provenance) but for a completely different domain (media assets). Adapting it to MCP structured data would require discarding most of its machinery and rebuilding the parts MPP already has.**

## 6. Attempt 5: Just use JWS envelopes with custom claims

The simplest alternative: define a minimal JSON schema with parent references and content digests, sign it with JWS, embed it in MCP `_meta`. No protocol name, no crates, just a convention.

### What this provides:

- Signed provenance claims. ✓
- Content binding via digests. ✓
- Parent references. ✓
- JWS is well-understood. ✓

### What's missing:

- **No DAG reconstruction semantics.** What happens when a parent is missing? What constitutes a valid vs. invalid graph? Each implementor invents their own rules.
- **No completeness model.** When is provenance "complete"? Without a protocol answer, verifiers either accept everything or nothing.
- **No trust tier separation.** JWS verifies signatures. Whether to trust the signer is left to the application, with no structured model.
- **No canonicalization spec.** JWS signs bytes, but which bytes? Raw JSON (depends on serializer) or canonical JSON (which canonicalization)?
- **No interoperability.** Without a spec, two independent implementations will make different choices and produce incompatible envelopes.

**This is actually the most honest framing of what MPP is: the answer to "if we all agreed to use JWS envelopes with parent references in MCP, what spec do we need so our implementations interoperate?"**

**Verdict: "Just use JWS" is what you do without MPP, and the result is each implementation making ad-hoc decisions about canonicalization, trust, completeness, and graph semantics. MPP is the spec that pins these decisions.**

## 7. The synthesis: What does MPP actually contribute?

After attempting five replacements, the picture is:

| Component | Existing standard | MPP's addition |
|---|---|---|
| Signing | JWS (RFC 7515) | Nothing — uses JWS as-is |
| Hashing | BLAKE3, SHA-256 | Nothing — uses them as-is |
| Canonicalization | JCS (RFC 8785) | Nothing — uses JCS as-is |
| Key identification | RFC 7638 thumbprints | Nothing — uses RFC 7638 as-is |
| Provenance vocabulary | W3C PROV relations | Nothing — uses PROV terms as-is |
| **Content-addressed envelope schema** | No standard for MCP | **MPP's contribution** |
| **Multi-parent DAG semantics** | No standard for MCP data | **MPP's contribution** |
| **Completeness model** | No standard | **MPP's contribution** |
| **Trust tier separation** | Partial in SCITT | **MPP's contribution** (applied to data lineage) |
| **MCP `_meta` transport** | No standard | **MPP's contribution** |
| **Cross-language conformance spec** | No standard for MCP | **MPP's contribution** |

MPP's honest value proposition: **it is a composition protocol, not a novel primitive.** It takes 5-6 well-established standards and specifies how to combine them for MCP data provenance, with specific semantics for graphs, completeness, and trust that no existing standard provides in this combination.

## 8. Is this composition worth a separate protocol?

### Arguments FOR MPP as a separate protocol:

1. **The composition is non-trivial.** Specifying canonicalization, signed views, content-addressed PIDs, multi-parent edges, gap semantics, and trust tiers involves dozens of interrelated decisions. Getting any one wrong breaks interoperability.
2. **No existing standard covers the full problem.** Every replacement attempt either leaves gaps or requires building MPP inside the alternative.
3. **The MCP ecosystem needs this.** As AI agents compose data from multiple tools, provenance becomes critical. No other MCP project addresses it.
4. **Implementation confirms the spec is implementable.** Two independent implementations (Rust, TypeScript) produce identical outputs for the same inputs.

### Arguments AGAINST MPP as a separate protocol:

1. **The composition itself is straightforward.** Each building block is well-understood. The "novel" contribution is glue.
2. **No adoption.** A protocol without users is a spec.
3. **Could be a profile instead.** An "MCP Provenance Profile" using PROV vocabulary, JWS signatures, and JCS canonicalization might gain more traction than a named protocol.
4. **SCITT is evolving.** Future SCITT versions might add derivation semantics, making MPP redundant.
5. **Naming creates expectations.** Calling it a "protocol" implies the ambition of an RFC or standard. If it's really a library for one use case, the name oversells.

## 9. Recommendation

**MPP should continue, but with recalibrated claims.**

The technical contribution is real but bounded:
- MPP is a **composition protocol** (like how HTTPS is a composition of HTTP + TLS, not a novel protocol).
- Its value is in **pinning the specific decisions** needed for MCP provenance interoperability.
- It should explicitly position itself as: "W3C PROV vocabulary + JWS signatures + JCS canonicalization + content-addressed DAG semantics, specified for MCP."

**What should change:**

1. **Stop calling individual components "novel."** JCS, JWS, content addressing, PROV relations — none of these are MPP's contribution. The contribution is their specific combination for MCP.
2. **Position as a profile, not a competitor.** MPP is a PROV-compatible, JWS-signed, MCP-native provenance profile. It's not competing with SCITT (it should use SCITT for T2). It's not competing with C2PA (different domain).
3. **The DAG + completeness model is the core differentiator.** This is where MPP adds genuine value. Focus here.
4. **Pursue SCITT integration for T2.** Don't build a competing anchoring system. Use SCITT receipts.
5. **Consider submitting as an MCP SEP.** A protocol extension proposal has more natural adoption than a standalone project.

## 10. What evidence would falsify MPP's need?

MPP becomes unnecessary if:

1. **MCP adds native provenance.** If the MCP spec itself defines signed derivation records, MPP is redundant.
2. **SCITT adds derivation DAGs.** If SCITT evolves to express multi-parent content-addressed derivation natively, MPP becomes a SCITT profile at best.
3. **Another MCP provenance project gains adoption.** If a simpler approach achieves interoperability with fewer moving parts.
4. **MCP agents don't need provenance.** If the AI agent ecosystem decides that "who produced this data and from what" isn't a useful question. (This seems unlikely given regulatory trends.)

None of these currently apply. MPP fills a real gap. But it should be honest that it's filling a *specific, niche* gap with a *composition* of existing standards, not inventing a new paradigm.

## 11. Final verdict

**MPP is justified but overscoped.**

It should exist as:
- A concrete, interoperable specification for MCP data provenance.
- A reference implementation proving the spec works.
- A composition of existing standards, honestly attributed.

It should not claim to be:
- A fundamental advance in provenance theory.
- A replacement for SCITT, PROV, or C2PA.
- Production-ready without independent security review.
- Novel in any individual component.

The correct framing: **"MPP is to MCP data provenance what JWT is to web authentication — not a new primitive, but a specific, interoperable way to combine existing ones for a concrete use case."**
