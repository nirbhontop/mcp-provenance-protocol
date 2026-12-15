# Prior Art and Differentiation

> What MPP borrows, what it does differently, and what remains uncertain.

## 1. Existing approaches

| System | What it does | Overlap with MPP | What it lacks for MPP's use case |
|---|---|---|---|
| **W3C PROV** | Vocabulary for provenance (Entity/Activity/Agent) | MPP uses PROV relations (`wasDerivedFrom`, `used`) and aligns its model | No signatures, no verification, no transport mechanism, no trust model |
| **C2PA** | Content authenticity for media files | Signed manifests, content binding, assertion model | Assumes single-asset pipeline; no multi-parent DAG, no cross-operator verification, media-centric |
| **SCITT** | Supply chain transparency via append-only logs | Receipt anchoring, non-equivocation | Log-centric; no object-level provenance graph, no derivation edges, no MCP integration |
| **OpenTelemetry** | Distributed tracing of operations | `trace_id` correlation, span context | Traces *operations*, not *data lineage*; no content binding, no provenance graph |
| **IETF agent receipts** | Proof that an agent performed an action | Action receipts | Receipt-per-action, not data-derivation-graph; no multi-parent, no cross-operator reconstruction |
| **MCP SEPs (proposed)** | Various MCP protocol extensions | MCP `_meta` transport mechanism | No existing SEP addresses signed multi-parent data provenance |
| **Apache Airflow lineage** | Pipeline-level data lineage | DAG representation | Pipeline-scoped; not portable across independent operators; no cryptographic binding |
| **dbt lineage** | SQL model dependency tracking | Directed graph | Build-tool-specific; no signatures, no cross-system verification |

## 2. What MPP does NOT invent

MPP uses these existing primitives as-is and claims no contribution from them:

- **Ed25519** (RFC 8032) — signatures
- **JCS** (RFC 8785) — JSON canonicalization
- **BLAKE3** / **SHA-256** — content hashing
- **JWS** (RFC 7515) — detached signature format
- **RFC 7638** — JWK thumbprints for key identification
- **W3C PROV vocabulary** — relation types
- **Content addressing** — identifying objects by digest
- **SCITT** — transparency log anchoring (interface only in v0.1)

## 3. MPP's specific contribution

The claimed contribution is the **composition** of these primitives in the **MCP data-flow domain**:

1. **MCP-native object-level provenance**: Envelopes travel in `_meta` on MCP results, requiring zero spec changes. No other system provides signed provenance at the MCP result level.

2. **Cryptographically bound multi-parent derivation edges**: Each parent edge binds to exact parent bytes via content digest. A child can reference multiple independent parents signed by different operators. This is not a linear chain or a single-parent tree.

3. **Cross-operator graph verification**: A third-party verifier can reconstruct the DAG from envelopes collected from multiple independent MCP servers and verify every edge without trusting any server's application logic.

4. **Explicit completeness semantics**: Missing provenance is a typed gap node, not a silent absence. The completeness score distinguishes: complete, incomplete (gaps), indeterminate, invalid. No existing system provides this for MCP workflows.

5. **Independent trust evaluation**: Trust tiers (T0/T1/T2) separate signature validity from key trust from provenance completeness. A valid signature on an unknown key is T0, not "trusted."

6. **Authenticity ≠ truthfulness invariant**: The protocol structurally prevents collapsing "the signature is valid" into "the data is correct." There is no correctness axis in the verdict.

## 4. Differentiation strength assessment

| Claim | Strength | Evidence |
|---|---|---|
| MCP-native transport | **Strong** — no other system uses MCP `_meta` for provenance | Verified: no MCP SEP or implementation does this |
| Multi-parent edges with content binding | **Moderate** — C2PA has assertions, but not multi-parent DAG with content-addressed cross-operator edges | Verified against C2PA spec |
| Cross-operator reconstruction | **Strong** — unique in the MCP context | No MCP system supports this |
| Explicit completeness model | **Moderate** — novel in composition, not in concept | PROV has open/closed world; MPP operationalizes it |
| Independent trust evaluation | **Moderate** — trust tiers are standard; the composition with completeness is specific | SCITT has similar tiering; MPP applies it to data lineage graphs |
| Authenticity ≠ truthfulness | **Moderate** — philosophically important, technically straightforward | Well-documented in protocol semantics |

## 5. Remaining research uncertainties

1. **Scalability**: How does verification perform on graphs with 10,000+ nodes from 100+ operators? Benchmarked for small graphs; large-scale behavior is projected, not measured.

2. **Consistency detection**: Can a malicious operator create conflicting provenance claims that are not detectable without a transparency log? The completeness model detects gaps, but a lying omitter at the origin can still produce a consistent-looking graph.

3. **MCP ecosystem adoption**: The protocol is technically sound but has no adoption. Whether MCP server operators will sign envelopes is an ecosystem question, not a protocol question.

4. **Field-level provenance**: Modeled but unimplemented. Whether field-level edges provide meaningful value over record-level edges in real MCP workflows is untested.

5. **Post-quantum readiness**: Algorithm slots (`ML-DSA-65`, `SLH-DSA`) are reserved but unimplemented. The transition path exists but is not validated.

## 6. Honest assessment

MPP's contribution is a **specific, defensible composition** in an **unoccupied niche** (MCP data lineage). It is not a fundamental advance in cryptography, provenance theory, or distributed systems. Its value is practical: it fills a real gap in the MCP ecosystem with a protocol that is correctly implemented, independently verifiable, cross-language interoperable, and honest about what it cannot do.

If another system fills this niche first with comparable properties, MPP's differentiation reduces to implementation quality rather than conceptual novelty.
