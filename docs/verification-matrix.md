# Verification Matrix

> Maps every major security guarantee to its implementation, tests, and limitations.
> Updated 2026-12-15.

## Cryptographic Guarantees

| Guarantee | Implementation | Tests | Status | Limitations |
|---|---|---|---|---|
| Content integrity (BLAKE3) | `mpp-crypto::digest()` | `blake3_known_vector`, `tampered_content_fails_integrity`, `adv_02` | ✅ Verified | JCS float edge cases use `serde_jcs` behavior |
| Content integrity (SHA-256) | `mpp-crypto::digest()` | `sha256_known_vector` | ✅ Verified | |
| JCS canonicalization (RFC 8785) | `mpp-envelope::jcs_bytes()`, `ts-sdk/canon.ts` | `reserialized_content_still_verifies_integrity`, `adv_12_unicode`, TS conformance | ✅ Cross-language verified | Delegates to `serde_jcs`; float edge cases bounded by envelope schema |
| Ed25519 signatures | `mpp-crypto::SigningKey/VerifyingKey` | `sign_verify_roundtrip`, `tampered_payload_fails`, TS conformance | ✅ Cross-language verified | Uses `ed25519-dalek`/`@noble/ed25519` |
| Detached JWS format | `mpp-crypto::sign_detached/verify_detached` | `rejects_non_detached_form`, TS conformance | ✅ Verified | |
| Key substitution prevention | `mpp-crypto::verify_detached` (kid check) | `wrong_key_fails_on_kid`, `adv_10` | ✅ Verified | kid must be in JWS protected header |
| RFC 7638 key thumbprints | `mpp-crypto::jwk::ed25519_thumbprint` | `thumbprint_is_stable_and_urlsafe`, TS conformance | ✅ Cross-language verified | |
| Bounded envelope parsing | `Envelope::from_json_slice` | `oversized_envelope_rejected`, `adv_13` | ✅ Verified | |

## Provenance Graph Guarantees

| Guarantee | Implementation | Tests | Status | Limitations |
|---|---|---|---|---|
| Multi-parent DAG reconstruction | `mpp-lineage::dag::ProvenanceGraph::build` | `multi_parent_derivation`, `diamond_graph`, `readme_example_full_graph` | ✅ Verified | |
| Parent edge digest verification | `mpp-lineage::verify::verify_graph` | `edge_verification_passes`, `edge_verification_detects_digest_mismatch`, `adv_03` | ✅ Verified | |
| Missing parent (gap) detection | `mpp-lineage::dag` | `missing_parent_creates_gap`, `adv_04`, `adv_18` | ✅ Verified | |
| Cycle detection | `mpp-lineage::dag` (Kahn's algorithm) | `adv_05_cyclic_graph_rejected` | ✅ Verified | Iterative, not recursive |
| Duplicate node detection | `mpp-lineage::dag` | `rejects_duplicate_pid`, `adv_06` | ✅ Verified | |
| Disconnected graph detection | `mpp-lineage::dag` | `disconnected_graph_detected`, `adv_19` | ✅ Verified | |
| Bounded node count | `mpp-lineage::dag` | `rejects_too_many_nodes`, `adv_16` | ✅ Verified | |
| Bounded edge count | `mpp-lineage::limits` | Enforced in build | ✅ Verified | |
| Bounded depth | `mpp-lineage::dag` | `rejects_excessive_depth`, `adv_14` | ✅ Verified | |
| Bounded parents per node | `mpp-lineage::dag` | `rejects_too_many_parents_per_node`, `adv_15` | ✅ Verified | |
| Cross-operator edges | `mpp-lineage` | `cross_operator_multi_parent`, `cross_operator_full_verdict` | ✅ Verified | |
| Ancestor/descendant traversal | `ProvenanceGraph::ancestors/descendants` | `ancestors_and_descendants`, `readme_example_full_graph` | ✅ Verified | Iterative BFS |

## Trust Evaluation Guarantees

| Guarantee | Implementation | Tests | Status | Limitations |
|---|---|---|---|---|
| T0: unknown key | `mpp-verify::verdict::evaluate` | `unknown_key_gets_t0` | ✅ Verified | |
| T1: known key | `mpp-verify::verdict::evaluate` | `known_key_gets_t1` | ✅ Verified | |
| T2: verified provenance | `mpp-verify::verdict::evaluate` | `complete_graph_with_t2_key_gets_t2` | ✅ Verified | Requires complete graph + T2 key enrollment |
| Revoked key → T0 | `mpp-verify::policy` | `revoked_key_gets_t0` | ✅ Verified | |
| Rotated key → T0 | `mpp-verify::policy` | `rotated_key_gets_t0` | ✅ Verified | |
| One untrusted ancestor lowers graph | `mpp-verify::verdict` | `one_untrusted_ancestor_lowers_graph_tier` | ✅ Verified | |
| Completeness score | `mpp-verify::completeness` | `completeness_score_reflects_gaps`, `missing_parent_degrades_completeness` | ✅ Verified | |
| Incomplete provenance prevents T2 | `mpp-verify::verdict` | `missing_parent_degrades_completeness` | ✅ Verified | |

## Cross-Language Guarantees

| Guarantee | Tests | Status |
|---|---|---|
| Identical content digests | TS `content digest matches Rust output` | ✅ |
| Identical JCS canonicalization | TS `JCS canonicalization matches Rust` | ✅ |
| Identical key thumbprints | TS `key thumbprint matches Rust output` | ✅ |
| Identical signed-view hash | TS `signed bytes hash matches Rust pinned value` | ✅ |
| Rust signatures verify in TypeScript | TS `signature from Rust vector verifies in TypeScript` | ✅ |
| TypeScript signatures verify (self) | TS `TypeScript-generated signature verifies` | ✅ |
| Shared conformance vector | `vectors/origin_v0_1.json` | ✅ |

## Remaining Limitations

| Area | Limitation | Mitigation |
|---|---|---|
| Transformation correctness | MPP cannot verify that a transformation was performed correctly | By design — documented in threat model |
| Source truthfulness | MPP cannot verify that source data is true | By design — documented |
| SCITT anchoring | `anchor` field is carried opaquely; no log integration | Planned Phase 6+ |
| Field-level edges | `field`/`parent_field` modeled but unexercised | Record-level first by design decision |
| `.well-known` key discovery | Not implemented | Verification takes explicit keys |
| Property-based/fuzz testing | Not yet implemented | Planned; adversarial suite covers 16/20 attack classes |
| MCP integration middleware | Not yet implemented | Planned Phase 6 |
