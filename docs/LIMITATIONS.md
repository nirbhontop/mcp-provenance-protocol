# MPP Limitations Log

> Per the development plan, each phase records what is **not** done, what is **assumed**,
> and what is **deferred** — so limitations are visible, not hidden. Append-only; newest
> phase last.

## Phase 3 — crypto + envelope vertical (current)

**Delivered:** `mpp-core` (digests, ids, PROV relations, multi-axis verdict types),
`mpp-crypto` (BLAKE3/SHA-256, Ed25519 detached JWS, RFC 7638 key ids), `mpp-envelope`
(schema, JCS canonicalization, bounded parsing, sign, and the two crypto axes —
integrity + authenticity). 23 tests + 1 committed conformance vector.

**What works end to end:** a single signed **origin** envelope can be produced, serialized,
parsed under bounds, and verified; tampering with content fails *integrity*, tampering with
a signed field or using the wrong key fails *authenticity*, and cosmetic reserialization
(key order/whitespace) does **not** break integrity.

**Not yet implemented (by plan, lands Phase 4+):**
- **Lineage DAG / multi-parent reconstruction** — `transform`/`parents[]` are modeled and
  serialize correctly, but nothing yet *builds or verifies the graph*. The `derived()`
  builder exists; edge verification does not.
- **Trust / completeness / consistency axes** — returned as `NotApplicable` today. They
  require the DAG and the trust-policy engine (`mpp-verify`). The partial verdict is
  honest: it never claims an axis it did not evaluate.
- **Trust policy tiers (T0/T1/T2)** — only `T0Untrusted` is ever assigned so far.
- **`.well-known/mcp.json` key discovery** — not implemented; verification currently takes
  an explicit `VerifyingKey`.
- **SCITT anchoring** — `anchor` is carried opaquely and excluded from the signed view; no
  log interface or mock yet.
- **Field-level edge verification** — `field`/`parent_field` are in the schema but
  unexercised (reviewed decision: model now, record-level first).
- **Algorithm agility** — `SigAlg::MlDsa65`/`SlhDsa` are reserved identifiers that parse but
  are rejected at sign/verify (`is_implemented() == false`).

**Assumptions carried (from `RESEARCH_GAP.md` §6), and their current status:**
- **A2 canonicalization = JCS:** adopted via the vetted `serde_jcs` crate (RFC 8785),
  rather than a hand-rolled ECMAScript number formatter. **Residual risk:** MPP envelopes'
  signed view contains no non-integer numbers, so JCS number edge-cases cannot bite the
  *envelope*; arbitrary `structuredContent` passed to `content_digest` *can* contain floats,
  so the content-digest path inherits `serde_jcs`'s number handling. Adversarial float/Unicode
  canonicalization vectors are a **Phase 3 follow-up test gap** — only integer/string content
  is covered so far.
- **A4 BLAKE3 native + SHA-256 interop:** both implemented; multihash-style `alg:hex` tag.
- **A5 dual digest:** structured digest (JCS) implemented; `text_digest` supported and
  tested via `verify_text`, but no builder yet sets it automatically for text-arm results.
- **pid is content-addressed in v0.1** (not a per-claim identity); see `id.rs`. Revisit if
  per-claim identities become necessary.

**Known residual risks unchanged from `THREAT_MODEL.md`:** transformation correctness and
source truthfulness remain out of scope by design; a malicious origin at tier T0 is bounded
only by attribution; freshness timestamps are self-asserted until T2 anchoring exists.

**Dependency note (minimal-deps principle):** core crypto is `blake3`, `sha2`,
`ed25519-dalek`, `base64`; canonicalization is `serde_jcs`. One vetted crate per primitive;
no framework pulled in. `serde_json` uses `preserve_order` so parse→serialize round-trips.
