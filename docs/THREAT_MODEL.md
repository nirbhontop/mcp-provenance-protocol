# MPP Threat Model (DRAFT for review — v0.1)

> Addresses the assignment's nine "Critical Research Challenges" (brief §4) as concrete
> adversaries, each with: what MPP *does* defend, what it *explicitly cannot*, and the
> residual risk. The governing discipline (brief §8): **never confuse authenticity with
> truthfulness, integrity with correctness, source identity with source reliability, or a
> signed claim with independent verification.**

---

## 0. Assets, actors, trust boundaries

**Assets:** the verifiable lineage of data objects; the integrity of content; the
authenticity of provenance claims; the completeness signal.

**Actors:** origin servers, transformation servers, the agent/orchestrator, the verifier
(may be none of the above — a third party), signers (identities+keys), optional
transparency log.

**Trust boundary:** **every provenance statement is untrusted on receipt** (brief §8).
Trust is *earned* per-statement via the policy tiers (T0/T1/T2, PROTOCOL_SEMANTICS §6.1).
The verifier's own code, its configured policy, its trusted key set, and (if used) the
anchoring log's consistency are the TCB. Signing-key secrecy at honest servers is assumed.

---

## 1. Challenge A — Transformation truthfulness

**Adversary:** a correctly-authenticated server that signs a *false* description of what it
did ("I classified priority=low" when it did otherwise), or that performs the transform
incorrectly.

- **MPP defends:** *who asserted* the transformation, *that the asserted output bytes are
  intact*, and *which parents were claimed*. Non-repudiation: the signer owns the claim.
- **MPP cannot:** prove the transform was *correct* or the descriptor *true*. A signature
  over a lie is a valid signature over a lie.
- **Residual risk:** accepted and explicit. The verdict has **no correctness axis**.
  Mitigation path (optional, not core): an edge MAY carry an execution attestation
  (#3354-style ZK/TEE proof) as evidence of execution integrity — MPP *transports* it,
  does not *produce* it. Accountability (you can point at the signer) is the realistic
  guarantee, not correctness.

## 2. Challenge B — Partial provenance (non-participating servers)

**Adversary/condition:** a server in the chain does not emit MPP envelopes.

- **MPP defends:** the adapter detects a `tools/call` result lacking MPP `_meta` and the
  verifier inserts a typed `gap:non-participating` node; the **completeness score** drops;
  lineage *downstream* of the gap is marked as not reaching an origin.
- **MPP cannot:** reconstruct what the silent server did.
- **Residual risk:** a gap is *visible* but its contents are unknown. This is correct
  behavior — partial lineage is represented, not faked (G4). Degraded verdict, never a
  false "complete."

## 3. Challenge C — Malicious servers (fabricated parents / false origin)

**Adversary:** an untrusted server that fabricates a `parents[]` edge, claims a false
`origin_id`, or omits real parents.

- **Fabricated parent referencing a real object:** the edge binds `content_digest`; if the
  claimed parent bytes don't exist/don't match, integrity on that edge fails and the DAG
  shows a dangling/`gap:absent` edge. The attacker cannot forge a *valid* parent envelope
  without that parent's signer's key.
- **False origin claim:** MPP proves *the server asserted* this origin; it **cannot** prove
  the data truly came from GitHub (Challenge C = Challenge A for origins). Trust tier of the
  asserting key is what bounds belief; a T0 self-signed origin claim is reported as such.
- **Omitting real parents (lying by understatement):** detected only if the omitted parent
  is independently observed (then `consistency=conflict` or a completeness mismatch);
  otherwise undetectable — a malicious server can always *under-report* its own inputs.
- **Residual risk:** a fully malicious origin can fabricate a self-consistent but false
  origin story at tier T0. MPP ensures this never *silently* reads as trusted: it is
  attributable to a key and capped at the key's trust tier. **Independent verification of
  source truth is out of scope** (brief §8) and the verdict says so.

## 4. Challenge D — Data modification detection (structured content)

**Adversary:** a man-in-the-middle or relaying server alters structured content, or alters
it then re-serializes to hide the change.

- **MPP defends:** `object.content.digest` = hash of **JCS-canonicalized** structured
  content ⇒ semantically-equal JSON hashes equal regardless of key order/whitespace, but
  any value change flips the digest. `text_digest` separately pins exact UTF-8 bytes of the
  text arm. Child edges bind parent `content_digest`, so altering an upstream value breaks
  every downstream edge that referenced it.
- **MPP cannot:** detect changes to content that was *never covered* by a digest (e.g., a
  field a server chose not to include in the signed object).
- **Residual risk:** canonicalization edge-cases (number formatting, Unicode normalization).
  **Mitigation:** SPEC pins JCS number rules and NFC normalization, ships adversarial
  canonicalization vectors (including the IEEE-754 float cases #2787 flagged). This is the
  highest-priority correctness area for the crypto crate's test suite.

## 5. Challenge E — Multiple independent sources

**Condition:** an output depends on several independent inputs (the worked example's D).

- **MPP defends:** native multi-parent edges (H-B2). Each parent independently integrity-
  and authenticity-checked; the verdict for D aggregates: integrity/auth per-edge, trust =
  min over edges (configurable), completeness = D reaches origins through *all* required
  parents.
- **Residual risk:** aggregation policy (min vs. weighted) is a policy choice; default is
  conservative (weakest-link). Documented, configurable.

## 6. Challenge F — Privacy (provenance without exposing content)

**Adversary/constraint:** confidential source content must not leak via provenance.

- **MPP defends:** envelopes carry **digests, not content** (hash-only, like #3471's
  content-private receipts). `prompt_preview`/summaries are **never** required; `origin_id`
  can be an opaque/salted identifier. Field-level edges use JSON Pointer *paths*, not
  values.
- **MPP cannot:** prevent a server from *choosing* to put sensitive data in a descriptor —
  that's a deployment discipline, flagged in guidance.
- **Residual risk:** digests enable **confirmation attacks** (guess content, check digest)
  for low-entropy values. **Mitigation:** optional per-object salt in the digest
  preimage (`salt ‖ JCS`), as #3354 does; documented trade-off (salting breaks cross-party
  digest equality, so it's opt-in per deployment).

## 7. Challenge G — Freshness (authentic but outdated)

**Adversary:** a replay of an old-but-validly-signed object as if current.

- **MPP defends:** signed `source_version` + `observed_at`; the **freshness axis** compares
  against policy bounds and flags stale-but-authentic as exactly that. `performed_at` on
  transforms orders the DAG.
- **MPP cannot:** by itself stop replay of a still-in-window object without an anchor.
- **Residual risk:** without T2 anchoring, a server can backdate/forward-date timestamps
  (they're self-asserted). **Mitigation:** T2 SCITT anchoring provides an independent
  logged time; at T0/T1 freshness is "claimed," and the verdict labels it so.

## 8. Challenge H — Trust boundaries (self-signed / unknown / externally trusted)

**Core of the design.** Handled by the **tiered policy** (PROTOCOL_SEMANTICS §6.1):
T0 untrusted/self-signed, T1 known key (allowlist or `.well-known` over DNS+TLS), T2
anchored. The verifier **never** auto-promotes a self-signed claim; the `trust` axis is
always explicit. A statement's authenticity (valid signature) is strictly separated from
its trust (is this signer acceptable) — authenticity ≠ authorization-to-be-believed.

## 9. Challenge I — Transformation granularity

**Decision:** support **both** record-level (default) and field-level (JSON Pointer, opt-in)
edges (G6/H-B5), grounded in database where/why-provenance. Response-level is the v0.1
default (lower overhead, covers the common case); field-level is modeled in the schema from
day one and implemented behind a feature flag in the lineage crate. "Derived claim"
granularity (a single asserted conclusion) is expressible as a field-level edge into a
synthetic claim object — validated against the benchmark before being promoted from [4]/[5].

---

## 10. System / implementation-level threats (brief §8: safe parsing etc.)

| Threat | Mitigation |
|---|---|
| Oversized/nested input (DoS) | Bounded input sizes (`object.size` cap), bounded JSON depth, streaming limits — enforced in `mpp-envelope` parse. |
| Algorithm-confusion / `alg` downgrade | `alg` pinned by policy; verifier rejects unexpected algs; ignore JWS `jku`/`x5u`/`jwk` headers (verifiable-mcp's rule). |
| Key-substitution | `kid` = JWK thumbprint (RFC 7638) binds key to id; unknown `kid` ⇒ T0, fail-closed on trust. |
| Signature-stripping | Unsigned object from an expected-signing source ⇒ `gap:unsigned`, not silent accept. |
| Equivocation / log truncation | T2 SCITT consistency+inclusion proofs (optional tier); residual at T0/T1. |
| Canonicalization mismatch | Single pinned JCS profile + adversarial vectors; reject non-canonical input. |
| Replay | Freshness axis + optional anchoring (§7). |
| Supply-chain of MPP libs | Minimal deps (brief §5); the crypto crate wraps vetted implementations only. |

---

## 11. Residual-risk summary (the honest ledger)

MPP **provides:** content integrity, claim authenticity & non-repudiation, multi-parent
cross-server lineage reconstruction, explicit partiality, tiered trust, freshness signaling,
conflict *detection*.

MPP **does not provide (by design):** transformation correctness, source truthfulness,
completeness against a lying omitter, flow prevention, protection against a fully malicious
origin at tier T0 beyond attribution, or freshness/equivocation guarantees without the
optional anchor tier.

Every "does not" is surfaced in the verdict rather than hidden — which is precisely what
separates a defensible provenance protocol from one that overclaims.
