//! # mpp-envelope
//!
//! The MPP provenance envelope: its schema, canonicalization, bounded parsing, and the
//! signing / crypto-verification that `mpp-verify` (Phase 4) will build the full trust
//! verdict on top of.
//!
//! One envelope describes **one data object's provenance claim** and is carried on an MCP
//! result at `result._meta["dev.mpp.v0/provenance"]` (see [`mpp_core::META_KEY`]).
//!
//! ## Canonicalization & the signed view
//!
//! Signatures and content digests are taken over **RFC 8785 (JCS)** canonical JSON, so
//! semantically-equal JSON compares equal regardless of key order or whitespace, while any
//! value change is detected (Challenge D, `THREAT_MODEL.md` §4).
//!
//! The **signed view** is the envelope's JCS canonicalization with the `sig` and `anchor`
//! members removed — so a transparency receipt can be attached after signing without
//! re-signing, and the signature covers everything else.

#![forbid(unsafe_code)]

mod model;
pub use model::*;

use mpp_core::{Axis, AxisState, Digest, HashAlg, MppError, TrustTier, Verdict};
use mpp_crypto::{digest as hash_bytes, SigningKey, VerifyingKey};
use serde_json::Value;

/// Bounds enforced during parsing to make the parser safe against hostile input
/// (`THREAT_MODEL.md` §10). All sizes are generous defaults; deployments may tighten them.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Max bytes of a serialized envelope.
    pub max_envelope_bytes: usize,
    /// Max value of the declared `object.size` (bytes of the described content).
    pub max_content_size: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_envelope_bytes: 256 * 1024,
            max_content_size: 16 * 1024 * 1024,
        }
    }
}

/// Canonicalize an arbitrary JSON value to its RFC 8785 (JCS) bytes.
pub fn jcs_bytes(value: &Value) -> Result<Vec<u8>, MppError> {
    serde_jcs::to_vec(value).map_err(|e| MppError::Canon(e.to_string()))
}

/// Compute the MPP content digest of a structured JSON value: `H(JCS(value))`.
///
/// This is deliberately *not* a hash of the raw received bytes — it survives reserialization
/// (different key order / whitespace) while still flipping on any value change.
pub fn content_digest(value: &Value, alg: HashAlg) -> Result<Digest, MppError> {
    Ok(hash_bytes(alg, &jcs_bytes(value)?))
}

/// Compute the optional text-arm digest: `H(utf8_bytes)` over exact bytes (no canonicalization).
pub fn text_digest(text: &str, alg: HashAlg) -> Digest {
    hash_bytes(alg, text.as_bytes())
}

impl Envelope {
    /// The JCS canonical bytes of the **signed view** (envelope minus `sig` and `anchor`).
    pub fn signed_bytes(&self) -> Result<Vec<u8>, MppError> {
        let mut v = serde_json::to_value(self).map_err(|e| MppError::Serde(e.to_string()))?;
        if let Some(obj) = v.as_object_mut() {
            obj.remove("sig");
            obj.remove("anchor");
        }
        jcs_bytes(&v)
    }

    /// Sign this envelope in place with `sk`, filling the `sig` member.
    pub fn sign(&mut self, sk: &SigningKey) -> Result<(), MppError> {
        let bytes = self.signed_bytes()?;
        let jws = sk.sign_detached(&bytes);
        self.sig = Some(Sig {
            alg: mpp_core::SigAlg::EdDSA,
            kid: sk.kid(),
            jws,
        });
        Ok(())
    }

    /// Parse an envelope from JSON, enforcing [`Limits`].
    pub fn from_json_slice(bytes: &[u8], limits: &Limits) -> Result<Envelope, MppError> {
        if bytes.len() > limits.max_envelope_bytes {
            return Err(MppError::InputTooLarge {
                what: "envelope",
                got: bytes.len(),
                limit: limits.max_envelope_bytes,
            });
        }
        // serde_json enforces a recursion depth limit by default, bounding nesting attacks.
        let env: Envelope = serde_json::from_slice(bytes)
            .map_err(|e| MppError::MalformedEnvelope(e.to_string()))?;
        if env.object.size > limits.max_content_size {
            return Err(MppError::InputTooLarge {
                what: "object.size",
                got: env.object.size as usize,
                limit: limits.max_content_size as usize,
            });
        }
        if env.mpp != mpp_core::PROTOCOL_VERSION {
            return Err(MppError::MalformedEnvelope(format!(
                "unsupported mpp version: {}",
                env.mpp
            )));
        }
        Ok(env)
    }

    /// Serialize to compact JSON.
    pub fn to_json(&self) -> Result<String, MppError> {
        serde_json::to_string(self).map_err(|e| MppError::Serde(e.to_string()))
    }

    // ---- crypto verification (the two deterministic axes this crate owns) ----

    /// Verify the signature over the signed view using `vk`. Returns the **authenticity**
    /// axis only (trust is a policy question handled in Phase 4).
    pub fn verify_authenticity(&self, vk: &VerifyingKey) -> AxisState {
        let sig = match &self.sig {
            Some(s) => s,
            None => return AxisState::fail("envelope is unsigned"),
        };
        if !sig.alg.is_implemented() {
            return AxisState::fail(format!(
                "signature alg {:?} not implemented in v0.1",
                sig.alg
            ));
        }
        let bytes = match self.signed_bytes() {
            Ok(b) => b,
            Err(e) => return AxisState::fail(format!("canonicalization failed: {e}")),
        };
        match vk.verify_detached(&sig.jws, &bytes) {
            Ok(()) => AxisState::Pass,
            Err(e) => AxisState::fail(format!("signature invalid: {e}")),
        }
    }

    /// Verify that `structured` matches this envelope's declared content digest. Returns the
    /// **integrity** axis.
    pub fn verify_integrity(&self, structured: &Value) -> AxisState {
        match content_digest(structured, self.object.content.digest.alg) {
            Ok(got) if got == self.object.content.digest => AxisState::Pass,
            Ok(_) => AxisState::fail("content does not match declared digest"),
            Err(e) => AxisState::fail(format!("could not hash content: {e}")),
        }
    }

    /// Optionally verify the text-arm digest against `text`.
    pub fn verify_text(&self, text: &str) -> AxisState {
        match &self.object.content.text_digest {
            None => AxisState::NotApplicable,
            Some(td) => {
                if text_digest(text, td.alg) == *td {
                    AxisState::Pass
                } else {
                    AxisState::fail("text arm does not match declared text_digest")
                }
            }
        }
    }

    /// Build the object-level verdict this crate can produce in v0.1.
    ///
    /// Integrity and authenticity are decided here. Trust, completeness and consistency are
    /// left `NotApplicable` with `tier = T0` because they require the lineage DAG and the
    /// trust policy, which land in `mpp-verify` (Phase 4). Freshness is reported if the
    /// object carries source timing, else `NotApplicable`. This partial verdict is honest:
    /// it never claims an axis it has not actually evaluated.
    pub fn object_verdict(&self, vk: &VerifyingKey, structured: &Value) -> Verdict {
        Verdict {
            integrity: self.verify_integrity(structured),
            authenticity: self.verify_authenticity(vk),
            trust: AxisState::NotApplicable,
            freshness: match &self.source {
                Some(s) if !s.source_version.is_empty() => AxisState::Pass,
                Some(_) => AxisState::degraded("source present but no version to check"),
                None => AxisState::NotApplicable,
            },
            completeness: AxisState::NotApplicable,
            consistency: AxisState::NotApplicable,
            tier: TrustTier::T0Untrusted,
        }
    }
}

/// Which axes a given verdict actually decided (for callers that want to report coverage).
pub fn decided_axes(v: &Verdict) -> Vec<Axis> {
    let mut out = vec![];
    let push = |out: &mut Vec<Axis>, ax: Axis, st: &AxisState| {
        if !matches!(st, AxisState::NotApplicable) {
            out.push(ax);
        }
    };
    push(&mut out, Axis::Integrity, &v.integrity);
    push(&mut out, Axis::Authenticity, &v.authenticity);
    push(&mut out, Axis::Trust, &v.trust);
    push(&mut out, Axis::Freshness, &v.freshness);
    push(&mut out, Axis::Completeness, &v.completeness);
    push(&mut out, Axis::Consistency, &v.consistency);
    out
}
