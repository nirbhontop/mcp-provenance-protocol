//! The envelope data model (serde structs matching `PROTOCOL_SEMANTICS.md` §3).
//!
//! Field-level lineage (`ParentEdge::field` / `parent_field`) is modeled here from day one
//! but record-level edges are what the v0.1 verifier exercises (per the reviewed decision:
//! "model now, record-level first").

use mpp_core::{Digest, HashAlg, ProvenanceId, Relation, SigAlg, SignerId, PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A complete MPP provenance envelope describing one data object's provenance claim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    /// Protocol version, e.g. `"0.1"`.
    pub mpp: String,
    /// Identity of this provenance statement.
    pub pid: ProvenanceId,
    /// The data object being described (by digest, never by content).
    pub object: ObjectRef,
    /// Present for **origin** objects: where the data came from and how fresh it is.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub source: Option<SourceInfo>,
    /// Present for **derived** objects: the transformation and its parent edges.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub transform: Option<Transform>,
    /// Optional OpenTelemetry trace id for correlation (not trust-bearing).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub trace_id: Option<String>,
    /// The signature. Absent until signed; excluded from the signed view.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sig: Option<Sig>,
    /// Optional transparency-log receipt. Excluded from the signed view so it can be
    /// attached post-signing.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub anchor: Option<Anchor>,
}

/// A reference to a data object by content digest and metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ObjectRef {
    pub content: ContentRef,
    /// IANA media type of the described content, e.g. `application/json`.
    pub media_type: String,
    /// Size in bytes of the content (bounded by [`crate::Limits`] on parse).
    pub size: u64,
}

/// Content integrity references. The dual digest (structured + text) is MPP's answer to
/// MCP's structured/text result duality (`NOVELTY_HYPOTHESES.md` H-A4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentRef {
    /// `H(JCS(structuredContent))` — stable under reserialization.
    pub digest: Digest,
    /// Optional `H(utf8_bytes_of_text_arm)` — byte-exact.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub text_digest: Option<Digest>,
    /// Canonicalization used for `digest`. v0.1: always `"jcs"`.
    pub canon: String,
}

/// Origin + freshness info for a source object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceInfo {
    /// Opaque or human-readable origin identifier (may be salted for privacy).
    pub origin_id: String,
    /// Source version / freshness token (ETag, commit, version). May be empty if unknown.
    pub source_version: String,
    /// RFC 3339 timestamp when the source was observed.
    pub observed_at: String,
}

/// A transformation that produced a derived object from one or more parents.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Transform {
    /// A **claim** about what was done — never a proof of correctness.
    pub descriptor: String,
    /// Who performed the transformation.
    pub actor: SignerId,
    /// RFC 3339 timestamp of the transformation.
    pub performed_at: String,
    /// One edge per parent. Multiple entries express multi-parent derivation.
    pub parents: Vec<ParentEdge>,
}

/// One child → parent lineage edge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParentEdge {
    /// Provenance id of the parent statement.
    pub pid: ProvenanceId,
    /// Content digest of the parent object — binds this edge to exact parent bytes, so a
    /// parent cannot be swapped without breaking the edge.
    pub content_digest: Digest,
    /// The PROV relation this edge expresses.
    pub relation: Relation,
    /// Optional JSON Pointer into *this* object's content (field-level derivation).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub field: Option<String>,
    /// Optional JSON Pointer into the *parent* object's content.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub parent_field: Option<String>,
}

/// The JWS signature over the signed view.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sig {
    pub alg: SigAlg,
    /// RFC 7638 JWK thumbprint of the signing key.
    pub kid: String,
    /// Compact **detached** JWS (`header..signature`).
    pub jws: String,
}

/// Optional transparency-log anchor (SCITT receipt). v0.1 carries it opaquely.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Anchor {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub scitt: Option<String>,
}

impl Envelope {
    /// Build an **unsigned origin** envelope for `structured` content.
    ///
    /// `pid` is content-addressed (`mpp:obj:<digest-hex>`). Distinct provenance *claims*
    /// about the same bytes therefore share a `pid` and a `content_digest`; they are
    /// distinguished by their signer, and disagreement between them is what the
    /// consistency axis detects (`PROTOCOL_SEMANTICS.md` §7).
    pub fn origin(
        structured: &Value,
        media_type: impl Into<String>,
        source: SourceInfo,
        alg: HashAlg,
    ) -> Result<Envelope, mpp_core::MppError> {
        let digest = crate::content_digest(structured, alg)?;
        let size = crate::jcs_bytes(structured)?.len() as u64;
        Ok(Envelope {
            mpp: PROTOCOL_VERSION.to_string(),
            pid: ProvenanceId::new(format!("mpp:obj:{}", digest.hex())),
            object: ObjectRef {
                content: ContentRef {
                    digest,
                    text_digest: None,
                    canon: "jcs".to_string(),
                },
                media_type: media_type.into(),
                size,
            },
            source: Some(source),
            transform: None,
            trace_id: None,
            sig: None,
            anchor: None,
        })
    }

    /// Build an **unsigned derived** envelope for `structured` content produced by `transform`.
    pub fn derived(
        structured: &Value,
        media_type: impl Into<String>,
        transform: Transform,
        alg: HashAlg,
    ) -> Result<Envelope, mpp_core::MppError> {
        let digest = crate::content_digest(structured, alg)?;
        let size = crate::jcs_bytes(structured)?.len() as u64;
        Ok(Envelope {
            mpp: PROTOCOL_VERSION.to_string(),
            pid: ProvenanceId::new(format!("mpp:obj:{}", digest.hex())),
            object: ObjectRef {
                content: ContentRef {
                    digest,
                    text_digest: None,
                    canon: "jcs".to_string(),
                },
                media_type: media_type.into(),
                size,
            },
            source: None,
            transform: Some(transform),
            trace_id: None,
            sig: None,
            anchor: None,
        })
    }
}
