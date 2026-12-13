//! Opaque identifiers: provenance-statement ids and signer ids.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Identity of a single provenance *statement* (not the content it describes).
///
/// Form: `mpp:obj:<content-digest-hex>`. In v0.1 the `pid` is **content-addressed**, so two
/// statements about the same bytes share a `pid` *and* a content digest; they are
/// distinguished by their signer, and the consistency axis detects disagreement between
/// claims that share a content digest (see `PROTOCOL_SEMANTICS.md` §7).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProvenanceId(pub String);

impl ProvenanceId {
    pub fn new(s: impl Into<String>) -> Self {
        ProvenanceId(s.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProvenanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identity of a signer (an MCP server operator, an agent, etc.).
///
/// MPP *consumes* identities; it does not mint them. v0.1 uses `mpp:agent:<key-thumbprint>`
/// derived from the Ed25519 key, but a DID or A2A identity string is equally valid here.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SignerId(pub String);

impl SignerId {
    pub fn new(s: impl Into<String>) -> Self {
        SignerId(s.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SignerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
