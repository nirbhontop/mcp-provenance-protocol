//! Content digests. A digest *names immutable bytes* — it establishes **integrity**
//! (the bytes are unchanged) and nothing more. It does not establish correctness,
//! freshness, or truthful attribution (see `THREAT_MODEL.md` §1, §4).

use crate::error::MppError;
use std::fmt;
use std::str::FromStr;

/// Hash algorithm for a content digest.
///
/// BLAKE3 is the MPP-native default (speed; tree-hashing enables future sub-object
/// proofs). SHA-256 is accepted for interop with ecosystems that require it
/// (see `RESEARCH_GAP.md` A4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashAlg {
    Blake3,
    Sha256,
}

impl HashAlg {
    /// The multihash-style string tag used in the `alg:hex` digest form.
    pub fn tag(self) -> &'static str {
        match self {
            HashAlg::Blake3 => "blake3",
            HashAlg::Sha256 => "sha256",
        }
    }

    /// Number of bytes a digest of this algorithm occupies.
    pub fn len_bytes(self) -> usize {
        match self {
            HashAlg::Blake3 => 32,
            HashAlg::Sha256 => 32,
        }
    }
}

impl FromStr for HashAlg {
    type Err = MppError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "blake3" => Ok(HashAlg::Blake3),
            "sha256" => Ok(HashAlg::Sha256),
            other => Err(MppError::UnknownHashAlg(other.to_string())),
        }
    }
}

/// A content digest in `alg:hex` form, e.g. `blake3:9f86d0...`.
///
/// Serializes to/from the compact string form so it is stable under JCS canonicalization.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Digest {
    pub alg: HashAlg,
    /// Raw digest bytes (length validated against `alg`).
    pub bytes: Vec<u8>,
}

impl Digest {
    /// Construct from algorithm + raw bytes, validating the length.
    pub fn new(alg: HashAlg, bytes: Vec<u8>) -> Result<Self, MppError> {
        if bytes.len() != alg.len_bytes() {
            return Err(MppError::BadDigestLength {
                alg: alg.tag(),
                expected: alg.len_bytes(),
                got: bytes.len(),
            });
        }
        Ok(Digest { alg, bytes })
    }

    /// Lowercase hex of the digest bytes.
    pub fn hex(&self) -> String {
        hex::encode(&self.bytes)
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.alg.tag(), self.hex())
    }
}

impl FromStr for Digest {
    type Err = MppError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (alg_s, hex_s) = s
            .split_once(':')
            .ok_or_else(|| MppError::MalformedDigest(s.to_string()))?;
        let alg: HashAlg = alg_s.parse()?;
        let bytes = hex::decode(hex_s).map_err(|_| MppError::MalformedDigest(s.to_string()))?;
        Digest::new(alg, bytes)
    }
}

impl serde::Serialize for Digest {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for Digest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_string_form() {
        let d = Digest::new(HashAlg::Blake3, vec![0xab; 32]).unwrap();
        let s = d.to_string();
        assert!(s.starts_with("blake3:"));
        let back: Digest = s.parse().unwrap();
        assert_eq!(d, back);
    }

    #[test]
    fn rejects_wrong_length() {
        let err = Digest::new(HashAlg::Sha256, vec![0x00; 16]).unwrap_err();
        assert!(matches!(err, MppError::BadDigestLength { got: 16, .. }));
    }

    #[test]
    fn rejects_unknown_alg() {
        let err: Result<Digest, _> = "md5:00".parse();
        assert!(err.is_err());
    }
}
