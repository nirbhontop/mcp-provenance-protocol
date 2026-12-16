//! # mpp-crypto
//!
//! The cryptographic primitives MPP reuses (it invents none; see `NOVELTY_HYPOTHESES.md`
//! §A). All are thin wrappers over vetted implementations, kept behind a small surface so
//! the rest of the protocol never touches a crypto library directly.
//!
//! - **Content digests**: BLAKE3 (native) and SHA-256 (interop).
//! - **Signatures**: Ed25519 (RFC 8032), via a compact **detached** JWS.
//! - **Key ids**: RFC 7638 JWK thumbprint over the Ed25519 public key.
//!
//! ## Detached-JWS signing input (pinned for conformance)
//!
//! A signature binds a JSON protected header to a payload of raw bytes *without* embedding
//! the payload (the envelope already carries it — see `mpp-envelope`). The signing input is
//! exactly:
//!
//! ```text
//! signing_input = BASE64URL(UTF8(protected_header_json)) || "." || BASE64URL(payload_bytes)
//! ```
//!
//! where `protected_header_json` is the compact JSON `{"alg":"EdDSA","kid":"<kid>"}` with
//! members in that order and no insignificant whitespace. The stored compact form is the
//! RFC 7515 detached representation `BASE64URL(header) || ".." || BASE64URL(signature)`
//! (empty middle segment). BASE64URL is url-safe, no padding (RFC 4648 §5).

#![forbid(unsafe_code)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use ed25519_dalek::{
    Signature, Signer, SigningKey as DalekSigning, Verifier, VerifyingKey as DalekVerifying,
};
use mpp_core::{Digest, HashAlg, MppError, SignerId};

pub mod jwk;

/// Compute a content digest over `bytes` with the given algorithm.
pub fn digest(alg: HashAlg, bytes: &[u8]) -> Digest {
    let raw = match alg {
        HashAlg::Blake3 => blake3::hash(bytes).as_bytes().to_vec(),
        HashAlg::Sha256 => {
            use sha2::{Digest as _, Sha256};
            Sha256::digest(bytes).to_vec()
        }
    };
    // Length is guaranteed correct by construction for both algorithms.
    Digest::new(alg, raw).expect("digest length is fixed by algorithm")
}

/// Verify that `bytes` hashes to `expected` under `expected.alg`. Constant-time-ish via
/// algorithm equality then slice comparison (digests are public, so timing is not sensitive).
pub fn verify_digest(expected: &Digest, bytes: &[u8]) -> bool {
    let got = digest(expected.alg, bytes);
    got == *expected
}

/// An Ed25519 signing key (secret). Wraps `ed25519-dalek`.
pub struct SigningKey {
    inner: DalekSigning,
}

impl SigningKey {
    /// Generate a fresh random key using the OS RNG.
    pub fn generate() -> Self {
        let mut rng = rand_core::OsRng;
        SigningKey {
            inner: DalekSigning::generate(&mut rng),
        }
    }

    /// Construct from a 32-byte seed (deterministic — used for conformance vectors).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        SigningKey {
            inner: DalekSigning::from_bytes(seed),
        }
    }

    /// The matching public verifying key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey {
            inner: self.inner.verifying_key(),
        }
    }

    /// RFC 7638 JWK thumbprint of the public key (used as `kid`).
    pub fn kid(&self) -> String {
        self.verifying_key().kid()
    }

    /// Canonical signer id `mpp:agent:<kid>` for this key.
    pub fn signer_id(&self) -> SignerId {
        self.verifying_key().signer_id()
    }

    /// Produce a compact **detached** JWS over `payload_bytes` (see module docs).
    pub fn sign_detached(&self, payload_bytes: &[u8]) -> String {
        let header = protected_header(&self.kid());
        let header_b64 = B64.encode(header.as_bytes());
        let signing_input = signing_input(&header_b64, payload_bytes);
        let sig: Signature = self.inner.sign(signing_input.as_bytes());
        let sig_b64 = B64.encode(sig.to_bytes());
        format!("{header_b64}..{sig_b64}")
    }
}

/// An Ed25519 verifying key (public).
#[derive(Clone)]
pub struct VerifyingKey {
    inner: DalekVerifying,
}

impl VerifyingKey {
    /// Construct from 32 raw public-key bytes.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, MppError> {
        DalekVerifying::from_bytes(bytes)
            .map(|inner| VerifyingKey { inner })
            .map_err(|e| MppError::BadKey(e.to_string()))
    }

    /// Raw 32-byte public key.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.inner.to_bytes()
    }

    /// RFC 7638 JWK thumbprint (base64url, no pad) — the `kid`.
    pub fn kid(&self) -> String {
        jwk::ed25519_thumbprint(&self.to_bytes())
    }

    /// Canonical signer id `mpp:agent:<kid>`.
    pub fn signer_id(&self) -> SignerId {
        SignerId::new(format!("mpp:agent:{}", self.kid()))
    }

    /// Verify a compact detached JWS `jws` against `payload_bytes`.
    ///
    /// Enforces `alg == EdDSA` (no algorithm confusion) and that the header `kid` matches
    /// this key. Ignores any `jku`/`x5u`/`jwk` header members by never reading them.
    pub fn verify_detached(&self, jws: &str, payload_bytes: &[u8]) -> Result<(), MppError> {
        let (header_b64, sig_b64) = split_detached(jws)?;
        let header_json = B64
            .decode(header_b64.as_bytes())
            .map_err(|_| MppError::MalformedEnvelope("jws header not base64url".into()))?;
        let header: serde_json::Value = serde_json::from_slice(&header_json)
            .map_err(|_| MppError::MalformedEnvelope("jws header not json".into()))?;

        match header.get("alg").and_then(|v| v.as_str()) {
            Some("EdDSA") => {}
            Some(other) => return Err(MppError::UnsupportedSigAlg(other.to_string())),
            None => return Err(MppError::MalformedEnvelope("jws header missing alg".into())),
        }
        // Key-substitution guard: the header must name THIS key.
        if header.get("kid").and_then(|v| v.as_str()) != Some(self.kid().as_str()) {
            return Err(MppError::BadKey(
                "jws kid does not match verifying key".into(),
            ));
        }

        let sig_bytes = B64
            .decode(sig_b64.as_bytes())
            .map_err(|_| MppError::MalformedEnvelope("jws signature not base64url".into()))?;
        let sig_arr: [u8; 64] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| MppError::MalformedEnvelope("jws signature wrong length".into()))?;
        let sig = Signature::from_bytes(&sig_arr);

        let signing_input = signing_input(header_b64, payload_bytes);
        self.inner
            .verify(signing_input.as_bytes(), &sig)
            .map_err(|_| MppError::BadSignature)
    }
}

/// The compact JSON protected header, with members pinned in order.
fn protected_header(kid: &str) -> String {
    // Hand-built to guarantee member order and absence of whitespace; `kid` is base64url
    // (RFC 7638 output) so it needs no JSON escaping, but we escape defensively.
    let kid_escaped = kid.replace('\\', "\\\\").replace('"', "\\\"");
    format!("{{\"alg\":\"EdDSA\",\"kid\":\"{kid_escaped}\"}}")
}

fn signing_input(header_b64: &str, payload_bytes: &[u8]) -> String {
    let payload_b64 = B64.encode(payload_bytes);
    format!("{header_b64}.{payload_b64}")
}

fn split_detached(jws: &str) -> Result<(&str, &str), MppError> {
    let mut parts = jws.split('.');
    let header = parts.next().unwrap_or("");
    let middle = parts.next();
    let sig = parts.next();
    match (middle, sig, parts.next()) {
        (Some(""), Some(sig), None) if !header.is_empty() => Ok((header, sig)),
        _ => Err(MppError::MalformedEnvelope(
            "not a compact detached JWS (expected header..sig)".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_known_vector() {
        // BLAKE3 of empty input is a published constant.
        let d = digest(HashAlg::Blake3, b"");
        assert_eq!(
            d.hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    #[test]
    fn sha256_known_vector() {
        let d = digest(HashAlg::Sha256, b"");
        assert_eq!(
            d.hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sign_verify_roundtrip() {
        let sk = SigningKey::from_seed(&[7u8; 32]);
        let vk = sk.verifying_key();
        let payload = b"the quick brown fox";
        let jws = sk.sign_detached(payload);
        assert!(vk.verify_detached(&jws, payload).is_ok());
    }

    #[test]
    fn tampered_payload_fails() {
        let sk = SigningKey::from_seed(&[7u8; 32]);
        let vk = sk.verifying_key();
        let jws = sk.sign_detached(b"original");
        assert!(matches!(
            vk.verify_detached(&jws, b"tampered"),
            Err(MppError::BadSignature)
        ));
    }

    #[test]
    fn wrong_key_fails_on_kid() {
        let sk = SigningKey::from_seed(&[1u8; 32]);
        let other = SigningKey::from_seed(&[2u8; 32]).verifying_key();
        let jws = sk.sign_detached(b"data");
        // Different key => different kid => rejected before signature math.
        assert!(other.verify_detached(&jws, b"data").is_err());
    }

    #[test]
    fn rejects_non_detached_form() {
        let sk = SigningKey::from_seed(&[7u8; 32]);
        let vk = sk.verifying_key();
        let jws = sk.sign_detached(b"x");
        let embedded = jws.replace("..", ".QQ."); // stuff a payload segment in
        assert!(vk.verify_detached(&embedded, b"x").is_err());
    }
}
