//! RFC 7638 JWK thumbprints for Ed25519 (OKP) keys, used as MPP `kid`s.
//!
//! The thumbprint is SHA-256 over the JWK with **only** the required members, in
//! lexicographic order, with no whitespace. For an OKP Ed25519 public key that is exactly:
//!
//! ```text
//! {"crv":"Ed25519","kty":"OKP","x":"<BASE64URL(pubkey)>"}
//! ```

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use sha2::{Digest, Sha256};

/// Compute the RFC 7638 thumbprint of an Ed25519 public key, returned base64url (no pad).
pub fn ed25519_thumbprint(pubkey: &[u8; 32]) -> String {
    let x = B64.encode(pubkey);
    // Members MUST be lexicographically ordered: crv, kty, x.
    let canonical = format!("{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{x}\"}}");
    let hash = Sha256::digest(canonical.as_bytes());
    B64.encode(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumbprint_is_stable_and_urlsafe() {
        let pk = [0x11u8; 32];
        let t1 = ed25519_thumbprint(&pk);
        let t2 = ed25519_thumbprint(&pk);
        assert_eq!(t1, t2);
        // base64url alphabet only, no padding.
        assert!(!t1.contains('='));
        assert!(!t1.contains('+'));
        assert!(!t1.contains('/'));
    }

    #[test]
    fn distinct_keys_distinct_thumbprints() {
        assert_ne!(
            ed25519_thumbprint(&[1u8; 32]),
            ed25519_thumbprint(&[2u8; 32])
        );
    }
}
