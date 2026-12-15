//! Trust policy: key enrollment, identity binding, rotation, revocation.

use mpp_core::TrustTier;
use mpp_crypto::VerifyingKey;
use std::collections::HashMap;

/// Status of a key in the trust policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStatus {
    /// Key is active and trusted.
    Active,
    /// Key has been revoked. Envelopes signed by this key after `revoked_at` are untrusted.
    Revoked {
        /// RFC 3339 timestamp when the key was revoked. If None, all uses are revoked.
        revoked_at: Option<String>,
        reason: String,
    },
    /// Key has been rotated to a new key. The old key is still valid for envelopes
    /// signed before `rotated_at`.
    Rotated {
        successor_kid: String,
        rotated_at: String,
    },
}

/// A key entry in the trust policy.
#[derive(Clone)]
pub struct KeyEntry {
    /// The RFC 7638 JWK thumbprint (kid).
    pub kid: String,
    /// Human-readable identity bound to this key (e.g., "github-issue-parser.acme.com").
    pub identity: String,
    /// The trust tier assigned to this key.
    pub tier: TrustTier,
    /// The raw verifying key.
    pub verifying_key: VerifyingKey,
    /// Key status.
    pub status: KeyStatus,
}

/// A trust policy: the set of keys and their trust assignments.
///
/// This is a pure, deterministic data structure. `(envelopes, policy) → verdict` has no
/// network calls or side effects.
#[derive(Clone)]
pub struct TrustPolicy {
    /// Policy version for auditing. Incrementing on every change is recommended.
    pub version: u64,
    /// Keys indexed by kid.
    keys: HashMap<String, KeyEntry>,
}

impl TrustPolicy {
    /// Create an empty policy.
    pub fn new(version: u64) -> Self {
        TrustPolicy {
            version,
            keys: HashMap::new(),
        }
    }

    /// Enroll a key at a given trust tier.
    pub fn enroll(&mut self, entry: KeyEntry) {
        self.keys.insert(entry.kid.clone(), entry);
    }

    /// Revoke a key.
    pub fn revoke(&mut self, kid: &str, revoked_at: Option<String>, reason: String) -> bool {
        if let Some(entry) = self.keys.get_mut(kid) {
            entry.status = KeyStatus::Revoked { revoked_at, reason };
            true
        } else {
            false
        }
    }

    /// Rotate a key: mark the old key as rotated and enroll the new key.
    pub fn rotate(
        &mut self,
        old_kid: &str,
        new_entry: KeyEntry,
        rotated_at: String,
    ) -> bool {
        let new_kid = new_entry.kid.clone();
        if let Some(old) = self.keys.get_mut(old_kid) {
            old.status = KeyStatus::Rotated {
                successor_kid: new_kid,
                rotated_at,
            };
            self.keys.insert(new_entry.kid.clone(), new_entry);
            true
        } else {
            false
        }
    }

    /// Look up a key entry by kid.
    pub fn get(&self, kid: &str) -> Option<&KeyEntry> {
        self.keys.get(kid)
    }

    /// Evaluate the trust tier for a given kid, considering status.
    ///
    /// Returns `(TrustTier, Option<VerifyingKey>, Option<String>)`:
    /// - tier: the effective trust tier
    /// - key: the verifying key if the key is usable
    /// - reason: explanation if the tier is T0
    pub fn evaluate_key(&self, kid: &str) -> (TrustTier, Option<VerifyingKey>, Option<String>) {
        match self.keys.get(kid) {
            None => (
                TrustTier::T0Untrusted,
                None,
                Some("key not in trust policy".into()),
            ),
            Some(entry) => match &entry.status {
                KeyStatus::Active => (entry.tier, Some(entry.verifying_key.clone()), None),
                KeyStatus::Revoked { reason, .. } => (
                    TrustTier::T0Untrusted,
                    Some(entry.verifying_key.clone()),
                    Some(format!("key revoked: {reason}")),
                ),
                KeyStatus::Rotated {
                    successor_kid,
                    rotated_at,
                } => (
                    TrustTier::T0Untrusted,
                    Some(entry.verifying_key.clone()),
                    Some(format!(
                        "key rotated to {successor_kid} at {rotated_at}; use successor"
                    )),
                ),
            },
        }
    }

    /// All enrolled kids.
    pub fn kids(&self) -> Vec<&str> {
        self.keys.keys().map(|k| k.as_str()).collect()
    }
}
