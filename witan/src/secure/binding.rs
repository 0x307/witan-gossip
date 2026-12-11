//! Signer admission: binds the witan signing key to an authorised identity (witan W5).
//!
//! Supports both `PurePqc` (`64`-byte `SHA3-512`) and `Hybrid` (`32`-byte `SHA-256`) key & credential digests.

use std::collections::HashMap;

use crate::profile::CryptoDigest;
use crate::secure::error::AdmissionError;

/// Decides whether a signer is admitted. Must **fail closed**: if the underlying source is
/// unreachable return [`AdmissionError::Unavailable`].
pub trait AdmissionPolicy {
    /// Check one sender. `now_ms` lets time-limited registrations (credential expiry) apply.
    fn admit(
        &self,
        sender_node_id: &str,
        sig_pk_digest: &CryptoDigest,
        key_epoch: &str,
        now_ms: u64,
    ) -> Result<(), AdmissionError>;

    /// Like [`AdmissionPolicy::admit`] but also receives the frame's signed `credential_digest`.
    fn admit_frame(
        &self,
        sender_node_id: &str,
        sig_pk_digest: &CryptoDigest,
        key_epoch: &str,
        credential_digest: &CryptoDigest,
        now_ms: u64,
    ) -> Result<(), AdmissionError> {
        let _ = credential_digest;
        self.admit(sender_node_id, sig_pk_digest, key_epoch, now_ms)
    }

    /// The current admitted node-id set (the `n` of a `k`-of-`n` quorum).
    fn admitted_nodes(&self) -> Vec<String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    sig_pk_digest: CryptoDigest,
    key_epoch: Option<String>,
    valid_until_ms: Option<u64>,
    revoked: bool,
}

/// In-memory allow-list keyed by node id.
#[derive(Debug, Clone, Default)]
pub struct StaticAllowList {
    entries: HashMap<String, Entry>,
}

impl StaticAllowList {
    pub fn new() -> Self {
        Self::default()
    }

    /// Admit `node_id` with exactly this key digest (`[u8; 64]`, `[u8; 32]`, or `CryptoDigest`).
    pub fn allow(
        &mut self,
        node_id: impl Into<String>,
        sig_pk_digest: impl Into<CryptoDigest>,
        key_epoch: Option<&str>,
    ) -> &mut Self {
        self.entries.insert(
            node_id.into(),
            Entry {
                sig_pk_digest: sig_pk_digest.into(),
                key_epoch: key_epoch.map(str::to_owned),
                valid_until_ms: None,
                revoked: false,
            },
        );
        self
    }

    /// Builder helper: registration expires at `valid_until_ms` (credential TTL).
    pub fn with_expiry(&mut self, node_id: &str, valid_until_ms: u64) -> &mut Self {
        if let Some(e) = self.entries.get_mut(node_id) {
            e.valid_until_ms = Some(valid_until_ms);
        }
        self
    }

    /// Mark a node revoked (stays listed so the reason is `Revoked`, not `NotAdmitted`).
    pub fn revoke(&mut self, node_id: &str) {
        if let Some(e) = self.entries.get_mut(node_id) {
            e.revoked = true;
        }
    }

    /// Remove a node entirely.
    pub fn remove(&mut self, node_id: &str) {
        self.entries.remove(node_id);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl AdmissionPolicy for StaticAllowList {
    fn admit(
        &self,
        sender_node_id: &str,
        sig_pk_digest: &CryptoDigest,
        key_epoch: &str,
        now_ms: u64,
    ) -> Result<(), AdmissionError> {
        let e = self
            .entries
            .get(sender_node_id)
            .ok_or(AdmissionError::NotAdmitted)?;
        if e.revoked || e.valid_until_ms.is_some_and(|t| now_ms > t) {
            return Err(AdmissionError::Revoked);
        }
        if e.sig_pk_digest != *sig_pk_digest {
            return Err(AdmissionError::KeyMismatch);
        }
        if let Some(ke) = &e.key_epoch {
            if ke != key_epoch {
                return Err(AdmissionError::KeyEpochMismatch);
            }
        }
        Ok(())
    }

    fn admitted_nodes(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, e)| !e.revoked)
            .map(|(k, _)| k.clone())
            .collect();
        v.sort();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_list_rules() {
        let mut a = StaticAllowList::new();
        a.allow("n1", [1u8; 64], Some("k1"))
            .allow("n2", [2u8; 64], None);
        assert!(a.admit("n1", &CryptoDigest::from([1u8; 64]), "k1", 0).is_ok());
        assert!(a.admit("n2", &CryptoDigest::from([2u8; 64]), "anything", 0).is_ok());
        assert_eq!(
            a.admit("n3", &CryptoDigest::from([1u8; 64]), "k1", 0),
            Err(AdmissionError::NotAdmitted)
        );
        assert_eq!(
            a.admit("n1", &CryptoDigest::from([9u8; 64]), "k1", 0),
            Err(AdmissionError::KeyMismatch)
        );
        assert_eq!(
            a.admit("n1", &CryptoDigest::from([1u8; 64]), "k2", 0),
            Err(AdmissionError::KeyEpochMismatch)
        );
        a.with_expiry("n1", 10);
        assert!(a.admit("n1", &CryptoDigest::from([1u8; 64]), "k1", 10).is_ok());
        assert_eq!(
            a.admit("n1", &CryptoDigest::from([1u8; 64]), "k1", 11),
            Err(AdmissionError::Revoked)
        );
        a.revoke("n2");
        assert_eq!(
            a.admit("n2", &CryptoDigest::from([2u8; 64]), "x", 0),
            Err(AdmissionError::Revoked)
        );
        assert_eq!(a.admitted_nodes(), vec!["n1".to_string()]);
    }
}
