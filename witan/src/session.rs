//! Session store and session ID / transcript hash / MAC derivation (`PurePqc` FIPS 202 `SHA3-512` + `SHAKE-256` & `Hybrid` `HKDF-SHA256` + `HMAC-SHA256`).
//!
//! `SessionRecord` is stored in memory only — never serialized to wire.
//! `SessionStore` is keyed by `peer_addr`.

use std::collections::HashMap;

use crate::error::GossipError;
use crate::profile::{
    digest_concat, kmac256_mac_64, sha3_512_concat, CryptoDigest, CryptoProfile,
};
#[cfg(feature = "hybrid")]
use crate::types::HKDF_INFO_SESSION;
use crate::types::{PeerInfo, SHAKE256_DOMAIN_SERVER_MAC, SHAKE256_DOMAIN_SESSION};

/// A completed handshake session record.
///
/// Stored in memory only. Not serialized to wire.
#[derive(Debug, Clone)]
pub struct SessionRecord {
    /// Derived session ID (`128`-char hex `SHAKE-256` in `PurePqc`, `64`-char hex `HKDF-SHA256` in `Hybrid`).
    pub session_id: String,

    /// Negotiated cryptographic profile for this session.
    pub profile: CryptoProfile,

    /// Peer's network address.
    pub peer_addr: String,

    /// Peer's node ID (`128`-char or `64`-char hex).
    pub peer_node_id: String,

    /// Peer's ML-DSA-65 public key (1952 bytes).
    /// Cached for envelope verification without re-handshaking.
    pub peer_sig_public_key: Vec<u8>,

    /// Handshake transcript digest (`SHA3-512` `64` bytes or `SHA-256` `32` bytes).
    pub transcript_hash: CryptoDigest,

    /// Unix timestamp (ms) when the session was established.
    pub established_at_ms: u64,

    /// Whether the session is currently active.
    pub is_active: bool,
}

/// In-memory store for active peer sessions.
///
/// Keyed by `peer_addr` string.
pub struct SessionStore {
    sessions: HashMap<String, SessionRecord>,
}

impl SessionStore {
    /// Create a new empty session store.
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }

    /// Insert or replace a session record.
    pub fn insert(&mut self, record: SessionRecord) {
        self.sessions.insert(record.peer_addr.clone(), record);
    }

    /// Get a session by peer address.
    pub fn get(&self, peer_addr: &str) -> Option<&SessionRecord> {
        self.sessions.get(peer_addr)
    }

    /// Remove a session by peer address.
    pub fn remove(&mut self, peer_addr: &str) -> Option<SessionRecord> {
        self.sessions.remove(peer_addr)
    }

    /// Get all active peer infos (for API responses).
    pub fn active_peers(&self) -> Vec<PeerInfo> {
        self.sessions
            .values()
            .filter(|s| s.is_active)
            .map(|s| PeerInfo {
                addr: s.peer_addr.clone(),
                node_id: s.peer_node_id.clone(),
                session_id: s.session_id.clone(),
                established_at_ms: s.established_at_ms,
            })
            .collect()
    }

    /// Count of all sessions (active or not).
    pub fn count(&self) -> usize {
        self.sessions.len()
    }
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Quantum-native NIST SP 800-185 `KMAC256` session ID derivation over canonical
/// [`pqc_certs::profile::Transcript`] (`64` bytes / `128` hex chars).
pub fn derive_session_id_pqc(
    shared_secret_32b: &[u8; 32],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    kem_ciphertext_bytes: &[u8],
    node_id: &str,
) -> String {
    let mut t = pqc_certs::profile::Transcript::new(b"0x307:witan:session-id:v3");
    t.append_bytes(b"client_nonce", client_nonce);
    t.append_bytes(b"server_nonce", server_nonce);
    t.append_bytes(b"kem_ciphertext", kem_ciphertext_bytes);
    t.append_bytes(b"node_id", node_id.as_bytes());
    let okm = pqc_certs::profile::kmac256_64(
        shared_secret_32b,
        t.as_bytes(),
        SHAKE256_DOMAIN_SESSION,
    );
    hex::encode(okm)
}

/// Transitional `HKDF-SHA256` session ID derivation (`32` bytes / `64` hex chars).
#[cfg(feature = "hybrid")]
pub fn derive_session_id_hybrid(
    shared_secret_32b: &[u8; 32],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    kem_ciphertext_bytes: &[u8],
    node_id: &str,
) -> String {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let mut ikm = Vec::with_capacity(32 + 32 + 32 + kem_ciphertext_bytes.len() + node_id.len());
    ikm.extend_from_slice(shared_secret_32b);
    ikm.extend_from_slice(client_nonce);
    ikm.extend_from_slice(server_nonce);
    ikm.extend_from_slice(kem_ciphertext_bytes);
    ikm.extend_from_slice(node_id.as_bytes());

    let hk = Hkdf::<Sha256>::new(None, &ikm);
    let mut okm = [0u8; 32];
    hk.expand(HKDF_INFO_SESSION, &mut okm)
        .expect("HKDF expand: 32 bytes always fits");
    hex::encode(okm)
}

/// Profile-dispatched session ID derivation.
pub fn derive_session_id_for(
    profile: CryptoProfile,
    shared_secret_32b: &[u8; 32],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    kem_ciphertext_bytes: &[u8],
    node_id: &str,
) -> Result<String, GossipError> {
    match profile {
        CryptoProfile::PurePqc => Ok(derive_session_id_pqc(
            shared_secret_32b,
            client_nonce,
            server_nonce,
            kem_ciphertext_bytes,
            node_id,
        )),
        #[cfg(feature = "hybrid")]
        CryptoProfile::Hybrid => Ok(derive_session_id_hybrid(
            shared_secret_32b,
            client_nonce,
            server_nonce,
            kem_ciphertext_bytes,
            node_id,
        )),
        #[cfg(not(feature = "hybrid"))]
        CryptoProfile::Hybrid => Err(GossipError::ConfigError(
            "crypto_profile 'hybrid' requires the `hybrid` Cargo feature".to_string(),
        )),
    }
}

/// Default (`PurePqc` `SHAKE-256`) session ID derivation.
pub fn derive_session_id(
    shared_secret_32b: &[u8; 32],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    kem_ciphertext_bytes: &[u8],
    node_id: &str,
) -> String {
    derive_session_id_pqc(
        shared_secret_32b,
        client_nonce,
        server_nonce,
        kem_ciphertext_bytes,
        node_id,
    )
}

/// Profile-dispatched transcript hash (`SHA3-512` `64` bytes for `PurePqc`, `SHA-256` `32` bytes for `Hybrid`).
pub fn compute_transcript_hash_for(
    profile: CryptoProfile,
    probe_bytes: &[u8],
    ack_bytes: &[u8],
    finish_bytes: &[u8],
) -> Result<CryptoDigest, GossipError> {
    digest_concat(profile, &[probe_bytes, ack_bytes, finish_bytes])
}

/// Default (`PurePqc` `SHA3-512`) transcript hash.
pub fn compute_transcript_hash(
    probe_bytes: &[u8],
    ack_bytes: &[u8],
    finish_bytes: &[u8],
) -> CryptoDigest {
    CryptoDigest::Sha3_512(sha3_512_concat(&[probe_bytes, ack_bytes, finish_bytes]))
}

/// Profile-dispatched server MAC (`SHAKE-256` `64` bytes for `PurePqc`, `HMAC-SHA256` `32` bytes for `Hybrid`).
pub fn compute_server_mac_for(
    profile: CryptoProfile,
    shared_secret_32b: &[u8; 32],
    transcript_hash: &CryptoDigest,
) -> Result<CryptoDigest, GossipError> {
    match profile {
        CryptoProfile::PurePqc => Ok(CryptoDigest::Sha3_512(kmac256_mac_64(
            SHAKE256_DOMAIN_SERVER_MAC,
            shared_secret_32b,
            transcript_hash.as_bytes(),
        ))),
        #[cfg(feature = "hybrid")]
        CryptoProfile::Hybrid => {
            use hmac::{Hmac, Mac};
            use sha2::Sha256;
            type HmacSha256 = Hmac<Sha256>;

            let mut mac = HmacSha256::new_from_slice(shared_secret_32b)
                .expect("HMAC accepts any key size");
            mac.update(transcript_hash.as_bytes());
            let out: [u8; 32] = mac.finalize().into_bytes().into();
            Ok(CryptoDigest::Sha256(out))
        }
        #[cfg(not(feature = "hybrid"))]
        CryptoProfile::Hybrid => Err(GossipError::ConfigError(
            "crypto_profile 'hybrid' requires the `hybrid` Cargo feature".to_string(),
        )),
    }
}

/// Default (`PurePqc` `SHAKE-256`) server MAC.
pub fn compute_server_mac(
    shared_secret_32b: &[u8; 32],
    transcript_hash: &CryptoDigest,
) -> CryptoDigest {
    CryptoDigest::Sha3_512(kmac256_mac_64(
        SHAKE256_DOMAIN_SERVER_MAC,
        shared_secret_32b,
        transcript_hash.as_bytes(),
    ))
}
