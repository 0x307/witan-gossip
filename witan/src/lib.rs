//! # witan
//!
//! Post-Quantum Cryptography Gossip Protocol WASM Component for the blockchain runtime.
//!
//! ## Architecture
//!
//! This crate implements a PQC gossip protocol that is consumed in two ways:
//!
//! - As a **WASM Component Model component** (`wasm32-wasip2`), exporting the
//!   `witan:gossip/gossip-world` world defined in `wit/gossip-protocol.wit`.
//!   This is the default and recommended integration path.
//! - As a **native Rust library** (`rlib`), calling [`api`] directly.
//!
//! A third, deprecated path exists behind the `wasi-abi` feature: a hand-rolled
//! C-ABI over `wasm32-wasip1` core modules. It is retained for pre-existing
//! consumers only and is scheduled for removal in a future release.
//!
//! In every case the blockchain host owns transport (QUIC/TCP/WebTransport) and
//! this crate owns all cryptographic and protocol logic.
//!
//! ## Module Structure
//!
//! - [`api`] — Top-level API functions (global singleton state)
//! - [`config`] — GossipConfig deserialization and validation
//! - [`dedup`] — SHA-256 message deduplication cache with TTL eviction
//! - [`envelope`] — GossipEnvelope encode/decode/sign/verify
//! - [`error`] — GossipError unified error type
//! - [`gossip`] — GossipEngine central state machine
//! - [`handshake`] — PQC 4-message handshake state machine
//! - [`identity`] — NodeIdentity generation and management
//! - [`quorum`] — BFT quorum tracker (≥2/3 peers)
//! - [`rotation`] — Key rotation under a stable node id (KeyLineage)
//! - [`session`] — SessionStore and session ID derivation
//! - [`types`] — All domain types (GossipEnvelope, PayloadType, etc.)

#![cfg_attr(
    not(all(target_arch = "wasm32", any(feature = "component", feature = "wasi-abi"))),
    forbid(unsafe_code)
)]

/// WASM Component Model export layer (`wasm32-wasip2`).
///
/// Behind the default-on `component` feature. Depending on this crate as a
/// library from your own component? Disable it with `default-features = false`
/// — an `export!`ed interface in a dependency is merged into the root crate's
/// world, so leaving it on publishes `witan:gossip/gossip-protocol` as part of
/// *your* component's surface.
#[cfg(all(target_arch = "wasm32", feature = "component"))]
pub mod component;

/// Legacy hand-rolled C-ABI exports for `wasm32-wasip1` core-module hosts.
///
/// **Deprecated.** Superseded by the Component Model interface in
/// [`component`], which requires no feature flag and no manual memory
/// management. Enable with `--features wasi-abi` only if you integrated
/// against the raw ptr/len ABI before the component export existed.
#[cfg(all(target_arch = "wasm32", feature = "wasi-abi"))]
pub mod wasi_exports;

pub mod api;
pub mod committee;
pub mod config;
pub mod dedup;
pub mod envelope;
pub mod error;
pub mod gossip;
pub mod handshake;
pub mod identity;
pub mod profile;
pub mod quorum;
pub mod rotation;
pub mod secure;
pub mod session;
pub mod types;

// ── Public Re-exports ─────────────────────────────────────────────────────────

pub use api::{
    current_time_unix_ms,
    gossip_build_finish_ack,
    gossip_build_handshake_ack,
    gossip_connect_peer,
    gossip_decode_envelope,
    gossip_disconnect_peer,
    gossip_encode_envelope,
    gossip_get_key_lineage,
    gossip_get_node_identity,
    gossip_get_peers,
    gossip_get_session,
    gossip_get_stats,
    gossip_get_version,
    gossip_init,
    gossip_init_with_lineage,
    gossip_key_commitment,
    gossip_now_ms,
    gossip_process_handshake_bytes,
    gossip_publish,
    gossip_recover_lineage,
    gossip_rotate_keys,
    gossip_rotate_keys_under_id,
    gossip_verify_envelope,
    gossip_verify_envelope_from_lineage,
    gossip_verify_key_lineage,
    gossip_verify_signature,
};

pub use config::GossipConfig;
pub use error::GossipError;
pub use profile::{CryptoDigest, CryptoProfile};
pub use rotation::{
    key_commitment_pqc, KeyLineage, KeyRotation, SIG_CTX_KEY_POSSESSION, SIG_CTX_KEY_ROTATION,
};
pub use types::{
    GossipEnvelope, GossipStats, HandshakeAck, HandshakeFinish, HandshakeFinishAck,
    HandshakeProbe, MessageKind, NodeIdentityPublic, PayloadType, PeerInfo,
    HANDSHAKE_ACK_MAGIC, HANDSHAKE_FINISH_ACK_MAGIC, HANDSHAKE_FINISH_MAGIC,
    HANDSHAKE_PROBE_MAGIC, HKDF_INFO_SESSION, SHAKE256_DOMAIN_SERVER_MAC,
    SHAKE256_DOMAIN_SESSION, SIG_CTX_HANDSHAKE, SIG_CTX_HANDSHAKE_PQC, SIG_CTX_MESSAGE,
    SIG_CTX_MESSAGE_PQC, SIG_CTX_NODE_ID,
};
