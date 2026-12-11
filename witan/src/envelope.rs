//! GossipEnvelope encoding, decoding, signing, and verification (`PurePqc` v2 `SHA3-512` & `Hybrid` v1 `SHA-256`).

use serde::{Deserialize, Serialize};

use crate::config::ResolvedConfig;
use crate::error::GossipError;
use crate::identity::NodeIdentity;
use crate::profile::{digest_concat, sha3_512_concat, CryptoDigest, CryptoProfile};
use crate::types::{GossipEnvelope, PayloadType, SIG_CTX_MESSAGE, SIG_CTX_MESSAGE_PQC};

/// Quantum-native v2 `message_id = SHA3-512(payload_type_byte || payload)` (`64` bytes).
pub fn compute_message_id_pqc(payload_type: PayloadType, payload: &[u8]) -> [u8; 64] {
    sha3_512_concat(&[&[payload_type.as_u8()], payload])
}

/// Transitional hybrid v1 `message_id = SHA-256(payload_type_byte || payload)` (`32` bytes).
#[cfg(feature = "hybrid")]
pub fn compute_message_id_hybrid(payload_type: PayloadType, payload: &[u8]) -> [u8; 32] {
    crate::profile::sha256_concat(&[&[payload_type.as_u8()], payload])
}

/// Profile-dispatched `message_id`.
pub fn compute_message_id_for(
    profile: CryptoProfile,
    payload_type: PayloadType,
    payload: &[u8],
) -> Result<CryptoDigest, GossipError> {
    digest_concat(profile, &[&[payload_type.as_u8()], payload])
}

/// Default (`PurePqc` `SHA3-512`) `message_id`.
pub fn compute_message_id(payload_type: PayloadType, payload: &[u8]) -> CryptoDigest {
    CryptoDigest::Sha3_512(compute_message_id_pqc(payload_type, payload))
}

/// ML-DSA-65 context string for envelope version (`2` -> `SIG_CTX_MESSAGE_PQC`, `1` -> `SIG_CTX_MESSAGE`).
pub fn sig_ctx_for_version(version: u8) -> Result<&'static [u8], GossipError> {
    match version {
        2 => Ok(SIG_CTX_MESSAGE_PQC),
        1 => Ok(SIG_CTX_MESSAGE),
        v => Err(GossipError::EnvelopeError(format!(
            "unsupported version: {v}"
        ))),
    }
}

/// Compute the bytes that are signed:
/// `signing_input = message_id_bytes (64b or 32b) || payload_type_byte (1b) || payload`.
pub fn signing_input(env: &GossipEnvelope) -> Vec<u8> {
    let id_bytes = env.message_id.as_bytes();
    let mut input = Vec::with_capacity(id_bytes.len() + 1 + env.payload.len());
    input.extend_from_slice(id_bytes);
    input.push(env.payload_type.as_u8());
    input.extend_from_slice(&env.payload);
    input
}

/// Build and sign a new `GossipEnvelope` using `identity.profile`.
pub fn build_envelope(
    payload_type: PayloadType,
    payload: &[u8],
    identity: &NodeIdentity,
    default_ttl: u8,
    now_ms: u64,
) -> Result<GossipEnvelope, GossipError> {
    build_envelope_with_profile(
        payload_type,
        payload,
        identity,
        default_ttl,
        now_ms,
        identity.profile,
    )
}

/// Build and sign a new `GossipEnvelope` using an explicit [`CryptoProfile`].
pub fn build_envelope_with_profile(
    payload_type: PayloadType,
    payload: &[u8],
    identity: &NodeIdentity,
    default_ttl: u8,
    now_ms: u64,
    profile: CryptoProfile,
) -> Result<GossipEnvelope, GossipError> {
    profile.ensure_compiled()?;
    let version = profile.wire_version();
    let message_id = compute_message_id_for(profile, payload_type, payload)?;

    let mut env = GossipEnvelope {
        version,
        message_id,
        sender_node_id: identity.node_id.clone(),
        sender_public_key: identity.sig_public_key_bytes(),
        payload_type,
        payload: payload.to_vec(),
        signature: Vec::new(),
        timestamp_unix_ms: now_ms,
        ttl: default_ttl,
    };

    let input = signing_input(&env);
    let ctx = sig_ctx_for_version(version)?;
    env.signature = identity.sign(&input, ctx)?;
    Ok(env)
}

#[derive(Serialize, Deserialize)]
struct EnvelopeWireV1 {
    version: u8,
    message_id: [u8; 32],
    sender_node_id: String,
    sender_public_key: Vec<u8>,
    payload_type: PayloadType,
    payload: Vec<u8>,
    signature: Vec<u8>,
    timestamp_unix_ms: u64,
    ttl: u8,
}

#[derive(Serialize, Deserialize)]
struct EnvelopeWireV2 {
    version: u8,
    message_id: ([u8; 32], [u8; 32]),
    sender_node_id: String,
    sender_public_key: Vec<u8>,
    payload_type: PayloadType,
    payload: Vec<u8>,
    signature: Vec<u8>,
    timestamp_unix_ms: u64,
    ttl: u8,
}

/// Encode `GossipEnvelope` to bincode bytes (`version == 2` uses 64 raw `SHA3-512` bytes; `version == 1` uses 32 raw `SHA-256` bytes).
pub fn encode_envelope(env: &GossipEnvelope) -> Result<Vec<u8>, GossipError> {
    match env.version {
        2 => {
            let halves = env.message_id.to_halves_64()?;
            let wire = EnvelopeWireV2 {
                version: 2,
                message_id: halves,
                sender_node_id: env.sender_node_id.clone(),
                sender_public_key: env.sender_public_key.clone(),
                payload_type: env.payload_type,
                payload: env.payload.clone(),
                signature: env.signature.clone(),
                timestamp_unix_ms: env.timestamp_unix_ms,
                ttl: env.ttl,
            };
            bincode::serialize(&wire).map_err(|e| {
                GossipError::SerializationError(format!("bincode encode v2 failed: {e}"))
            })
        }
        1 => {
            let Some(id32) = env.message_id.as_32() else {
                return Err(GossipError::SerializationError(
                    "v1 envelope requires 32-byte SHA-256 message_id".to_string(),
                ));
            };
            let wire = EnvelopeWireV1 {
                version: 1,
                message_id: *id32,
                sender_node_id: env.sender_node_id.clone(),
                sender_public_key: env.sender_public_key.clone(),
                payload_type: env.payload_type,
                payload: env.payload.clone(),
                signature: env.signature.clone(),
                timestamp_unix_ms: env.timestamp_unix_ms,
                ttl: env.ttl,
            };
            bincode::serialize(&wire).map_err(|e| {
                GossipError::SerializationError(format!("bincode encode v1 failed: {e}"))
            })
        }
        v => Err(GossipError::EnvelopeError(format!(
            "unsupported version: {v}"
        ))),
    }
}

/// Decode `GossipEnvelope` from bincode bytes (`version == 2` or `version == 1`).
pub fn decode_envelope(bytes: &[u8]) -> Result<GossipEnvelope, GossipError> {
    let Some(&version) = bytes.first() else {
        return Err(GossipError::SerializationError(
            "empty envelope bytes".to_string(),
        ));
    };
    match version {
        2 => {
            let wire: EnvelopeWireV2 = bincode::deserialize(bytes).map_err(|e| {
                GossipError::SerializationError(format!("bincode decode v2 failed: {e}"))
            })?;
            Ok(GossipEnvelope {
                version: wire.version,
                message_id: CryptoDigest::from_halves_64(wire.message_id.0, wire.message_id.1),
                sender_node_id: wire.sender_node_id,
                sender_public_key: wire.sender_public_key,
                payload_type: wire.payload_type,
                payload: wire.payload,
                signature: wire.signature,
                timestamp_unix_ms: wire.timestamp_unix_ms,
                ttl: wire.ttl,
            })
        }
        1 => {
            let wire: EnvelopeWireV1 = bincode::deserialize(bytes).map_err(|e| {
                GossipError::SerializationError(format!("bincode decode v1 failed: {e}"))
            })?;
            Ok(GossipEnvelope {
                version: wire.version,
                message_id: CryptoDigest::Sha256(wire.message_id),
                sender_node_id: wire.sender_node_id,
                sender_public_key: wire.sender_public_key,
                payload_type: wire.payload_type,
                payload: wire.payload,
                signature: wire.signature,
                timestamp_unix_ms: wire.timestamp_unix_ms,
                ttl: wire.ttl,
            })
        }
        v => Err(GossipError::EnvelopeError(format!(
            "unsupported version: {v}"
        ))),
    }
}

/// Verify envelope profile policy, digest integrity, signature, and replay window.
pub fn verify_envelope(
    env: &GossipEnvelope,
    config: &ResolvedConfig,
    now_ms: u64,
) -> Result<bool, GossipError> {
    let Some(env_profile) = CryptoProfile::from_wire_version(env.version) else {
        return Err(GossipError::EnvelopeError(format!(
            "unsupported version: {}",
            env.version
        )));
    };
    if !config
        .crypto_profile
        .accepts(env_profile, config.accept_hybrid_bridge)
    {
        return Err(GossipError::EnvelopeError(format!(
            "envelope profile {:?} (v{}) rejected by node policy {:?} (accept_hybrid_bridge={})",
            env_profile, env.version, config.crypto_profile, config.accept_hybrid_bridge
        )));
    }

    let expected_id = compute_message_id_for(env_profile, env.payload_type, &env.payload)?;
    if env.message_id != expected_id {
        return Err(GossipError::EnvelopeError(
            "message_id mismatch".to_string(),
        ));
    }

    if now_ms.abs_diff(env.timestamp_unix_ms) > config.replay_window_ms {
        return Err(GossipError::ReplayDetected);
    }

    if env.ttl == 0 {
        return Err(GossipError::TtlExpired);
    }

    if env.payload.len() > config.max_message_bytes {
        return Err(GossipError::EnvelopeError("payload too large".to_string()));
    }

    let input = signing_input(env);
    let ctx = sig_ctx_for_version(env.version)?;
    let verified =
        NodeIdentity::verify_external(&env.sender_public_key, &input, &env.signature, ctx)?;

    if !verified {
        return Err(GossipError::SignatureInvalid);
    }

    Ok(true)
}

/// Decrement an envelope's hop `ttl` prior to rebroadcasting.
///
/// - Returns `Err(GossipError::TtlExpired)` if `env.ttl == 0`.
/// - Returns `Ok(None)` if `env.ttl == 1` (final hop — deliver locally, do NOT rebroadcast).
/// - Returns `Ok(Some(forwarded))` with `forwarded.ttl = env.ttl - 1` (the `ML-DSA-65`
///   signature remains valid because `ttl` is hop-mutable and excluded from `signing_input`).
pub fn prepare_forward_envelope(
    env: &GossipEnvelope,
) -> Result<Option<GossipEnvelope>, GossipError> {
    match env.ttl {
        0 => Err(GossipError::TtlExpired),
        1 => Ok(None),
        n => {
            let mut next = env.clone();
            next.ttl = n - 1;
            Ok(Some(next))
        }
    }
}
