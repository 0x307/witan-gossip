//! Native (pure Rust) implementation of witan's envelope signing/verification using
//! `pqc-sig 0.5.3` (`MlDsa65Keypair::sign_ctx` / `verify_ctx`).
//!
//! # Why this is wire-compatible with witan 0.2.1
//!
//! witan (built on `pqc-sig 0.4.x`, which has no ctx API) signs
//! `M = 0x00 ‖ len(ctx) ‖ ctx ‖ signing_input` with plain deterministic ML-DSA-65, i.e.
//! FIPS 204 pure mode with the **empty** context. In `pqc-sig 0.5.3`
//! `sign_ctx(ctx = ∅, M)` is byte-identical to that (documented upstream: "an empty ctx
//! produces a signature byte-identical to `sign_deterministic`"). So we hand-frame `M`
//! exactly like witan and call `sign_ctx`/`verify_ctx` with an empty FIPS context.
//! Passing `WITAN_GOSSIP_MESSAGE_V1` as the *FIPS* context instead would be a different,
//! incompatible signature (see doc 09 §13.5 and C3).

use pqc_sig::fips204::MlDsa65Keypair;
use pqc_sig::types::{SigAlgorithm, SigPublicKey, Signature};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

use crate::secure::crypto::{EnvelopeSigner, EnvelopeVerifier, OuterSignatureVerifier};
use crate::secure::error::CryptoError;
use crate::secure::outer::{
    compute_message_id, tagged_message, OuterEnvelope, SIG_CTX_MESSAGE, SIG_PK_LEN,
};

/// witan's default `replay_window_ms` / `max_message_bytes` (outer age check).
pub const WITAN_DEFAULT_REPLAY_WINDOW_MS: u64 = 30_000;
/// witan's default maximum payload size.
pub const WITAN_DEFAULT_MAX_MESSAGE_BYTES: usize = 1_048_576;

/// Sign `signing_input` exactly as witan does.
fn witan_sign(kp: &MlDsa65Keypair, signing_input: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let tagged = tagged_message(SIG_CTX_MESSAGE, signing_input);
    // Empty FIPS context == witan's raw `sign_deterministic(tagged)`.
    let sig = kp
        .sign_ctx(&mut OsRng, &[], &tagged)
        .map_err(|e| CryptoError::Backend(format!("ML-DSA-65 sign: {e}")))?;
    Ok(sig.bytes)
}

/// Verify a witan signature over `signing_input`.
fn witan_verify(pk: &[u8], signing_input: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
    if pk.len() != SIG_PK_LEN {
        return Err(CryptoError::SignatureInvalid);
    }
    let tagged = tagged_message(SIG_CTX_MESSAGE, signing_input);
    let pk = SigPublicKey::new(SigAlgorithm::MlDsa65, pk.to_vec());
    let sig = Signature::new(SigAlgorithm::MlDsa65, sig.to_vec());
    MlDsa65Keypair::verify_ctx(&pk, &[], &tagged, &sig).map_err(|_| CryptoError::SignatureInvalid)
}

/// A native node identity: ML-DSA-65 keypair + node id.
///
/// `Debug` deliberately prints only the node id (never key material).
pub struct NativeIdentity {
    keypair: MlDsa65Keypair,
    node_id: String,
    pk: Vec<u8>,
    replay_window_ms: u64,
    max_message_bytes: usize,
}

impl core::fmt::Debug for NativeIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NativeIdentity")
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

impl NativeIdentity {
    /// Fresh random key; `node_id = hex(SHA-256(sig_pk))` (tests; the real node id also
    /// hashes the KEM key, which only the admission registry needs to know).
    pub fn generate() -> Result<Self, CryptoError> {
        let kp = MlDsa65Keypair::generate(&mut OsRng)
            .map_err(|e| CryptoError::Backend(format!("keygen: {e}")))?;
        let pk = kp.public_key().bytes.clone();
        let node_id = hex::encode(Sha256::digest(&pk));
        Ok(Self::from_parts(kp, node_id))
    }

    /// Fresh random key with an explicit node id.
    pub fn generate_with_node_id(node_id: impl Into<String>) -> Result<Self, CryptoError> {
        let kp = MlDsa65Keypair::generate(&mut OsRng)
            .map_err(|e| CryptoError::Backend(format!("keygen: {e}")))?;
        Ok(Self::from_parts(kp, node_id.into()))
    }

    /// Wrap an existing keypair.
    pub fn from_parts(keypair: MlDsa65Keypair, node_id: String) -> Self {
        let pk = keypair.public_key().bytes.clone();
        Self {
            keypair,
            node_id,
            pk,
            replay_window_ms: WITAN_DEFAULT_REPLAY_WINDOW_MS,
            max_message_bytes: WITAN_DEFAULT_MAX_MESSAGE_BYTES,
        }
    }

    /// Override the outer (witan-level) age window used by [`EnvelopeVerifier`].
    pub fn with_outer_replay_window_ms(mut self, ms: u64) -> Self {
        self.replay_window_ms = ms;
        self
    }

    /// Sign an arbitrary [`OuterEnvelope`] skeleton (test helper for forging).
    pub fn sign_outer(&self, env: &mut OuterEnvelope) -> Result<(), CryptoError> {
        env.signature = witan_sign(&self.keypair, &env.signing_input())?;
        Ok(())
    }
}

impl EnvelopeSigner for NativeIdentity {
    fn node_id(&self) -> &str {
        &self.node_id
    }

    fn sig_public_key(&self) -> &[u8] {
        &self.pk
    }

    fn sign_envelope(
        &mut self,
        payload_type: u8,
        payload: &[u8],
        timestamp_ms: u64,
        ttl: u8,
    ) -> Result<Vec<u8>, CryptoError> {
        let mut env = OuterEnvelope {
            version: 1,
            message_id: compute_message_id(payload_type, payload),
            sender_node_id: self.node_id.clone(),
            sender_public_key: self.pk.clone(),
            payload_type,
            payload: payload.to_vec(),
            signature: Vec::new(),
            timestamp_unix_ms: timestamp_ms,
            ttl,
        };
        self.sign_outer(&mut env)?;
        Ok(env.encode())
    }
}

/// Re-implementation of witan 0.2.1 `envelope::verify_envelope` (one-sided age window,
/// `ttl > 0`, message-id integrity, size, signature) – including its weaknesses.
fn witan_verify_envelope(
    bytes: &[u8],
    now_ms: u64,
    replay_window_ms: u64,
    max_message_bytes: usize,
) -> Result<(), CryptoError> {
    let env = OuterEnvelope::decode(bytes).map_err(|e| CryptoError::Malformed(e.to_string()))?;
    if env.version != 1 {
        return Err(CryptoError::Malformed(format!(
            "unsupported version {}",
            env.version
        )));
    }
    if env.message_id != compute_message_id(env.payload_type, &env.payload) {
        return Err(CryptoError::Malformed("message_id mismatch".into()));
    }
    if now_ms.saturating_sub(env.timestamp_unix_ms) > replay_window_ms {
        return Err(CryptoError::OuterStale);
    }
    if env.ttl == 0 {
        return Err(CryptoError::TtlExpired);
    }
    if env.payload.len() > max_message_bytes {
        return Err(CryptoError::Malformed("payload too large".into()));
    }
    witan_verify(&env.sender_public_key, &env.signing_input(), &env.signature)
}

impl EnvelopeVerifier for NativeIdentity {
    fn verify_envelope(&mut self, envelope: &[u8], now_ms: u64) -> Result<(), CryptoError> {
        witan_verify_envelope(
            envelope,
            now_ms,
            self.replay_window_ms,
            self.max_message_bytes,
        )
    }
}

/// Verify-only native verifier (no secret key), e.g. for sentinels and fuzz targets.
#[derive(Debug, Clone, Copy)]
pub struct NativeVerifier {
    pub replay_window_ms: u64,
    pub max_message_bytes: usize,
}

impl Default for NativeVerifier {
    fn default() -> Self {
        Self {
            replay_window_ms: WITAN_DEFAULT_REPLAY_WINDOW_MS,
            max_message_bytes: WITAN_DEFAULT_MAX_MESSAGE_BYTES,
        }
    }
}

impl EnvelopeVerifier for NativeVerifier {
    fn verify_envelope(&mut self, envelope: &[u8], now_ms: u64) -> Result<(), CryptoError> {
        witan_verify_envelope(
            envelope,
            now_ms,
            self.replay_window_ms,
            self.max_message_bytes,
        )
    }
}

/// Native outer verification for **historical** replay: version, id integrity, size and the
/// ML-DSA-65 signature, with **no** age and **no** `ttl` check (witan's 30 s window cannot be
/// disabled in the component, so catch-up never goes through it). Implements
/// [`OuterSignatureVerifier`] only — *not* [`EnvelopeVerifier`] (see `historical` docs).
#[derive(Debug, Clone, Copy)]
pub struct NativeOuterVerifier {
    pub max_message_bytes: usize,
}

impl Default for NativeOuterVerifier {
    fn default() -> Self {
        Self {
            max_message_bytes: WITAN_DEFAULT_MAX_MESSAGE_BYTES,
        }
    }
}

impl OuterSignatureVerifier for NativeOuterVerifier {
    fn verify_outer(&self, env: &OuterEnvelope) -> Result<(), CryptoError> {
        if env.version != 1 {
            return Err(CryptoError::Malformed(format!(
                "unsupported version {}",
                env.version
            )));
        }
        if env.message_id != compute_message_id(env.payload_type, &env.payload) {
            return Err(CryptoError::Malformed("message_id mismatch".into()));
        }
        if env.payload.len() > self.max_message_bytes {
            return Err(CryptoError::Malformed("payload too large".into()));
        }
        witan_verify(&env.sender_public_key, &env.signing_input(), &env.signature)
    }
}

/// Fresh random 16-byte `boot_id`.
pub fn random_boot_id() -> [u8; 16] {
    use rand::RngCore;
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b
}
