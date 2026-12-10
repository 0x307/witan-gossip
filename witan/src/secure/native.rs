//! Native (pure Rust) implementation of witan's envelope signing/verification using
//! `pqc-sig 0.5.3` (`MlDsa65Keypair::sign_ctx` / `verify_ctx`), supporting both
//! [`CryptoProfile::PurePqc`] (v2 `SHA3-512`, default) and [`CryptoProfile::Hybrid`] (v1 `SHA-256`).

use pqc_sig::fips204::MlDsa65Keypair;
use pqc_sig::types::{SigAlgorithm, SigPublicKey, Signature};
use rand::rngs::OsRng;

use crate::profile::{sha3_512_concat, CryptoProfile};
use crate::secure::crypto::{EnvelopeSigner, EnvelopeVerifier, OuterSignatureVerifier};
use crate::secure::error::CryptoError;
use crate::secure::outer::{
    compute_message_id_for, sig_ctx_for_outer_version, tagged_message, OuterEnvelope, SIG_PK_LEN,
};

/// witan's default `replay_window_ms` / `max_message_bytes` (outer age check).
pub const WITAN_DEFAULT_REPLAY_WINDOW_MS: u64 = 30_000;
/// witan's default maximum payload size.
pub const WITAN_DEFAULT_MAX_MESSAGE_BYTES: usize = 1_048_576;

/// Sign `signing_input` for `version` (`2` = `SIG_CTX_MESSAGE_PQC`, `1` = `SIG_CTX_MESSAGE`).
fn witan_sign_versioned(
    kp: &MlDsa65Keypair,
    version: u8,
    signing_input: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let ctx = sig_ctx_for_outer_version(version)
        .ok_or_else(|| CryptoError::Malformed(format!("unsupported version {version}")))?;
    let tagged = tagged_message(ctx, signing_input);
    let sig = kp
        .sign_ctx(&mut OsRng, &[], &tagged)
        .map_err(|e| CryptoError::Backend(format!("ML-DSA-65 sign: {e}")))?;
    Ok(sig.bytes)
}

/// Verify a witan signature over `signing_input` for `version`.
fn witan_verify_versioned(
    version: u8,
    pk: &[u8],
    signing_input: &[u8],
    sig: &[u8],
) -> Result<(), CryptoError> {
    if pk.len() != SIG_PK_LEN {
        return Err(CryptoError::SignatureInvalid);
    }
    let ctx = sig_ctx_for_outer_version(version)
        .ok_or_else(|| CryptoError::Malformed(format!("unsupported version {version}")))?;
    let tagged = tagged_message(ctx, signing_input);
    let pk = SigPublicKey::new(SigAlgorithm::MlDsa65, pk.to_vec());
    let sig = Signature::new(SigAlgorithm::MlDsa65, sig.to_vec());
    MlDsa65Keypair::verify_ctx(&pk, &[], &tagged, &sig).map_err(|_| CryptoError::SignatureInvalid)
}

/// A native node identity: ML-DSA-65 keypair + node id + cryptographic profile.
pub struct NativeIdentity {
    keypair: MlDsa65Keypair,
    node_id: String,
    pk: Vec<u8>,
    profile: CryptoProfile,
    accept_hybrid_bridge: bool,
    replay_window_ms: u64,
    max_message_bytes: usize,
}

impl core::fmt::Debug for NativeIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NativeIdentity")
            .field("node_id", &self.node_id)
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

impl NativeIdentity {
    /// Fresh random key under [`CryptoProfile::PurePqc`]; `node_id = hex(SHA3-512(sig_pk))`.
    pub fn generate() -> Result<Self, CryptoError> {
        let kp = MlDsa65Keypair::generate(&mut OsRng)
            .map_err(|e| CryptoError::Backend(format!("keygen: {e}")))?;
        let pk = kp.public_key().bytes.clone();
        let node_id = hex::encode(sha3_512_concat(&[&pk]));
        Ok(Self::from_parts(kp, node_id))
    }

    /// Fresh random key with an explicit node id (defaults to [`CryptoProfile::PurePqc`]).
    pub fn generate_with_node_id(node_id: impl Into<String>) -> Result<Self, CryptoError> {
        let kp = MlDsa65Keypair::generate(&mut OsRng)
            .map_err(|e| CryptoError::Backend(format!("keygen: {e}")))?;
        Ok(Self::from_parts(kp, node_id.into()))
    }

    /// Wrap an existing keypair (defaults to [`CryptoProfile::PurePqc`]).
    pub fn from_parts(keypair: MlDsa65Keypair, node_id: String) -> Self {
        let pk = keypair.public_key().bytes.clone();
        Self {
            keypair,
            node_id,
            pk,
            profile: CryptoProfile::PurePqc,
            accept_hybrid_bridge: false,
            replay_window_ms: WITAN_DEFAULT_REPLAY_WINDOW_MS,
            max_message_bytes: WITAN_DEFAULT_MAX_MESSAGE_BYTES,
        }
    }

    /// Configure the outbound/inbound [`CryptoProfile`].
    pub fn with_profile(mut self, profile: CryptoProfile) -> Self {
        self.profile = profile;
        self
    }

    /// Configure whether incoming v1 `Hybrid` envelopes are accepted when running `PurePqc`.
    pub fn with_accept_hybrid_bridge(mut self, accept: bool) -> Self {
        self.accept_hybrid_bridge = accept;
        self
    }

    /// Active [`CryptoProfile`].
    pub const fn profile(&self) -> CryptoProfile {
        self.profile
    }

    /// Override the outer (witan-level) age window used by [`EnvelopeVerifier`].
    pub fn with_outer_replay_window_ms(mut self, ms: u64) -> Self {
        self.replay_window_ms = ms;
        self
    }

    /// Sign an arbitrary [`OuterEnvelope`] skeleton (test helper).
    pub fn sign_outer(&self, env: &mut OuterEnvelope) -> Result<(), CryptoError> {
        env.signature = witan_sign_versioned(&self.keypair, env.version, &env.signing_input())?;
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
        if !self.profile.is_compiled() {
            return Err(CryptoError::Backend(
                "hybrid profile requires the `hybrid` Cargo feature".into(),
            ));
        }
        let version = self.profile.wire_version();
        let mut env = OuterEnvelope {
            version,
            message_id: compute_message_id_for(self.profile, payload_type, payload),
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

fn witan_verify_envelope(
    bytes: &[u8],
    now_ms: u64,
    replay_window_ms: u64,
    max_message_bytes: usize,
    policy_profile: CryptoProfile,
    accept_hybrid_bridge: bool,
) -> Result<(), CryptoError> {
    let env = OuterEnvelope::decode(bytes).map_err(|e| CryptoError::Malformed(e.to_string()))?;
    let Some(env_profile) = env.profile() else {
        return Err(CryptoError::Malformed(format!(
            "unsupported version {}",
            env.version
        )));
    };
    if !policy_profile.accepts(env_profile, accept_hybrid_bridge) {
        return Err(CryptoError::Malformed(format!(
            "envelope version {} ({env_profile:?}) rejected by policy {policy_profile:?}",
            env.version
        )));
    }
    if env.message_id != compute_message_id_for(env_profile, env.payload_type, &env.payload) {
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
    witan_verify_versioned(
        env.version,
        &env.sender_public_key,
        &env.signing_input(),
        &env.signature,
    )
}

impl EnvelopeVerifier for NativeIdentity {
    fn verify_envelope(&mut self, envelope: &[u8], now_ms: u64) -> Result<(), CryptoError> {
        witan_verify_envelope(
            envelope,
            now_ms,
            self.replay_window_ms,
            self.max_message_bytes,
            self.profile,
            self.accept_hybrid_bridge,
        )
    }
}

/// Verify-only native verifier (no secret key), e.g. for sentinels, PoP, and fuzz targets.
#[derive(Debug, Clone, Copy)]
pub struct NativeVerifier {
    pub profile: CryptoProfile,
    pub accept_hybrid_bridge: bool,
    pub replay_window_ms: u64,
    pub max_message_bytes: usize,
}

impl Default for NativeVerifier {
    fn default() -> Self {
        Self {
            profile: CryptoProfile::PurePqc,
            accept_hybrid_bridge: false,
            replay_window_ms: WITAN_DEFAULT_REPLAY_WINDOW_MS,
            max_message_bytes: WITAN_DEFAULT_MAX_MESSAGE_BYTES,
        }
    }
}

impl NativeVerifier {
    /// Configure the [`CryptoProfile`] policy for this verifier.
    pub const fn with_profile(mut self, profile: CryptoProfile) -> Self {
        self.profile = profile;
        self
    }

    /// Allow incoming v1 `Hybrid` envelopes while running `PurePqc`.
    pub const fn with_accept_hybrid_bridge(mut self, accept: bool) -> Self {
        self.accept_hybrid_bridge = accept;
        self
    }
}

impl EnvelopeVerifier for NativeVerifier {
    fn verify_envelope(&mut self, envelope: &[u8], now_ms: u64) -> Result<(), CryptoError> {
        witan_verify_envelope(
            envelope,
            now_ms,
            self.replay_window_ms,
            self.max_message_bytes,
            self.profile,
            self.accept_hybrid_bridge,
        )
    }
}

/// Native outer verification for **historical** replay: version policy, id integrity, size, and
/// `ML-DSA-65` signature, with **no** age and **no** `ttl` check.
#[derive(Debug, Clone, Copy)]
pub struct NativeOuterVerifier {
    pub profile: CryptoProfile,
    pub accept_hybrid_bridge: bool,
    pub max_message_bytes: usize,
}

impl Default for NativeOuterVerifier {
    fn default() -> Self {
        Self {
            profile: CryptoProfile::PurePqc,
            accept_hybrid_bridge: false,
            max_message_bytes: WITAN_DEFAULT_MAX_MESSAGE_BYTES,
        }
    }
}

impl NativeOuterVerifier {
    /// Configure the [`CryptoProfile`] policy for historical verification.
    pub const fn with_profile(mut self, profile: CryptoProfile) -> Self {
        self.profile = profile;
        self
    }

    /// Allow historical v1 `Hybrid` envelopes while running `PurePqc`.
    pub const fn with_accept_hybrid_bridge(mut self, accept: bool) -> Self {
        self.accept_hybrid_bridge = accept;
        self
    }
}

impl OuterSignatureVerifier for NativeOuterVerifier {
    fn verify_outer(&self, env: &OuterEnvelope) -> Result<(), CryptoError> {
        let Some(env_profile) = env.profile() else {
            return Err(CryptoError::Malformed(format!(
                "unsupported version {}",
                env.version
            )));
        };
        if !self.profile.accepts(env_profile, self.accept_hybrid_bridge) {
            return Err(CryptoError::Malformed(format!(
                "envelope version {} ({env_profile:?}) rejected by policy {:?}",
                env.version, self.profile
            )));
        }
        if env.message_id != compute_message_id_for(env_profile, env.payload_type, &env.payload) {
            return Err(CryptoError::Malformed("message_id mismatch".into()));
        }
        if env.payload.len() > self.max_message_bytes {
            return Err(CryptoError::Malformed("payload too large".into()));
        }
        witan_verify_versioned(
            env.version,
            &env.sender_public_key,
            &env.signing_input(),
            &env.signature,
        )
    }
}

/// Fresh random 16-byte `boot_id`.
pub fn random_boot_id() -> [u8; 16] {
    use rand::RngCore;
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b
}
