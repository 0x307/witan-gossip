//! Node identity management using `pqc-kem` (`MlKem768Keypair`) and `pqc-sig` (`MlDsa65Keypair`).
//!
//! `NodeIdentity` holds the live keypairs in memory. It is never serialized.
//! Use `NodeIdentityPublic` for wire/API representation.

use pqc_kem::fips203::MlKem768Keypair;
use pqc_sig::fips204::MlDsa65Keypair;
use pqc_sig::types::SigPublicKey;
use rand::rngs::OsRng;

use crate::error::GossipError;
use crate::profile::{sha3_512_concat, CryptoProfile};
use crate::types::{NodeIdentityPublic, SIG_CTX_HANDSHAKE, SIG_CTX_MESSAGE, SIG_CTX_NODE_ID};

/// Context constants for ML-DSA-65 domain separation.
pub const CTX_HANDSHAKE: &[u8] = SIG_CTX_HANDSHAKE;
pub const CTX_MESSAGE: &[u8] = SIG_CTX_MESSAGE;
pub const CTX_NODE_ID: &[u8] = SIG_CTX_NODE_ID;

/// Node identity: holds live pure-PQC keypairs in memory (`ML-KEM-768` + `ML-DSA-65`).
pub struct NodeIdentity {
    /// Deterministic node identifier:
    /// - [`CryptoProfile::PurePqc`] (default): `hex(SHA3-512(mlkem768_pk_bytes || mldsa65_pk_bytes))` (`128` hex chars).
    /// - [`CryptoProfile::Hybrid`] (opt-in bridge): `hex(SHA-256(mlkem768_pk_bytes || mldsa65_pk_bytes))` (`64` hex chars).
    pub node_id: String,

    /// Cryptographic digest/KDF/MAC profile associated with this identity.
    pub profile: CryptoProfile,

    /// FIPS 203 `ML-KEM-768` keypair from `pqc-kem` (`1184`-byte public key).
    pub kem_keypair: MlKem768Keypair,

    /// FIPS 204 `ML-DSA-65` signing keypair from `pqc-sig` (`1952`-byte public key).
    pub sig_keypair: MlDsa65Keypair,

    /// Key epoch label. Default: `"ephemeral-runtime"`.
    pub key_epoch: String,
}

impl std::fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("node_id", &self.node_id)
            .field("profile", &self.profile)
            .field("key_epoch", &self.key_epoch)
            .finish_non_exhaustive()
    }
}

impl NodeIdentity {
    /// Generate a new random pure-PQC identity ([`CryptoProfile::PurePqc`]) using `OsRng`.
    pub fn generate(key_epoch: &str) -> Result<Self, GossipError> {
        Self::generate_with_profile(key_epoch, CryptoProfile::PurePqc)
    }

    /// Generate a new random identity under the specified [`CryptoProfile`].
    pub fn generate_with_profile(
        key_epoch: &str,
        profile: CryptoProfile,
    ) -> Result<Self, GossipError> {
        profile.ensure_compiled()?;
        let mut rng = OsRng;
        let kem_keypair = MlKem768Keypair::generate(&mut rng)
            .map_err(|e| GossipError::IdentityError(format!("KEM keygen failed: {e}")))?;
        let sig_keypair = MlDsa65Keypair::generate(&mut rng)
            .map_err(|e| GossipError::IdentityError(format!("SIG keygen failed: {e}")))?;

        let kem_pk_bytes = kem_keypair.public_key().bytes;
        let sig_pk_bytes = sig_keypair.public_key().bytes;
        let node_id = Self::derive_node_id_for(profile, &kem_pk_bytes, &sig_pk_bytes)?;

        Ok(Self {
            node_id,
            profile,
            kem_keypair,
            sig_keypair,
            key_epoch: key_epoch.to_string(),
        })
    }

    /// Generate deterministically from pure-PQC seeds under [`CryptoProfile::PurePqc`]:
    /// - `mlkem_seed`: 64 bytes (`ML-KEM-768` `[d || z]` seed)
    /// - `sig_seed`: 32 bytes (`ML-DSA-65` seed)
    pub fn from_seeds(
        mlkem_seed: &[u8],
        sig_seed: &[u8],
        key_epoch: &str,
    ) -> Result<Self, GossipError> {
        Self::from_seeds_with_profile(mlkem_seed, sig_seed, key_epoch, CryptoProfile::PurePqc)
    }

    /// Generate deterministically from pure-PQC seeds under the specified [`CryptoProfile`].
    pub fn from_seeds_with_profile(
        mlkem_seed: &[u8],
        sig_seed: &[u8],
        key_epoch: &str,
        profile: CryptoProfile,
    ) -> Result<Self, GossipError> {
        profile.ensure_compiled()?;
        let kem_keypair = MlKem768Keypair::from_secret_key_bytes(mlkem_seed)
            .map_err(|e| GossipError::IdentityError(format!("KEM restore failed: {e}")))?;
        let sig_keypair = MlDsa65Keypair::from_secret_key_bytes(sig_seed)
            .map_err(|e| GossipError::IdentityError(format!("SIG restore failed: {e}")))?;

        let kem_pk_bytes = kem_keypair.public_key().bytes;
        let sig_pk_bytes = sig_keypair.public_key().bytes;
        let node_id = Self::derive_node_id_for(profile, &kem_pk_bytes, &sig_pk_bytes)?;

        Ok(Self {
            node_id,
            profile,
            kem_keypair,
            sig_keypair,
            key_epoch: key_epoch.to_string(),
        })
    }

    /// Quantum-native FIPS 202 node ID: `hex(SHA3-512(mlkem768_pk_bytes || mldsa65_pk_bytes))` (`128` hex chars).
    pub fn derive_node_id_pqc(kem_pk_bytes: &[u8], sig_pk_bytes: &[u8]) -> String {
        hex::encode(sha3_512_concat(&[kem_pk_bytes, sig_pk_bytes]))
    }

    /// Transitional SHA-2 bridge node ID: `hex(SHA-256(mlkem768_pk_bytes || mldsa65_pk_bytes))` (`64` hex chars).
    #[cfg(feature = "hybrid")]
    pub fn derive_node_id_hybrid(kem_pk_bytes: &[u8], sig_pk_bytes: &[u8]) -> String {
        hex::encode(crate::profile::sha256_concat(&[kem_pk_bytes, sig_pk_bytes]))
    }

    /// Profile-dispatched node ID derivation.
    pub fn derive_node_id_for(
        profile: CryptoProfile,
        kem_pk_bytes: &[u8],
        sig_pk_bytes: &[u8],
    ) -> Result<String, GossipError> {
        match profile {
            CryptoProfile::PurePqc => Ok(Self::derive_node_id_pqc(kem_pk_bytes, sig_pk_bytes)),
            #[cfg(feature = "hybrid")]
            CryptoProfile::Hybrid => Ok(Self::derive_node_id_hybrid(kem_pk_bytes, sig_pk_bytes)),
            #[cfg(not(feature = "hybrid"))]
            CryptoProfile::Hybrid => Err(GossipError::ConfigError(
                "crypto_profile 'hybrid' requires the `hybrid` Cargo feature".to_string(),
            )),
        }
    }

    /// Default node ID derivation (`PurePqc` `SHA3-512`, `128` hex chars).
    pub fn derive_node_id(kem_pk_bytes: &[u8], sig_pk_bytes: &[u8]) -> String {
        Self::derive_node_id_pqc(kem_pk_bytes, sig_pk_bytes)
    }

    /// Get the public identity (safe to share).
    pub fn public_view(&self) -> Result<NodeIdentityPublic, GossipError> {
        let kem_public_key_json = self.kem_public_key_json()?;
        let sig_public_key_hex = self.sig_public_key_hex();

        Ok(NodeIdentityPublic {
            node_id: self.node_id.clone(),
            kem_public_key_json,
            sig_public_key_hex,
            key_epoch: self.key_epoch.clone(),
        })
    }

    /// Sign bytes with `ML-DSA-65` using tagged context framing `0x00 || len(ctx) || ctx || message`.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, GossipError> {
        if context.len() > 255 {
            return Err(GossipError::CryptoError(
                "context must be <= 255 bytes".to_string(),
            ));
        }
        let mut tagged: Vec<u8> = Vec::with_capacity(2 + context.len() + message.len());
        tagged.push(0x00u8);
        tagged.push(context.len() as u8);
        tagged.extend_from_slice(context);
        tagged.extend_from_slice(message);

        let sig = self
            .sig_keypair
            .sign_deterministic(&tagged)
            .map_err(|e| GossipError::CryptoError(format!("ML-DSA-65 sign failed: {e}")))?;
        Ok(sig.bytes)
    }

    /// Verify a signature against this node's own public key.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        context: &[u8],
    ) -> Result<bool, GossipError> {
        let pk = self.sig_keypair.public_key();
        Self::verify_external(&pk.bytes, message, signature, context)
    }

    /// Verify a signature against an external `1952`-byte `ML-DSA-65` public key.
    pub fn verify_external(
        sig_public_key_bytes: &[u8],
        message: &[u8],
        signature: &[u8],
        context: &[u8],
    ) -> Result<bool, GossipError> {
        use pqc_sig::types::{SigAlgorithm, Signature};

        let pk = SigPublicKey::new(SigAlgorithm::MlDsa65, sig_public_key_bytes.to_vec());
        let sig = Signature::new(SigAlgorithm::MlDsa65, signature.to_vec());

        if context.len() > 255 {
            return Err(GossipError::CryptoError(
                "context must be <= 255 bytes".to_string(),
            ));
        }
        let mut tagged: Vec<u8> = Vec::with_capacity(2 + context.len() + message.len());
        tagged.push(0x00u8);
        tagged.push(context.len() as u8);
        tagged.extend_from_slice(context);
        tagged.extend_from_slice(message);

        match MlDsa65Keypair::verify(&pk, &tagged, &sig) {
            Ok(()) => Ok(true),
            Err(pqc_sig::error::SigError::VerificationFailed) => Ok(false),
            Err(e) => Err(GossipError::CryptoError(format!(
                "ML-DSA-65 verify error: {e}"
            ))),
        }
    }

    /// Get `pqc_kem::types::KemPublicKey` (`ML-KEM-768`) serialized as JSON string.
    pub fn kem_public_key_json(&self) -> Result<String, GossipError> {
        serde_json::to_string(&self.kem_keypair.public_key())
            .map_err(|e| GossipError::SerializationError(format!("KEM pk to_json: {e}")))
    }

    /// Get `ML-DSA-65` public key as hex string.
    pub fn sig_public_key_hex(&self) -> String {
        hex::encode(&self.sig_keypair.public_key().bytes)
    }

    /// Get `ML-DSA-65` public key as raw bytes.
    pub fn sig_public_key_bytes(&self) -> Vec<u8> {
        self.sig_keypair.public_key().bytes
    }

    /// Get `ML-KEM-768` public key as canonical `1184` bytes.
    pub fn kem_public_key_canonical_bytes(&self) -> Result<Vec<u8>, GossipError> {
        Ok(self.kem_keypair.public_key().bytes)
    }
}
