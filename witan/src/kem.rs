//! Pure FIPS 203 `ML-KEM-768` keypair, public key, and ciphertext wrappers.
//!
//! Zero classical cryptography (`X25519` and hybrid KEMs completely purged in `witan 0.3.0`).

use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{B32, Ciphertext, DecapsulationKey, EncapsulationKey, MlKem768, Seed};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::GossipError;

/// FIPS 203 `ML-KEM-768` public encapsulation key size in bytes.
pub const ML_KEM_768_PK_BYTES: usize = 1184;
/// FIPS 203 `ML-KEM-768` secret seed (`d || z`) size in bytes.
pub const ML_KEM_768_SEED_BYTES: usize = 64;
/// FIPS 203 `ML-KEM-768` ciphertext size in bytes.
pub const ML_KEM_768_CT_BYTES: usize = 1088;

/// Pure FIPS 203 `ML-KEM-768` public key (`1184` bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlKem768PublicKey {
    pub algorithm: String,
    pub bytes: Vec<u8>,
}

impl MlKem768PublicKey {
    /// Wraps raw `1184`-byte `ML-KEM-768` encapsulation key bytes after modulus validation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GossipError> {
        let ek_key: ml_kem::kem::Key<EncapsulationKey<MlKem768>> =
            bytes.try_into().map_err(|_| {
                GossipError::CryptoError(format!(
                    "ML-KEM-768 public key must be {ML_KEM_768_PK_BYTES} bytes, got {}",
                    bytes.len()
                ))
            })?;
        let _ = EncapsulationKey::<MlKem768>::new(&ek_key).map_err(|_| {
            GossipError::CryptoError("ML-KEM-768 public key modulus validation failed".into())
        })?;
        Ok(Self {
            algorithm: "ML-KEM-768".to_string(),
            bytes: bytes.to_vec(),
        })
    }

    /// Raw `1184`-byte canonical public key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Serializes to JSON string for WIT / handshake wire transport.
    pub fn to_json(&self) -> Result<String, GossipError> {
        serde_json::to_string(self)
            .map_err(|e| GossipError::SerializationError(format!("KEM pk to_json: {e}")))
    }

    /// Parses and validates an `ML-KEM-768` public key from JSON.
    pub fn from_json(s: &str) -> Result<Self, GossipError> {
        let parsed: Self = serde_json::from_str(s)
            .map_err(|e| GossipError::CryptoError(format!("KEM pk from_json: {e}")))?;
        if parsed.algorithm != "ML-KEM-768" {
            return Err(GossipError::CryptoError(format!(
                "unsupported KEM algorithm '{}', expected ML-KEM-768",
                parsed.algorithm
            )));
        }
        Self::from_bytes(&parsed.bytes)
    }
}

/// Pure FIPS 203 `ML-KEM-768` ciphertext (`1088` bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlKem768Ciphertext {
    pub algorithm: String,
    pub bytes: Vec<u8>,
}

impl MlKem768Ciphertext {
    /// Wraps raw `1088`-byte `ML-KEM-768` ciphertext bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GossipError> {
        if bytes.len() != ML_KEM_768_CT_BYTES {
            return Err(GossipError::CryptoError(format!(
                "ML-KEM-768 ciphertext must be {ML_KEM_768_CT_BYTES} bytes, got {}",
                bytes.len()
            )));
        }
        Ok(Self {
            algorithm: "ML-KEM-768".to_string(),
            bytes: bytes.to_vec(),
        })
    }

    /// Raw `1088`-byte ciphertext bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Serializes to JSON string.
    pub fn to_json(&self) -> Result<String, GossipError> {
        serde_json::to_string(self)
            .map_err(|e| GossipError::SerializationError(format!("KEM ct to_json: {e}")))
    }

    /// Parses and length-validates an `ML-KEM-768` ciphertext from JSON.
    pub fn from_json(s: &str) -> Result<Self, GossipError> {
        let parsed: Self = serde_json::from_str(s)
            .map_err(|e| GossipError::CryptoError(format!("KEM ct from_json: {e}")))?;
        if parsed.algorithm != "ML-KEM-768" {
            return Err(GossipError::CryptoError(format!(
                "unsupported KEM ciphertext algorithm '{}', expected ML-KEM-768",
                parsed.algorithm
            )));
        }
        Self::from_bytes(&parsed.bytes)
    }
}

/// Pure FIPS 203 `ML-KEM-768` keypair (zeroizes its `64`-byte seed and expanded key on drop).
pub struct MlKem768Keypair {
    ek: EncapsulationKey<MlKem768>,
    dk: DecapsulationKey<MlKem768>,
    ek_bytes: Vec<u8>,
}

impl MlKem768Keypair {
    /// Generates a fresh `ML-KEM-768` keypair from a CSPRNG.
    pub fn generate<R: CryptoRng + RngCore>(rng: &mut R) -> Result<Self, GossipError> {
        let mut seed = [0u8; ML_KEM_768_SEED_BYTES];
        rng.fill_bytes(&mut seed);
        let res = Self::from_seed_bytes(&seed);
        seed.zeroize();
        res
    }

    /// Restores an `ML-KEM-768` keypair from a `64`-byte `[d || z]` seed.
    pub fn from_seed_bytes(seed_bytes: &[u8]) -> Result<Self, GossipError> {
        let arr: [u8; ML_KEM_768_SEED_BYTES] = seed_bytes.try_into().map_err(|_| {
            GossipError::IdentityError(format!(
                "ML-KEM-768 seed must be {ML_KEM_768_SEED_BYTES} bytes, got {}",
                seed_bytes.len()
            ))
        })?;
        let seed: Seed = arr.into();
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
        let ek = dk.encapsulation_key().clone();
        let ek_bytes = ek.to_bytes().as_slice().to_vec();
        Ok(Self { ek, dk, ek_bytes })
    }

    /// Returns the public encapsulation key wrapper.
    pub fn public_key(&self) -> MlKem768PublicKey {
        let _ = &self.ek;
        MlKem768PublicKey {
            algorithm: "ML-KEM-768".to_string(),
            bytes: self.ek_bytes.clone(),
        }
    }

    /// Returns the raw `1184`-byte public encapsulation key slice.
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.ek_bytes
    }

    /// Encapsulates a fresh `32`-byte shared secret to `recipient`.
    pub fn encapsulate_to<R: CryptoRng + RngCore>(
        rng: &mut R,
        recipient: &MlKem768PublicKey,
    ) -> Result<(MlKem768Ciphertext, Zeroizing<[u8; 32]>), GossipError> {
        let ek_key: ml_kem::kem::Key<EncapsulationKey<MlKem768>> =
            recipient.bytes.as_slice().try_into().map_err(|_| {
                GossipError::CryptoError(format!(
                    "ML-KEM-768 public key must be {ML_KEM_768_PK_BYTES} bytes, got {}",
                    recipient.bytes.len()
                ))
            })?;
        let ek = EncapsulationKey::<MlKem768>::new(&ek_key).map_err(|_| {
            GossipError::CryptoError("ML-KEM-768 public key modulus validation failed".into())
        })?;
        let mut m = [0u8; 32];
        rng.fill_bytes(&mut m);
        let m_b32: B32 = m.into();
        m.zeroize();
        let (ct, ss) = ek.encapsulate_deterministic(&m_b32);
        let mut ss_out = Zeroizing::new([0u8; 32]);
        ss_out.copy_from_slice(ss.as_slice());
        Ok((
            MlKem768Ciphertext {
                algorithm: "ML-KEM-768".to_string(),
                bytes: ct.as_slice().to_vec(),
            },
            ss_out,
        ))
    }

    /// Decapsulates an `ML-KEM-768` ciphertext into a `32`-byte shared secret.
    pub fn decapsulate(&self, ct: &MlKem768Ciphertext) -> Result<Zeroizing<[u8; 32]>, GossipError> {
        let ct_arr: Ciphertext<MlKem768> = ct.bytes.as_slice().try_into().map_err(|_| {
            GossipError::CryptoError(format!(
                "ML-KEM-768 ciphertext must be {ML_KEM_768_CT_BYTES} bytes, got {}",
                ct.bytes.len()
            ))
        })?;
        let ss = self.dk.decapsulate(&ct_arr);
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(ss.as_slice());
        Ok(out)
    }
}
