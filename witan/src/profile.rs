//! Post-quantum cryptographic hash/KDF/MAC profiles for `witan`.
//!
//! - [`CryptoProfile::PurePqc`] (**default**): Quantum-native FIPS 202 `SHA3-512` (`64`-byte / `512`-bit
//!   digests) and `SHAKE-256` KDF/MACs (protocol version `2`). Zero SHA-2 dependencies.
//! - [`CryptoProfile::Hybrid`] (opt-in bridge, requires the `hybrid` Cargo feature): Transitional
//!   `SHA-256` (`32`-byte digests), `HKDF-SHA256`, and `HMAC-SHA256` (protocol version `1`) for
//!   backwards wire compatibility during migration.

use core::fmt;
use core::ops::{Index, IndexMut};

use serde::de::{self, SeqAccess, Visitor};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha3::digest::{ExtendableOutput, FixedOutput, Update, XofReader};
use sha3::{Sha3_512, Shake256};

use crate::error::GossipError;

/// Cryptographic digest / KDF / MAC profile for `witan` envelopes, handshakes, lineages, and frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CryptoProfile {
    /// Quantum-native FIPS 202 profile (default): `SHA3-512` (`64`-byte digests) + `SHAKE-256` KDF/MAC (wire v2).
    #[default]
    PurePqc,
    /// Transitional SHA-2 bridge profile (opt-in, requires `hybrid` feature): `SHA-256` (`32`-byte digests)
    /// + `HKDF-SHA256` + `HMAC-SHA256` (wire v1).
    Hybrid,
}

impl CryptoProfile {
    /// Returns `true` if this profile's cryptographic primitives are compiled into the crate.
    pub const fn is_compiled(self) -> bool {
        match self {
            Self::PurePqc => true,
            Self::Hybrid => cfg!(feature = "hybrid"),
        }
    }

    /// Validates that this profile is available in the current Cargo feature build.
    pub fn ensure_compiled(self) -> Result<(), GossipError> {
        if self.is_compiled() {
            Ok(())
        } else {
            Err(GossipError::ConfigError(
                "crypto_profile 'hybrid' requires the `hybrid` Cargo feature".to_string(),
            ))
        }
    }

    /// Canonical wire version byte (`2` for `PurePqc`, `1` for `Hybrid`).
    pub const fn wire_version(self) -> u8 {
        match self {
            Self::PurePqc => 2,
            Self::Hybrid => 1,
        }
    }

    /// Maps a wire version byte (`2` -> `PurePqc`, `1` -> `Hybrid`).
    pub const fn from_wire_version(version: u8) -> Option<Self> {
        match version {
            2 => Some(Self::PurePqc),
            1 => Some(Self::Hybrid),
            _ => None,
        }
    }

    /// Digest byte length for this profile (`64` for `PurePqc`, `32` for `Hybrid`).
    pub const fn digest_len(self) -> usize {
        match self {
            Self::PurePqc => 64,
            Self::Hybrid => 32,
        }
    }

    /// Returns whether an incoming item with `incoming` profile is permitted when configured with `self`
    /// and `accept_hybrid_bridge`.
    pub const fn accepts(self, incoming: Self, accept_hybrid_bridge: bool) -> bool {
        match (self, incoming) {
            (Self::PurePqc, Self::PurePqc) => true,
            (Self::PurePqc, Self::Hybrid) => accept_hybrid_bridge && cfg!(feature = "hybrid"),
            (Self::Hybrid, Self::PurePqc) => true,
            (Self::Hybrid, Self::Hybrid) => cfg!(feature = "hybrid"),
        }
    }
}

/// Profile-tagged cryptographic digest (`64`-byte `SHA3-512` in `PurePqc`, `32`-byte `SHA-256` in `Hybrid`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CryptoDigest {
    /// Quantum-native `512`-bit (`64`-byte) FIPS 202 `SHA3-512` digest.
    Sha3_512([u8; 64]),
    /// Transitional `256`-bit (`32`-byte) FIPS 180-4 `SHA-256` digest.
    Sha256([u8; 32]),
}

impl Default for CryptoDigest {
    fn default() -> Self {
        Self::zero_pqc()
    }
}

impl fmt::Debug for CryptoDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha3_512(b) => write!(f, "Sha3_512({})", hex::encode(b)),
            Self::Sha256(b) => write!(f, "Sha256({})", hex::encode(b)),
        }
    }
}

impl CryptoDigest {
    /// All-zero `64`-byte `PurePqc` (`SHA3-512`) digest placeholder.
    pub const fn zero_pqc() -> Self {
        Self::Sha3_512([0u8; 64])
    }

    /// All-zero `32`-byte `Hybrid` (`SHA-256`) digest placeholder.
    pub const fn zero_hybrid() -> Self {
        Self::Sha256([0u8; 32])
    }

    /// All-zero digest matching `profile`.
    pub const fn zero_for(profile: CryptoProfile) -> Self {
        match profile {
            CryptoProfile::PurePqc => Self::zero_pqc(),
            CryptoProfile::Hybrid => Self::zero_hybrid(),
        }
    }

    /// Profile corresponding to this digest width.
    pub const fn profile(&self) -> CryptoProfile {
        match self {
            Self::Sha3_512(_) => CryptoProfile::PurePqc,
            Self::Sha256(_) => CryptoProfile::Hybrid,
        }
    }

    /// Raw digest byte slice (`64` bytes for `Sha3_512`, `32` bytes for `Sha256`).
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha3_512(b) => b,
            Self::Sha256(b) => b,
        }
    }

    /// Mutable raw digest byte slice (`64` bytes for `Sha3_512`, `32` bytes for `Sha256`).
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        match self {
            Self::Sha3_512(b) => b,
            Self::Sha256(b) => b,
        }
    }

    /// Digest byte length (`64` or `32`).
    pub const fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Always `false` (`CryptoDigest` is either `32` or `64` bytes).
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Copies the digest bytes into a `Vec<u8>`.
    pub fn to_vec(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }

    /// Lowercase hex encoding (`128` chars for `Sha3_512`, `64` chars for `Sha256`).
    pub fn to_hex(&self) -> String {
        hex::encode(self.as_bytes())
    }

    /// Constructs a `CryptoDigest` from a `32`- or `64`-byte slice.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, GossipError> {
        match bytes.len() {
            64 => {
                let mut arr = [0u8; 64];
                arr.copy_from_slice(bytes);
                Ok(Self::Sha3_512(arr))
            }
            32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(bytes);
                Ok(Self::Sha256(arr))
            }
            n => Err(GossipError::InvalidInput(format!(
                "digest must be 64 bytes (SHA3-512) or 32 bytes (SHA-256), got {n} bytes"
            ))),
        }
    }

    /// Extracts a `64`-byte array if this is `Sha3_512`.
    pub const fn as_64(&self) -> Option<&[u8; 64]> {
        match self {
            Self::Sha3_512(b) => Some(b),
            Self::Sha256(_) => None,
        }
    }

    /// Extracts a `32`-byte array if this is `Sha256`.
    pub const fn as_32(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Sha3_512(_) => None,
            Self::Sha256(b) => Some(b),
        }
    }

    /// Splits a `64`-byte `Sha3_512` digest into `([u8; 32], [u8; 32])` for tag-free bincode fixed encoding.
    pub fn to_halves_64(&self) -> Result<([u8; 32], [u8; 32]), GossipError> {
        let Some(full) = self.as_64() else {
            return Err(GossipError::SerializationError(
                "expected 64-byte SHA3-512 digest for v2 encoding".to_string(),
            ));
        };
        let mut lo = [0u8; 32];
        let mut hi = [0u8; 32];
        lo.copy_from_slice(&full[..32]);
        hi.copy_from_slice(&full[32..]);
        Ok((lo, hi))
    }

    /// Joins `([u8; 32], [u8; 32])` halves from bincode v2 fixed encoding into `Sha3_512`.
    pub fn from_halves_64(lo: [u8; 32], hi: [u8; 32]) -> Self {
        let mut full = [0u8; 64];
        full[..32].copy_from_slice(&lo);
        full[32..].copy_from_slice(&hi);
        Self::Sha3_512(full)
    }

    /// Encodes as canonical 1-byte algorithm-tagged wire bytes (`0x01 || 64B` for `Sha3_512`,
    /// `0x81 || 32B` for legacy `Sha256`), unified with [`pqc_certs::profile::CryptoDigest`].
    pub fn to_tagged_wire_bytes(&self) -> Vec<u8> {
        match self {
            Self::Sha3_512(b) => pqc_certs::profile::CryptoDigest::Sha3_512(*b).to_wire_bytes(),
            Self::Sha256(b) => {
                let mut out = Vec::with_capacity(33);
                out.push(pqc_certs::profile::DIGEST_TAG_LEGACY_SHA256);
                out.extend_from_slice(b);
                out
            }
        }
    }

    /// Decodes from canonical 1-byte algorithm-tagged wire bytes (`0x01`/`0x02` or `0x81` in `Hybrid`),
    /// unified with [`pqc_certs::profile::CryptoDigest`].
    pub fn from_tagged_wire_bytes(
        bytes: &[u8],
        expected_profile: CryptoProfile,
        accept_hybrid_bridge: bool,
    ) -> Result<Self, GossipError> {
        let (&tag, rest) = bytes.split_first().ok_or_else(|| {
            GossipError::InvalidInput("empty tagged CryptoDigest wire bytes".to_string())
        })?;
        let parsed = match tag {
            pqc_certs::profile::DIGEST_TAG_SHA3_512
            | pqc_certs::profile::DIGEST_TAG_KMAC256_512 => {
                let arr: [u8; 64] = rest.try_into().map_err(|_| {
                    GossipError::InvalidInput(format!(
                        "512-bit digest requires 64 bytes after tag, got {}",
                        rest.len()
                    ))
                })?;
                Self::Sha3_512(arr)
            }
            pqc_certs::profile::DIGEST_TAG_LEGACY_SHA256 => {
                let arr: [u8; 32] = rest.try_into().map_err(|_| {
                    GossipError::InvalidInput(format!(
                        "legacy SHA-256 digest requires 32 bytes after tag, got {}",
                        rest.len()
                    ))
                })?;
                Self::Sha256(arr)
            }
            other => {
                return Err(GossipError::InvalidInput(format!(
                    "unknown CryptoDigest wire tag 0x{other:02x}"
                )));
            }
        };
        if !expected_profile.accepts(parsed.profile(), accept_hybrid_bridge) {
            return Err(GossipError::InvalidInput(
                "legacy SHA-256 digest tag 0x81 rejected under PurePqc profile".to_string(),
            ));
        }
        Ok(parsed)
    }
}

impl From<[u8; 64]> for CryptoDigest {
    fn from(b: [u8; 64]) -> Self {
        Self::Sha3_512(b)
    }
}

impl From<&[u8; 64]> for CryptoDigest {
    fn from(b: &[u8; 64]) -> Self {
        Self::Sha3_512(*b)
    }
}

impl From<[u8; 32]> for CryptoDigest {
    fn from(b: [u8; 32]) -> Self {
        Self::Sha256(b)
    }
}

impl From<&[u8; 32]> for CryptoDigest {
    fn from(b: &[u8; 32]) -> Self {
        Self::Sha256(*b)
    }
}

impl From<&CryptoDigest> for CryptoDigest {
    fn from(d: &CryptoDigest) -> Self {
        *d
    }
}

impl AsRef<[u8]> for CryptoDigest {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Index<usize> for CryptoDigest {
    type Output = u8;
    fn index(&self, index: usize) -> &Self::Output {
        &self.as_bytes()[index]
    }
}

impl IndexMut<usize> for CryptoDigest {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.as_mut_bytes()[index]
    }
}

impl Serialize for CryptoDigest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let bytes = self.as_bytes();
        let mut seq = serializer.serialize_seq(Some(bytes.len()))?;
        for b in bytes {
            seq.serialize_element(b)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for CryptoDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DigestVisitor;
        impl<'de> Visitor<'de> for DigestVisitor {
            type Value = CryptoDigest;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 32-byte (SHA-256) or 64-byte (SHA3-512) byte array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut v = Vec::with_capacity(64);
                while let Some(b) = seq.next_element::<u8>()? {
                    if v.len() >= 64 {
                        return Err(de::Error::invalid_length(v.len() + 1, &self));
                    }
                    v.push(b);
                }
                CryptoDigest::try_from_slice(&v).map_err(de::Error::custom)
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                CryptoDigest::try_from_slice(v).map_err(E::custom)
            }
        }
        deserializer.deserialize_seq(DigestVisitor)
    }
}

/// Computes an unsegmented FIPS 202 `SHA3-512` (`64`-byte) digest over concatenated slices.
pub fn sha3_512_concat(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha3_512::default();
    for p in parts {
        Update::update(&mut h, p);
    }
    h.finalize_fixed().into()
}

/// Computes an unsegmented transitional `SHA-256` (`32`-byte) digest over concatenated slices.
#[cfg(feature = "hybrid")]
pub fn sha256_concat(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

/// Computes a profile-dispatched digest (`SHA3-512` for `PurePqc`, `SHA-256` for `Hybrid`).
pub fn digest_concat(profile: CryptoProfile, parts: &[&[u8]]) -> Result<CryptoDigest, GossipError> {
    match profile {
        CryptoProfile::PurePqc => Ok(CryptoDigest::Sha3_512(sha3_512_concat(parts))),
        #[cfg(feature = "hybrid")]
        CryptoProfile::Hybrid => Ok(CryptoDigest::Sha256(sha256_concat(parts))),
        #[cfg(not(feature = "hybrid"))]
        CryptoProfile::Hybrid => Err(GossipError::ConfigError(
            "crypto_profile 'hybrid' requires the `hybrid` Cargo feature".to_string(),
        )),
    }
}

/// Length-prefixed FIPS 202 `SHAKE-256` extendable-output KDF (`c = 512`, `256`-bit PQ security strength).
pub fn shake256_kdf<const N: usize>(domain: &[u8], parts: &[&[u8]]) -> [u8; N] {
    let mut xof = Shake256::default();
    Update::update(&mut xof, &(domain.len() as u64).to_le_bytes());
    Update::update(&mut xof, domain);
    for p in parts {
        Update::update(&mut xof, &(p.len() as u64).to_le_bytes());
        Update::update(&mut xof, p);
    }
    let mut out = [0u8; N];
    xof.finalize_xof().read(&mut out);
    out
}

/// Standardized NIST SP 800-185 §4.3.1 `KMAC256` `64`-byte (`512`-bit) MAC delegated to
/// [`pqc_certs::profile::kmac256_64`].
pub fn kmac256_mac_64(customization: &[u8], key: &[u8], message: &[u8]) -> [u8; 64] {
    pqc_certs::profile::kmac256_64(key, message, customization)
}

/// Standardized `64`-byte post-quantum MAC (upgraded to NIST SP 800-185 [`kmac256_mac_64`]).
pub fn shake256_mac_64(domain: &[u8], key: &[u8], message: &[u8]) -> [u8; 64] {
    kmac256_mac_64(domain, key, message)
}
