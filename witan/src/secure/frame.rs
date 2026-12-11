//! `SecureFrame` – the application-security layer carried **inside** witan's signed payload.
//!
//! # Wire Formats
//! - **Version 2 ([`FRAME_VERSION_PQC`], default `PurePqc`)**: `sender_sig_pk_digest` and
//!   `credential_digest` are `64` raw bytes (`SHA3-512`), and [`SecureFrame::message_id`] is
//!   `64`-byte `SHA3-512`.
//! - **Version 1 ([`FRAME_VERSION_HYBRID`], opt-in `Hybrid` bridge)**: `sender_sig_pk_digest` and
//!   `credential_digest` are `32` raw bytes (`SHA-256`), and [`SecureFrame::message_id`] is
//!   `32`-byte `SHA-256`.

use crate::profile::{sha3_512_concat, CryptoDigest, CryptoProfile};
use crate::secure::codec::{put_bytes, Reader};
use crate::secure::error::DecodeError;

/// Default pure-PQC `frame_version` (`SHA3-512` `64`-byte digests).
pub const FRAME_VERSION_PQC: u8 = 2;
/// Transitional hybrid `frame_version` (`SHA-256` `32`-byte digests).
pub const FRAME_VERSION_HYBRID: u8 = 1;
/// Default `frame_version` emitted by this crate (`PurePqc` v2).
pub const FRAME_VERSION: u8 = FRAME_VERSION_PQC;

/// Maximum byte length of every string field (accommodates `128`-char `SHA3-512` hex tokens in quorum reply subjects).
pub const MAX_STR_BYTES: usize = 512;
/// Maximum signed hop limit.
pub const MAX_HOP_LIMIT: u8 = 16;
/// witan's default `max_message_bytes`; the whole encoded frame must fit.
pub const MAX_FRAME_BYTES: usize = 1_048_576;
/// Application body limit: `1 MiB − 8 KiB` (spec §8.2 size budget).
pub const MAX_BODY_BYTES: usize = MAX_FRAME_BYTES - 8 * 1024;
/// Highest witan payload type (`PeerDiscovery`).
pub const MAX_PAYLOAD_TYPE: u8 = 4;
/// `enc` value: plaintext body (confidentiality comes from the tunnel).
pub const ENC_PLAINTEXT: u8 = 0;
/// `enc` value: `pqc_kem::aead_wrap::SealedBox` body (reserved; not interpreted here).
pub const ENC_SEALED_BOX: u8 = 1;

/// Domain-separation label for v2 pure-PQC [`SecureFrame::message_id`].
pub const MESSAGE_ID_LABEL_PQC: &[u8] = b"WITAN_SECURE_FRAME_ID_PQC_V2";
/// Domain-separation label for v1 hybrid [`SecureFrame::message_id`].
pub const MESSAGE_ID_LABEL: &[u8] = b"WITAN_SECURE_FRAME_ID_V1";

/// The signed application frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureFrame {
    pub frame_version: u8,
    pub network: String,
    pub epoch: String,
    /// Canonical `erend.` NATS subject the frame was published on.
    pub subject: String,
    pub payload_type: u8,
    pub sender_node_id: String,
    /// `SHA3-512` (`64`B in v2 `PurePqc`) or `SHA-256` (`32`B in v1 `Hybrid`) of the witan `ML-DSA-65` public key.
    pub sender_sig_pk_digest: CryptoDigest,
    pub key_epoch: String,
    /// `SHA3-512` (`64`B in v2 `PurePqc`) or `SHA-256` (`32`B in v1 `Hybrid`) of the `erand-nats` credential.
    pub credential_digest: CryptoDigest,
    pub boot_id: [u8; 16],
    pub seq: u64,
    /// Signed `issued_at`.
    pub created_at_ms: u64,
    /// Signed `expires_at`.
    pub not_after_ms: u64,
    /// Signed maximum hop count; the unsigned outer witan `ttl` counts down from it.
    pub hop_limit: u8,
    pub enc: u8,
    pub body: Vec<u8>,
}

/// Pure-PQC `SHA3-512` (`64`-byte) fingerprint of a witan signing public key.
pub fn sig_pk_fingerprint_pqc(pk: &[u8]) -> [u8; 64] {
    sha3_512_concat(&[pk])
}

/// Transitional hybrid `SHA-256` (`32`-byte) fingerprint of a witan signing public key.
#[cfg(feature = "hybrid")]
pub fn sig_pk_fingerprint_hybrid(pk: &[u8]) -> [u8; 32] {
    crate::profile::sha256_concat(&[pk])
}

/// Profile-dispatched fingerprint of a witan signing public key.
pub fn sig_pk_fingerprint_for(profile: CryptoProfile, pk: &[u8]) -> CryptoDigest {
    match profile {
        CryptoProfile::PurePqc => CryptoDigest::Sha3_512(sig_pk_fingerprint_pqc(pk)),
        #[cfg(feature = "hybrid")]
        CryptoProfile::Hybrid => CryptoDigest::Sha256(sig_pk_fingerprint_hybrid(pk)),
        #[cfg(not(feature = "hybrid"))]
        CryptoProfile::Hybrid => CryptoDigest::Sha3_512(sig_pk_fingerprint_pqc(pk)),
    }
}

/// Default (`PurePqc` `SHA3-512`) fingerprint of a witan signing public key.
pub fn sig_pk_fingerprint(pk: &[u8]) -> CryptoDigest {
    CryptoDigest::Sha3_512(sig_pk_fingerprint_pqc(pk))
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<(), DecodeError> {
    if s.len() > MAX_STR_BYTES {
        return Err(DecodeError::LengthOutOfRange);
    }
    put_bytes(out, s.as_bytes());
    Ok(())
}

impl SecureFrame {
    /// Returns the [`CryptoProfile`] implied by `self.frame_version`.
    pub const fn profile(&self) -> Option<CryptoProfile> {
        match self.frame_version {
            FRAME_VERSION_PQC => Some(CryptoProfile::PurePqc),
            FRAME_VERSION_HYBRID => Some(CryptoProfile::Hybrid),
            _ => None,
        }
    }

    /// Canonical encoding. Fails if a field exceeds its limit or if digest widths don't match `frame_version`.
    pub fn encode(&self) -> Result<Vec<u8>, DecodeError> {
        let expected_profile = self
            .profile()
            .ok_or(DecodeError::UnsupportedVersion(self.frame_version))?;
        if self.sender_sig_pk_digest.profile() != expected_profile
            || self.credential_digest.profile() != expected_profile
        {
            return Err(DecodeError::InvalidValue("digest_profile"));
        }
        if self.payload_type > MAX_PAYLOAD_TYPE {
            return Err(DecodeError::InvalidValue("payload_type"));
        }
        if self.hop_limit == 0 || self.hop_limit > MAX_HOP_LIMIT {
            return Err(DecodeError::InvalidValue("hop_limit"));
        }
        if self.enc > ENC_SEALED_BOX {
            return Err(DecodeError::InvalidValue("enc"));
        }
        if self.body.len() > MAX_BODY_BYTES {
            return Err(DecodeError::LengthOutOfRange);
        }
        let mut out = Vec::with_capacity(384 + self.body.len());
        out.push(self.frame_version);
        put_str(&mut out, &self.network)?;
        put_str(&mut out, &self.epoch)?;
        put_str(&mut out, &self.subject)?;
        out.push(self.payload_type);
        put_str(&mut out, &self.sender_node_id)?;
        out.extend_from_slice(self.sender_sig_pk_digest.as_bytes());
        put_str(&mut out, &self.key_epoch)?;
        out.extend_from_slice(self.credential_digest.as_bytes());
        out.extend_from_slice(&self.boot_id);
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.created_at_ms.to_le_bytes());
        out.extend_from_slice(&self.not_after_ms.to_le_bytes());
        out.push(self.hop_limit);
        out.push(self.enc);
        put_bytes(&mut out, &self.body);
        Ok(out)
    }

    /// Strict canonical decoding with the default body limit.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_with_limit(bytes, MAX_BODY_BYTES)
    }

    /// Strict canonical decoding. The total size is bounded **before** any field is read.
    pub fn decode_with_limit(bytes: &[u8], max_body: usize) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(DecodeError::LengthOutOfRange);
        }
        let mut r = Reader::new(bytes);
        let frame_version = r.u8()?;
        let is_pqc = match frame_version {
            FRAME_VERSION_PQC => true,
            #[cfg(feature = "hybrid")]
            FRAME_VERSION_HYBRID => false,
            _ => return Err(DecodeError::UnsupportedVersion(frame_version)),
        };
        let network = r.string(MAX_STR_BYTES)?;
        let epoch = r.string(MAX_STR_BYTES)?;
        let subject = r.string(MAX_STR_BYTES)?;
        let payload_type = r.u8()?;
        if payload_type > MAX_PAYLOAD_TYPE {
            return Err(DecodeError::InvalidValue("payload_type"));
        }
        let sender_node_id = r.string(MAX_STR_BYTES)?;
        let sender_sig_pk_digest = if is_pqc {
            CryptoDigest::Sha3_512(r.array::<64>()?)
        } else {
            CryptoDigest::Sha256(r.array::<32>()?)
        };
        let key_epoch = r.string(MAX_STR_BYTES)?;
        let credential_digest = if is_pqc {
            CryptoDigest::Sha3_512(r.array::<64>()?)
        } else {
            CryptoDigest::Sha256(r.array::<32>()?)
        };
        let boot_id = r.array::<16>()?;
        let seq = r.u64()?;
        let created_at_ms = r.u64()?;
        let not_after_ms = r.u64()?;
        let hop_limit = r.u8()?;
        if hop_limit == 0 || hop_limit > MAX_HOP_LIMIT {
            return Err(DecodeError::InvalidValue("hop_limit"));
        }
        let enc = r.u8()?;
        if enc > ENC_SEALED_BOX {
            return Err(DecodeError::InvalidValue("enc"));
        }
        let body = r.bytes(max_body.min(MAX_BODY_BYTES))?.to_vec();
        r.finish()?;
        Ok(Self {
            frame_version,
            network,
            epoch,
            subject,
            payload_type,
            sender_node_id,
            sender_sig_pk_digest,
            key_epoch,
            credential_digest,
            boot_id,
            seq,
            created_at_ms,
            not_after_ms,
            hop_limit,
            enc,
            body,
        })
    }

    /// Body digest (`SHA3-512` `64`B for v2 `PurePqc`, `SHA-256` `32`B for v1 `Hybrid`).
    pub fn body_digest(&self) -> CryptoDigest {
        match self.frame_version {
            #[cfg(feature = "hybrid")]
            FRAME_VERSION_HYBRID => {
                CryptoDigest::Sha256(crate::profile::sha256_concat(&[&self.body]))
            }
            _ => CryptoDigest::Sha3_512(sha3_512_concat(&[&self.body])),
        }
    }

    /// Frame-level `message_id` (`SHA3-512` `64`B for v2 `PurePqc`, `SHA-256` `32`B for v1 `Hybrid`),
    /// binding `(sender_node_id, epoch, boot_id, seq, body_digest)`.
    pub fn message_id(&self) -> CryptoDigest {
        let sender_len = (self.sender_node_id.len() as u64).to_le_bytes();
        let epoch_len = (self.epoch.len() as u64).to_le_bytes();
        let seq_le = self.seq.to_le_bytes();
        let body_d = self.body_digest();
        match self.frame_version {
            #[cfg(feature = "hybrid")]
            FRAME_VERSION_HYBRID => CryptoDigest::Sha256(crate::profile::sha256_concat(&[
                MESSAGE_ID_LABEL,
                &sender_len,
                self.sender_node_id.as_bytes(),
                &epoch_len,
                self.epoch.as_bytes(),
                &self.boot_id,
                &seq_le,
                body_d.as_bytes(),
            ])),
            _ => CryptoDigest::Sha3_512(sha3_512_concat(&[
                MESSAGE_ID_LABEL_PQC,
                &sender_len,
                self.sender_node_id.as_bytes(),
                &epoch_len,
                self.epoch.as_bytes(),
                &self.boot_id,
                &seq_le,
                body_d.as_bytes(),
            ])),
        }
    }

    /// Lowercase hex of [`Self::message_id`] (the `Nats-Msg-Id` header value).
    pub fn message_id_hex(&self) -> String {
        self.message_id().to_hex()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample() -> SecureFrame {
        SecureFrame {
            frame_version: FRAME_VERSION_PQC,
            network: "testnet".into(),
            epoch: "7".into(),
            subject: "erend.testnet.7.gossip.tx".into(),
            payload_type: 0,
            sender_node_id: "node-a".into(),
            sender_sig_pk_digest: CryptoDigest::Sha3_512([1; 64]),
            key_epoch: "ke1".into(),
            credential_digest: CryptoDigest::Sha3_512([2; 64]),
            boot_id: [3; 16],
            seq: 1,
            created_at_ms: 1_000,
            not_after_ms: 61_000,
            hop_limit: 8,
            enc: 0,
            body: b"hello".to_vec(),
        }
    }

    #[test]
    fn round_trip() {
        let f = sample();
        let b = f.encode().unwrap();
        assert_eq!(SecureFrame::decode(&b).unwrap(), f);
    }

    #[test]
    fn golden_prefix_is_bincode_fixint() {
        let b = sample().encode().unwrap();
        assert_eq!(&b[..1], &[FRAME_VERSION_PQC]);
        assert_eq!(&b[1..9], &7u64.to_le_bytes());
        assert_eq!(&b[9..16], b"testnet");
    }

    #[cfg(feature = "hybrid")]
    #[test]
    fn hybrid_v1_round_trip_and_golden_prefix() {
        let mut f = sample();
        f.frame_version = FRAME_VERSION_HYBRID;
        f.sender_sig_pk_digest = CryptoDigest::Sha256([1; 32]);
        f.credential_digest = CryptoDigest::Sha256([2; 32]);
        let b = f.encode().unwrap();
        assert_eq!(&b[..1], &[1]);
        assert_eq!(SecureFrame::decode(&b).unwrap(), f);
    }

    #[test]
    fn trailing_bytes_rejected() {
        let mut b = sample().encode().unwrap();
        b.push(0);
        assert_eq!(SecureFrame::decode(&b), Err(DecodeError::TrailingBytes));
    }

    #[test]
    fn truncated_rejected() {
        let b = sample().encode().unwrap();
        for cut in 0..b.len() {
            assert!(SecureFrame::decode(&b[..cut]).is_err(), "cut {cut}");
        }
    }

    #[test]
    fn unknown_version_rejected() {
        let mut b = sample().encode().unwrap();
        b[0] = 99;
        assert_eq!(
            SecureFrame::decode(&b),
            Err(DecodeError::UnsupportedVersion(99))
        );
    }

    #[test]
    fn hostile_length_prefix_does_not_allocate() {
        let mut b = sample().encode().unwrap();
        b[1..9].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(SecureFrame::decode(&b), Err(DecodeError::LengthOutOfRange));
    }

    #[test]
    fn message_id_binds_sender_epoch_boot_seq_payload() {
        let base = sample();
        let id = base.message_id();
        assert_eq!(id.len(), 64);
        let mut v = base.clone();
        v.sender_node_id = "node-b".into();
        assert_ne!(v.message_id(), id, "sender");
        let mut v = base.clone();
        v.epoch = "8".into();
        assert_ne!(v.message_id(), id, "epoch");
        let mut v = base.clone();
        v.boot_id = [4; 16];
        assert_ne!(v.message_id(), id, "boot_id");
        let mut v = base.clone();
        v.seq = 2;
        assert_ne!(v.message_id(), id, "seq");
        let mut v = base.clone();
        v.body = b"hellp".to_vec();
        assert_ne!(v.message_id(), id, "payload");
        let mut v = base;
        v.created_at_ms += 1;
        assert_eq!(v.message_id(), id);
    }
}
