//! `SecureFrame` – the application-security layer carried **inside** witan's signed payload.
//!
//! # Wire format (version 1)
//!
//! `bincode 1.x` fixint / little-endian layout, field order fixed (spec §8.2), with
//! the strict decoder from [`crate::secure::codec`] (bounded lengths, no trailing bytes):
//!
//! | # | Field                  | Encoding                  | Rule |
//! |---|------------------------|---------------------------|------|
//! | 1 | `frame_version`        | `u8`                      | must be `1` |
//! | 2 | `network`              | `u64` len + UTF-8         | ≤ 128 B |
//! | 3 | `epoch`                | `u64` len + UTF-8         | ≤ 128 B |
//! | 4 | `subject`              | `u64` len + UTF-8         | ≤ 128 B; exact NATS subject it was published on |
//! | 5 | `payload_type`         | `u8`                      | witan payload type `0..=4` |
//! | 6 | `sender_node_id`       | `u64` len + UTF-8         | ≤ 128 B |
//! | 7 | `sender_sig_pk_sha256` | 32 raw bytes              | SHA-256 of the witan ML-DSA-65 public key |
//! | 8 | `key_epoch`            | `u64` len + UTF-8         | ≤ 128 B |
//! | 9 | `credential_digest`    | 32 raw bytes              | SHA-256 of the erand-nats credential |
//! | 10| `boot_id`              | 16 raw bytes              | random per process start |
//! | 11| `seq`                  | `u64` LE                  | ≥ 1, strictly increasing per `(sender, boot_id)` |
//! | 12| `created_at_ms`        | `u64` LE                  | signed issue time |
//! | 13| `not_after_ms`         | `u64` LE                  | signed expiry |
//! | 14| `hop_limit`            | `u8`                      | signed maximum hop count `1..=16` |
//! | 15| `enc`                  | `u8`                      | `0` plaintext, `1` sealed box (reserved) |
//! | 16| `body`                 | `u64` len + bytes         | ≤ [`MAX_BODY_BYTES`] |
//!
//! Because every variable-length field is length-prefixed and every fixed-width field has
//! a fixed size, the encoding is injective: two different frames can never encode to the
//! same bytes (`tests/properties.rs` checks `decode∘encode = id` and
//! `encode∘decode = id` for every accepted input).

use sha2::{Digest, Sha256};

use crate::secure::codec::{put_bytes, Reader};
use crate::secure::error::DecodeError;

/// `frame_version` implemented by this crate.
pub const FRAME_VERSION: u8 = 1;
/// Maximum byte length of every string field.
pub const MAX_STR_BYTES: usize = 256;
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

/// Domain-separation label for [`SecureFrame::message_id`] (WITAN_* naming decision).
pub const MESSAGE_ID_LABEL: &[u8] = b"WITAN_SECURE_FRAME_ID_V1";

/// The signed application frame (see module docs for the byte layout).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureFrame {
    pub frame_version: u8,
    pub network: String,
    pub epoch: String,
    /// Canonical `erend.` NATS subject the frame was published on.
    pub subject: String,
    pub payload_type: u8,
    pub sender_node_id: String,
    pub sender_sig_pk_sha256: [u8; 32],
    pub key_epoch: String,
    pub credential_digest: [u8; 32],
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

/// `SHA-256` fingerprint of a witan signing public key.
pub fn sig_pk_fingerprint(pk: &[u8]) -> [u8; 32] {
    Sha256::digest(pk).into()
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<(), DecodeError> {
    if s.len() > MAX_STR_BYTES {
        return Err(DecodeError::LengthOutOfRange);
    }
    put_bytes(out, s.as_bytes());
    Ok(())
}

impl SecureFrame {
    /// Canonical encoding. Fails (instead of truncating) if a field exceeds its limit.
    pub fn encode(&self) -> Result<Vec<u8>, DecodeError> {
        if self.body.len() > MAX_BODY_BYTES {
            return Err(DecodeError::LengthOutOfRange);
        }
        let mut out = Vec::with_capacity(256 + self.body.len());
        out.push(self.frame_version);
        put_str(&mut out, &self.network)?;
        put_str(&mut out, &self.epoch)?;
        put_str(&mut out, &self.subject)?;
        out.push(self.payload_type);
        put_str(&mut out, &self.sender_node_id)?;
        out.extend_from_slice(&self.sender_sig_pk_sha256);
        put_str(&mut out, &self.key_epoch)?;
        out.extend_from_slice(&self.credential_digest);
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
        if frame_version != FRAME_VERSION {
            return Err(DecodeError::UnsupportedVersion(frame_version));
        }
        let network = r.string(MAX_STR_BYTES)?;
        let epoch = r.string(MAX_STR_BYTES)?;
        let subject = r.string(MAX_STR_BYTES)?;
        let payload_type = r.u8()?;
        if payload_type > MAX_PAYLOAD_TYPE {
            return Err(DecodeError::InvalidValue("payload_type"));
        }
        let sender_node_id = r.string(MAX_STR_BYTES)?;
        let sender_sig_pk_sha256 = r.array::<32>()?;
        let key_epoch = r.string(MAX_STR_BYTES)?;
        let credential_digest = r.array::<32>()?;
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
            sender_sig_pk_sha256,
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

    /// SHA-256 of the body (the "payload digest" in the message id).
    pub fn body_digest(&self) -> [u8; 32] {
        Sha256::digest(&self.body).into()
    }

    /// Frame-level `message_id`:
    ///
    /// `SHA-256( "WITAN_SECURE_FRAME_ID_V1" ‖ len(sender)‖sender ‖ len(epoch)‖epoch ‖
    ///           boot_id ‖ seq_le ‖ SHA-256(body) )`
    ///
    /// Unique per `(sender, epoch, boot_id, seq)`; identical payloads from two senders
    /// (or two sequence numbers) give different ids (witan weakness W3). Used for the
    /// seen-cache, quorum acks and `Nats-Msg-Id`.
    pub fn message_id(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(MESSAGE_ID_LABEL);
        h.update((self.sender_node_id.len() as u64).to_le_bytes());
        h.update(self.sender_node_id.as_bytes());
        h.update((self.epoch.len() as u64).to_le_bytes());
        h.update(self.epoch.as_bytes());
        h.update(self.boot_id);
        h.update(self.seq.to_le_bytes());
        h.update(self.body_digest());
        h.finalize().into()
    }

    /// Lowercase hex of [`Self::message_id`] (the `Nats-Msg-Id` header value).
    pub fn message_id_hex(&self) -> String {
        hex::encode(self.message_id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample() -> SecureFrame {
        SecureFrame {
            frame_version: FRAME_VERSION,
            network: "testnet".into(),
            epoch: "7".into(),
            subject: "erend.testnet.7.gossip.tx".into(),
            payload_type: 0,
            sender_node_id: "node-a".into(),
            sender_sig_pk_sha256: [1; 32],
            key_epoch: "ke1".into(),
            credential_digest: [2; 32],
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
        // version, then u64-LE length 7 + "testnet"
        let b = sample().encode().unwrap();
        assert_eq!(&b[..1], &[1]);
        assert_eq!(&b[1..9], &7u64.to_le_bytes());
        assert_eq!(&b[9..16], b"testnet");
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
        b[0] = 2;
        assert_eq!(
            SecureFrame::decode(&b),
            Err(DecodeError::UnsupportedVersion(2))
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
        // Fields that are *not* part of the id do not change it.
        let mut v = base;
        v.created_at_ms += 1;
        assert_eq!(v.message_id(), id);
    }
}
