//! witan `GossipEnvelope` outer codec (bincode-1.x fixint layout) and signing framing
//! for both v2 `PurePqc` (`64`-byte `SHA3-512`) and v1 `Hybrid` (`32`-byte `SHA-256`).

use crate::profile::{sha3_512_concat, CryptoDigest, CryptoProfile};
use crate::secure::codec::{put_bytes, put_u64, Reader};
use crate::secure::error::DecodeError;
use crate::secure::frame::{MAX_FRAME_BYTES, MAX_PAYLOAD_TYPE, MAX_STR_BYTES};

/// Pure-PQC v2 envelope signature context (`SHA3-512`).
pub const SIG_CTX_MESSAGE_PQC: &[u8] = b"WITAN_GOSSIP_MESSAGE_PQC_V2";
/// Hybrid v1 envelope signature context (`SHA-256`).
pub const SIG_CTX_MESSAGE: &[u8] = b"WITAN_GOSSIP_MESSAGE_V1";
/// ML-DSA-65 public key length.
pub const SIG_PK_LEN: usize = 1952;
/// ML-DSA-65 signature length.
pub const SIG_LEN: usize = 3309;
/// Upper bound of an outer envelope (payload limit + key + signature + ids).
pub const MAX_OUTER_BYTES: usize = MAX_FRAME_BYTES + 16 * 1024;

const MAX_PK_BYTES: usize = 4096;
const MAX_SIG_BYTES: usize = 8192;

/// Decoded witan envelope (`version == 2` `PurePqc` or `version == 1` `Hybrid`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OuterEnvelope {
    pub version: u8,
    pub message_id: CryptoDigest,
    pub sender_node_id: String,
    pub sender_public_key: Vec<u8>,
    pub payload_type: u8,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
    /// Unsigned (witan weakness W1): never used for security decisions here.
    pub timestamp_unix_ms: u64,
    /// Unsigned hop counter (bounded by the signed `SecureFrame::hop_limit`).
    pub ttl: u8,
}

/// Pure-PQC v2 `message_id = SHA3-512(payload_type_byte ‖ payload)` (`64` bytes).
pub fn compute_message_id_pqc(payload_type: u8, payload: &[u8]) -> [u8; 64] {
    sha3_512_concat(&[&[payload_type], payload])
}

/// Hybrid v1 `message_id = SHA-256(payload_type_byte ‖ payload)` (`32` bytes).
#[cfg(feature = "hybrid")]
pub fn compute_message_id_hybrid(payload_type: u8, payload: &[u8]) -> [u8; 32] {
    crate::profile::sha256_concat(&[&[payload_type], payload])
}

/// Profile-dispatched `message_id`.
pub fn compute_message_id_for(profile: CryptoProfile, payload_type: u8, payload: &[u8]) -> CryptoDigest {
    match profile {
        CryptoProfile::PurePqc => CryptoDigest::Sha3_512(compute_message_id_pqc(payload_type, payload)),
        #[cfg(feature = "hybrid")]
        CryptoProfile::Hybrid => CryptoDigest::Sha256(compute_message_id_hybrid(payload_type, payload)),
        #[cfg(not(feature = "hybrid"))]
        CryptoProfile::Hybrid => CryptoDigest::Sha3_512(compute_message_id_pqc(payload_type, payload)),
    }
}

/// Default (`PurePqc` `SHA3-512`) outer `message_id`.
pub fn compute_message_id(payload_type: u8, payload: &[u8]) -> CryptoDigest {
    CryptoDigest::Sha3_512(compute_message_id_pqc(payload_type, payload))
}

/// Returns the ML-DSA-65 context string for outer envelope `version`.
pub fn sig_ctx_for_outer_version(version: u8) -> Option<&'static [u8]> {
    match version {
        2 => Some(SIG_CTX_MESSAGE_PQC),
        1 => Some(SIG_CTX_MESSAGE),
        _ => None,
    }
}

/// `0x00 ‖ len(ctx) ‖ ctx ‖ msg` (witan's hand-rolled framing). `ctx.len() ≤ 255`.
pub fn tagged_message(ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    debug_assert!(ctx.len() <= 255);
    let mut t = Vec::with_capacity(2 + ctx.len() + msg.len());
    t.push(0x00);
    t.push(ctx.len() as u8);
    t.extend_from_slice(ctx);
    t.extend_from_slice(msg);
    t
}

impl OuterEnvelope {
    /// Returns the [`CryptoProfile`] implied by `self.version`.
    pub const fn profile(&self) -> Option<CryptoProfile> {
        CryptoProfile::from_wire_version(self.version)
    }

    /// `message_id_bytes ‖ payload_type_byte ‖ payload`.
    pub fn signing_input(&self) -> Vec<u8> {
        let id = self.message_id.as_bytes();
        let mut v = Vec::with_capacity(id.len() + 1 + self.payload.len());
        v.extend_from_slice(id);
        v.push(self.payload_type);
        v.extend_from_slice(&self.payload);
        v
    }

    /// Encode in witan's bincode layout.
    pub fn encode(&self) -> Vec<u8> {
        let id = self.message_id.as_bytes();
        let mut out = Vec::with_capacity(
            1 + id.len()
                + 8
                + self.sender_node_id.len()
                + 8
                + self.sender_public_key.len()
                + 4
                + 8
                + self.payload.len()
                + 8
                + self.signature.len()
                + 8
                + 1,
        );
        out.push(self.version);
        out.extend_from_slice(id);
        put_bytes(&mut out, self.sender_node_id.as_bytes());
        put_bytes(&mut out, &self.sender_public_key);
        out.extend_from_slice(&u32::from(self.payload_type).to_le_bytes());
        put_bytes(&mut out, &self.payload);
        put_bytes(&mut out, &self.signature);
        put_u64(&mut out, self.timestamp_unix_ms);
        out.push(self.ttl);
        out
    }

    /// Strict decode (bounded lengths, trailing bytes rejected).
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_OUTER_BYTES {
            return Err(DecodeError::LengthOutOfRange);
        }
        let mut r = Reader::new(bytes);
        let version = r.u8()?;
        let message_id = match version {
            2 => CryptoDigest::Sha3_512(r.array::<64>()?),
            #[cfg(feature = "hybrid")]
            1 => CryptoDigest::Sha256(r.array::<32>()?),
            _ => return Err(DecodeError::UnsupportedVersion(version)),
        };
        let sender_node_id = r.string(MAX_STR_BYTES)?;
        let sender_public_key = r.bytes(MAX_PK_BYTES)?.to_vec();
        let pt = r.u32()?;
        let payload_type = u8::try_from(pt)
            .ok()
            .filter(|p| *p <= MAX_PAYLOAD_TYPE)
            .ok_or(DecodeError::InvalidValue("payload_type"))?;
        let payload = r.bytes(MAX_FRAME_BYTES)?.to_vec();
        let signature = r.bytes(MAX_SIG_BYTES)?.to_vec();
        let timestamp_unix_ms = r.u64()?;
        let ttl = r.u8()?;
        r.finish()?;
        Ok(Self {
            version,
            message_id,
            sender_node_id,
            sender_public_key,
            payload_type,
            payload,
            signature,
            timestamp_unix_ms,
            ttl,
        })
    }
}

/// Return a copy of `envelope` with the (unsigned) `ttl` replaced.
pub fn with_ttl(envelope: &[u8], ttl: u8) -> Result<Vec<u8>, DecodeError> {
    OuterEnvelope::decode(envelope)?;
    let mut v = envelope.to_vec();
    if let Some(last) = v.last_mut() {
        *last = ttl;
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> OuterEnvelope {
        let payload = b"payload".to_vec();
        OuterEnvelope {
            version: 2,
            message_id: compute_message_id(0, &payload),
            sender_node_id: "n".into(),
            sender_public_key: vec![7; 16],
            payload_type: 0,
            payload,
            signature: vec![9; 8],
            timestamp_unix_ms: 123,
            ttl: 8,
        }
    }

    #[test]
    fn round_trip_and_ttl_is_last_byte() {
        let e = sample();
        let b = e.encode();
        assert_eq!(OuterEnvelope::decode(&b).unwrap(), e);
        assert_eq!(*b.last().unwrap(), 8);
        let patched = with_ttl(&b, 3).unwrap();
        let d = OuterEnvelope::decode(&patched).unwrap();
        assert_eq!(d.ttl, 3);
        assert_eq!(d.signature, e.signature);
        assert_eq!(d.payload, e.payload);
    }

    #[test]
    fn payload_type_is_four_bytes() {
        let b = sample().encode();
        let off = 1 + 64 + 8 + 1 + 8 + 16;
        assert_eq!(&b[off..off + 4], &[0, 0, 0, 0]);
    }

    #[test]
    fn trailing_and_truncated_rejected() {
        let mut b = sample().encode();
        assert!(OuterEnvelope::decode(&b[..b.len() - 1]).is_err());
        b.push(0);
        assert_eq!(OuterEnvelope::decode(&b), Err(DecodeError::TrailingBytes));
    }
}
