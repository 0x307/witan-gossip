//! Typed errors: one variant per rejection reason (fail closed, never `bool`).

use core::fmt;

/// Failure inside the crypto boundary (`EnvelopeSigner` / `EnvelopeVerifier`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// The envelope bytes are not a well-formed witan `GossipEnvelope`.
    Malformed(String),
    /// witan rejected the envelope because its (unsigned) `ttl` is 0.
    TtlExpired,
    /// witan rejected the envelope because its (unsigned) outer timestamp is too old.
    OuterStale,
    /// The ML-DSA-65 signature did not verify (or witan returned `false`).
    SignatureInvalid,
    /// Any other backend failure (component trap, key length, ...).
    Backend(String),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(m) => write!(f, "malformed envelope: {m}"),
            Self::TtlExpired => f.write_str("outer ttl is zero"),
            Self::OuterStale => f.write_str("outer timestamp outside witan replay window"),
            Self::SignatureInvalid => f.write_str("signature invalid"),
            Self::Backend(m) => write!(f, "crypto backend error: {m}"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Why an [`crate::secure::binding::AdmissionPolicy`] refused a signer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdmissionError {
    /// `sender_node_id` is not in the admitted set.
    NotAdmitted,
    /// The node is known but its registered key hash differs from the presented key.
    KeyMismatch,
    /// The node is known but the presented `key_epoch` is not the registered one.
    KeyEpochMismatch,
    /// The credential/registration is revoked or expired.
    Revoked,
    /// The registry/revocation source is unreachable: fail closed (spec §8.4 step 6).
    Unavailable,
    // ── WP3 (registry-backed admission); additive, `#[non_exhaustive]` ───────────────
    /// The frame's `credential_digest` does not match any registered credential of the
    /// sender (or the policy was asked without a digest).
    CredentialDigestMismatch,
    /// The registered credential has expired.
    CredentialExpired,
    /// The registered credential is not yet valid.
    CredentialNotYetValid,
    /// The credential's issuer is no longer in the trusted issuer set.
    UntrustedIssuer,
    /// The presented `key_epoch` was superseded by a newer one more than the rotation grace ago.
    KeyEpochSuperseded,
    /// The revocation list is older than its freshness bound (fail closed).
    RevocationStale,
}

impl AdmissionError {
    /// Every [`AdmissionError::code`], in declaration order (bounded metric label set).
    pub const ALL_CODES: [&'static str; 11] = [
        "not_admitted",
        "key_mismatch",
        "key_epoch_mismatch",
        "revoked",
        "unavailable",
        "credential_digest_mismatch",
        "credential_expired",
        "credential_not_yet_valid",
        "untrusted_issuer",
        "key_epoch_superseded",
        "revocation_stale",
    ];

    /// Stable snake_case code (metrics label `reason`; no secret material).
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotAdmitted => "not_admitted",
            Self::KeyMismatch => "key_mismatch",
            Self::KeyEpochMismatch => "key_epoch_mismatch",
            Self::Revoked => "revoked",
            Self::Unavailable => "unavailable",
            Self::CredentialDigestMismatch => "credential_digest_mismatch",
            Self::CredentialExpired => "credential_expired",
            Self::CredentialNotYetValid => "credential_not_yet_valid",
            Self::UntrustedIssuer => "untrusted_issuer",
            Self::KeyEpochSuperseded => "key_epoch_superseded",
            Self::RevocationStale => "revocation_stale",
        }
    }
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotAdmitted => "sender not admitted",
            Self::KeyMismatch => "signing key does not match the registered key",
            Self::KeyEpochMismatch => "key_epoch does not match the registered key epoch",
            Self::Revoked => "sender revoked or credential expired",
            Self::Unavailable => "admission source unavailable (fail closed)",
            Self::CredentialDigestMismatch => {
                "credential digest does not match a registered credential"
            }
            Self::CredentialExpired => "credential expired",
            Self::CredentialNotYetValid => "credential not yet valid",
            Self::UntrustedIssuer => "credential issuer is not trusted",
            Self::KeyEpochSuperseded => "key_epoch superseded beyond the rotation grace window",
            Self::RevocationStale => "revocation list stale (fail closed)",
        })
    }
}

impl std::error::Error for AdmissionError {}

/// Strict canonical decoding failures (`SecureFrame`, outer envelope, ack body).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Input ended before the structure did.
    Truncated,
    /// Bytes left over after the structure (non-canonical).
    TrailingBytes,
    /// A length prefix exceeds the field limit or the remaining input.
    LengthOutOfRange,
    /// A string field is not valid UTF-8.
    InvalidUtf8,
    /// A field holds a value outside its allowed set.
    InvalidValue(&'static str),
    /// Frame/ack version is not supported (no downgrade).
    UnsupportedVersion(u8),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated input"),
            Self::TrailingBytes => f.write_str("trailing bytes after structure"),
            Self::LengthOutOfRange => f.write_str("length prefix out of range"),
            Self::InvalidUtf8 => f.write_str("invalid utf-8"),
            Self::InvalidValue(w) => write!(f, "invalid value for {w}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported version {v}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Every way [`crate::secure::node::SecureNode`] can refuse to publish, deliver or forward.
///
/// Variants map 1:1 to the pipeline steps, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    // ── step 0: size gates (before any parsing / crypto) ────────────────────────
    /// Outer envelope larger than `max_envelope_bytes`.
    EnvelopeTooLarge { len: usize, max: usize },
    /// Frame bytes larger than `max_frame_bytes` (rejected *before* decode).
    FrameTooLarge { len: usize, max: usize },
    // ── step 1: outer witan verification ────────────────────────────────────────
    /// Outer envelope is malformed.
    OuterMalformed(DecodeError),
    /// Outer witan verification (version, id, signature, ...) failed.
    OuterVerifyFailed(CryptoError),
    // ── step 2: frame decode ─────────────────────────────────────────────────────
    /// `SecureFrame` could not be decoded canonically.
    FrameDecode(DecodeError),
    /// Frame version unknown (no downgrade).
    UnsupportedFrameVersion(u8),
    /// `body` exceeds the configured application limit.
    BodyTooLarge { len: usize, max: usize },
    // ── step 3: signer binding / admission ──────────────────────────────────────
    /// `SHA-256(outer.sender_public_key) != frame.sender_sig_pk_sha256`.
    SignerKeyMismatch,
    /// Outer (unsigned) `sender_node_id` differs from the signed `frame.sender_node_id`.
    SenderIdMismatch,
    /// Outer `payload_type` differs from the signed `frame.payload_type`.
    OuterPayloadTypeMismatch { outer: u8, frame: u8 },
    /// Admission policy refused the signer.
    Unadmitted(AdmissionError),
    // ── step 4: network / epoch ─────────────────────────────────────────────────
    /// `frame.network` differs from the local network.
    NetworkMismatch,
    /// `frame.epoch` differs from the local epoch.
    EpochMismatch { expected: String, got: String },
    // ── step 5: signed time window ──────────────────────────────────────────────
    /// `not_after < created_at` or lifetime above `max_lifetime_ms`.
    LifetimeInvalid,
    /// `now > not_after_ms`.
    Expired,
    /// `created_at_ms` is beyond `now + clock_skew_ms`.
    FutureDated,
    /// `created_at_ms` is older than `now - replay_window_ms` (e.g. re-stamped replay).
    Stale,
    // ── step 6: subject binding ─────────────────────────────────────────────────
    /// The delivered subject is not a valid `erend.` subject.
    SubjectInvalid,
    /// `frame.subject` differs from the delivered subject (cross-subject replay).
    SubjectMismatch,
    /// `payload_type`/network/epoch/sender is inconsistent with the subject.
    SubjectBindingViolation(&'static str),
    // ── step 6b: hop handling ───────────────────────────────────────────────────
    /// Outer `ttl` is 0, above the signed `hop_limit`, or the frame can no longer be forwarded.
    HopLimitExceeded { ttl: u8, hop_limit: u8 },
    // ── step 7: replay window ───────────────────────────────────────────────────
    /// `seq == 0`.
    SeqZero,
    /// `seq` already accepted for this `(sender, boot_id)`.
    ReplayedSeq,
    /// `seq` older than the sliding window, or implausibly far ahead.
    SeqOutOfWindow,
    /// New `boot_id` whose `created_at_ms` does not exceed every frame of the previous boot.
    StaleBoot,
    // ── step 8: seen-cache ──────────────────────────────────────────────────────
    /// `message_id` already in the seen-cache.
    DuplicateMessage,
    // ── publish side ────────────────────────────────────────────────────────────
    /// Local publish request is invalid (e.g. subject/network mismatch, body too large).
    InvalidPublish(&'static str),
    /// The signer failed.
    SignFailed(CryptoError),
    /// 2^64 sequence numbers consumed.
    SeqExhausted,
    /// WP5: the identity binding (credential) this node publishes under has expired without a
    /// refresh (`IdentityBinding::valid_until_ms`): publishing fails closed.
    IdentityExpired,
}

impl Error {
    /// Stable, low-cardinality machine code (used as metric label and audit log key).
    pub fn code(&self) -> &'static str {
        match self {
            Self::EnvelopeTooLarge { .. } => "envelope_too_large",
            Self::FrameTooLarge { .. } => "frame_too_large",
            Self::OuterMalformed(_) => "outer_malformed",
            Self::OuterVerifyFailed(_) => "outer_verify_failed",
            Self::FrameDecode(_) => "frame_decode",
            Self::UnsupportedFrameVersion(_) => "unsupported_frame_version",
            Self::BodyTooLarge { .. } => "body_too_large",
            Self::SignerKeyMismatch => "signer_key_mismatch",
            Self::SenderIdMismatch => "sender_id_mismatch",
            Self::OuterPayloadTypeMismatch { .. } => "outer_payload_type_mismatch",
            Self::Unadmitted(_) => "unadmitted_signer",
            Self::NetworkMismatch => "network_mismatch",
            Self::EpochMismatch { .. } => "epoch_mismatch",
            Self::LifetimeInvalid => "lifetime_invalid",
            Self::Expired => "expired",
            Self::FutureDated => "future_dated",
            Self::Stale => "stale",
            Self::SubjectInvalid => "subject_invalid",
            Self::SubjectMismatch => "subject_mismatch",
            Self::SubjectBindingViolation(_) => "subject_binding_violation",
            Self::HopLimitExceeded { .. } => "hop_limit_exceeded",
            Self::SeqZero => "seq_zero",
            Self::ReplayedSeq => "replayed_seq",
            Self::SeqOutOfWindow => "seq_out_of_window",
            Self::StaleBoot => "stale_boot",
            Self::DuplicateMessage => "duplicate_message",
            Self::InvalidPublish(_) => "invalid_publish",
            Self::SignFailed(_) => "sign_failed",
            Self::SeqExhausted => "seq_exhausted",
            Self::IdentityExpired => "identity_expired",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EnvelopeTooLarge { len, max } => write!(f, "envelope too large: {len} > {max}"),
            Self::FrameTooLarge { len, max } => write!(f, "frame too large: {len} > {max}"),
            Self::OuterMalformed(e) => write!(f, "outer envelope malformed: {e}"),
            Self::OuterVerifyFailed(e) => write!(f, "outer verification failed: {e}"),
            Self::FrameDecode(e) => write!(f, "frame decode failed: {e}"),
            Self::UnsupportedFrameVersion(v) => write!(f, "unsupported frame version {v}"),
            Self::BodyTooLarge { len, max } => write!(f, "body too large: {len} > {max}"),
            Self::SignerKeyMismatch => f.write_str("signer key does not match frame sender"),
            Self::SenderIdMismatch => f.write_str("outer sender id differs from signed sender id"),
            Self::OuterPayloadTypeMismatch { outer, frame } => {
                write!(
                    f,
                    "outer payload_type {outer} != frame payload_type {frame}"
                )
            }
            Self::Unadmitted(e) => write!(f, "signer not admitted: {e}"),
            Self::NetworkMismatch => f.write_str("network mismatch"),
            Self::EpochMismatch { expected, got } => {
                write!(f, "epoch mismatch: expected `{expected}`, got `{got}`")
            }
            Self::LifetimeInvalid => f.write_str("invalid frame lifetime"),
            Self::Expired => f.write_str("frame expired"),
            Self::FutureDated => f.write_str("frame is future-dated"),
            Self::Stale => f.write_str("frame older than the replay window"),
            Self::SubjectInvalid => f.write_str("invalid subject"),
            Self::SubjectMismatch => f.write_str("frame subject differs from delivered subject"),
            Self::SubjectBindingViolation(w) => write!(f, "subject binding violation: {w}"),
            Self::HopLimitExceeded { ttl, hop_limit } => {
                write!(
                    f,
                    "hop limit exceeded (ttl {ttl}, signed hop_limit {hop_limit})"
                )
            }
            Self::SeqZero => f.write_str("seq 0 is invalid"),
            Self::ReplayedSeq => f.write_str("replayed sequence number"),
            Self::SeqOutOfWindow => f.write_str("sequence number outside the replay window"),
            Self::StaleBoot => f.write_str("new boot_id is not newer than the previous boot"),
            Self::DuplicateMessage => f.write_str("duplicate message_id"),
            Self::InvalidPublish(w) => write!(f, "invalid publish request: {w}"),
            Self::SignFailed(e) => write!(f, "signing failed: {e}"),
            Self::SeqExhausted => f.write_str("sequence space exhausted"),
            Self::IdentityExpired => f.write_str(
                "identity binding (credential) expired without refresh; publishing stopped",
            ),
        }
    }
}

impl std::error::Error for Error {}

/// Quorum/ack collection failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuorumError {
    /// The admitted set is empty.
    EmptyAdmittedSet,
    /// Threshold is 0 or exceeds the admitted set size.
    InvalidThreshold { required: usize, n: usize },
    /// Ack frame is not on the expected `control.quorum.reply.{id}.{node}` subject.
    WrongSubject,
    /// Ack body malformed.
    BadBody(DecodeError),
    /// Ack refers to a different message than the tracked one.
    WrongMessage,
    /// Ack signer is not in the admitted set the quorum was opened over.
    NotAdmitted,
    /// This signer already acked (duplicate ignored, count unchanged).
    DuplicateAck,
}

impl fmt::Display for QuorumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyAdmittedSet => f.write_str("admitted set is empty"),
            Self::InvalidThreshold { required, n } => {
                write!(f, "invalid threshold {required} of {n}")
            }
            Self::WrongSubject => f.write_str("ack not on the expected reply subject"),
            Self::BadBody(e) => write!(f, "ack body invalid: {e}"),
            Self::WrongMessage => f.write_str("ack is for a different message"),
            Self::NotAdmitted => f.write_str("ack signer not in the admitted set"),
            Self::DuplicateAck => f.write_str("duplicate ack from the same signer"),
        }
    }
}

impl std::error::Error for QuorumError {}
