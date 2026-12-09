//! **Historical / catch-up verification** (WP6, spec §18): a mode that is *separate from and
//! never usable for* the live path.
//!
//! Frames replayed from JetStream are old by construction. The live pipeline
//! ([`crate::secure::node::SecureNode::receive`]) rejects them twice: witan's own outer 30 s age check
//! (unsigned timestamp, cannot be disabled inside the component) and the signed
//! `created_at`/`not_after` window. Catch-up therefore needs its own verifier:
//!
//! | Live (`SecureNode::receive`)                      | Historical ([`HistoricalVerifier::verify`]) |
//! |---------------------------------------------------|---------------------------------------------|
//! | outer verify through witan (age-checked, 30 s)    | **native** outer verify: signature + id + version + size, **no age** ([`OuterSignatureVerifier`]) |
//! | `now ≤ not_after`, `now − created ≤ 30 s`         | bounded historical window `now − created ≤ max_age_ms`, `created ≤ now + skew`, sane lifetime |
//! | admission at `now`                                | admission **as of the frame's time** ([`HistoricalAdmission`]) |
//! | per-`(sender, boot)` replay window + seen-cache   | same replay window + a long-lived seen-cache + **stream-sequence cursor per stream** |
//! | result: `Delivered` → `VerifiedFrame`             | result: [`HistoricalFrame`] (a different, sealed type) |
//!
//! Additional checks that only exist here: the JetStream *storage time* of the message must not
//! precede the frame's `created_at` (+skew) and must not trail it by more than
//! `max_store_delay_ms` — so an operator/broker cannot re-inject a captured old frame into the
//! stream and have it accepted as fresh history.
//!
//! # Structural separation (like `VerifiedFrame`)
//!
//! `HistoricalFrame` has private fields, is `#[non_exhaustive]`, carries a seal from a private
//! module, and is only produced by [`HistoricalVerifier::verify`]. It does not convert into a
//! `Delivered`/`VerifiedFrame`, and the verifier's crypto type does not implement
//! [`crate::secure::crypto::EnvelopeVerifier`], so it cannot be plugged into `SecureNode` either.
//!
//! ```compile_fail
//! // fields are private: no struct expression outside this crate
//! use witan::secure::historical::{HistoricalFrame, StreamPosition};
//! fn forge(f: witan::secure::SecureFrame) -> HistoricalFrame {
//!     HistoricalFrame { frame: f, message_id: [0; 32], wire_message_id: [0; 32],
//!         position: StreamPosition { stream: String::new(), seq: 1, stored_at_ms: None } }
//! }
//! ```
//!
//! ```compile_fail,E0603
//! // the seal lives in a private module
//! use witan::secure::historical::seal::Seal;
//! ```
//!
//! ```compile_fail,E0624
//! // the constructor is private
//! use witan::secure::historical::{HistoricalFrame, StreamPosition};
//! fn forge(f: witan::secure::SecureFrame) -> HistoricalFrame {
//!     HistoricalFrame::new(f, [0; 32], [0; 32],
//!         StreamPosition { stream: String::new(), seq: 1, stored_at_ms: None })
//! }
//! ```
//!
//! ```compile_fail,E0308
//! // a HistoricalFrame is not a live `Delivered`
//! use witan::secure::{historical::HistoricalFrame, Delivered};
//! fn live_handler(_d: Delivered) {}
//! fn misuse(h: HistoricalFrame) { live_handler(h) }
//! ```
//!
//! ```compile_fail,E0277
//! // the historical outer verifier cannot be the crypto of a live `SecureNode`
//! use witan::secure::{EnvelopeVerifier, native::NativeOuterVerifier};
//! fn live_crypto<T: EnvelopeVerifier>() {}
//! fn misuse() { live_crypto::<NativeOuterVerifier>() }
//! ```

use std::collections::HashMap;

use sha2::{Digest, Sha256};

use crate::secure::crypto::OuterSignatureVerifier;
use crate::secure::error::{AdmissionError, CryptoError, DecodeError, Error};
use crate::secure::frame::{SecureFrame, MAX_BODY_BYTES, MAX_FRAME_BYTES};
use crate::secure::outer::{OuterEnvelope, MAX_OUTER_BYTES};
use crate::secure::replay::ReplayTracker;
use crate::secure::seen::SeenCache;
use crate::secure::subject_bind;

mod seal {
    /// Zero-sized proof that the value came out of [`super::HistoricalVerifier::verify`].
    #[derive(Debug, Clone)]
    pub struct Seal(());

    impl Seal {
        pub(super) fn new() -> Self {
            Seal(())
        }
    }
}

/// Where a replayed message sits in its JetStream stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamPosition {
    /// Stream name.
    pub stream: String,
    /// Stream sequence number (strictly increasing per stream).
    pub seq: u64,
    /// Server-side storage time (ms since the Unix epoch), if known.
    pub stored_at_ms: Option<u64>,
}

/// Admission query "was this sender admitted *at that time*?".
#[derive(Debug, Clone)]
pub struct AsOfQuery<'a> {
    pub sender_node_id: &'a str,
    pub sig_pk_sha256: &'a [u8; 32],
    pub key_epoch: &'a str,
    pub credential_digest: &'a [u8; 32],
    /// The frame's signed `created_at_ms`: the credential must have been valid then.
    pub created_at_ms: u64,
    /// `max(created_at, stored_at)`: the signer must not have been revoked at or before this.
    pub observed_at_ms: u64,
    /// Current time (the revocation list must be loaded and fresh *now*; fail closed).
    pub now_ms: u64,
}

/// Admission as of a past instant (credential valid at `created_at_ms`, not revoked at or before
/// `observed_at_ms`). Must fail closed.
pub trait HistoricalAdmission {
    fn admit_as_of(&self, q: &AsOfQuery<'_>) -> Result<(), AdmissionError>;
}

/// Configuration of the historical verifier.
#[derive(Debug, Clone)]
pub struct HistoricalConfig {
    /// Local network (`frame.network` must equal it).
    pub network: String,
    /// Epochs whose frames are accepted (must not be empty: nothing is accepted otherwise).
    pub allowed_epochs: Vec<String>,
    /// Bounded historical window: `now − created_at ≤ max_age_ms` (default 24 h = stream `max_age`).
    pub max_age_ms: u64,
    /// Future side: `created_at − now ≤ clock_skew_ms` (default 30 s).
    pub clock_skew_ms: u64,
    /// Largest accepted `not_after − created_at` (default 120 s).
    pub max_lifetime_ms: u64,
    /// `stored_at − created_at` must be ≤ this (default 120 s) when the storage time is known.
    pub max_store_delay_ms: u64,
    pub max_body_bytes: usize,
    pub max_envelope_bytes: usize,
    pub max_frame_bytes: usize,
    pub seq_window: usize,
    pub max_seq_gap: u64,
    pub max_tracked_senders: usize,
    /// Capacity of the long-lived duplicate cache.
    pub seen_capacity: usize,
}

impl HistoricalConfig {
    pub fn new(network: impl Into<String>, allowed_epochs: Vec<String>) -> Self {
        Self {
            network: network.into(),
            allowed_epochs,
            max_age_ms: 24 * 60 * 60 * 1000,
            clock_skew_ms: 30_000,
            max_lifetime_ms: 120_000,
            max_store_delay_ms: 120_000,
            max_body_bytes: MAX_BODY_BYTES,
            max_envelope_bytes: MAX_OUTER_BYTES,
            max_frame_bytes: MAX_FRAME_BYTES,
            seq_window: 1024,
            max_seq_gap: 1_000_000,
            max_tracked_senders: 4096,
            seen_capacity: 262_144,
        }
    }
}

/// A frame that passed the **historical** pipeline. Not a `Delivered`, not a `VerifiedFrame`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct HistoricalFrame {
    frame: SecureFrame,
    message_id: [u8; 32],
    wire_message_id: [u8; 32],
    position: StreamPosition,
    _seal: seal::Seal,
}

impl HistoricalFrame {
    fn new(
        frame: SecureFrame,
        message_id: [u8; 32],
        wire_message_id: [u8; 32],
        position: StreamPosition,
    ) -> Self {
        Self {
            frame,
            message_id,
            wire_message_id,
            position,
            _seal: seal::Seal::new(),
        }
    }

    pub fn frame(&self) -> &SecureFrame {
        &self.frame
    }
    pub fn body(&self) -> &[u8] {
        &self.frame.body
    }
    pub fn subject(&self) -> &str {
        &self.frame.subject
    }
    /// Frame-level id (`Nats-Msg-Id`).
    pub fn message_id(&self) -> [u8; 32] {
        self.message_id
    }
    pub fn wire_message_id(&self) -> [u8; 32] {
        self.wire_message_id
    }
    pub fn position(&self) -> &StreamPosition {
        &self.position
    }
}

/// Every way the historical pipeline refuses a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HistoricalError {
    EnvelopeTooLarge {
        len: usize,
        max: usize,
    },
    OuterMalformed(DecodeError),
    OuterVerifyFailed(CryptoError),
    FrameTooLarge {
        len: usize,
        max: usize,
    },
    FrameDecode(DecodeError),
    UnsupportedFrameVersion(u8),
    SignerKeyMismatch,
    SenderIdMismatch,
    OuterPayloadTypeMismatch,
    NetworkMismatch,
    EpochNotAllowed(String),
    LifetimeInvalid,
    FutureDated,
    /// Older than the bounded historical window.
    OutsideHistoricalWindow,
    /// The stream stored the message *before* the frame claims to have been created.
    StoredBeforeCreated,
    /// The stream stored the message long after the frame's creation (re-injection).
    StoredTooLate,
    /// Subject binding / replay-window violation (the live pipeline's typed error).
    Pipeline(Error),
    /// Admission as of the frame's time failed.
    Unadmitted(AdmissionError),
    HopLimitExceeded,
    /// Stream sequence did not increase over the last accepted one of that stream.
    StreamSeqNotIncreasing {
        last: u64,
        got: u64,
    },
    DuplicateMessage,
}

impl HistoricalError {
    /// Stable low-cardinality code (metrics / audit).
    pub fn code(&self) -> &'static str {
        match self {
            Self::EnvelopeTooLarge { .. } => "h_envelope_too_large",
            Self::OuterMalformed(_) => "h_outer_malformed",
            Self::OuterVerifyFailed(_) => "h_outer_verify_failed",
            Self::FrameTooLarge { .. } => "h_frame_too_large",
            Self::FrameDecode(_) => "h_frame_decode",
            Self::UnsupportedFrameVersion(_) => "h_unsupported_frame_version",
            Self::SignerKeyMismatch => "h_signer_key_mismatch",
            Self::SenderIdMismatch => "h_sender_id_mismatch",
            Self::OuterPayloadTypeMismatch => "h_outer_payload_type_mismatch",
            Self::NetworkMismatch => "h_network_mismatch",
            Self::EpochNotAllowed(_) => "h_epoch_not_allowed",
            Self::LifetimeInvalid => "h_lifetime_invalid",
            Self::FutureDated => "h_future_dated",
            Self::OutsideHistoricalWindow => "h_outside_window",
            Self::StoredBeforeCreated => "h_stored_before_created",
            Self::StoredTooLate => "h_stored_too_late",
            Self::Pipeline(e) => e.code(),
            Self::Unadmitted(_) => "h_unadmitted",
            Self::HopLimitExceeded => "h_hop_limit",
            Self::StreamSeqNotIncreasing { .. } => "h_stream_seq_not_increasing",
            Self::DuplicateMessage => "h_duplicate_message",
        }
    }
}

impl core::fmt::Display for HistoricalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "historical verification failed: {self:?}")
    }
}

impl std::error::Error for HistoricalError {}

/// Counters (accepted / rejected by code) for operators and tests.
#[derive(Debug, Default, Clone)]
pub struct HistoricalStats {
    pub accepted: u64,
    pub rejected: HashMap<&'static str, u64>,
}

impl HistoricalStats {
    pub fn rejected_total(&self) -> u64 {
        self.rejected.values().sum()
    }
}

/// The historical verifier. Owns its replay / dedup / stream-cursor state, **independent** of any
/// live `SecureNode` (use [`HistoricalVerifier::note_live`] to tell it what the live path already
/// delivered).
pub struct HistoricalVerifier<O, A> {
    cfg: HistoricalConfig,
    outer: O,
    admission: A,
    replay: ReplayTracker,
    seen: SeenCache,
    cursors: HashMap<String, u64>,
    stats: HistoricalStats,
}

impl<O, A> core::fmt::Debug for HistoricalVerifier<O, A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HistoricalVerifier")
            .field("network", &self.cfg.network)
            .field("cursors", &self.cursors)
            .finish_non_exhaustive()
    }
}

impl<O: OuterSignatureVerifier, A: HistoricalAdmission> HistoricalVerifier<O, A> {
    pub fn new(cfg: HistoricalConfig, outer: O, admission: A) -> Self {
        let replay = ReplayTracker::new(cfg.seq_window, cfg.max_seq_gap, cfg.max_tracked_senders);
        // dedup entries live as long as the historical window
        let seen = SeenCache::new(
            cfg.seen_capacity,
            cfg.max_age_ms.saturating_add(cfg.max_lifetime_ms),
        );
        Self {
            cfg,
            outer,
            admission,
            replay,
            seen,
            cursors: HashMap::new(),
            stats: HistoricalStats::default(),
        }
    }

    pub fn config(&self) -> &HistoricalConfig {
        &self.cfg
    }

    pub fn stats(&self) -> &HistoricalStats {
        &self.stats
    }

    pub fn admission(&self) -> &A {
        &self.admission
    }

    /// Last accepted stream sequence of `stream` (0 = none).
    pub fn cursor(&self, stream: &str) -> u64 {
        self.cursors.get(stream).copied().unwrap_or(0)
    }

    /// Record a message id the **live** path already delivered, so catch-up does not deliver it
    /// again (duplicate suppression at the live/historical boundary).
    pub fn note_live(&mut self, message_id: [u8; 32], now_ms: u64) {
        self.seen.insert(message_id, now_ms);
    }

    /// `true` if `message_id` was already delivered (live or historical).
    pub fn already_delivered(&mut self, message_id: &[u8; 32], now_ms: u64) -> bool {
        self.seen.contains(message_id, now_ms)
    }

    /// Verify one replayed message. State changes only when every check passed.
    pub fn verify(
        &mut self,
        position: StreamPosition,
        delivered_subject: &str,
        envelope: &[u8],
        now_ms: u64,
    ) -> Result<HistoricalFrame, HistoricalError> {
        match self.verify_inner(position, delivered_subject, envelope, now_ms) {
            Ok(f) => {
                self.stats.accepted += 1;
                Ok(f)
            }
            Err(e) => {
                *self.stats.rejected.entry(e.code()).or_insert(0) += 1;
                Err(e)
            }
        }
    }

    fn verify_inner(
        &mut self,
        position: StreamPosition,
        delivered_subject: &str,
        envelope: &[u8],
        now_ms: u64,
    ) -> Result<HistoricalFrame, HistoricalError> {
        use HistoricalError as E;
        // 0. size gate
        if envelope.len() > self.cfg.max_envelope_bytes {
            return Err(E::EnvelopeTooLarge {
                len: envelope.len(),
                max: self.cfg.max_envelope_bytes,
            });
        }
        // 1. outer: strict decode + NATIVE signature/id verification (no age check)
        let outer = OuterEnvelope::decode(envelope).map_err(E::OuterMalformed)?;
        self.outer
            .verify_outer(&outer)
            .map_err(E::OuterVerifyFailed)?;
        if outer.ttl == 0 {
            return Err(E::HopLimitExceeded);
        }
        // 2. frame
        if outer.payload.len() > self.cfg.max_frame_bytes {
            return Err(E::FrameTooLarge {
                len: outer.payload.len(),
                max: self.cfg.max_frame_bytes,
            });
        }
        let frame = SecureFrame::decode_with_limit(&outer.payload, self.cfg.max_body_bytes)
            .map_err(|e| match e {
                DecodeError::UnsupportedVersion(v) => E::UnsupportedFrameVersion(v),
                other => E::FrameDecode(other),
            })?;
        // 3. signer ⇄ sender binding
        let fingerprint: [u8; 32] = Sha256::digest(&outer.sender_public_key).into();
        if fingerprint != frame.sender_sig_pk_sha256 {
            return Err(E::SignerKeyMismatch);
        }
        if outer.sender_node_id != frame.sender_node_id {
            return Err(E::SenderIdMismatch);
        }
        if outer.payload_type != frame.payload_type {
            return Err(E::OuterPayloadTypeMismatch);
        }
        // 4. network / epoch
        if frame.network != self.cfg.network {
            return Err(E::NetworkMismatch);
        }
        if !self.cfg.allowed_epochs.contains(&frame.epoch) {
            return Err(E::EpochNotAllowed(frame.epoch.clone()));
        }
        // 5. bounded historical time window (signed timestamps)
        match frame.not_after_ms.checked_sub(frame.created_at_ms) {
            Some(l) if l <= self.cfg.max_lifetime_ms => {}
            _ => return Err(E::LifetimeInvalid),
        }
        if frame.created_at_ms > now_ms.saturating_add(self.cfg.clock_skew_ms) {
            return Err(E::FutureDated);
        }
        if now_ms.saturating_sub(frame.created_at_ms) > self.cfg.max_age_ms {
            return Err(E::OutsideHistoricalWindow);
        }
        // 5b. storage-time cross-check (a broker cannot re-inject old frames as fresh history)
        let mut observed = frame.created_at_ms;
        if let Some(stored) = position.stored_at_ms {
            if stored.saturating_add(self.cfg.clock_skew_ms) < frame.created_at_ms {
                return Err(E::StoredBeforeCreated);
            }
            if stored.saturating_sub(frame.created_at_ms) > self.cfg.max_store_delay_ms {
                return Err(E::StoredTooLate);
            }
            observed = observed.max(stored);
        }
        // 6. subject binding against the subject the stream stored it under
        subject_bind::check_binding(&frame, delivered_subject).map_err(E::Pipeline)?;
        // 7. admission AS OF the frame's time
        self.admission
            .admit_as_of(&AsOfQuery {
                sender_node_id: &frame.sender_node_id,
                sig_pk_sha256: &fingerprint,
                key_epoch: &frame.key_epoch,
                credential_digest: &frame.credential_digest,
                created_at_ms: frame.created_at_ms,
                observed_at_ms: observed,
                now_ms,
            })
            .map_err(E::Unadmitted)?;
        // 8. hop limit
        if outer.ttl > frame.hop_limit {
            return Err(E::HopLimitExceeded);
        }
        // 9. stream-sequence order
        let last = self.cursors.get(&position.stream).copied().unwrap_or(0);
        if position.seq <= last {
            return Err(E::StreamSeqNotIncreasing {
                last,
                got: position.seq,
            });
        }
        // 10. per-(sender, boot) replay window, then duplicate cache
        let decision = self
            .replay
            .check(
                &frame.sender_node_id,
                &frame.boot_id,
                frame.seq,
                frame.created_at_ms,
            )
            .map_err(E::Pipeline)?;
        let message_id = frame.message_id();
        if self.seen.contains(&message_id, now_ms) {
            return Err(E::DuplicateMessage);
        }
        // 11. commit
        self.replay.commit(
            &frame.sender_node_id,
            &frame.boot_id,
            frame.seq,
            frame.created_at_ms,
            decision,
        );
        self.seen.insert(message_id, now_ms);
        self.cursors.insert(position.stream.clone(), position.seq);
        Ok(HistoricalFrame::new(
            frame,
            message_id,
            outer.message_id,
            position,
        ))
    }
}
