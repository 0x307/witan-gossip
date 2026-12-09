//! [`SecureNode`]: the publish / receive / forward pipeline.
//!
//! # Receive pipeline (normative order; first failure ⇒ typed [`Error`], never delivered)
//!
//! | # | Step | Error |
//! |---|------|-------|
//! | 0 | outer size gate | `EnvelopeTooLarge` |
//! | 1 | outer witan verify (`EnvelopeVerifier`) | `OuterVerifyFailed`, `HopLimitExceeded` (outer ttl 0) |
//! | 2 | decode outer, size-gate payload, decode `SecureFrame` | `OuterMalformed`, `FrameTooLarge`, `FrameDecode`, `UnsupportedFrameVersion` |
//! | 3 | signer key ⇄ frame sender, then admission | `SignerKeyMismatch`, `SenderIdMismatch`, `OuterPayloadTypeMismatch`, `Unadmitted` |
//! | 4 | network, epoch | `NetworkMismatch`, `EpochMismatch` |
//! | 5 | signed two-sided time window | `LifetimeInvalid`, `Expired`, `FutureDated`, `Stale` |
//! | 6 | subject binding | `SubjectMismatch`, `SubjectInvalid`, `SubjectBindingViolation` |
//! | 7 | hop limit (outer ttl ≤ signed hop_limit) | `HopLimitExceeded` |
//! | 8 | replay window per `(sender, boot_id)` | `SeqZero`, `ReplayedSeq`, `SeqOutOfWindow`, `StaleBoot` |
//! | 9 | seen-cache | `DuplicateMessage` |
//! | 10| commit (replay window + seen-cache) and deliver | – |
//!
//! State is only mutated in step 10, after every check passed.
//!
//! # Hop handling
//!
//! Re-forwarders must not touch signed fields. The unsigned witan `ttl` is the hop counter:
//! the publisher sets `ttl = hop_limit` (signed, inside the frame); each forwarder lowers
//! it by one with [`SecureNode::forward`]; receivers reject `ttl == 0` or `ttl > hop_limit`
//! (a relay cannot *raise* the budget beyond what the signer authorised). A frame with
//! `ttl == 1` is still delivered but is not forwarded any further.

use sha2::{Digest, Sha256};

use crate::secure::binding::AdmissionPolicy;
use crate::secure::crypto::{EnvelopeSigner, EnvelopeVerifier};
use crate::secure::error::{CryptoError, DecodeError, Error};
use crate::secure::frame::{
    SecureFrame, ENC_PLAINTEXT, FRAME_VERSION, MAX_BODY_BYTES, MAX_FRAME_BYTES, MAX_HOP_LIMIT,
};
use crate::secure::metrics::{Event, Metrics, NoopMetrics};
use crate::secure::outer::{with_ttl, OuterEnvelope, MAX_OUTER_BYTES};
use crate::secure::replay::ReplayTracker;
use crate::secure::seen::{SeenCache, DEFAULT_SEEN_CAPACITY, DEFAULT_SEEN_TTL_MS};
use crate::secure::subject_bind::{self, SubjectKind};

/// Node configuration (defaults follow spec §8).
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// Local network name (must equal `frame.network`).
    pub network: String,
    /// Local consensus epoch label (must equal `frame.epoch`).
    pub epoch: String,
    /// Sender's `key_epoch` placed in published frames.
    pub key_epoch: String,
    /// SHA-256 of the erand-nats credential used for the NATS connection.
    pub credential_digest: [u8; 32],
    /// Signed hop limit for published frames (`1..=16`, default 8 = witan's default ttl).
    pub hop_limit: u8,
    /// Lifetime of published frames (`not_after = created_at + this`), default 60 s.
    pub frame_lifetime_ms: u64,
    /// Largest accepted `not_after − created_at`, default 120 000 (JetStream window).
    pub max_lifetime_ms: u64,
    /// Past side of the time window: `now − created_at ≤` this. Default 30 000.
    pub replay_window_ms: u64,
    /// Future side of the time window (clock skew): `created_at − now ≤` this. Default 30 000.
    pub clock_skew_ms: u64,
    /// Application body limit.
    pub max_body_bytes: usize,
    /// Outer envelope size gate (before any parsing).
    pub max_envelope_bytes: usize,
    /// Encoded frame size gate (before frame decoding).
    pub max_frame_bytes: usize,
    /// Sliding replay window in sequence numbers (default 1024).
    pub seq_window: usize,
    /// Largest accepted forward jump of `seq` over the high-water mark.
    pub max_seq_gap: u64,
    /// Max number of senders tracked by the replay tracker.
    pub max_tracked_senders: usize,
    /// Seen-cache capacity.
    pub seen_capacity: usize,
    /// Seen-cache TTL (default 60 s).
    pub seen_ttl_ms: u64,
}

impl NodeConfig {
    pub fn new(network: impl Into<String>, epoch: impl Into<String>) -> Self {
        Self {
            network: network.into(),
            epoch: epoch.into(),
            key_epoch: "ephemeral-runtime".into(),
            credential_digest: [0; 32],
            hop_limit: 8,
            frame_lifetime_ms: 60_000,
            max_lifetime_ms: 120_000,
            replay_window_ms: 30_000,
            clock_skew_ms: 30_000,
            max_body_bytes: MAX_BODY_BYTES,
            max_envelope_bytes: MAX_OUTER_BYTES,
            max_frame_bytes: MAX_FRAME_BYTES,
            seq_window: 1024,
            max_seq_gap: 1_000_000,
            max_tracked_senders: 4096,
            seen_capacity: DEFAULT_SEEN_CAPACITY,
            seen_ttl_ms: DEFAULT_SEEN_TTL_MS,
        }
    }
}

/// The credential-derived part of a node's published identity (WP5).
///
/// `key_epoch` is the **subject's** key epoch (spec §17: the epoch of the signing key the
/// credential names, *not* the issuer's); `credential_digest` is `SHA-256` of the credential the
/// node connects with. `valid_until_ms` is the credential expiry: once `now ≥ valid_until_ms`
/// publishing fails closed with [`Error::IdentityExpired`] until the binding is updated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityBinding {
    pub key_epoch: String,
    pub credential_digest: [u8; 32],
    pub valid_until_ms: Option<u64>,
}

/// A frame that passed the whole pipeline. Can only be created by [`SecureNode::receive`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Delivered {
    pub frame: SecureFrame,
    /// Frame-level id (seen-cache / ack / `Nats-Msg-Id` key).
    pub message_id: [u8; 32],
    /// witan's outer id `SHA-256(payload_type ‖ bincode(frame))`.
    pub wire_message_id: [u8; 32],
    /// Remaining hop budget (outer, unsigned `ttl`) at delivery.
    pub ttl: u8,
}

impl Delivered {
    /// Hops this envelope has already travelled (`hop_limit − ttl`).
    pub fn hops_taken(&self) -> u8 {
        self.frame.hop_limit - self.ttl
    }
}

/// Result of [`SecureNode::publish`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// Bytes to put on the wire (a witan `GossipEnvelope`).
    pub envelope: Vec<u8>,
    pub message_id: [u8; 32],
    pub frame: SecureFrame,
}

impl Published {
    /// `Nats-Msg-Id` header value (`hex(message_id)`).
    pub fn nats_msg_id(&self) -> String {
        hex::encode(self.message_id)
    }
}

/// See module docs.
pub struct SecureNode<C, A, M = NoopMetrics> {
    crypto: C,
    admission: A,
    cfg: NodeConfig,
    metrics: M,
    boot_id: [u8; 16],
    next_seq: u64,
    replay: ReplayTracker,
    seen: SeenCache,
    /// WP5: publishing is refused at/after this instant (credential expiry).
    valid_until_ms: Option<u64>,
}

impl<C, A, M> core::fmt::Debug for SecureNode<C, A, M> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecureNode")
            .field("network", &self.cfg.network)
            .field("epoch", &self.cfg.epoch)
            .field("next_seq", &self.next_seq)
            .finish_non_exhaustive()
    }
}

impl<C, A: AdmissionPolicy> SecureNode<C, A, NoopMetrics> {
    pub fn new(crypto: C, admission: A, cfg: NodeConfig, boot_id: [u8; 16]) -> Self {
        Self::with_metrics(crypto, admission, cfg, boot_id, NoopMetrics)
    }
}

impl<C, A: AdmissionPolicy, M: Metrics> SecureNode<C, A, M> {
    pub fn with_metrics(
        crypto: C,
        admission: A,
        cfg: NodeConfig,
        boot_id: [u8; 16],
        metrics: M,
    ) -> Self {
        let replay = ReplayTracker::new(cfg.seq_window, cfg.max_seq_gap, cfg.max_tracked_senders);
        let seen = SeenCache::new(cfg.seen_capacity, cfg.seen_ttl_ms);
        Self {
            crypto,
            admission,
            cfg,
            metrics,
            boot_id,
            next_seq: 1,
            replay,
            seen,
            valid_until_ms: None,
        }
    }

    pub fn config(&self) -> &NodeConfig {
        &self.cfg
    }

    /// The binding frames are currently published under.
    pub fn identity_binding(&self) -> IdentityBinding {
        IdentityBinding {
            key_epoch: self.cfg.key_epoch.clone(),
            credential_digest: self.cfg.credential_digest,
            valid_until_ms: self.valid_until_ms,
        }
    }

    /// **Hot update** of `key_epoch` / `credential_digest` (and the publish deadline) after a
    /// credential refresh or rotation (WP5). Everything else — `boot_id`, `seq`, replay window,
    /// seen-cache — is kept, so receivers see one unbroken, strictly increasing sequence: no
    /// frame is dropped or re-ordered by the swap. `&mut self` makes it atomic with respect to
    /// `publish` (the dispatcher holds the node behind one mutex). Backwards compatible: a node
    /// that never calls it behaves exactly as before.
    pub fn update_identity_binding(&mut self, binding: IdentityBinding) -> Result<(), Error> {
        if binding.key_epoch.is_empty() || binding.key_epoch.len() > 256 {
            return Err(Error::InvalidPublish("key_epoch must be 1..=256 bytes"));
        }
        self.cfg.key_epoch = binding.key_epoch;
        self.cfg.credential_digest = binding.credential_digest;
        self.valid_until_ms = binding.valid_until_ms;
        self.metrics.record(Event::IdentityBindingUpdated);
        Ok(())
    }

    /// Set / clear the publish deadline without touching the binding.
    pub fn set_identity_valid_until(&mut self, valid_until_ms: Option<u64>) {
        self.valid_until_ms = valid_until_ms;
    }

    pub fn admission(&self) -> &A {
        &self.admission
    }

    pub fn admission_mut(&mut self) -> &mut A {
        &mut self.admission
    }

    pub fn crypto_mut(&mut self) -> &mut C {
        &mut self.crypto
    }

    pub fn metrics(&self) -> &M {
        &self.metrics
    }

    pub fn boot_id(&self) -> [u8; 16] {
        self.boot_id
    }

    pub fn seen(&self) -> &SeenCache {
        &self.seen
    }

    /// Sequence number the next published frame will use.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Start publishing at `seq` instead of 1 (WP4 durable high-water mark after a restart that
    /// re-uses a `boot_id`). Only ever moves **forward**; `0` is invalid.
    pub fn set_next_seq(&mut self, seq: u64) -> Result<(), Error> {
        if seq == 0 || seq < self.next_seq {
            return Err(Error::InvalidPublish(
                "sequence number may only move forward",
            ));
        }
        self.next_seq = seq;
        Ok(())
    }

    /// Periodic maintenance (drop expired seen-cache entries).
    pub fn heartbeat(&mut self, now_ms: u64) {
        self.seen.purge_expired(now_ms);
    }

    /// Prepare a received envelope for forwarding: lowers the unsigned `ttl` by one and
    /// leaves every signed byte untouched. Requires the [`Delivered`] proof, so only
    /// envelopes that passed the pipeline can be relayed.
    pub fn forward(&self, delivered: &Delivered, envelope: &[u8]) -> Result<Vec<u8>, Error> {
        if delivered.ttl <= 1 {
            self.metrics.record(Event::ForwardDropped);
            return Err(Error::HopLimitExceeded {
                ttl: delivered.ttl,
                hop_limit: delivered.frame.hop_limit,
            });
        }
        let out = with_ttl(envelope, delivered.ttl - 1).map_err(Error::OuterMalformed)?;
        self.metrics.record(Event::Forwarded);
        Ok(out)
    }
}

// ── publish ──────────────────────────────────────────────────────────────────────────

impl<C: EnvelopeSigner, A: AdmissionPolicy, M: Metrics> SecureNode<C, A, M> {
    /// **Signing-key rotation** (WP5): atomically replace the signer *and* the identity
    /// binding. The `node_id` must not change (the logical id is stable across key rotations,
    /// spec §17); `boot_id`/`seq`/replay/seen state are kept, so the sequence continues
    /// seamlessly under the new key. Returns the old signer so the caller can retire (zeroize)
    /// it after the receivers' grace window.
    pub fn rotate_identity(&mut self, crypto: C, binding: IdentityBinding) -> Result<C, Error> {
        if crypto.node_id() != self.crypto.node_id() {
            return Err(Error::InvalidPublish("rotation must keep the node id"));
        }
        if crypto.sig_public_key() == self.crypto.sig_public_key() {
            return Err(Error::InvalidPublish(
                "rotation must change the signing key",
            ));
        }
        self.update_identity_binding(binding)?;
        self.metrics.record(Event::IdentityRotated);
        Ok(core::mem::replace(&mut self.crypto, crypto))
    }

    /// Build, sign and "send" a frame on `subject`. Inserts the message id into the
    /// seen-cache (so the node's own frame echoed back by the broker is dropped as a
    /// duplicate).
    pub fn publish(&mut self, subject: &str, body: &[u8], now_ms: u64) -> Result<Published, Error> {
        let r = self.publish_inner(subject, body, now_ms);
        if let Err(e) = &r {
            self.metrics.record(Event::Rejected(e.code()));
        }
        r
    }

    fn publish_inner(
        &mut self,
        subject: &str,
        body: &[u8],
        now_ms: u64,
    ) -> Result<Published, Error> {
        if self.valid_until_ms.is_some_and(|t| now_ms >= t) {
            self.metrics.record(Event::IdentityExpired);
            return Err(Error::IdentityExpired);
        }
        let parsed =
            subject_bind::parse(subject).ok_or(Error::InvalidPublish("invalid subject"))?;
        if parsed.network != self.cfg.network {
            return Err(Error::InvalidPublish(
                "subject network differs from local network",
            ));
        }
        match &parsed.kind {
            SubjectKind::Gossip { epoch, .. } if *epoch != self.cfg.epoch => {
                return Err(Error::InvalidPublish(
                    "subject epoch differs from local epoch",
                ));
            }
            SubjectKind::PeerDiscovery { node_id } | SubjectKind::QuorumReply { node_id, .. }
                if node_id != self.crypto.node_id() =>
            {
                return Err(Error::InvalidPublish("subject names another node"));
            }
            _ => {}
        }
        if body.len() > self.cfg.max_body_bytes {
            return Err(Error::BodyTooLarge {
                len: body.len(),
                max: self.cfg.max_body_bytes,
            });
        }
        if self.cfg.hop_limit == 0 || self.cfg.hop_limit > MAX_HOP_LIMIT {
            return Err(Error::InvalidPublish("hop_limit out of range"));
        }
        let seq = self.next_seq;
        let next = seq.checked_add(1).ok_or(Error::SeqExhausted)?;

        let frame = SecureFrame {
            frame_version: FRAME_VERSION,
            network: self.cfg.network.clone(),
            epoch: self.cfg.epoch.clone(),
            subject: subject.to_string(),
            payload_type: parsed.payload_type(),
            sender_node_id: self.crypto.node_id().to_string(),
            sender_sig_pk_sha256: Sha256::digest(self.crypto.sig_public_key()).into(),
            key_epoch: self.cfg.key_epoch.clone(),
            credential_digest: self.cfg.credential_digest,
            boot_id: self.boot_id,
            seq,
            created_at_ms: now_ms,
            not_after_ms: now_ms.saturating_add(self.cfg.frame_lifetime_ms),
            hop_limit: self.cfg.hop_limit,
            enc: ENC_PLAINTEXT,
            body: body.to_vec(),
        };
        let bytes = frame
            .encode()
            .map_err(|_| Error::InvalidPublish("frame field too long"))?;
        let envelope = self
            .crypto
            .sign_envelope(frame.payload_type, &bytes, now_ms, frame.hop_limit)
            .map_err(Error::SignFailed)?;
        self.next_seq = next;
        let message_id = frame.message_id();
        self.seen.insert(message_id, now_ms);
        self.metrics.record(Event::Published);
        Ok(Published {
            envelope,
            message_id,
            frame,
        })
    }

    /// Publish an ack for `target` on `erend.{net}.control.quorum.reply.{id}.{me}`.
    pub fn publish_ack(&mut self, target: &[u8; 32], now_ms: u64) -> Result<Published, Error> {
        let subject =
            subject_bind::quorum_reply_subject(&self.cfg.network, target, self.crypto.node_id());
        let body = crate::secure::quorum::AckBody::new(*target).encode();
        self.publish(&subject, &body, now_ms)
    }
}

// ── receive ──────────────────────────────────────────────────────────────────────────

impl<C: EnvelopeVerifier, A: AdmissionPolicy, M: Metrics> SecureNode<C, A, M> {
    /// Run the full pipeline on `envelope`, received on NATS subject `delivered_subject`.
    pub fn receive(
        &mut self,
        envelope: &[u8],
        delivered_subject: &str,
        now_ms: u64,
    ) -> Result<Delivered, Error> {
        match self.receive_inner(envelope, delivered_subject, now_ms) {
            Ok(d) => {
                self.metrics.record(Event::Delivered);
                Ok(d)
            }
            Err(e) => {
                self.metrics.record(Event::Rejected(e.code()));
                // the reason behind `unadmitted_signer` (metrics only; the rejection is unchanged)
                if let Error::Unadmitted(a) = &e {
                    self.metrics.record(Event::AdmissionRejected(a.code()));
                }
                Err(e)
            }
        }
    }

    fn receive_inner(
        &mut self,
        envelope: &[u8],
        delivered_subject: &str,
        now_ms: u64,
    ) -> Result<Delivered, Error> {
        // 0. size gate before anything else
        if envelope.len() > self.cfg.max_envelope_bytes {
            return Err(Error::EnvelopeTooLarge {
                len: envelope.len(),
                max: self.cfg.max_envelope_bytes,
            });
        }

        // 1. outer witan verification (signature, id integrity, witan's own checks)
        self.crypto
            .verify_envelope(envelope, now_ms)
            .map_err(|e| match e {
                CryptoError::TtlExpired => Error::HopLimitExceeded {
                    ttl: 0,
                    hop_limit: 0,
                },
                other => Error::OuterVerifyFailed(other),
            })?;

        // 2. decode outer, size-gate, decode frame
        let outer = OuterEnvelope::decode(envelope).map_err(Error::OuterMalformed)?;
        if outer.payload.len() > self.cfg.max_frame_bytes {
            return Err(Error::FrameTooLarge {
                len: outer.payload.len(),
                max: self.cfg.max_frame_bytes,
            });
        }
        let frame = SecureFrame::decode_with_limit(&outer.payload, self.cfg.max_body_bytes)
            .map_err(|e| match e {
                DecodeError::UnsupportedVersion(v) => Error::UnsupportedFrameVersion(v),
                other => Error::FrameDecode(other),
            })?;

        // 3. signer ⇄ sender binding, then admission
        let fingerprint: [u8; 32] = Sha256::digest(&outer.sender_public_key).into();
        if fingerprint != frame.sender_sig_pk_sha256 {
            return Err(Error::SignerKeyMismatch);
        }
        if outer.sender_node_id != frame.sender_node_id {
            return Err(Error::SenderIdMismatch);
        }
        if outer.payload_type != frame.payload_type {
            return Err(Error::OuterPayloadTypeMismatch {
                outer: outer.payload_type,
                frame: frame.payload_type,
            });
        }
        self.admission
            .admit_frame(
                &frame.sender_node_id,
                &fingerprint,
                &frame.key_epoch,
                &frame.credential_digest,
                now_ms,
            )
            .map_err(Error::Unadmitted)?;

        // 4. network / epoch
        if frame.network != self.cfg.network {
            return Err(Error::NetworkMismatch);
        }
        if frame.epoch != self.cfg.epoch {
            return Err(Error::EpochMismatch {
                expected: self.cfg.epoch.clone(),
                got: frame.epoch.clone(),
            });
        }

        // 5. signed, two-sided time window (the *signed* timestamps are authoritative)
        let life = frame.not_after_ms.checked_sub(frame.created_at_ms);
        if life.is_none_or(|l| l > self.cfg.max_lifetime_ms) {
            return Err(Error::LifetimeInvalid);
        }
        if now_ms > frame.not_after_ms {
            return Err(Error::Expired);
        }
        if frame.created_at_ms > now_ms.saturating_add(self.cfg.clock_skew_ms) {
            return Err(Error::FutureDated);
        }
        if now_ms
            > frame
                .created_at_ms
                .saturating_add(self.cfg.replay_window_ms)
        {
            return Err(Error::Stale);
        }

        // 6. subject binding
        subject_bind::check_binding(&frame, delivered_subject)?;

        // 7. hop limit: unsigned ttl may only count down from the signed limit
        if outer.ttl == 0 || outer.ttl > frame.hop_limit {
            return Err(Error::HopLimitExceeded {
                ttl: outer.ttl,
                hop_limit: frame.hop_limit,
            });
        }

        // 8. replay window per (sender, boot_id)
        let decision = self.replay.check(
            &frame.sender_node_id,
            &frame.boot_id,
            frame.seq,
            frame.created_at_ms,
        )?;

        // 9. seen-cache
        let message_id = frame.message_id();
        if self.seen.contains(&message_id, now_ms) {
            return Err(Error::DuplicateMessage);
        }

        // 10. commit + deliver
        self.replay.commit(
            &frame.sender_node_id,
            &frame.boot_id,
            frame.seq,
            frame.created_at_ms,
            decision,
        );
        self.seen.insert(message_id, now_ms);
        Ok(Delivered {
            message_id,
            wire_message_id: outer.message_id,
            ttl: outer.ttl,
            frame,
        })
    }
}
