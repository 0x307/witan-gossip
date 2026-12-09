//! Host-side quorum: k-of-n ack collection (witan exposes no ack API, W7).
//!
//! An ack is an ordinary [`crate::secure::SecureFrame`] published on
//! `erend.{network}.control.quorum.reply.{message_id_hex}.{node_id}` whose body is an
//! [`AckBody`] naming the acknowledged `message_id`. Because it is a frame, it has already
//! gone through the whole pipeline (witan signature, admission, epoch, time window, subject
//! binding, replay, dedup) before [`QuorumTracker::record_ack`] sees it – the tracker only
//! accepts [`crate::secure::Delivered`], which cannot be constructed outside the pipeline.
//!
//! The tracker adds: subject ⇄ target binding, body ⇄ target binding, membership of the
//! admitted set the quorum was opened over, and **one vote per signer**.

use std::collections::{BTreeSet, HashSet};

use crate::secure::codec::Reader;
use crate::secure::error::{DecodeError, QuorumError};
use crate::secure::metrics::{Event, Metrics, NoopMetrics};
use crate::secure::node::Delivered;
use crate::secure::subject_bind::quorum_reply_subject;

/// `AckBody` version.
pub const ACK_VERSION: u8 = 1;
/// Verdict byte meaning "acknowledged".
pub const VERDICT_ACK: u8 = 1;

/// Body of an ack frame: `version(1) ‖ message_id(32) ‖ verdict(1)` = 34 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckBody {
    pub message_id: [u8; 32],
}

impl AckBody {
    pub fn new(message_id: [u8; 32]) -> Self {
        Self { message_id }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(34);
        v.push(ACK_VERSION);
        v.extend_from_slice(&self.message_id);
        v.push(VERDICT_ACK);
        v
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let v = r.u8()?;
        if v != ACK_VERSION {
            return Err(DecodeError::UnsupportedVersion(v));
        }
        let message_id = r.array::<32>()?;
        if r.u8()? != VERDICT_ACK {
            return Err(DecodeError::InvalidValue("verdict"));
        }
        r.finish()?;
        Ok(Self { message_id })
    }
}

/// Quorum threshold over the admitted set of size `n`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Threshold {
    /// `ceil(2n/3)` (spec: ≥ 2/3).
    TwoThirds,
    /// Exactly `k` acks.
    AtLeast(usize),
}

impl Threshold {
    /// Number of acks required for `n` voters.
    pub fn required(self, n: usize) -> Result<usize, QuorumError> {
        if n == 0 {
            return Err(QuorumError::EmptyAdmittedSet);
        }
        let k = match self {
            Self::TwoThirds => (2 * n).div_ceil(3),
            Self::AtLeast(k) => k,
        };
        if k == 0 || k > n {
            return Err(QuorumError::InvalidThreshold { required: k, n });
        }
        Ok(k)
    }
}

/// Progress after an accepted ack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuorumStatus {
    pub count: usize,
    pub required: usize,
    pub n: usize,
    pub reached: bool,
}

/// Collects acks for one message.
pub struct QuorumTracker<M: Metrics = NoopMetrics> {
    network: String,
    target: [u8; 32],
    admitted: HashSet<String>,
    required: usize,
    acks: BTreeSet<String>,
    reached_reported: bool,
    metrics: M,
}

impl<M: Metrics> core::fmt::Debug for QuorumTracker<M> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QuorumTracker")
            .field("target", &hex::encode(self.target))
            .field("required", &self.required)
            .field("n", &self.admitted.len())
            .field("count", &self.acks.len())
            .finish()
    }
}

impl QuorumTracker<NoopMetrics> {
    /// Open a quorum for `target` over the admitted set `admitted`.
    pub fn new(
        network: &str,
        target: [u8; 32],
        admitted: impl IntoIterator<Item = String>,
        threshold: Threshold,
    ) -> Result<Self, QuorumError> {
        Self::with_metrics(network, target, admitted, threshold, NoopMetrics)
    }
}

impl<M: Metrics> QuorumTracker<M> {
    pub fn with_metrics(
        network: &str,
        target: [u8; 32],
        admitted: impl IntoIterator<Item = String>,
        threshold: Threshold,
        metrics: M,
    ) -> Result<Self, QuorumError> {
        let admitted: HashSet<String> = admitted.into_iter().collect();
        let required = threshold.required(admitted.len())?;
        Ok(Self {
            network: network.to_string(),
            target,
            admitted,
            required,
            acks: BTreeSet::new(),
            reached_reported: false,
            metrics,
        })
    }

    pub fn target(&self) -> &[u8; 32] {
        &self.target
    }

    pub fn required(&self) -> usize {
        self.required
    }

    pub fn n(&self) -> usize {
        self.admitted.len()
    }

    pub fn count(&self) -> usize {
        self.acks.len()
    }

    pub fn reached(&self) -> bool {
        self.acks.len() >= self.required
    }

    /// Signers that acked so far (sorted).
    pub fn signers(&self) -> impl Iterator<Item = &String> {
        self.acks.iter()
    }

    /// Count the local node's own vote. A node never receives its own frames through the
    /// pipeline (they are in the seen-cache from `publish`, so the echo is a duplicate),
    /// hence the collector registers itself explicitly.
    pub fn record_self(&mut self, local_node_id: &str) -> Result<QuorumStatus, QuorumError> {
        if !self.admitted.contains(local_node_id) {
            return Err(QuorumError::NotAdmitted);
        }
        if !self.acks.insert(local_node_id.to_string()) {
            return Err(QuorumError::DuplicateAck);
        }
        Ok(self.status_after_insert())
    }

    fn status_after_insert(&mut self) -> QuorumStatus {
        self.metrics.record(Event::AckAccepted);
        let reached = self.reached();
        if reached && !self.reached_reported {
            self.reached_reported = true;
            self.metrics.record(Event::QuorumReached);
        }
        QuorumStatus {
            count: self.acks.len(),
            required: self.required,
            n: self.admitted.len(),
            reached,
        }
    }

    /// Count one pipeline-verified ack frame.
    pub fn record_ack(&mut self, d: &Delivered) -> Result<QuorumStatus, QuorumError> {
        let r = self.record_inner(d);
        if let Err(e) = &r {
            self.metrics.record(Event::AckRejected(match e {
                QuorumError::WrongSubject => "wrong_subject",
                QuorumError::BadBody(_) => "bad_body",
                QuorumError::WrongMessage => "wrong_message",
                QuorumError::NotAdmitted => "not_admitted",
                QuorumError::DuplicateAck => "duplicate",
                _ => "other",
            }));
        }
        r
    }

    fn record_inner(&mut self, d: &Delivered) -> Result<QuorumStatus, QuorumError> {
        let signer = &d.frame.sender_node_id;
        // 1. subject must be exactly this signer's reply subject for the target.
        if d.frame.subject != quorum_reply_subject(&self.network, &self.target, signer) {
            return Err(QuorumError::WrongSubject);
        }
        // 2. body must ack the same message.
        let body = AckBody::decode(&d.frame.body).map_err(QuorumError::BadBody)?;
        if body.message_id != self.target {
            return Err(QuorumError::WrongMessage);
        }
        // 3. signer must be in the admitted set the quorum was opened over.
        if !self.admitted.contains(signer) {
            return Err(QuorumError::NotAdmitted);
        }
        // 4. one vote per signer.
        if !self.acks.insert(signer.clone()) {
            return Err(QuorumError::DuplicateAck);
        }
        Ok(self.status_after_insert())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds() {
        assert_eq!(Threshold::TwoThirds.required(3), Ok(2));
        assert_eq!(Threshold::TwoThirds.required(4), Ok(3));
        assert_eq!(Threshold::TwoThirds.required(6), Ok(4));
        assert_eq!(Threshold::TwoThirds.required(1), Ok(1));
        assert_eq!(
            Threshold::TwoThirds.required(0),
            Err(QuorumError::EmptyAdmittedSet)
        );
        assert_eq!(
            Threshold::AtLeast(5).required(4),
            Err(QuorumError::InvalidThreshold { required: 5, n: 4 })
        );
        assert!(Threshold::AtLeast(0).required(4).is_err());
    }

    #[test]
    fn ack_body_round_trip_and_strict() {
        let b = AckBody::new([7; 32]);
        let e = b.encode();
        assert_eq!(e.len(), 34);
        assert_eq!(AckBody::decode(&e), Ok(b));
        let mut t = e.clone();
        t.push(0);
        assert_eq!(AckBody::decode(&t), Err(DecodeError::TrailingBytes));
        let mut v = e.clone();
        v[0] = 2;
        assert_eq!(AckBody::decode(&v), Err(DecodeError::UnsupportedVersion(2)));
        let mut w = e;
        w[33] = 0;
        assert!(AckBody::decode(&w).is_err());
        assert!(AckBody::decode(&[]).is_err());
    }
}
