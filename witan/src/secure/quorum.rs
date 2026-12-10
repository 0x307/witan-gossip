//! Host-side quorum: k-of-n ack collection (`PurePqc` v2 `64`-byte `SHA3-512` & `Hybrid` v1 `32`-byte `SHA-256`).

use std::collections::{BTreeSet, HashSet};

use crate::profile::CryptoDigest;
use crate::secure::codec::Reader;
use crate::secure::error::{DecodeError, QuorumError};
use crate::secure::metrics::{Event, Metrics, NoopMetrics};
use crate::secure::node::Delivered;
use crate::secure::subject_bind::quorum_reply_subject;

/// Pure-PQC v2 `AckBody` version (`64`-byte `SHA3-512` `message_id`).
pub const ACK_VERSION_PQC: u8 = 2;
/// Transitional hybrid v1 `AckBody` version (`32`-byte `SHA-256` `message_id`).
pub const ACK_VERSION_HYBRID: u8 = 1;
/// Default `AckBody` version (`PurePqc` v2).
pub const ACK_VERSION: u8 = ACK_VERSION_PQC;
/// Verdict byte meaning "acknowledged".
pub const VERDICT_ACK: u8 = 1;

/// Body of an ack frame:
/// - v2 `PurePqc`: `2u8 ‖ message_id(64) ‖ VERDICT_ACK(1)` = `66` bytes.
/// - v1 `Hybrid`: `1u8 ‖ message_id(32) ‖ VERDICT_ACK(1)` = `34` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckBody {
    pub message_id: CryptoDigest,
}

impl AckBody {
    pub fn new(message_id: impl Into<CryptoDigest>) -> Self {
        Self {
            message_id: message_id.into(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let id = self.message_id.as_bytes();
        let version = match self.message_id {
            CryptoDigest::Sha3_512(_) => ACK_VERSION_PQC,
            CryptoDigest::Sha256(_) => ACK_VERSION_HYBRID,
        };
        let mut v = Vec::with_capacity(2 + id.len());
        v.push(version);
        v.extend_from_slice(id);
        v.push(VERDICT_ACK);
        v
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let v = r.u8()?;
        let message_id = match v {
            ACK_VERSION_PQC => CryptoDigest::Sha3_512(r.array::<64>()?),
            #[cfg(feature = "hybrid")]
            ACK_VERSION_HYBRID => CryptoDigest::Sha256(r.array::<32>()?),
            _ => return Err(DecodeError::UnsupportedVersion(v)),
        };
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
    target: CryptoDigest,
    admitted: HashSet<String>,
    required: usize,
    acks: BTreeSet<String>,
    reached_reported: bool,
    metrics: M,
}

impl<M: Metrics> core::fmt::Debug for QuorumTracker<M> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QuorumTracker")
            .field("target", &self.target.to_hex())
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
        target: impl Into<CryptoDigest>,
        admitted: impl IntoIterator<Item = String>,
        threshold: Threshold,
    ) -> Result<Self, QuorumError> {
        Self::with_metrics(network, target, admitted, threshold, NoopMetrics)
    }
}

impl<M: Metrics> QuorumTracker<M> {
    pub fn with_metrics(
        network: &str,
        target: impl Into<CryptoDigest>,
        admitted: impl IntoIterator<Item = String>,
        threshold: Threshold,
        metrics: M,
    ) -> Result<Self, QuorumError> {
        let admitted: HashSet<String> = admitted.into_iter().collect();
        let required = threshold.required(admitted.len())?;
        Ok(Self {
            network: network.to_string(),
            target: target.into(),
            admitted,
            required,
            acks: BTreeSet::new(),
            reached_reported: false,
            metrics,
        })
    }

    pub fn target(&self) -> &CryptoDigest {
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

    /// Count the local node's own vote.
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
        if d.frame.subject != quorum_reply_subject(&self.network, self.target, signer) {
            return Err(QuorumError::WrongSubject);
        }
        let body = AckBody::decode(&d.frame.body).map_err(QuorumError::BadBody)?;
        if body.message_id != self.target {
            return Err(QuorumError::WrongMessage);
        }
        if !self.admitted.contains(signer) {
            return Err(QuorumError::NotAdmitted);
        }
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
        let b = AckBody::new([7u8; 64]);
        let e = b.encode();
        assert_eq!(e.len(), 66);
        assert_eq!(AckBody::decode(&e), Ok(b));
        let mut t = e.clone();
        t.push(0);
        assert_eq!(AckBody::decode(&t), Err(DecodeError::TrailingBytes));
        let mut v = e.clone();
        v[0] = 99;
        assert_eq!(AckBody::decode(&v), Err(DecodeError::UnsupportedVersion(99)));
        let mut w = e;
        w[65] = 0;
        assert!(AckBody::decode(&w).is_err());
        assert!(AckBody::decode(&[]).is_err());
    }
}
