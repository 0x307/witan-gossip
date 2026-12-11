//! BFT quorum tracker (`SHA3-512` 64-byte or `SHA-256` 32-byte message IDs).
//!
//! Tracks which peers have acknowledged each message.
//! A message reaches quorum when `ack_count >= ceil(total_peers * quorum_fraction)`.

use std::collections::{HashMap, HashSet};

use crate::profile::CryptoDigest;

/// BFT quorum tracker.
///
/// Tracks acknowledgements per `message_id`. Quorum is reached when
/// `ack_count >= ceil(total_peers * quorum_fraction)`.
pub struct QuorumTracker {
    /// message_id -> set of peer_addrs that acknowledged
    acks: HashMap<CryptoDigest, HashSet<String>>,
    /// Fraction of peers required for quorum (e.g. 0.67 for ≥2/3)
    quorum_fraction: f64,
}

impl QuorumTracker {
    /// Create a new quorum tracker with the given fraction.
    pub fn new(quorum_fraction: f64) -> Self {
        Self {
            acks: HashMap::new(),
            quorum_fraction,
        }
    }

    /// Record that a peer acknowledged a message.
    pub fn record_ack(&mut self, message_id: impl Into<CryptoDigest>, peer_addr: &str) {
        self.acks
            .entry(message_id.into())
            .or_default()
            .insert(peer_addr.to_string());
    }

    /// Check if quorum is reached given total known peers.
    ///
    /// Returns false if total_peers == 0.
    pub fn has_quorum(&self, message_id: impl Into<CryptoDigest>, total_peers: usize) -> bool {
        if total_peers == 0 {
            return false;
        }
        let id = message_id.into();
        let required = (total_peers as f64 * self.quorum_fraction).ceil() as usize;
        let ack_count = self.acks.get(&id).map(|s| s.len()).unwrap_or(0);
        ack_count >= required
    }

    /// Get the ack count for a message.
    pub fn ack_count(&self, message_id: impl Into<CryptoDigest>) -> usize {
        let id = message_id.into();
        self.acks.get(&id).map(|s| s.len()).unwrap_or(0)
    }

    /// Prune entries for message IDs no longer in the dedup cache.
    pub fn prune(&mut self, known_message_ids: &[CryptoDigest]) {
        let known: HashSet<CryptoDigest> = known_message_ids.iter().copied().collect();
        self.acks.retain(|id, _| known.contains(id));
    }
}
