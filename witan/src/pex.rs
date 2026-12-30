//! Epidemic Peer Exchange (PEX), NAT Reachability Hints, and Sybil Admission Guard.
//!
//! Hardens `witan` gossip peer discovery for wide-area consumer and decentralized mesh
//! deployments without a central directory server:
//! - **NAT Reachability (`NatReachability`)**: advertises `Direct`, `HolePunchCandidate`,
//!   or `RelayAssisted` endpoints so peers behind consumer NATs can still establish gossip links.
//! - **Sybil Resistance (`SybilAdmissionGuard`)**: requires SHA3-256 identity Proof-of-Work
//!   bound to `(node_id, epoch)` AND enforces strict per-subnet (`/24` / prefix) admission quotas
//!   to resist eclipse attacks from single-subnet Sybil floods.
//!
//! # What this module does not verify
//!
//! [`PexPeerRecord`] is **not signed**. The proof-of-work covers only `(node_id, epoch)`, so anyone
//! holding a copy of a record can resubmit it with a different `endpoint_addr`, `subnet_bucket` or
//! `reachability`, and it replaces the stored one. `subnet_bucket` is whatever the record claims.
//! Treat table entries as unauthenticated hints: derive `subnet_bucket` from the observed network
//! address where you can, and confirm the peer's identity in the handshake before trusting it.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::error::GossipError;

/// How a peer can be reached across WAN/NAT boundaries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatReachability {
    /// Directly reachable public or LAN address.
    Direct,
    /// Behind cone NAT; reflexive external `host:port` suitable for coordinated UDP/TCP hole-punching.
    HolePunchCandidate { external_addr: String },
    /// Behind symmetric NAT / CGNAT; reachable via an oblivious relay hop.
    RelayAssisted { relay_addr: String },
}

/// Unsigned Peer Exchange (PEX) discovery hint. Only the proof-of-work over `(node_id, epoch)` is
/// checked on admission; see the [module docs](self) for what that leaves unverified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PexPeerRecord {
    pub node_id: String,
    pub endpoint_addr: String,
    /// Coarse network bucket (e.g., IPv4 `/24` prefix `"203.0.113"` or IPv6 `/48`) for eclipse defense.
    pub subnet_bucket: String,
    pub reachability: NatReachability,
    pub epoch: u64,
    pub last_seen_ms: u64,
    pub pow_nonce: u64,
    pub pow_bits: u8,
}

/// Compute the SHA3-256 Sybil admission puzzle digest for `(node_id, epoch, pow_nonce)`.
fn sybil_pow_digest(node_id: &str, epoch: u64, pow_nonce: u64) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"WITAN_SYBIL_ADMISSION_POW_V1");
    h.update((node_id.len() as u32).to_be_bytes());
    h.update(node_id.as_bytes());
    h.update(epoch.to_be_bytes());
    h.update(pow_nonce.to_be_bytes());
    h.finalize().into()
}

fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut bits = 0u32;
    for &b in hash {
        if b == 0 {
            bits += 8;
        } else {
            bits += b.leading_zeros();
            break;
        }
    }
    bits
}

/// Mint a SHA3-256 identity PoW nonce with at least `difficulty_bits` leading zero bits (capped at 28).
pub fn mint_identity_pow(node_id: &str, epoch: u64, difficulty_bits: u8) -> Result<u64, GossipError> {
    if difficulty_bits > 28 {
        return Err(GossipError::ConfigError(
            "sybil PoW difficulty_bits must be <= 28".into(),
        ));
    }
    for nonce in 0..u64::MAX {
        let digest = sybil_pow_digest(node_id, epoch, nonce);
        if leading_zero_bits(&digest) >= difficulty_bits as u32 {
            return Ok(nonce);
        }
    }
    Err(GossipError::CryptoError("sybil PoW nonce space exhausted".into()))
}

/// Verify that `pow_nonce` satisfies at least `min_difficulty_bits` leading zeros for `(node_id, epoch)`.
pub fn verify_identity_pow(
    node_id: &str,
    epoch: u64,
    pow_nonce: u64,
    min_difficulty_bits: u8,
) -> Result<(), GossipError> {
    let digest = sybil_pow_digest(node_id, epoch, pow_nonce);
    if leading_zero_bits(&digest) < min_difficulty_bits as u32 {
        return Err(GossipError::HandshakeError(format!(
            "sybil PoW failed for node '{node_id}' (required {min_difficulty_bits} leading zero bits)"
        )));
    }
    Ok(())
}

/// Policy configuration for [`PeerExchangeTable`] Sybil & eclipse resistance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SybilGuardConfig {
    /// Minimum leading-zero SHA3-256 PoW bits required for peer admission.
    pub min_pow_bits: u8,
    /// Maximum peers admitted from any single `subnet_bucket` (`/24` or `/48`) to defeat eclipse attacks.
    pub max_peers_per_subnet: usize,
    /// Maximum total peers tracked in the PEX table.
    pub max_total_peers: usize,
}

impl Default for SybilGuardConfig {
    fn default() -> Self {
        Self {
            min_pow_bits: 10,
            max_peers_per_subnet: 3,
            max_total_peers: 256,
        }
    }
}

/// Epidemic Peer Exchange table with Sybil PoW verification, per-subnet eclipse quotas,
/// stale-peer eviction, and NAT reachability route preference.
#[derive(Clone, Debug)]
pub struct PeerExchangeTable {
    pub config: SybilGuardConfig,
    peers: BTreeMap<String, PexPeerRecord>,
}

impl PeerExchangeTable {
    pub fn new(config: SybilGuardConfig) -> Self {
        Self {
            config,
            peers: BTreeMap::new(),
        }
    }

    /// Admit or refresh a peer after verifying Sybil PoW and per-subnet/global quotas.
    ///
    /// A refresh that moves a known peer to another `subnet_bucket` must fit that bucket's quota;
    /// if it does not, the stored record is left unchanged. The record itself is not authenticated
    /// (see the [module docs](self)).
    pub fn admit_peer(&mut self, record: PexPeerRecord) -> Result<(), GossipError> {
        if record.node_id.trim().is_empty() || record.subnet_bucket.trim().is_empty() {
            return Err(GossipError::HandshakeError(
                "PEX record requires non-empty node_id and subnet_bucket".into(),
            ));
        }
        if record.pow_bits < self.config.min_pow_bits {
            return Err(GossipError::HandshakeError(format!(
                "peer '{}' PoW bits {} below required {}",
                record.node_id, record.pow_bits, self.config.min_pow_bits
            )));
        }
        verify_identity_pow(
            &record.node_id,
            record.epoch,
            record.pow_nonce,
            self.config.min_pow_bits,
        )?;

        let known = self.peers.get(&record.node_id);
        if known.is_none() && self.peers.len() >= self.config.max_total_peers {
            return Err(GossipError::HandshakeError(
                "PEX table capacity reached (Sybil flood guard)".into(),
            ));
        }
        // Entering a bucket counts against its quota, whether the peer is new or moving.
        if known.is_none_or(|p| p.subnet_bucket != record.subnet_bucket) {
            let same_subnet = self
                .peers
                .values()
                .filter(|p| p.subnet_bucket == record.subnet_bucket)
                .count();
            if same_subnet >= self.config.max_peers_per_subnet {
                return Err(GossipError::HandshakeError(format!(
                    "subnet '{}' quota {} exceeded (eclipse defense)",
                    record.subnet_bucket, self.config.max_peers_per_subnet
                )));
            }
        }
        self.peers.insert(record.node_id.clone(), record);
        Ok(())
    }

    /// Evict peers not refreshed within `max_age_ms` of `now_ms`.
    pub fn evict_stale(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        let before = self.peers.len();
        self.peers
            .retain(|_, p| now_ms.saturating_sub(p.last_seen_ms) <= max_age_ms);
        before - self.peers.len()
    }

    /// Return up to `limit` peers prioritized by reachability (`Direct` -> `HolePunchCandidate` -> `RelayAssisted`)
    /// with subnet diversity (round-robin across subnet buckets).
    pub fn select_diverse_peers(&self, limit: usize) -> Vec<PexPeerRecord> {
        let mut by_subnet: HashMap<&str, Vec<&PexPeerRecord>> = HashMap::new();
        for peer in self.peers.values() {
            by_subnet.entry(peer.subnet_bucket.as_str()).or_default().push(peer);
        }
        for list in by_subnet.values_mut() {
            list.sort_by_key(|p| match p.reachability {
                NatReachability::Direct => 0u8,
                NatReachability::HolePunchCandidate { .. } => 1u8,
                NatReachability::RelayAssisted { .. } => 2u8,
            });
        }
        let mut subnets: Vec<&str> = by_subnet.keys().copied().collect();
        subnets.sort_unstable();
        let mut out = Vec::with_capacity(limit.min(self.peers.len()));
        let mut round = 0usize;
        while out.len() < limit {
            let mut added_any = false;
            for s in &subnets {
                if let Some(list) = by_subnet.get(s) {
                    if let Some(peer) = list.get(round) {
                        out.push((*peer).clone());
                        added_any = true;
                        if out.len() >= limit {
                            break;
                        }
                    }
                }
            }
            if !added_any {
                break;
            }
            round += 1;
        }
        out
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    pub fn get(&self, node_id: &str) -> Option<&PexPeerRecord> {
        self.peers.get(node_id)
    }
}
