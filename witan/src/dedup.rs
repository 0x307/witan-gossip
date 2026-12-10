//! Message deduplication cache with TTL eviction (`SHA3-512` 64-byte or `SHA-256` 32-byte IDs).
//!
//! Stores `message_id -> insertion_timestamp_ms`. Expired entries are lazily
//! evicted on each `is_duplicate` or `insert` call.

use std::collections::HashMap;

use crate::profile::CryptoDigest;

/// Deduplication cache keyed by [`CryptoDigest`] (`64`-byte `SHA3-512` or `32`-byte `SHA-256`).
pub struct DedupCache {
    /// message_id -> insertion_timestamp_ms
    entries: HashMap<CryptoDigest, u64>,
    /// TTL in milliseconds
    ttl_ms: u64,
}

impl DedupCache {
    /// Create a new dedup cache with the given TTL in seconds.
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            entries: HashMap::new(),
            ttl_ms: ttl_secs * 1000,
        }
    }

    /// Returns true if the message_id is already in the cache (not expired).
    ///
    /// Also evicts expired entries on each call (lazy eviction).
    pub fn is_duplicate(&mut self, message_id: impl Into<CryptoDigest>, now_ms: u64) -> bool {
        self.evict_expired(now_ms);
        let id = message_id.into();
        self.entries.contains_key(&id)
    }

    /// Insert a message_id into the cache with the current timestamp.
    pub fn insert(&mut self, message_id: impl Into<CryptoDigest>, now_ms: u64) {
        self.entries.insert(message_id.into(), now_ms);
    }

    /// Evict all entries where `now_ms - insertion_ms > ttl_ms`.
    pub fn evict_expired(&mut self, now_ms: u64) {
        self.entries
            .retain(|_, ts| now_ms.saturating_sub(*ts) <= self.ttl_ms);
    }

    /// Current number of entries in the cache.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true if the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return all active message IDs (for quorum tracker pruning).
    pub fn active_ids(&self) -> Vec<CryptoDigest> {
        self.entries.keys().copied().collect()
    }
}
