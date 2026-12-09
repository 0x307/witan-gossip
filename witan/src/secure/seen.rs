//! Bounded LRU + TTL seen-cache keyed by frame `message_id` (spec §8.4 step 8, W4 fix).
//!
//! * Entries expire `ttl_ms` after insertion (default 60 s = 2 × the 30 s replay window,
//!   aligned with witan's `dedup_cache_secs` and the 120 s JetStream window).
//! * Capacity is bounded; when full the least-recently-used entry is evicted.
//! * Inserted on **send** and on **receive** (after the whole pipeline passed).

use std::collections::{BTreeMap, HashMap};

/// Default entry lifetime.
pub const DEFAULT_SEEN_TTL_MS: u64 = 60_000;
/// Default capacity.
pub const DEFAULT_SEEN_CAPACITY: usize = 65_536;

#[derive(Debug, Clone, Copy)]
struct Entry {
    inserted_ms: u64,
    tick: u64,
}

/// See module docs.
#[derive(Debug)]
pub struct SeenCache {
    capacity: usize,
    ttl_ms: u64,
    tick: u64,
    map: HashMap<[u8; 32], Entry>,
    lru: BTreeMap<u64, [u8; 32]>,
}

impl SeenCache {
    pub fn new(capacity: usize, ttl_ms: u64) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl_ms,
            tick: 0,
            map: HashMap::new(),
            lru: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    fn fresh(&self, e: &Entry, now_ms: u64) -> bool {
        now_ms.saturating_sub(e.inserted_ms) <= self.ttl_ms
    }

    /// `true` if `id` was inserted and has not expired. A hit refreshes the LRU position
    /// (not the TTL); an expired entry is dropped.
    pub fn contains(&mut self, id: &[u8; 32], now_ms: u64) -> bool {
        let Some(e) = self.map.get(id).copied() else {
            return false;
        };
        if !self.fresh(&e, now_ms) {
            self.lru.remove(&e.tick);
            self.map.remove(id);
            return false;
        }
        self.tick += 1;
        self.lru.remove(&e.tick);
        self.lru.insert(self.tick, *id);
        if let Some(m) = self.map.get_mut(id) {
            m.tick = self.tick;
        }
        true
    }

    /// Insert (or re-insert, resetting the TTL). Evicts the LRU entry when full.
    pub fn insert(&mut self, id: [u8; 32], now_ms: u64) {
        if let Some(old) = self.map.remove(&id) {
            self.lru.remove(&old.tick);
        }
        while self.map.len() >= self.capacity {
            match self.lru.pop_first() {
                Some((_, victim)) => {
                    self.map.remove(&victim);
                }
                None => break,
            }
        }
        self.tick += 1;
        self.lru.insert(self.tick, id);
        self.map.insert(
            id,
            Entry {
                inserted_ms: now_ms,
                tick: self.tick,
            },
        );
    }

    /// Drop every expired entry (call periodically, e.g. from a heartbeat).
    pub fn purge_expired(&mut self, now_ms: u64) {
        let ttl = self.ttl_ms;
        let dead: Vec<[u8; 32]> = self
            .map
            .iter()
            .filter(|(_, e)| now_ms.saturating_sub(e.inserted_ms) > ttl)
            .map(|(k, _)| *k)
            .collect();
        for k in dead {
            if let Some(e) = self.map.remove(&k) {
                self.lru.remove(&e.tick);
            }
        }
    }
}

impl Default for SeenCache {
    fn default() -> Self {
        Self::new(DEFAULT_SEEN_CAPACITY, DEFAULT_SEEN_TTL_MS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_expiry() {
        let mut c = SeenCache::new(8, 100);
        c.insert([1; 32], 1000);
        assert!(c.contains(&[1; 32], 1100));
        assert!(!c.contains(&[1; 32], 1101));
        assert!(c.is_empty());
    }

    #[test]
    fn lru_eviction_respects_touch() {
        let mut c = SeenCache::new(2, 10_000);
        c.insert([1; 32], 0);
        c.insert([2; 32], 0);
        assert!(c.contains(&[1; 32], 1)); // touch 1 -> 2 becomes LRU
        c.insert([3; 32], 2);
        assert!(c.contains(&[1; 32], 3));
        assert!(!c.contains(&[2; 32], 3));
        assert!(c.contains(&[3; 32], 3));
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn purge() {
        let mut c = SeenCache::new(8, 10);
        c.insert([1; 32], 0);
        c.insert([2; 32], 100);
        c.purge_expired(105);
        assert_eq!(c.len(), 1);
    }
}
