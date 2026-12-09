//! Per-`(sender, boot_id)` sliding-window sequence replay protection (spec §8.4 step 7).
//!
//! * `seq` starts at 1 and must be strictly increasing per `(sender, boot_id)`.
//! * A sliding bitmap (default 1024 seqs) tolerates bounded reordering: a seq at most
//!   `window − 1` behind the high-water mark is accepted **once**; older ones are rejected
//!   as out-of-window; anything more than `max_seq_gap` ahead is rejected.
//! * A **new `boot_id`** is accepted only if its `created_at_ms` is strictly greater than
//!   every frame accepted from the previous boot, so no persistent counter is needed.
//!   Only the *current* boot of a sender is tracked (strictly stricter than tracking every
//!   boot, and bounded in memory).
//! * The tracker is `check` (read-only) then `commit` (mutating): state advances only for
//!   frames that passed the entire pipeline.

use std::collections::{HashMap, VecDeque};

use crate::secure::error::Error;

/// Sliding bitmap over sequence numbers.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    window: u64,
    highest: u64,
    bits: Vec<u64>,
}

impl ReplayWindow {
    /// `window` is rounded up to a multiple of 64 (min 64).
    pub fn new(window: usize) -> Self {
        let words = window.max(1).div_ceil(64);
        Self {
            window: (words * 64) as u64,
            highest: 0,
            bits: vec![0; words],
        }
    }

    pub fn highest(&self) -> u64 {
        self.highest
    }

    fn bit(&self, seq: u64) -> bool {
        let i = (seq % self.window) as usize;
        self.bits[i / 64] >> (i % 64) & 1 == 1
    }

    fn set(&mut self, seq: u64, v: bool) {
        let i = (seq % self.window) as usize;
        if v {
            self.bits[i / 64] |= 1 << (i % 64);
        } else {
            self.bits[i / 64] &= !(1 << (i % 64));
        }
    }

    /// Read-only classification of `seq`.
    pub fn check(&self, seq: u64, max_gap: u64) -> Result<(), Error> {
        if seq == 0 {
            return Err(Error::SeqZero);
        }
        if seq > self.highest {
            if seq - self.highest > max_gap {
                return Err(Error::SeqOutOfWindow);
            }
            return Ok(());
        }
        if self.highest - seq >= self.window {
            return Err(Error::SeqOutOfWindow);
        }
        if self.bit(seq) {
            Err(Error::ReplayedSeq)
        } else {
            Ok(())
        }
    }

    /// Record `seq` (must have passed [`Self::check`]).
    pub fn commit(&mut self, seq: u64) {
        if seq > self.highest {
            let advance = seq - self.highest;
            if advance >= self.window {
                self.bits.iter_mut().for_each(|w| *w = 0);
            } else {
                for s in (self.highest + 1)..seq {
                    self.set(s, false);
                }
            }
            self.highest = seq;
        }
        self.set(seq, true);
    }
}

#[derive(Debug, Clone)]
struct SenderState {
    boot_id: [u8; 16],
    /// Highest `created_at_ms` over every frame ever committed for this sender.
    max_created_at_ms: u64,
    window: ReplayWindow,
}

/// Replay tracker for all senders (bounded: the longest-tracked sender is evicted first).
#[derive(Debug)]
pub struct ReplayTracker {
    window_size: usize,
    max_gap: u64,
    max_senders: usize,
    senders: HashMap<String, SenderState>,
    order: VecDeque<String>,
}

/// What `check` decided about the boot id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootDecision {
    Same,
    New,
}

impl ReplayTracker {
    pub fn new(window_size: usize, max_gap: u64, max_senders: usize) -> Self {
        Self {
            window_size,
            max_gap,
            max_senders: max_senders.max(1),
            senders: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Read-only check.
    pub fn check(
        &self,
        sender: &str,
        boot_id: &[u8; 16],
        seq: u64,
        created_at_ms: u64,
    ) -> Result<BootDecision, Error> {
        match self.senders.get(sender) {
            None => {
                ReplayWindow::new(self.window_size).check(seq, self.max_gap)?;
                Ok(BootDecision::New)
            }
            Some(st) if st.boot_id == *boot_id => {
                st.window.check(seq, self.max_gap)?;
                Ok(BootDecision::Same)
            }
            Some(st) => {
                if created_at_ms <= st.max_created_at_ms {
                    return Err(Error::StaleBoot);
                }
                ReplayWindow::new(self.window_size).check(seq, self.max_gap)?;
                Ok(BootDecision::New)
            }
        }
    }

    /// Commit after a successful `check` and after the rest of the pipeline passed.
    pub fn commit(
        &mut self,
        sender: &str,
        boot_id: &[u8; 16],
        seq: u64,
        created_at_ms: u64,
        decision: BootDecision,
    ) {
        if decision == BootDecision::New || !self.senders.contains_key(sender) {
            if !self.senders.contains_key(sender) {
                while self.senders.len() >= self.max_senders {
                    match self.order.pop_front() {
                        Some(old) => {
                            self.senders.remove(&old);
                        }
                        None => break,
                    }
                }
                self.order.push_back(sender.to_string());
            }
            let prev_max = self
                .senders
                .get(sender)
                .map(|s| s.max_created_at_ms)
                .unwrap_or(0);
            self.senders.insert(
                sender.to_string(),
                SenderState {
                    boot_id: *boot_id,
                    max_created_at_ms: prev_max,
                    window: ReplayWindow::new(self.window_size),
                },
            );
        }
        if let Some(st) = self.senders.get_mut(sender) {
            st.window.commit(seq);
            st.max_created_at_ms = st.max_created_at_ms.max(created_at_ms);
        }
    }

    pub fn tracked_senders(&self) -> usize {
        self.senders.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_basic() {
        let mut w = ReplayWindow::new(64);
        assert_eq!(w.check(0, 1000), Err(Error::SeqZero));
        w.check(1, 1000).unwrap();
        w.commit(1);
        assert_eq!(w.check(1, 1000), Err(Error::ReplayedSeq));
        w.check(3, 1000).unwrap();
        w.commit(3);
        // reordering inside the window is accepted exactly once
        w.check(2, 1000).unwrap();
        w.commit(2);
        assert_eq!(w.check(2, 1000), Err(Error::ReplayedSeq));
        assert_eq!(w.check(3, 1000), Err(Error::ReplayedSeq));
    }

    #[test]
    fn window_edges() {
        let mut w = ReplayWindow::new(64);
        w.commit(100);
        // 100-63 = 37 is the oldest still inside the window
        assert!(w.check(37, 1000).is_ok());
        assert_eq!(w.check(36, 1000), Err(Error::SeqOutOfWindow));
        // far-ahead jump rejected
        assert_eq!(w.check(100 + 1001, 1000), Err(Error::SeqOutOfWindow));
        assert!(w.check(100 + 1000, 1000).is_ok());
        // big jump clears the bitmap; old seqs are then out of window
        w.commit(1000);
        assert_eq!(w.check(100, 1000), Err(Error::SeqOutOfWindow));
        assert!(w.check(999, 1000).is_ok());
        assert_eq!(w.check(1000, 1000), Err(Error::ReplayedSeq));
    }

    #[test]
    fn stale_bit_cleared_on_advance() {
        let mut w = ReplayWindow::new(64);
        w.commit(1);
        w.commit(64); // advance by 63: slot of seq 1 stays valid (1 % 64 = 1)
        w.commit(65); // seq 65 reuses slot 1; must have been cleared
        assert_eq!(w.check(1, 1000), Err(Error::SeqOutOfWindow));
        assert_eq!(w.check(65, 1000), Err(Error::ReplayedSeq));
        assert!(w.check(2, 1000).is_ok());
    }

    #[test]
    fn boot_rule() {
        let mut t = ReplayTracker::new(64, 1000, 8);
        let b1 = [1; 16];
        let b2 = [2; 16];
        let d = t.check("a", &b1, 1, 100).unwrap();
        t.commit("a", &b1, 1, 100, d);
        let d = t.check("a", &b1, 2, 200).unwrap();
        t.commit("a", &b1, 2, 200, d);
        // new boot, not newer than previous frames: rejected
        assert_eq!(t.check("a", &b2, 1, 200), Err(Error::StaleBoot));
        assert_eq!(t.check("a", &b2, 1, 150), Err(Error::StaleBoot));
        // newer: accepted, counters restart
        let d = t.check("a", &b2, 1, 201).unwrap();
        assert_eq!(d, BootDecision::New);
        t.commit("a", &b2, 1, 201, d);
        // the old boot cannot come back
        assert_eq!(t.check("a", &b1, 3, 300 - 1), Ok(BootDecision::New));
        assert_eq!(t.check("a", &b1, 3, 201), Err(Error::StaleBoot));
        assert_eq!(t.check("a", &b2, 1, 300), Err(Error::ReplayedSeq));
    }

    #[test]
    fn senders_are_bounded() {
        let mut t = ReplayTracker::new(64, 1000, 2);
        for (i, s) in ["a", "b", "c"].iter().enumerate() {
            let d = t.check(s, &[0; 16], 1, i as u64).unwrap();
            t.commit(s, &[0; 16], 1, i as u64, d);
        }
        assert_eq!(t.tracked_senders(), 2);
    }
}
