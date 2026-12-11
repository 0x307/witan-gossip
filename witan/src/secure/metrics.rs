//! Counters / metrics hook (no heavy dependencies): implement [`Metrics`] to forward to
//! Prometheus/OpenTelemetry/etc. in the host.

use std::collections::BTreeMap;
use std::sync::Mutex;

/// Something countable that happened in the pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// A frame was signed and published (inserted into the seen-cache).
    Published,
    /// A frame passed the whole pipeline and was delivered.
    Delivered,
    /// A frame was rejected; the payload is [`crate::secure::Error::code`].
    Rejected(&'static str),
    /// WP-P1a C-8: the admission reason behind a `Rejected("unadmitted_signer")` (recorded in
    /// addition to it); the payload is [`crate::secure::AdmissionError::code`].
    AdmissionRejected(&'static str),
    /// An envelope was prepared for forwarding (ttl decremented).
    Forwarded,
    /// A forward was refused because the hop budget is exhausted.
    ForwardDropped,
    /// An ack was counted towards a quorum.
    AckAccepted,
    /// An ack was refused (wrong subject/message/duplicate/unadmitted).
    AckRejected(&'static str),
    /// A quorum reached its threshold.
    QuorumReached,
    /// WP5: `credential_digest` / `key_epoch` were hot-swapped.
    IdentityBindingUpdated,
    /// WP5: the signing identity (witan key) was replaced.
    IdentityRotated,
    /// WP5: a publish was refused because the identity binding expired (alarm).
    IdentityExpired,
}

/// Metrics sink. Methods take `&self`; implementations use interior mutability.
pub trait Metrics {
    fn record(&self, event: Event);
}

/// Discards everything.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopMetrics;

impl Metrics for NoopMetrics {
    fn record(&self, _event: Event) {}
}

/// Simple in-memory counters (tests, debugging, small deployments).
#[derive(Debug, Default)]
pub struct CounterMetrics {
    counts: Mutex<BTreeMap<String, u64>>,
}

impl CounterMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    fn key(event: Event) -> String {
        match event {
            Event::Published => "published".into(),
            Event::Delivered => "delivered".into(),
            Event::Rejected(c) => format!("rejected.{c}"),
            Event::AdmissionRejected(c) => format!("admission_rejected.{c}"),
            Event::Forwarded => "forwarded".into(),
            Event::ForwardDropped => "forward_dropped".into(),
            Event::AckAccepted => "ack_accepted".into(),
            Event::AckRejected(c) => format!("ack_rejected.{c}"),
            Event::QuorumReached => "quorum_reached".into(),
            Event::IdentityBindingUpdated => "identity_binding_updated".into(),
            Event::IdentityRotated => "identity_rotated".into(),
            Event::IdentityExpired => "identity_expired".into(),
        }
    }

    /// Current value of a counter, e.g. `"rejected.stale"` or `"delivered"`.
    pub fn get(&self, key: &str) -> u64 {
        self.counts
            .lock()
            .map(|m| m.get(key).copied().unwrap_or(0))
            .unwrap_or(0)
    }

    /// Snapshot of all counters.
    pub fn snapshot(&self) -> BTreeMap<String, u64> {
        self.counts.lock().map(|m| m.clone()).unwrap_or_default()
    }
}

impl Metrics for CounterMetrics {
    fn record(&self, event: Event) {
        if let Ok(mut m) = self.counts.lock() {
            *m.entry(Self::key(event)).or_insert(0) += 1;
        }
    }
}

impl<T: Metrics + ?Sized> Metrics for &T {
    fn record(&self, event: Event) {
        (**self).record(event);
    }
}

impl<T: Metrics + ?Sized> Metrics for std::sync::Arc<T> {
    fn record(&self, event: Event) {
        (**self).record(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure::AdmissionError as A;

    #[test]
    fn admission_codes_are_unique_snake_case_and_complete() {
        let all = [
            A::NotAdmitted,
            A::KeyMismatch,
            A::KeyEpochMismatch,
            A::Revoked,
            A::Unavailable,
            A::CredentialDigestMismatch,
            A::CredentialExpired,
            A::CredentialNotYetValid,
            A::UntrustedIssuer,
            A::KeyEpochSuperseded,
            A::RevocationStale,
        ];
        let codes: Vec<&str> = all.iter().map(A::code).collect();
        assert_eq!(codes, A::ALL_CODES.to_vec());
        let mut d = codes.clone();
        d.sort_unstable();
        d.dedup();
        assert_eq!(d.len(), codes.len());
        assert!(codes
            .iter()
            .all(|c| c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')));
        let m = CounterMetrics::new();
        m.record(Event::AdmissionRejected(A::Revoked.code()));
        assert_eq!(m.get("admission_rejected.revoked"), 1);
    }
}
