//! Application-level security pipeline (`SecureFrame`, `SecureNode`, `AdmissionPolicy`,
//! `(sender, boot_id)` sliding replay defense, bounded LRU+TTL seen-cache, `AckBody` BFT
//! quorum collection, and age-free `HistoricalVerifier` for archived streams), integrated
//! natively into `witan 0.3.0`.

mod codec;

pub mod binding;
pub mod crypto;
pub mod error;
pub mod frame;
pub mod historical;
pub mod metrics;
#[cfg(feature = "native-crypto")]
pub mod native;
pub mod node;
pub mod outer;
pub mod quorum;
pub mod replay;
pub mod seen;
pub mod subject_bind;

pub use binding::{AdmissionPolicy, StaticAllowList};
pub use crypto::{EnvelopeSigner, EnvelopeVerifier, OuterSignatureVerifier};
pub use error::{AdmissionError, CryptoError, DecodeError, Error, QuorumError};
#[cfg(feature = "hybrid")]
pub use frame::sig_pk_fingerprint_hybrid;
pub use frame::{
    sig_pk_fingerprint, sig_pk_fingerprint_for, sig_pk_fingerprint_pqc, SecureFrame,
    FRAME_VERSION, FRAME_VERSION_HYBRID, FRAME_VERSION_PQC,
};
pub use historical::{
    AsOfQuery, HistoricalAdmission, HistoricalConfig, HistoricalError, HistoricalFrame,
    HistoricalStats, HistoricalVerifier, StreamPosition,
};
pub use metrics::{CounterMetrics, Event, Metrics, NoopMetrics};
pub use node::{Delivered, IdentityBinding, NodeConfig, Published, SecureNode};
pub use quorum::{AckBody, QuorumStatus, QuorumTracker, Threshold};
