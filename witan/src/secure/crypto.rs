//! The crypto boundary.
//!
//! Spec decision (doc 09 §5.3/§12): witan is consumed as a **component**, not as a Cargo
//! dependency, because (a) the component's ML-DSA key never leaves it (no signing oracle,
//! W9) and (b) `witan` is a `cdylib` + component-exporting crate that must not be linked
//! into other crates. The crate therefore only talks to witan through these two traits:
//!
//! * [`EnvelopeSigner`] – wrap a payload in a signed witan envelope (`gossip-encode-envelope`).
//! * [`EnvelopeVerifier`] – the *outer* witan verification (`gossip-verify-envelope`).
//!
//! Implementations:
//! * `native::NativeIdentity` (feature `native-crypto`): pqc-sig 0.5.3 `sign_ctx`/`verify_ctx`
//!   with witan's framing – wire-identical to the component.
//! * `wasmtime_test::component::ComponentCrypto`: adapter over the real `witan.wasm`.

use crate::secure::error::CryptoError;
use crate::secure::outer::OuterEnvelope;

/// **Native, age-free** verification of the outer witan envelope (version, `message_id`
/// integrity, size, ML-DSA-65 signature) for the *historical* catch-up path
/// ([`crate::secure::historical`]). Deliberately **not** an [`EnvelopeVerifier`]: that trait is the
/// live, age-checked path, and keeping them apart makes it impossible to hand a catch-up
/// verifier to a live `SecureNode`.
pub trait OuterSignatureVerifier {
    /// `Ok(())` iff the outer envelope is internally consistent and correctly signed.
    fn verify_outer(&self, env: &OuterEnvelope) -> Result<(), CryptoError>;
}

/// Produces signed witan envelopes with this node's ML-DSA-65 key.
pub trait EnvelopeSigner {
    /// Local node id as it appears in the envelope's `sender_node_id`.
    fn node_id(&self) -> &str;

    /// ML-DSA-65 public key (1952 B) whose SHA-256 goes into `sender_sig_pk_sha256`.
    fn sig_public_key(&self) -> &[u8];

    /// Sign `payload` (`bincode(SecureFrame)`) into a bincode `GossipEnvelope`.
    ///
    /// `timestamp_ms` and `ttl` are the *unsigned* outer fields. The component-backed
    /// signer cannot choose the timestamp (it uses its wall clock) and must patch `ttl`
    /// after signing ([`crate::secure::outer::with_ttl`]); both are legitimate because neither is
    /// covered by the signature.
    fn sign_envelope(
        &mut self,
        payload_type: u8,
        payload: &[u8],
        timestamp_ms: u64,
        ttl: u8,
    ) -> Result<Vec<u8>, CryptoError>;
}

/// The outer (witan-level) verification: version, `message_id` integrity, witan's own
/// replay window, `ttl > 0`, size limit and the ML-DSA-65 signature.
///
/// **Must not** be treated as sufficient: witan 0.2.1 leaves timestamp/ttl unsigned,
/// accepts future-dated envelopes and does not bind the signer to an identity. Everything
/// after this call is done by [`crate::secure::node::SecureNode`].
pub trait EnvelopeVerifier {
    /// `Ok(())` iff witan would return `Ok(true)` for `envelope`.
    fn verify_envelope(&mut self, envelope: &[u8], now_ms: u64) -> Result<(), CryptoError>;
}
