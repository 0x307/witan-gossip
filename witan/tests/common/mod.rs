//! Shared helpers for the integration tests.
#![allow(dead_code)]

use std::sync::Arc;

use witan::secure::native::NativeIdentity;
use witan::secure::outer::{with_ttl, OuterEnvelope};
use witan::secure::{
    sig_pk_fingerprint, CounterMetrics, EnvelopeSigner, NodeConfig, SecureFrame, SecureNode,
    StaticAllowList,
};

/// Fixed test clock origin (ms).
pub const T0: u64 = 1_700_000_000_000;
pub const NETWORK: &str = "testnet";
pub const EPOCH: &str = "7";
pub const SUBJECT_TX: &str = "erend.testnet.7.gossip.tx";

pub type TestNode = SecureNode<NativeIdentity, StaticAllowList, Arc<CounterMetrics>>;

/// `N` fully-meshed admitted nodes `node-0 … node-{N-1}`; `hook(i, cfg)` tweaks node `i`.
pub fn make_net<const N: usize>(hook: impl Fn(usize, &mut NodeConfig)) -> [TestNode; N] {
    let idents: Vec<NativeIdentity> = (0..N)
        .map(|i| NativeIdentity::generate_with_node_id(format!("node-{i}")).unwrap())
        .collect();
    let mut allow = StaticAllowList::new();
    for id in &idents {
        allow.allow(
            id.node_id().to_string(),
            sig_pk_fingerprint(id.sig_public_key()),
            None,
        );
    }
    let nodes: Vec<TestNode> = idents
        .into_iter()
        .enumerate()
        .map(|(i, id)| {
            let mut cfg = NodeConfig::new(NETWORK, EPOCH);
            hook(i, &mut cfg);
            SecureNode::with_metrics(
                id,
                allow.clone(),
                cfg,
                [i as u8 + 1; 16],
                Arc::new(CounterMetrics::new()),
            )
        })
        .collect();
    nodes
        .try_into()
        .unwrap_or_else(|_| unreachable!("length is N"))
}

pub fn default_net<const N: usize>() -> [TestNode; N] {
    make_net(|_, _| {})
}

/// Sign an (attacker-modified) frame with `signer`'s key.
pub fn resign(signer: &mut TestNode, f: &SecureFrame, ts: u64, ttl: u8) -> Vec<u8> {
    let bytes = f.encode().expect("frame encodes");
    signer
        .crypto_mut()
        .sign_envelope(f.payload_type, &bytes, ts, ttl)
        .expect("sign")
}

/// Change the *unsigned* outer timestamp (witan weakness W1).
pub fn restamp(env: &[u8], ts: u64) -> Vec<u8> {
    let mut o = OuterEnvelope::decode(env).unwrap();
    o.timestamp_unix_ms = ts;
    o.encode()
}

pub fn set_ttl(env: &[u8], ttl: u8) -> Vec<u8> {
    with_ttl(env, ttl).unwrap()
}

pub fn frame_of(env: &[u8]) -> SecureFrame {
    let o = OuterEnvelope::decode(env).unwrap();
    SecureFrame::decode(&o.payload).unwrap()
}
