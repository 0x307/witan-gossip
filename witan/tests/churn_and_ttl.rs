use witan::config::GossipConfig;
use witan::envelope::{
    build_envelope, decode_envelope, encode_envelope, prepare_forward_envelope, verify_envelope,
};
use witan::error::GossipError;
use witan::gossip::GossipEngine;
use witan::identity::NodeIdentity;
use witan::profile::{CryptoDigest, CryptoProfile};
use witan::session::SessionRecord;
use witan::types::PayloadType;

#[test]
fn prepare_forward_envelope_decrements_ttl_preserving_signature_until_final_hop() {
    let cfg = GossipConfig::from_json("{}").unwrap().resolve().unwrap();
    let id = NodeIdentity::generate("epoch-1").unwrap();
    let now_ms = 1_700_000_000_000u64;

    let env = build_envelope(PayloadType::Transaction, b"hop-test-payload", &id, 3, now_ms)
        .unwrap();
    assert!(verify_envelope(&env, &cfg, now_ms).unwrap());

    // Hop 1: ttl 3 -> 2 (signature still verifies!)
    let hop1 = prepare_forward_envelope(&env).unwrap().unwrap();
    assert_eq!(hop1.ttl, 2);
    assert!(verify_envelope(&hop1, &cfg, now_ms).unwrap());

    // Hop 2: ttl 2 -> 1 (signature still verifies!)
    let hop2 = prepare_forward_envelope(&hop1).unwrap().unwrap();
    assert_eq!(hop2.ttl, 1);
    assert!(verify_envelope(&hop2, &cfg, now_ms).unwrap());

    // Hop 3: ttl == 1 -> Ok(None) (final hop, do not rebroadcast)
    assert!(prepare_forward_envelope(&hop2).unwrap().is_none());

    // ttl == 0 -> Err(TtlExpired)
    let mut expired = hop2.clone();
    expired.ttl = 0;
    assert!(matches!(
        prepare_forward_envelope(&expired),
        Err(GossipError::TtlExpired)
    ));

    // Also test engine-level prepare_forward_bytes roundtrip
    let engine = GossipEngine::new(cfg, id);
    let raw = encode_envelope(&env).unwrap();
    let fwd_raw = engine.prepare_forward_bytes(&raw, now_ms).unwrap().unwrap();
    let fwd = decode_envelope(&fwd_raw).unwrap();
    assert_eq!(fwd.ttl, 2);
}

#[test]
fn multi_node_heartbeat_mesh_grafts_and_prunes_under_churn() {
    let mut cfg = GossipConfig::from_json("{}").unwrap().resolve().unwrap();
    cfg.mesh_n = 3;
    cfg.mesh_n_low = 2;
    cfg.mesh_n_high = 4;

    let id = NodeIdentity::generate("epoch-1").unwrap();
    let mut engine = GossipEngine::new(cfg, id);
    let now_ms = 1_700_000_000_000u64;

    // Attach 6 active peer sessions.
    for i in 1..=6 {
        let addr = format!("10.0.0.{i}:9000");
        engine.sessions.insert(SessionRecord {
            session_id: format!("sess-{i}"),
            profile: CryptoProfile::PurePqc,
            peer_addr: addr,
            peer_node_id: format!("node-{i}"),
            peer_sig_public_key: vec![i as u8; 32],
            transcript_hash: CryptoDigest::Sha3_512([i as u8; 64]),
            established_at_ms: now_ms,
            is_active: true,
        });
    }

    // Initially empty mesh (< mesh_n_low=2): heartbeat MUST graft up to mesh_n=3 peers.
    engine.heartbeat(now_ms + 1_000);
    assert_eq!(engine.mesh_peers.len(), 3);

    // Simulate churn: disconnect 2 active mesh peers so mesh drops to 1 (< mesh_n_low=2).
    let dropped0 = engine.mesh_peers[0].clone();
    let dropped1 = engine.mesh_peers[1].clone();
    let _ = engine.disconnect_peer(&dropped0);
    let _ = engine.disconnect_peer(&dropped1);
    assert_eq!(engine.mesh_peers.len(), 1);

    // Heartbeat MUST graft replacement peers from remaining active sessions back up to mesh_n=3!
    engine.heartbeat(now_ms + 2_000);
    assert_eq!(engine.mesh_peers.len(), 3);
    assert!(!engine.mesh_peers.contains(&dropped0));
    assert!(!engine.mesh_peers.contains(&dropped1));

    // Simulate mesh oversize (> mesh_n_high=4) with active sessions: heartbeat MUST prune back to mesh_n=3 (<= mesh_n_high).
    for i in 10..=11 {
        let addr = format!("10.0.0.{i}:9000");
        engine.sessions.insert(SessionRecord {
            session_id: format!("sess-{i}"),
            profile: CryptoProfile::PurePqc,
            peer_addr: addr.clone(),
            peer_node_id: format!("node-{i}"),
            peer_sig_public_key: vec![i as u8; 32],
            transcript_hash: CryptoDigest::Sha3_512([i as u8; 64]),
            established_at_ms: now_ms,
            is_active: true,
        });
        engine.mesh_peers.push(addr);
    }
    assert_eq!(engine.mesh_peers.len(), 5);
    engine.heartbeat(now_ms + 3_000);
    assert_eq!(engine.mesh_peers.len(), 3);
}
