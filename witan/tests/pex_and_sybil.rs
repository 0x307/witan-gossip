use witan::pex::{
    mint_identity_pow, NatReachability, PeerExchangeTable, PexPeerRecord, SybilGuardConfig,
};

#[test]
fn pex_enforces_sybil_pow_subnet_eclipse_quota_and_nat_diversity() {
    let mut table = PeerExchangeTable::new(SybilGuardConfig {
        min_pow_bits: 10,
        max_peers_per_subnet: 2,
        max_total_peers: 16,
    });

    // 1. Invalid PoW nonce MUST fail closed.
    let bad = PexPeerRecord {
        node_id: "sybil-bad".into(),
        endpoint_addr: "198.51.100.1:7000".into(),
        subnet_bucket: "198.51.100".into(),
        reachability: NatReachability::Direct,
        epoch: 1,
        last_seen_ms: 1_000,
        pow_nonce: 0,
        pow_bits: 10,
    };
    assert!(table.admit_peer(bad).is_err());

    // 2. Admit 2 valid peers from subnet 198.51.100 (Direct + RelayAssisted).
    for (idx, reach) in [
        NatReachability::Direct,
        NatReachability::RelayAssisted {
            relay_addr: "203.0.113.9:7300".into(),
        },
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("node-a-{idx}");
        let nonce = mint_identity_pow(&id, 1, 10).unwrap();
        table
            .admit_peer(PexPeerRecord {
                node_id: id,
                endpoint_addr: format!("198.51.100.{}:7000", idx + 1),
                subnet_bucket: "198.51.100".into(),
                reachability: reach,
                epoch: 1,
                last_seen_ms: 1_000,
                pow_nonce: nonce,
                pow_bits: 10,
            })
            .unwrap();
    }

    // 3. 3rd peer from the SAME /24 subnet MUST be rejected (eclipse quota = 2)!
    let nonce_3 = mint_identity_pow("node-a-eclipse", 1, 10).unwrap();
    assert!(table
        .admit_peer(PexPeerRecord {
            node_id: "node-a-eclipse".into(),
            endpoint_addr: "198.51.100.3:7000".into(),
            subnet_bucket: "198.51.100".into(),
            reachability: NatReachability::Direct,
            epoch: 1,
            last_seen_ms: 1_000,
            pow_nonce: nonce_3,
            pow_bits: 10,
        })
        .is_err());

    // 4. Peer from a distinct subnet with NAT HolePunchCandidate is admitted & selected first in round-robin.
    let nonce_b = mint_identity_pow("node-b-nat", 1, 10).unwrap();
    table
        .admit_peer(PexPeerRecord {
            node_id: "node-b-nat".into(),
            endpoint_addr: "192.0.2.5:7000".into(),
            subnet_bucket: "192.0.2".into(),
            reachability: NatReachability::HolePunchCandidate {
                external_addr: "192.0.2.5:41234".into(),
            },
            epoch: 1,
            last_seen_ms: 2_000,
            pow_nonce: nonce_b,
            pow_bits: 10,
        })
        .unwrap();

    let picked = table.select_diverse_peers(2);
    assert_eq!(picked.len(), 2);
    assert_ne!(picked[0].subnet_bucket, picked[1].subnet_bucket);

    // 5. Stale eviction removes old peers while retaining fresh ones.
    let evicted = table.evict_stale(2_500, 1_000);
    assert_eq!(evicted, 2);
    assert_eq!(table.len(), 1);
    assert!(table.get("node-b-nat").is_some());
}

fn quota_record(node_id: &str, subnet: &str, last_seen_ms: u64) -> PexPeerRecord {
    PexPeerRecord {
        node_id: node_id.to_string(),
        endpoint_addr: "203.0.113.10:4433".to_string(),
        subnet_bucket: subnet.to_string(),
        reachability: NatReachability::Direct,
        epoch: 1,
        last_seen_ms,
        pow_nonce: mint_identity_pow(node_id, 1, 10).expect("mint"),
        pow_bits: 10,
    }
}

#[test]
fn refresh_cannot_move_a_peer_into_a_full_subnet() {
    let mut table = PeerExchangeTable::new(SybilGuardConfig::default());
    for i in 0..3 {
        table
            .admit_peer(quota_record(&format!("full-{i}"), "203.0.113", 1))
            .expect("within quota");
    }
    let mover = quota_record("mover", "198.51.100", 1);
    table.admit_peer(mover.clone()).expect("other subnet");

    assert!(table
        .admit_peer(quota_record("mover", "203.0.113", 2))
        .is_err());
    assert_eq!(
        table.get("mover"),
        Some(&mover),
        "rejected move must not change the record"
    );

    // A peer already in the full subnet can still refresh, and a move to a free subnet works.
    table
        .admit_peer(quota_record("full-0", "203.0.113", 5))
        .expect("refresh in place");
    assert_eq!(table.get("full-0").map(|p| p.last_seen_ms), Some(5));
    table
        .admit_peer(quota_record("mover", "192.0.2", 3))
        .expect("move to a free subnet");
}
