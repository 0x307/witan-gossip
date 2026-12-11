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
    assert!(
        table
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
            .is_err()
    );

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
