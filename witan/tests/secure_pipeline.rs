//! Rejection-path and behaviour tests for the publish / receive / forward pipeline.
//!
//! Gate / requirement tags used in test names and comments (see
//! `docs/plan/08-security-gates-and-signoffs.md` and spec doc 09 §4.2 / §10 WP2):
//!
//! * `SG-1.2`  – envelope/frame decode hardening (also fuzzed under `fuzz/`)
//! * `SG-4.3`  – no code path delivers an unverified payload
//! * `SG-5.2`  – dedup / replay coordination (seen-cache, ids)
//! * `W1..W7`  – witan 0.2.1 weaknesses (doc 09 §4.2)
//! * `PLAN09-TAMPERED-REPLAY` – plan 09 "Tampered-replay rejection"

mod common;

use witan::secure::native::{NativeIdentity, NativeVerifier};
use witan::secure::outer::{compute_message_id, OuterEnvelope};
use witan::secure::{
    AdmissionError, AdmissionPolicy, CryptoError, DecodeError, EnvelopeVerifier, Error, NodeConfig,
    SecureFrame, SecureNode,
};
use common::*;

const NOW: u64 = T0 + 10;

// ── happy path ──────────────────────────────────────────────────────────────────────────

#[test]
fn wp2_happy_path_deliver() {
    let [mut a, mut b] = default_net::<2>();
    let p = a.publish(SUBJECT_TX, b"hello", T0).unwrap();
    let d = b.receive(&p.envelope, SUBJECT_TX, NOW).unwrap();
    assert_eq!(d.message_id, p.message_id);
    assert_eq!(d.frame.body, b"hello");
    assert_eq!(d.frame.sender_node_id, "node-0");
    assert_eq!(d.ttl, 8);
    assert_eq!(d.hops_taken(), 0);
    assert_eq!(p.nats_msg_id().len(), 128);
    assert_eq!(b.metrics().get("delivered"), 1);
    assert_eq!(a.metrics().get("published"), 1);
}

#[test]
fn wp2_publish_inserts_into_seen_cache_and_increments_seq() {
    let [mut a, _b] = default_net::<2>();
    assert_eq!(a.next_seq(), 1);
    let p1 = a.publish(SUBJECT_TX, b"1", T0).unwrap();
    let p2 = a.publish(SUBJECT_TX, b"2", T0).unwrap();
    assert_eq!((p1.frame.seq, p2.frame.seq), (1, 2));
    assert_eq!(a.seen().len(), 2);
}

#[test]
fn wp2_publish_validation() {
    let [mut a, _b] = default_net::<2>();
    let bad = |r: Result<_, Error>| matches!(r, Err(Error::InvalidPublish(_)));
    assert!(bad(a.publish("erend.othernet.7.gossip.tx", b"x", T0)));
    assert!(bad(a.publish("erend.testnet.8.gossip.tx", b"x", T0)));
    assert!(bad(a.publish(
        "erend.testnet.peers.node-1.discovery",
        b"x",
        T0
    )));
    assert!(bad(a.publish("aethel.testnet.7.gossip.tx", b"x", T0)));
    assert!(bad(a.publish("erend.testnet.7.gossip.*", b"x", T0)));
    assert_eq!(
        a.next_seq(),
        1,
        "failed publishes must not consume sequence numbers"
    );
    assert!(a
        .publish("erend.testnet.peers.node-0.discovery", b"x", T0)
        .is_ok());

    let [mut small, _] = make_net::<2>(|_, c| c.max_body_bytes = 16);
    assert!(matches!(
        small.publish(SUBJECT_TX, &[0u8; 17], T0),
        Err(Error::BodyTooLarge { len: 17, max: 16 })
    ));
}

// ── step 1/2: tampering [PLAN09-TAMPERED-REPLAY] ─────────────────────────────────────────

#[test]
fn wp2_tampered_each_signed_field_is_rejected() {
    let [mut a, mut b] = default_net::<2>();
    let p = a.publish(SUBJECT_TX, b"payload", T0).unwrap();
    let outer = OuterEnvelope::decode(&p.envelope).unwrap();

    type Mut = Box<dyn Fn(&mut SecureFrame)>;
    let muts: Vec<(&str, Mut)> = vec![
        ("network", Box::new(|f| f.network = "other".into())),
        ("epoch", Box::new(|f| f.epoch = "8".into())),
        (
            "subject",
            Box::new(|f| f.subject = "erend.testnet.7.gossip.block-proposal".into()),
        ),
        ("payload_type", Box::new(|f| f.payload_type = 1)),
        (
            "sender_node_id",
            Box::new(|f| f.sender_node_id = "node-1".into()),
        ),
        (
            "sender_sig_pk_digest",
            Box::new(|f| f.sender_sig_pk_digest[0] ^= 1),
        ),
        ("key_epoch", Box::new(|f| f.key_epoch = "k2".into())),
        (
            "credential_digest",
            Box::new(|f| f.credential_digest[0] ^= 1),
        ),
        ("boot_id", Box::new(|f| f.boot_id[0] ^= 1)),
        ("seq", Box::new(|f| f.seq += 1)),
        ("created_at_ms", Box::new(|f| f.created_at_ms += 1)),
        ("not_after_ms", Box::new(|f| f.not_after_ms += 1)),
        ("hop_limit", Box::new(|f| f.hop_limit = 9)),
        ("enc", Box::new(|f| f.enc = 1)),
        ("body", Box::new(|f| f.body[0] ^= 1)),
    ];
    for (name, m) in muts {
        let mut f = p.frame.clone();
        m(&mut f);
        let mut o = outer.clone();
        o.payload = f.encode().unwrap();
        // the attacker recomputes witan's unkeyed message_id, so only the signature stops them
        o.message_id = compute_message_id(o.payload_type, &o.payload);
        let r = b.receive(&o.encode(), SUBJECT_TX, NOW);
        assert!(
            matches!(
                r,
                Err(Error::OuterVerifyFailed(CryptoError::SignatureInvalid))
            ),
            "{name}: {r:?}"
        );
    }
    // outer payload_type is covered by the signature input too
    let mut o = outer.clone();
    o.payload_type = 1;
    o.message_id = compute_message_id(1, &o.payload);
    assert!(matches!(
        b.receive(&o.encode(), SUBJECT_TX, NOW),
        Err(Error::OuterVerifyFailed(CryptoError::SignatureInvalid))
    ));
    // a single flipped payload byte (without fixing message_id) is rejected as well
    let mut raw = p.envelope.clone();
    let pos = raw.windows(7).position(|w| w == b"payload").unwrap();
    raw[pos] ^= 1;
    assert!(matches!(
        b.receive(&raw, SUBJECT_TX, NOW),
        Err(Error::OuterVerifyFailed(_))
    ));
    // none of the rejected attempts burned state: the genuine frame still delivers
    assert!(b.receive(&p.envelope, SUBJECT_TX, NOW).is_ok());
}

// ── step 5: time window [W1, W2] ──────────────────────────────────────────────────────────

#[test]
fn w1_restamped_replay_is_rejected() {
    let [mut a, mut b] = default_net::<2>();
    let p = a.publish(SUBJECT_TX, b"tx", T0).unwrap();
    let later = T0 + 45_000; // inside the 60 s frame lifetime, outside the 30 s window

    // The original fails witan's own outer age check …
    assert!(matches!(
        b.receive(&p.envelope, SUBJECT_TX, later),
        Err(Error::OuterVerifyFailed(CryptoError::OuterStale))
    ));
    // … but re-stamping the *unsigned* outer timestamp fools witan completely (W1) …
    let restamped = restamp(&p.envelope, later);
    NativeVerifier::default()
        .verify_envelope(&restamped, later)
        .expect("witan alone accepts the re-stamped replay");
    // … and is caught by the signed created_at_ms.
    assert_eq!(b.receive(&restamped, SUBJECT_TX, later), Err(Error::Stale));
    assert_eq!(b.metrics().get("rejected.stale"), 1);
}

#[test]
fn w2_future_dated_is_rejected() {
    let [mut a, mut b] = default_net::<2>();
    // exactly at the skew boundary: accepted
    let ok = a.publish(SUBJECT_TX, b"edge", T0 + 30_000).unwrap();
    assert!(b.receive(&ok.envelope, SUBJECT_TX, T0).is_ok());
    // one ms beyond: rejected, although witan's one-sided window passes it
    let bad = a.publish(SUBJECT_TX, b"future", T0 + 30_001).unwrap();
    NativeVerifier::default()
        .verify_envelope(&bad.envelope, T0)
        .expect("witan accepts future-dated envelopes (W2)");
    assert_eq!(
        b.receive(&bad.envelope, SUBJECT_TX, T0),
        Err(Error::FutureDated)
    );
}

#[test]
fn wp2_expired_is_rejected() {
    let [mut a, mut b] = default_net::<2>();
    let p = a.publish(SUBJECT_TX, b"tx", T0).unwrap();
    let now = T0 + 61_000; // past not_after_ms = T0 + 60 000
    let restamped = restamp(&p.envelope, now);
    assert_eq!(b.receive(&restamped, SUBJECT_TX, now), Err(Error::Expired));
}

#[test]
fn wp2_lifetime_must_be_sane() {
    let [mut a, mut b] = default_net::<2>();
    let p = a.publish(SUBJECT_TX, b"x", T0).unwrap();
    let mut f = p.frame.clone();
    f.not_after_ms = f.created_at_ms - 1;
    assert_eq!(
        b.receive(&resign(&mut a, &f, T0, 8), SUBJECT_TX, NOW),
        Err(Error::LifetimeInvalid)
    );
    f.not_after_ms = f.created_at_ms + 120_001;
    assert_eq!(
        b.receive(&resign(&mut a, &f, T0, 8), SUBJECT_TX, NOW),
        Err(Error::LifetimeInvalid)
    );
}

// ── step 4: network / epoch ───────────────────────────────────────────────────────────────

#[test]
fn wp2_wrong_epoch_is_rejected() {
    let [mut a, mut b] = make_net::<2>(|i, c| {
        if i == 1 {
            c.epoch = "8".into();
        }
    });
    let p = a.publish(SUBJECT_TX, b"x", T0).unwrap();
    assert_eq!(
        b.receive(&p.envelope, SUBJECT_TX, NOW),
        Err(Error::EpochMismatch {
            expected: "8".into(),
            got: "7".into()
        })
    );
}

#[test]
fn wp2_wrong_network_is_rejected() {
    let [mut a, mut b] = make_net::<2>(|i, c| {
        if i == 1 {
            c.network = "othernet".into();
        }
    });
    let p = a.publish(SUBJECT_TX, b"x", T0).unwrap();
    assert_eq!(
        b.receive(&p.envelope, SUBJECT_TX, NOW),
        Err(Error::NetworkMismatch)
    );
}

// ── step 6: subject binding ───────────────────────────────────────────────────────────────

#[test]
fn wp2_wrong_subject_is_rejected_cross_subject_replay() {
    let [mut a, mut b] = default_net::<2>();
    let p = a.publish(SUBJECT_TX, b"x", T0).unwrap();
    // The same signed bytes replayed on another subject.
    assert_eq!(
        b.receive(&p.envelope, "erend.testnet.7.gossip.block-proposal", NOW),
        Err(Error::SubjectMismatch)
    );
    // A failed attempt does not burn the sequence number.
    assert!(b.receive(&p.envelope, SUBJECT_TX, NOW).is_ok());
}

#[test]
fn wp2_subject_must_be_consistent_with_frame() {
    let [mut a, mut b] = default_net::<2>();
    let base = a.publish(SUBJECT_TX, b"x", T0).unwrap().frame;

    // payload_type does not match the subject's type (signed consistently by the sender)
    let mut f = base.clone();
    f.payload_type = 1;
    assert_eq!(
        b.receive(&resign(&mut a, &f, T0, 8), SUBJECT_TX, NOW),
        Err(Error::SubjectBindingViolation("payload_type"))
    );
    // epoch token differs from frame.epoch
    let mut f = base.clone();
    f.subject = "erend.testnet.8.gossip.tx".into();
    assert_eq!(
        b.receive(&resign(&mut a, &f, T0, 8), "erend.testnet.8.gossip.tx", NOW),
        Err(Error::SubjectBindingViolation("epoch token"))
    );
    // network token differs
    let mut f = base.clone();
    f.subject = "erend.othernet.7.gossip.tx".into();
    assert_eq!(
        b.receive(
            &resign(&mut a, &f, T0, 8),
            "erend.othernet.7.gossip.tx",
            NOW
        ),
        Err(Error::SubjectBindingViolation("network token"))
    );
    // a node may only publish its own discovery / quorum-reply subjects
    let mut f = base.clone();
    f.payload_type = 4;
    f.subject = "erend.testnet.peers.node-1.discovery".into();
    assert_eq!(
        b.receive(
            &resign(&mut a, &f, T0, 8),
            "erend.testnet.peers.node-1.discovery",
            NOW
        ),
        Err(Error::SubjectBindingViolation("node_id token"))
    );
    // garbage / wildcard subjects
    for s in [
        "bogus",
        "erend.testnet.7.gossip.>",
        "aethel.testnet.7.gossip.tx",
    ] {
        let mut f = base.clone();
        f.subject = s.into();
        assert_eq!(
            b.receive(&resign(&mut a, &f, T0, 8), s, NOW),
            Err(Error::SubjectInvalid),
            "{s}"
        );
    }
}

// ── step 3: signer binding and admission [W5] ─────────────────────────────────────────────

#[test]
fn w5_unadmitted_signer_is_rejected() {
    let [_a, mut b, mut c] = default_net::<3>();
    b.admission_mut().remove("node-2");
    let p = c.publish(SUBJECT_TX, b"x", T0).unwrap();
    // witan alone accepts any valid ML-DSA key
    NativeVerifier::default()
        .verify_envelope(&p.envelope, NOW)
        .unwrap();
    assert_eq!(
        b.receive(&p.envelope, SUBJECT_TX, NOW),
        Err(Error::Unadmitted(AdmissionError::NotAdmitted))
    );
    // registered with a different key hash
    b.admission_mut().allow("node-2", [9u8; 64], None);
    assert_eq!(
        b.receive(&p.envelope, SUBJECT_TX, NOW),
        Err(Error::Unadmitted(AdmissionError::KeyMismatch))
    );
    // key epoch pinned to something else
    let fp = witan::secure::sig_pk_fingerprint(
        witan::secure::EnvelopeSigner::sig_public_key(c.crypto_mut()),
    );
    b.admission_mut().allow("node-2", fp, Some("pinned-epoch"));
    assert_eq!(
        b.receive(&p.envelope, SUBJECT_TX, NOW),
        Err(Error::Unadmitted(AdmissionError::KeyEpochMismatch))
    );
    // revoked
    b.admission_mut().allow("node-2", fp, None);
    b.admission_mut().revoke("node-2");
    assert_eq!(
        b.receive(&p.envelope, SUBJECT_TX, NOW),
        Err(Error::Unadmitted(AdmissionError::Revoked))
    );
    // admitted again -> delivered
    b.admission_mut().allow("node-2", fp, None);
    assert!(b.receive(&p.envelope, SUBJECT_TX, NOW).is_ok());
    // admission expiry (credential TTL)
    let [mut x, mut y] = default_net::<2>();
    y.admission_mut().with_expiry("node-0", T0 + 5);
    let q = x.publish(SUBJECT_TX, b"x", T0).unwrap();
    assert_eq!(
        y.receive(&q.envelope, SUBJECT_TX, NOW),
        Err(Error::Unadmitted(AdmissionError::Revoked))
    );
}

#[test]
fn w5_signer_sender_mismatch_is_rejected() {
    let [mut a, mut b, mut c] = default_net::<3>();
    let p = a.publish(SUBJECT_TX, b"x", T0).unwrap();

    // node-2's key signs a frame that claims to be node-0 (fingerprint of node-0's key)
    let forged = resign(&mut c, &p.frame, T0, 8);
    assert_eq!(
        b.receive(&forged, SUBJECT_TX, NOW),
        Err(Error::SignerKeyMismatch)
    );

    // outer (unsigned) sender id rewritten by a relay
    let mut o = OuterEnvelope::decode(&p.envelope).unwrap();
    o.sender_node_id = "node-9".into();
    let relayed = o.encode();
    NativeVerifier::default()
        .verify_envelope(&relayed, NOW)
        .unwrap();
    assert_eq!(
        b.receive(&relayed, SUBJECT_TX, NOW),
        Err(Error::SenderIdMismatch)
    );

    // outer payload_type is signed, so tampering it is caught by the signature; a signer
    // that signs an outer type different from its own frame type is caught here:
    let mut f = p.frame.clone();
    f.payload_type = 0;
    let bytes = f.encode().unwrap();
    let env = {
        use witan::secure::EnvelopeSigner;
        a.crypto_mut().sign_envelope(1, &bytes, T0, 8).unwrap()
    };
    assert_eq!(
        b.receive(&env, SUBJECT_TX, NOW),
        Err(Error::OuterPayloadTypeMismatch { outer: 1, frame: 0 })
    );
}

#[test]
fn wp2_admission_source_down_fails_closed() {
    struct Down;
    impl AdmissionPolicy for Down {
        fn admit(
            &self,
            _: &str,
            _: &witan::CryptoDigest,
            _: &str,
            _: u64,
        ) -> Result<(), AdmissionError> {
            Err(AdmissionError::Unavailable)
        }
        fn admitted_nodes(&self) -> Vec<String> {
            vec![]
        }
    }
    let [mut a, _b] = default_net::<2>();
    let p = a.publish(SUBJECT_TX, b"x", T0).unwrap();
    let mut r = SecureNode::new(
        NativeIdentity::generate().unwrap(),
        Down,
        NodeConfig::new("testnet", "7"),
        [5; 16],
    );
    assert_eq!(
        r.receive(&p.envelope, SUBJECT_TX, NOW),
        Err(Error::Unadmitted(AdmissionError::Unavailable))
    );
}

// ── step 8/9: replay window and seen-cache [W4, SG-5.2] ───────────────────────────────────

#[test]
fn sg52_replayed_seq_is_rejected() {
    let [mut a, mut b] = default_net::<2>();
    let p = a.publish(SUBJECT_TX, b"x", T0).unwrap();
    assert!(b.receive(&p.envelope, SUBJECT_TX, NOW).is_ok());
    assert_eq!(
        b.receive(&p.envelope, SUBJECT_TX, NOW),
        Err(Error::ReplayedSeq)
    );
    assert_eq!(b.metrics().get("rejected.replayed_seq"), 1);
}

#[test]
fn sg52_out_of_window_seq_is_rejected() {
    let [mut a, mut b] = default_net::<2>();
    let base = a.publish(SUBJECT_TX, b"x", T0).unwrap().frame;
    let at = |a: &mut TestNode, seq: u64| {
        let mut f = base.clone();
        f.seq = seq;
        resign(a, &f, T0, 8)
    };
    assert!(b.receive(&at(&mut a, 2000), SUBJECT_TX, NOW).is_ok());
    // window = 1024: 2000 − 1023 = 977 is the oldest acceptable
    assert_eq!(
        b.receive(&at(&mut a, 5), SUBJECT_TX, NOW),
        Err(Error::SeqOutOfWindow)
    );
    assert_eq!(
        b.receive(&at(&mut a, 976), SUBJECT_TX, NOW),
        Err(Error::SeqOutOfWindow)
    );
    assert!(b.receive(&at(&mut a, 977), SUBJECT_TX, NOW).is_ok());
    // reordering inside the window is fine exactly once
    assert!(b.receive(&at(&mut a, 1500), SUBJECT_TX, NOW).is_ok());
    assert_eq!(
        b.receive(&at(&mut a, 1500), SUBJECT_TX, NOW),
        Err(Error::ReplayedSeq)
    );
    // zero and absurdly far ahead
    assert_eq!(
        b.receive(&at(&mut a, 0), SUBJECT_TX, NOW),
        Err(Error::SeqZero)
    );
    assert_eq!(
        b.receive(&at(&mut a, 2000 + 1_000_001), SUBJECT_TX, NOW),
        Err(Error::SeqOutOfWindow)
    );
}

#[test]
fn w4_duplicate_id_is_rejected_by_seen_cache() {
    // (a) own frame echoed back by the broker: inserted on SEND, so it is a duplicate
    let [mut a, mut b] = default_net::<2>();
    let p = a.publish(SUBJECT_TX, b"x", T0).unwrap();
    assert_eq!(
        a.receive(&p.envelope, SUBJECT_TX, NOW),
        Err(Error::DuplicateMessage)
    );
    assert!(b.receive(&p.envelope, SUBJECT_TX, NOW).is_ok());

    // (b) replay state of the sender was evicted from the tracker; the seen-cache still
    //     remembers the id (inserted on RECEIVE)
    let [mut s0, mut s1, mut r] = make_net::<3>(|i, c| {
        if i == 2 {
            c.max_tracked_senders = 1;
        }
    });
    let e0 = s0.publish(SUBJECT_TX, b"zero", T0).unwrap();
    let e1 = s1.publish(SUBJECT_TX, b"one", T0).unwrap();
    assert!(r.receive(&e0.envelope, SUBJECT_TX, NOW).is_ok());
    assert!(r.receive(&e1.envelope, SUBJECT_TX, NOW).is_ok()); // evicts node-0 state
    assert_eq!(
        r.receive(&e0.envelope, SUBJECT_TX, NOW),
        Err(Error::DuplicateMessage)
    );
}

#[test]
fn w3_identical_payload_from_two_senders_has_distinct_ids() {
    let [mut a, mut b, mut c] = default_net::<3>();
    let pa = a.publish(SUBJECT_TX, b"same body", T0).unwrap();
    let pc = c.publish(SUBJECT_TX, b"same body", T0).unwrap();
    assert_ne!(pa.message_id, pc.message_id);
    let da = b.receive(&pa.envelope, SUBJECT_TX, NOW).unwrap();
    let dc = b.receive(&pc.envelope, SUBJECT_TX, NOW).unwrap();
    assert_ne!(da.message_id, dc.message_id);
    assert_ne!(da.wire_message_id, dc.wire_message_id);
}

#[test]
fn wp2_boot_id_rule() {
    let [mut a, mut b] = default_net::<2>();
    let p = a.publish(SUBJECT_TX, b"x", T0).unwrap();
    assert!(b.receive(&p.envelope, SUBJECT_TX, NOW).is_ok());

    let mut reboot = p.frame.clone();
    reboot.boot_id = [0xEE; 16];
    reboot.created_at_ms = T0; // not newer than boot 1's frame
    assert_eq!(
        b.receive(&resign(&mut a, &reboot, T0, 8), SUBJECT_TX, NOW),
        Err(Error::StaleBoot)
    );
    reboot.created_at_ms = T0 + 1; // newer: accepted, counters restart at 1
    assert!(b
        .receive(&resign(&mut a, &reboot, T0 + 1, 8), SUBJECT_TX, NOW)
        .is_ok());
    // the previous boot can no longer inject frames dated before the new boot's frames
    let mut old = p.frame.clone();
    old.seq = 2;
    old.created_at_ms = T0;
    assert_eq!(
        b.receive(&resign(&mut a, &old, T0, 8), SUBJECT_TX, NOW),
        Err(Error::StaleBoot)
    );
}

// ── hop handling [W6] ─────────────────────────────────────────────────────────────────────

#[test]
fn w6_hop_limit_is_enforced_without_touching_signed_fields() {
    let [mut a, mut r1, mut r2, mut r3] = make_net::<4>(|i, c| {
        if i == 0 {
            c.hop_limit = 3;
        }
    });
    let p = a.publish(SUBJECT_TX, b"gossip", T0).unwrap();
    assert_eq!(OuterEnvelope::decode(&p.envelope).unwrap().ttl, 3);

    let d1 = r1.receive(&p.envelope, SUBJECT_TX, NOW).unwrap();
    let f1 = r1.forward(&d1, &p.envelope).unwrap();
    let d2 = r2.receive(&f1, SUBJECT_TX, NOW).unwrap();
    assert_eq!((d2.ttl, d2.hops_taken()), (2, 1));
    let f2 = r2.forward(&d2, &f1).unwrap();
    let d3 = r3.receive(&f2, SUBJECT_TX, NOW).unwrap();
    assert_eq!((d3.ttl, d3.hops_taken()), (1, 2));
    // budget exhausted: delivered, but not forwarded any further
    assert_eq!(
        r3.forward(&d3, &f2),
        Err(Error::HopLimitExceeded {
            ttl: 1,
            hop_limit: 3
        })
    );
    assert_eq!(r3.metrics().get("forward_dropped"), 1);
    assert_eq!(r1.metrics().get("forwarded"), 1);

    // forwarding changed only the unsigned ttl byte
    let (o0, o2) = (
        OuterEnvelope::decode(&p.envelope).unwrap(),
        OuterEnvelope::decode(&f2).unwrap(),
    );
    assert_eq!(o2.ttl, 1);
    assert_eq!(OuterEnvelope { ttl: 3, ..o2 }, o0);
}

#[test]
fn w6_inflated_or_zero_ttl_is_rejected() {
    let [mut a, mut b] = make_net::<2>(|i, c| {
        if i == 0 {
            c.hop_limit = 3;
        }
    });
    let p = a.publish(SUBJECT_TX, b"x", T0).unwrap();
    assert_eq!(
        b.receive(&set_ttl(&p.envelope, 4), SUBJECT_TX, NOW),
        Err(Error::HopLimitExceeded {
            ttl: 4,
            hop_limit: 3
        })
    );
    assert_eq!(
        b.receive(&set_ttl(&p.envelope, 255), SUBJECT_TX, NOW),
        Err(Error::HopLimitExceeded {
            ttl: 255,
            hop_limit: 3
        })
    );
    assert!(matches!(
        b.receive(&set_ttl(&p.envelope, 0), SUBJECT_TX, NOW),
        Err(Error::HopLimitExceeded { ttl: 0, .. })
    ));
    assert!(b.receive(&set_ttl(&p.envelope, 2), SUBJECT_TX, NOW).is_ok());
}

// ── step 0/2: size gates and decode hardening [SG-1.2] ────────────────────────────────────

#[test]
fn sg12_oversize_rejected_before_decode() {
    let [mut a, mut b] = make_net::<2>(|i, c| {
        if i == 1 {
            c.max_frame_bytes = 64;
        }
    });
    let p = a.publish(SUBJECT_TX, b"x", T0).unwrap();
    assert!(matches!(
        b.receive(&p.envelope, SUBJECT_TX, NOW),
        Err(Error::FrameTooLarge { max: 64, .. })
    ));

    let [mut a, mut b] = make_net::<2>(|i, c| {
        if i == 1 {
            c.max_envelope_bytes = 100;
        }
    });
    let p = a.publish(SUBJECT_TX, b"x", T0).unwrap();
    assert!(matches!(
        b.receive(&p.envelope, SUBJECT_TX, NOW),
        Err(Error::EnvelopeTooLarge { max: 100, .. })
    ));

    // body above the receiver's application limit but below the frame gate
    let [mut a, mut b] = make_net::<2>(|i, c| {
        if i == 1 {
            c.max_body_bytes = 4;
        }
    });
    let p = a.publish(SUBJECT_TX, b"too long body", T0).unwrap();
    assert_eq!(
        b.receive(&p.envelope, SUBJECT_TX, NOW),
        Err(Error::FrameDecode(DecodeError::LengthOutOfRange))
    );
}

#[test]
fn sg12_malformed_inputs_never_panic_or_deliver() {
    let [mut a, mut b] = default_net::<2>();
    let p = a.publish(SUBJECT_TX, b"x", T0).unwrap();
    assert!(b.receive(&[], SUBJECT_TX, NOW).is_err());
    assert!(b.receive(&[0xFF; 64], SUBJECT_TX, NOW).is_err());
    for cut in [1, 10, 100, p.envelope.len() - 1] {
        assert!(b.receive(&p.envelope[..cut], SUBJECT_TX, NOW).is_err());
    }
    // trailing garbage
    let mut t = p.envelope.clone();
    t.push(0);
    assert!(b.receive(&t, SUBJECT_TX, NOW).is_err());

    // validly signed but structurally bad frames
    let valid_bytes = p.frame.encode().unwrap();
    let sign_raw = |a: &mut TestNode, raw: &[u8]| {
        use witan::secure::EnvelopeSigner;
        a.crypto_mut()
            .sign_envelope(p.frame.payload_type, raw, T0, 8)
            .unwrap()
    };
    let mut bad_ver = valid_bytes.clone();
    bad_ver[0] = 99;
    assert_eq!(
        b.receive(&sign_raw(&mut a, &bad_ver), SUBJECT_TX, NOW),
        Err(Error::UnsupportedFrameVersion(99))
    );
    // Locate hop_limit and enc right before the u64 body length + "x" (9 trailing bytes)
    let hop_offset = valid_bytes.len() - 9 - 2;
    let enc_offset = valid_bytes.len() - 9 - 1;
    let mut bad_hop = valid_bytes.clone();
    bad_hop[hop_offset] = 0;
    assert_eq!(
        b.receive(&sign_raw(&mut a, &bad_hop), SUBJECT_TX, NOW),
        Err(Error::FrameDecode(DecodeError::InvalidValue("hop_limit")))
    );
    let mut bad_enc = valid_bytes;
    bad_enc[enc_offset] = 2;
    assert_eq!(
        b.receive(&sign_raw(&mut a, &bad_enc), SUBJECT_TX, NOW),
        Err(Error::FrameDecode(DecodeError::InvalidValue("enc")))
    );
    // a signed payload that is not a frame at all
    let junk = {
        use witan::secure::EnvelopeSigner;
        a.crypto_mut()
            .sign_envelope(0, b"not a frame", T0, 8)
            .unwrap()
    };
    assert!(matches!(
        b.receive(&junk, SUBJECT_TX, NOW),
        Err(Error::FrameDecode(_) | Error::UnsupportedFrameVersion(_))
    ));
    assert_eq!(b.metrics().get("delivered"), 0);
}

// ── SG-4.3: failures never mutate state ───────────────────────────────────────────────────

#[test]
fn sg43_rejections_do_not_burn_state() {
    let [mut a, mut b] = default_net::<2>();
    let p = a.publish(SUBJECT_TX, b"x", T0).unwrap();
    for _ in 0..3 {
        assert!(b
            .receive(&p.envelope, "erend.testnet.7.gossip.state-sync", NOW)
            .is_err());
    }
    assert_eq!(b.seen().len(), 0);
    assert!(b.receive(&p.envelope, SUBJECT_TX, NOW).is_ok());
    assert_eq!(b.seen().len(), 1);
    assert_eq!(b.metrics().get("rejected.subject_mismatch"), 3);
}
