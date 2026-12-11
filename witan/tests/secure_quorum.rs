//! Quorum / ack collection tests (spec doc 09 §10 WP2, S14; witan W7).
//!
//! Setup: 5 admitted nodes `node-0..4`. `node-0` publishes a block proposal, the others ack
//! it, `node-4` is the collector and receives the acks through the full pipeline.

mod common;

use witan::secure::subject_bind::quorum_reply_subject;
use witan::secure::{
    AckBody, AdmissionPolicy, CounterMetrics, Error, QuorumError, QuorumTracker, Threshold,
};
use common::*;

const PROPOSAL_SUBJECT: &str = "erend.testnet.7.gossip.block-proposal";

fn ack_subject(target: &witan::CryptoDigest, who: &str) -> String {
    quorum_reply_subject(NETWORK, *target, who)
}

#[test]
fn wp2_quorum_two_thirds_of_admitted_set() {
    let [mut n0, mut n1, mut n2, mut n3, mut collector] = default_net::<5>();
    let proposal = n0.publish(PROPOSAL_SUBJECT, b"block 1", T0).unwrap();
    let target = proposal.message_id;

    let admitted = AdmissionPolicy::admitted_nodes(collector.admission());
    assert_eq!(admitted.len(), 5);
    let mut q = QuorumTracker::new(NETWORK, target, admitted, Threshold::TwoThirds).unwrap();
    assert_eq!((q.n(), q.required()), (5, 4)); // ceil(10/3) = 4

    for (i, n) in [&mut n0, &mut n1, &mut n2, &mut n3].into_iter().enumerate() {
        let ack = n.publish_ack(target, T0 + 1).unwrap();
        assert_eq!(
            ack.frame.subject,
            ack_subject(&target, &format!("node-{i}"))
        );
        let d = collector
            .receive(&ack.envelope, &ack.frame.subject, T0 + 2)
            .unwrap();
        let st = q.record_ack(&d).unwrap();
        assert_eq!(st.count, i + 1);
        assert_eq!(st.reached, i + 1 >= 4, "after ack {i}");
    }
    assert!(q.reached());
    assert_eq!(q.signers().count(), 4);
}

#[test]
fn wp2_quorum_dedups_acks_per_signer() {
    let [mut n0, mut n1, _n2, _n3, mut collector] = default_net::<5>();
    let target = n0.publish(PROPOSAL_SUBJECT, b"b", T0).unwrap().message_id;
    let mut q = QuorumTracker::new(
        NETWORK,
        target,
        (0..5).map(|i| format!("node-{i}")),
        Threshold::AtLeast(2),
    )
    .unwrap();

    // two *distinct* ack frames (different seq => different message ids) from the same signer
    let a1 = n1.publish_ack(target, T0).unwrap();
    let a2 = n1.publish_ack(target, T0 + 1).unwrap();
    assert_ne!(a1.message_id, a2.message_id);
    let d1 = collector
        .receive(&a1.envelope, &a1.frame.subject, T0 + 2)
        .unwrap();
    let d2 = collector
        .receive(&a2.envelope, &a2.frame.subject, T0 + 2)
        .unwrap();
    assert_eq!(q.record_ack(&d1).unwrap().count, 1);
    assert_eq!(q.record_ack(&d2), Err(QuorumError::DuplicateAck));
    assert_eq!(q.count(), 1);
    assert!(!q.reached());
    // a second signer completes the quorum
    let b = n0.publish_ack(target, T0).unwrap();
    let db = collector
        .receive(&b.envelope, &b.frame.subject, T0 + 2)
        .unwrap();
    assert!(q.record_ack(&db).unwrap().reached);
}

#[test]
fn wp2_quorum_rejects_wrong_message_subject_and_unadmitted_signer() {
    let [mut n0, mut n1, mut n2, _n3, mut collector] = default_net::<5>();
    let target = n0.publish(PROPOSAL_SUBJECT, b"b", T0).unwrap().message_id;
    let other = witan::CryptoDigest::from([0x42u8; 64]);
    let mut q = QuorumTracker::new(
        NETWORK,
        target,
        // node-2 is deliberately *not* part of the admitted set this quorum was opened over
        ["node-0", "node-1", "node-3", "node-4"].map(String::from),
        Threshold::TwoThirds,
    )
    .unwrap();
    assert_eq!(q.required(), 3);

    // ack for a different message: its reply subject names the other id
    let wrong = n1.publish_ack(other, T0).unwrap();
    let d = collector
        .receive(&wrong.envelope, &wrong.frame.subject, T0 + 1)
        .unwrap();
    assert_eq!(q.record_ack(&d), Err(QuorumError::WrongSubject));

    // correct subject but the signed body acks another message
    let mut f = n1.publish_ack(target, T0).unwrap().frame;
    f.seq = 77;
    f.body = AckBody::new(other).encode();
    let d = collector
        .receive(&resign(&mut n1, &f, T0, 8), &f.subject, T0 + 1)
        .unwrap();
    assert_eq!(q.record_ack(&d), Err(QuorumError::WrongMessage));

    // garbage ack body
    let mut f = n1.publish_ack(target, T0).unwrap().frame;
    f.seq = 78;
    f.body = b"nope".to_vec();
    let d = collector
        .receive(&resign(&mut n1, &f, T0, 8), &f.subject, T0 + 1)
        .unwrap();
    assert!(matches!(q.record_ack(&d), Err(QuorumError::BadBody(_))));

    // an ack on the proposal's own subject (not a reply subject)
    let p = n1
        .publish(PROPOSAL_SUBJECT, &AckBody::new(target).encode(), T0)
        .unwrap();
    let d = collector
        .receive(&p.envelope, PROPOSAL_SUBJECT, T0 + 1)
        .unwrap();
    assert_eq!(q.record_ack(&d), Err(QuorumError::WrongSubject));

    // valid ack, but signer not in the admitted set of this quorum
    let a = n2.publish_ack(target, T0).unwrap();
    let d = collector
        .receive(&a.envelope, &a.frame.subject, T0 + 1)
        .unwrap();
    assert_eq!(q.record_ack(&d), Err(QuorumError::NotAdmitted));

    assert_eq!(q.count(), 0);
}

#[test]
fn wp2_pipeline_blocks_forged_ack_subjects_and_unadmitted_ackers() {
    let [mut n0, mut n1, _n2, _n3, mut collector] = default_net::<5>();
    let target = n0.publish(PROPOSAL_SUBJECT, b"b", T0).unwrap().message_id;

    // node-1 tries to vote in node-2's name: subject node token != signed sender
    let mut f = n1.publish_ack(target, T0).unwrap().frame;
    f.seq = 5;
    f.subject = ack_subject(&target, "node-2");
    let r = collector.receive(&resign(&mut n1, &f, T0, 8), &f.subject, T0 + 1);
    assert_eq!(
        r.unwrap_err(),
        Error::SubjectBindingViolation("node_id token")
    );

    // an acker the collector does not admit
    collector.admission_mut().remove("node-1");
    let a = n1.publish_ack(target, T0).unwrap();
    assert!(matches!(
        collector.receive(&a.envelope, &a.frame.subject, T0 + 1),
        Err(Error::Unadmitted(_))
    ));
}

#[test]
fn wp2_quorum_counts_own_vote_once() {
    let [mut n0, mut n1, _n2] = default_net::<3>();
    let target = n0.publish(PROPOSAL_SUBJECT, b"b", T0).unwrap().message_id;
    let mut q = QuorumTracker::new(
        NETWORK,
        target,
        (0..3).map(|i| format!("node-{i}")),
        Threshold::AtLeast(2),
    )
    .unwrap();
    // the proposer's own ack echoed by the broker is a duplicate for the pipeline …
    let own = n0.publish_ack(target, T0).unwrap();
    assert_eq!(
        n0.receive(&own.envelope, &own.frame.subject, T0 + 1),
        Err(Error::DuplicateMessage)
    );
    // … so the collector registers its own vote explicitly, exactly once.
    assert_eq!(q.record_self("node-0").unwrap().count, 1);
    assert_eq!(q.record_self("node-0"), Err(QuorumError::DuplicateAck));
    assert_eq!(q.record_self("stranger"), Err(QuorumError::NotAdmitted));
    let a = n1.publish_ack(target, T0).unwrap();
    let d = n0.receive(&a.envelope, &a.frame.subject, T0 + 1).unwrap();
    assert!(q.record_ack(&d).unwrap().reached);
}

#[test]
fn wp2_quorum_threshold_validation_and_metrics() {
    use std::sync::Arc;
    assert!(matches!(
        QuorumTracker::new(NETWORK, [0u8; 64], Vec::<String>::new(), Threshold::TwoThirds),
        Err(QuorumError::EmptyAdmittedSet)
    ));
    assert!(matches!(
        QuorumTracker::new(
            NETWORK,
            [0u8; 64],
            ["a".to_string(), "b".to_string()],
            Threshold::AtLeast(3)
        ),
        Err(QuorumError::InvalidThreshold { required: 3, n: 2 })
    ));

    let [mut n0, mut n1, mut collector] = default_net::<3>();
    let target = n0.publish(PROPOSAL_SUBJECT, b"b", T0).unwrap().message_id;
    let m = Arc::new(CounterMetrics::new());
    let mut q = QuorumTracker::with_metrics(
        NETWORK,
        target,
        (0..3).map(|i| format!("node-{i}")),
        Threshold::AtLeast(2),
        m.clone(),
    )
    .unwrap();
    for n in [&mut n0, &mut n1] {
        let a = n.publish_ack(target, T0).unwrap();
        let d = collector
            .receive(&a.envelope, &a.frame.subject, T0 + 1)
            .unwrap();
        q.record_ack(&d).unwrap();
    }
    assert_eq!(m.get("ack_accepted"), 2);
    assert_eq!(m.get("quorum_reached"), 1);
}
