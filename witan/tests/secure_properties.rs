//! Property tests (proptest): encoding round trips, canonical uniqueness, replay-window and
//! seen-cache invariants.  Gates: SG-1.2 (decode hardening), SG-5.2 (ids / dedup).

use std::collections::HashSet;

use witan::secure::error::Error;
use witan::secure::frame::{FRAME_VERSION_PQC, MAX_HOP_LIMIT, MAX_PAYLOAD_TYPE};
use witan::secure::outer::OuterEnvelope;
use witan::secure::quorum::AckBody;
use witan::secure::replay::ReplayWindow;
use witan::secure::seen::SeenCache;
use witan::secure::SecureFrame;
use witan::CryptoDigest;
use proptest::prelude::*;

fn token() -> impl Strategy<Value = String> {
    "[A-Za-z0-9_.-]{0,40}"
}

fn arb_digest64() -> impl Strategy<Value = CryptoDigest> {
    (any::<[u8; 32]>(), any::<[u8; 32]>())
        .prop_map(|(lo, hi)| CryptoDigest::from_halves_64(lo, hi))
}

fn arb_frame() -> impl Strategy<Value = SecureFrame> {
    (
        (token(), token(), token(), 0u8..=MAX_PAYLOAD_TYPE, token()),
        (
            arb_digest64(),
            token(),
            arb_digest64(),
            any::<[u8; 16]>(),
        ),
        (
            any::<u64>(),
            any::<u64>(),
            any::<u64>(),
            1u8..=MAX_HOP_LIMIT,
            0u8..=1,
        ),
        proptest::collection::vec(any::<u8>(), 0..256),
    )
        .prop_map(
            |(
                (network, epoch, subject, payload_type, sender_node_id),
                (sender_sig_pk_digest, key_epoch, credential_digest, boot_id),
                (seq, created_at_ms, not_after_ms, hop_limit, enc),
                body,
            )| SecureFrame {
                frame_version: FRAME_VERSION_PQC,
                network,
                epoch,
                subject,
                payload_type,
                sender_node_id,
                sender_sig_pk_digest,
                key_epoch,
                credential_digest,
                boot_id,
                seq,
                created_at_ms,
                not_after_ms,
                hop_limit,
                enc,
                body,
            },
        )
}

proptest! {
    /// decode ∘ encode = id
    #[test]
    fn frame_round_trip(f in arb_frame()) {
        let b = f.encode().unwrap();
        prop_assert_eq!(SecureFrame::decode(&b).unwrap(), f);
    }

    /// Canonical uniqueness: different frames never share an encoding, equal frames always do.
    #[test]
    fn frame_encoding_is_injective(a in arb_frame(), b in arb_frame()) {
        let (ea, eb) = (a.encode().unwrap(), b.encode().unwrap());
        prop_assert_eq!(a == b, ea == eb);
    }

    /// encode ∘ decode = id on every accepted input (no two byte strings decode to one frame),
    /// and the decoder never panics on arbitrary bytes.
    #[test]
    fn frame_decode_is_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(f) = SecureFrame::decode(&bytes) {
            prop_assert_eq!(f.encode().unwrap(), bytes);
        }
    }

    /// Mutating any single byte of a valid encoding yields either a decode error or a
    /// *different* frame, never the same frame (no malleability).
    #[test]
    fn frame_single_byte_mutation_changes_meaning(f in arb_frame(), idx in any::<prop::sample::Index>(), x in 1u8..=255) {
        let mut b = f.encode().unwrap();
        let i = idx.index(b.len());
        b[i] ^= x;
        match SecureFrame::decode(&b) {
            Err(_) => {}
            Ok(g) => prop_assert_ne!(g, f),
        }
    }

    /// message_id is a function of exactly (sender, epoch, boot_id, seq, body).
    #[test]
    fn message_id_depends_on_exactly_its_inputs(a in arb_frame(), b in arb_frame()) {
        let same_inputs = a.sender_node_id == b.sender_node_id
            && a.epoch == b.epoch
            && a.boot_id == b.boot_id
            && a.seq == b.seq
            && a.body == b.body;
        prop_assert_eq!(a.message_id() == b.message_id(), same_inputs);
    }

    #[test]
    fn outer_round_trip_and_canonical(
        id in arb_digest64(), node in token(), pk in proptest::collection::vec(any::<u8>(), 0..64),
        pt in 0u8..=4, payload in proptest::collection::vec(any::<u8>(), 0..128),
        sig in proptest::collection::vec(any::<u8>(), 0..64), ts in any::<u64>(), ttl in any::<u8>(),
    ) {
        let e = OuterEnvelope { version: 2, message_id: id, sender_node_id: node, sender_public_key: pk,
            payload_type: pt, payload, signature: sig, timestamp_unix_ms: ts, ttl };
        let b = e.encode();
        prop_assert_eq!(OuterEnvelope::decode(&b).unwrap(), e);
    }

    #[test]
    fn outer_decode_never_panics_and_is_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        if let Ok(e) = OuterEnvelope::decode(&bytes) {
            prop_assert_eq!(e.encode(), bytes);
        }
    }

    #[test]
    fn ack_body_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..96)) {
        if let Ok(a) = AckBody::decode(&bytes) {
            prop_assert_eq!(a.encode(), bytes);
        }
    }

    /// Sliding-window model check: the bitmap accepts a seq iff a trivially-correct model does.
    #[test]
    fn replay_window_matches_model(seqs in proptest::collection::vec(0u64..400, 1..300)) {
        const W: u64 = 64;
        let mut w = ReplayWindow::new(W as usize);
        let mut seen: HashSet<u64> = HashSet::new();
        let mut highest = 0u64;
        for s in seqs {
            let expected = if s == 0 {
                Err(Error::SeqZero)
            } else if s > highest {
                Ok(())
            } else if highest - s >= W {
                Err(Error::SeqOutOfWindow)
            } else if seen.contains(&s) {
                Err(Error::ReplayedSeq)
            } else {
                Ok(())
            };
            let got = w.check(s, u64::MAX);
            prop_assert_eq!(&got, &expected, "seq {} highest {}", s, highest);
            if got.is_ok() {
                w.commit(s);
                seen.insert(s);
                highest = highest.max(s);
            }
        }
    }

    /// The seen-cache never exceeds its capacity and never forgets a fresh id that is still
    /// among the `capacity` most recently inserted ones.
    #[test]
    fn seen_cache_bounded(ids in proptest::collection::vec(0u8..40, 1..200), cap in 1usize..16) {
        let mut c = SeenCache::new(cap, u64::MAX / 2);
        let mut order: Vec<u8> = Vec::new();
        for (t, i) in ids.iter().enumerate() {
            c.insert([*i; 32], t as u64);
            order.retain(|x| x != i);
            order.push(*i);
            prop_assert!(c.len() <= cap);
        }
        for i in order.iter().rev().take(cap) {
            prop_assert!(c.contains([*i; 32], 1_000));
        }
    }
}
