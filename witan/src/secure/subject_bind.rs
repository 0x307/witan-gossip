//! Subject binding (cross-subject replay defence), spec §8.4 step 4 / §9.4.
//!
//! A pure-Rust mirror of the `erend.` taxonomy implemented by `erand-nats`
//! (`payload_type_to_subject` / `subject_to_payload_type`):
//!
//! ```text
//! erend.{network}.{epoch}.gossip.tx                       payload_type 0
//! erend.{network}.{epoch}.gossip.block-proposal           payload_type 1
//! erend.{network}.{epoch}.gossip.finality-vote            payload_type 2
//! erend.{network}.{epoch}.gossip.state-sync               payload_type 3
//! erend.{network}.peers.{node_id}.discovery               payload_type 4
//! erend.{network}.control.revocation                      payload_type 4
//! erend.{network}.control.security-advisory               payload_type 4
//! erend.{network}.control.quorum.request.{message_id_hex} payload_type 4
//! erend.{network}.control.quorum.reply.{message_id_hex}.{node_id}  payload_type 4
//! ```
//!
//! witan only knows payload types 0‥4, so every control-plane frame rides on type 4
//! (`PeerDiscovery`); the *subject* is what distinguishes them.

use crate::profile::CryptoDigest;
use crate::secure::error::Error;
use crate::secure::frame::SecureFrame;

/// Subject namespace prefix (naming decision: `erend.`).
pub const SUBJECT_PREFIX: &str = "erend";
/// Payload type used by all non-`gossip` subjects.
pub const CONTROL_PAYLOAD_TYPE: u8 = 4;

const MAX_TOKEN: usize = 128;

/// What a parsed subject is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubjectKind {
    Gossip {
        epoch: String,
        payload_type: u8,
    },
    PeerDiscovery {
        node_id: String,
    },
    QuorumRequest {
        message_id_hex: String,
    },
    QuorumReply {
        message_id_hex: String,
        node_id: String,
    },
    Revocation,
    SecurityAdvisory,
}

/// A syntactically valid `erend.` subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSubject {
    pub network: String,
    pub kind: SubjectKind,
}

impl ParsedSubject {
    /// The witan payload type this subject requires.
    pub fn payload_type(&self) -> u8 {
        match &self.kind {
            SubjectKind::Gossip { payload_type, .. } => *payload_type,
            _ => CONTROL_PAYLOAD_TYPE,
        }
    }
}

fn valid_token(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= MAX_TOKEN
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn gossip_kind(t: &str) -> Option<u8> {
    match t {
        "tx" => Some(0),
        "block-proposal" => Some(1),
        "finality-vote" => Some(2),
        "state-sync" => Some(3),
        _ => None,
    }
}

fn gossip_token(payload_type: u8) -> Option<&'static str> {
    match payload_type {
        0 => Some("tx"),
        1 => Some("block-proposal"),
        2 => Some("finality-vote"),
        3 => Some("state-sync"),
        _ => None,
    }
}

/// Parse a concrete (wildcard-free) subject.
pub fn parse(subject: &str) -> Option<ParsedSubject> {
    let t: Vec<&str> = subject.split('.').collect();
    if t.len() < 4 || t.len() > 7 || t[0] != SUBJECT_PREFIX || !t.iter().all(|x| valid_token(x)) {
        return None;
    }
    let network = t[1].to_string();
    let kind = match t.len() {
        4 if t[2] == "control" && t[3] == "revocation" => SubjectKind::Revocation,
        4 if t[2] == "control" && t[3] == "security-advisory" => SubjectKind::SecurityAdvisory,
        5 if t[3] == "gossip" => SubjectKind::Gossip {
            epoch: t[2].to_string(),
            payload_type: gossip_kind(t[4])?,
        },
        5 if t[2] == "peers" && t[4] == "discovery" => SubjectKind::PeerDiscovery {
            node_id: t[3].to_string(),
        },
        6 if t[2] == "control" && t[3] == "quorum" && t[4] == "request" => {
            SubjectKind::QuorumRequest {
                message_id_hex: t[5].to_string(),
            }
        }
        7 if t[2] == "control" && t[3] == "quorum" && t[4] == "reply" => SubjectKind::QuorumReply {
            message_id_hex: t[5].to_string(),
            node_id: t[6].to_string(),
        },
        _ => return None,
    };
    Some(ParsedSubject { network, kind })
}

/// `erend.{network}.{epoch}.gossip.{kind}` for a data payload type `0..=3`.
pub fn gossip_subject(network: &str, epoch: &str, payload_type: u8) -> Option<String> {
    let kind = gossip_token(payload_type)?;
    Some(format!("{SUBJECT_PREFIX}.{network}.{epoch}.gossip.{kind}"))
}

/// `erend.{network}.control.quorum.reply.{message_id_hex}.{node_id}`.
pub fn quorum_reply_subject(
    network: &str,
    message_id: impl Into<CryptoDigest>,
    node_id: &str,
) -> String {
    let id = message_id.into();
    format!(
        "{SUBJECT_PREFIX}.{network}.control.quorum.reply.{}.{node_id}",
        id.to_hex()
    )
}

/// Step 4 of the receive pipeline: the frame's signed subject must equal the subject it was
/// delivered on, which must be a valid `erend.` subject consistent with the frame.
pub fn check_binding(frame: &SecureFrame, delivered_subject: &str) -> Result<ParsedSubject, Error> {
    if frame.subject != delivered_subject {
        return Err(Error::SubjectMismatch);
    }
    let parsed = parse(delivered_subject).ok_or(Error::SubjectInvalid)?;
    if parsed.network != frame.network {
        return Err(Error::SubjectBindingViolation("network token"));
    }
    if parsed.payload_type() != frame.payload_type {
        return Err(Error::SubjectBindingViolation("payload_type"));
    }
    match &parsed.kind {
        SubjectKind::Gossip { epoch, .. } if *epoch != frame.epoch => {
            return Err(Error::SubjectBindingViolation("epoch token"));
        }
        SubjectKind::PeerDiscovery { node_id } | SubjectKind::QuorumReply { node_id, .. }
            if *node_id != frame.sender_node_id =>
        {
            return Err(Error::SubjectBindingViolation("node_id token"));
        }
        _ => {}
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_taxonomy() {
        let p = parse("erend.testnet.7.gossip.tx").unwrap();
        assert_eq!(p.network, "testnet");
        assert_eq!(p.payload_type(), 0);
        assert_eq!(
            parse("erend.n.1.gossip.state-sync").unwrap().payload_type(),
            3
        );
        assert!(matches!(
            parse("erend.n.peers.abc.discovery").unwrap().kind,
            SubjectKind::PeerDiscovery { .. }
        ));
        assert!(matches!(
            parse("erend.n.control.quorum.reply.aa.bb").unwrap().kind,
            SubjectKind::QuorumReply { .. }
        ));
        assert_eq!(
            parse("erend.n.control.revocation").unwrap().payload_type(),
            4
        );
    }

    #[test]
    fn rejects_wildcards_prefix_and_garbage() {
        for s in [
            "",
            "aethel.n.1.gossip.tx",
            "erend.n.1.gossip.*",
            "erend.n.1.gossip.>",
            "erend.n.1.gossip.unknown",
            "erend.n.1.gossip.tx.extra",
            "erend..1.gossip.tx",
            "erend.n.1.gossip.tx ",
        ] {
            assert!(parse(s).is_none(), "{s:?}");
        }
    }

    #[test]
    fn builders_round_trip() {
        let s = gossip_subject("net", "9", 2).unwrap();
        assert_eq!(s, "erend.net.9.gossip.finality-vote");
        assert_eq!(parse(&s).unwrap().payload_type(), 2);
        assert!(gossip_subject("net", "9", 4).is_none());
        let q = quorum_reply_subject("net", [0xab; 32], "me");
        assert!(matches!(
            parse(&q).unwrap().kind,
            SubjectKind::QuorumReply { .. }
        ));
    }
}
