//! Confidential Committee Group Key Schedule with Forward Secrecy & Post-Compromise Recovery (PCR).
//!
//! Exceeds single-generation static group gossip keys by combining:
//! 1. **Per-Sender `KMAC256` Symmetric Hash Ratchet & Immediate Key Erasure (Forward Secrecy)**:
//!    Upon entering `(generation, sub_epoch)`, `epoch_secret` is split via one-way NIST SP 800-185
//!    `KMAC256` into `sender_tree_base` (which initializes each member's step-0 `sender_chain_key`
//!    and is **zeroized immediately**) and `epoch_init_secret` (which can only advance forward into
//!    `sub_epoch + 1`). Every sent/received message derives `(next_chain_key, message_key, nonce)`
//!    via `KMAC256` and **immediately zeroizes** the consumed chain key and message key, so capturing
//!    a member's complete live state at step `k` **cannot decrypt any erased earlier message `0..k`**.
//! 2. **Bounded Out-of-Order & Packet-Loss Tolerance**:
//!    Receivers cache skipped per-sender `(sub_epoch, step)` message keys up to
//!    [`MAX_SKIP_PER_SENDER`] (`64`) / [`MAX_TOTAL_SKIPPED_KEYS`] (`256`) and wipe each cached key
//!    the instant its delayed message arrives (rejecting any subsequent replay).
//! 3. **Dual-Signed `ML-KEM-768` Post-Compromise Recovery (`CommitteeKemUpdate`) & Revocation**:
//!    Any cleaned/recovering member rotates its dedicated `ML-KEM-768` committee subkey, encapsulates
//!    fresh 32-byte `commit_entropy` to all remaining active members via NIST SP 800-227
//!    `kmac256_kem_kdf` + `XChaCha20-Poly1305`, dual-signs the canonical update transcript under
//!    `SignerRole::CommitteeUpdater` (`ML-DSA-65` + `SLH-DSA-SHAKE-192f`), advances `sub_epoch -> e + 1`
//!    (or `generation -> g + 1` on revocation), and zeroizes all prior sub-epoch secrets. An attacker
//!    who previously compromised a member's state and lost live access **cannot decrypt any traffic
//!    in `(g, e + 1)` or later**.
//! 4. **Key-Domain Separation & Monotonic Anti-Rollback Persistence (`CommitteeSnapshot` / `CommitteeFloor`)**:
//!    Strictly forbids sharing public keys with Sentinel transport KEM keys or validator consensus
//!    keys, and rejects stale backup restorations that fall behind the monotonic [`CommitteeFloor`].

use std::collections::{BTreeMap, VecDeque};

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use pqc_certs::profile::{kmac256_32, kmac256_kem_kdf, KemKdfRole, Transcript};
use pqc_kem::fips203::MlKem768Keypair;
use pqc_kem::types::{KemAlgorithm, KemCiphertext, KemPublicKey, KemSecretKey};
use pqc_sig::dual::{DualPolicy, DualPublicKey, DualSignature, DualSigner};
use pqc_sig::role::{SignerRole, SigningContext};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::GossipError;

/// Maximum forward ratchet steps a single message may jump ahead per sender.
pub const MAX_SKIP_PER_SENDER: u64 = 64;

/// Maximum skipped out-of-order message keys retained across the committee state.
pub const MAX_TOTAL_SKIPPED_KEYS: usize = 256;

/// Protocol identifier bound into [`SigningContext`] for [`CommitteeKemUpdate`] dual signatures.
pub const COMMITTEE_PROTOCOL: &str = "0x307-witan-committee";

/// Protocol major version bound into [`SigningContext`].
pub const COMMITTEE_VERSION: u16 = 3;

const DOMAIN_SENDER_BASE: &[u8] = b"0x307:witan:committee:sender-base:v3";
const DOMAIN_INIT_SECRET: &[u8] = b"0x307:witan:committee:init-secret:v3";
const DOMAIN_MEMBER_CHAIN: &[u8] = b"0x307:witan:committee:member-chain:v3";
const DOMAIN_CHAIN_STEP: &[u8] = b"0x307:witan:committee:chain-step:v3";
const DOMAIN_MSG_KEY: &[u8] = b"0x307:witan:committee:msg-key:v3";
const DOMAIN_MSG_NONCE: &[u8] = b"0x307:witan:committee:msg-nonce:v3";
const DOMAIN_WRAP_KEY: &[u8] = b"0x307:witan:committee:kem-wrap-key:v3";
const DOMAIN_WRAP_NONCE: &[u8] = b"0x307:witan:committee:kem-wrap-nonce:v3";
const DOMAIN_EPOCH_ADVANCE: &[u8] = b"0x307:witan:committee:epoch-advance:v3";

/// Public roster entry for a committee validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitteeMemberPublic {
    /// Canonical validator / member identifier.
    pub member_id: String,
    /// Dual post-quantum signing public key (`ML-DSA-65` + `SLH-DSA-SHAKE-192f/s`) for authenticating PCR commits.
    pub dual_sig_pk: DualPublicKey,
    /// Dedicated `ML-KEM-768` committee subkey (distinct from Sentinel transport KEM keys).
    pub committee_kem_pk: KemPublicKey,
}

/// Private credentials held locally by one committee member.
///
/// Kept strictly separate from `SentinelKey` transport credentials and consensus signing keys.
pub struct CommitteeMemberSecret {
    member_id: String,
    dual_signer: DualSigner,
    committee_kem_kp: MlKem768Keypair,
}

impl core::fmt::Debug for CommitteeMemberSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CommitteeMemberSecret")
            .field("member_id", &self.member_id)
            .field("kem_secret", &"[REDACTED]")
            .field("dual_signer", &"[REDACTED]")
            .finish()
    }
}

impl CommitteeMemberSecret {
    /// Generates fresh dedicated committee credentials (`DualSigner` + `ML-KEM-768` subkey),
    /// enforcing non-overlap against any supplied transport or consensus public-key bytes.
    pub fn generate<R: CryptoRng + RngCore>(
        rng: &mut R,
        member_id: impl Into<String>,
        lattice_custody_domain: &str,
        hash_custody_domain: &str,
        forbidden_external_pks: &[&[u8]],
    ) -> Result<Self, GossipError> {
        let dual_signer = DualSigner::generate_ml_dsa_65_shake_192f(
            rng,
            lattice_custody_domain,
            hash_custody_domain,
        )
        .map_err(|e| GossipError::CryptoError(format!("committee DualSigner keygen: {e}")))?;
        let committee_kem_kp = MlKem768Keypair::generate(rng)
            .map_err(|e| GossipError::CryptoError(format!("committee ML-KEM-768 keygen: {e}")))?;

        Self::from_keys(member_id, dual_signer, committee_kem_kp, forbidden_external_pks)
    }

    /// Load separately provisioned committee signing and encapsulation keys.
    pub fn from_keys(
        member_id: impl Into<String>,
        dual_signer: DualSigner,
        committee_kem_kp: MlKem768Keypair,
        forbidden_external_pks: &[&[u8]],
    ) -> Result<Self, GossipError> {
        let member_id = member_id.into();
        if member_id.is_empty() {
            return Err(GossipError::InvalidInput(
                "committee member_id must not be empty".into(),
            ));
        }
        let secret = Self {
            member_id,
            dual_signer,
            committee_kem_kp,
        };
        secret.enforce_key_separation(forbidden_external_pks)?;
        Ok(secret)
    }

    /// Member identifier.
    pub fn member_id(&self) -> &str {
        &self.member_id
    }

    /// Public roster view for this member.
    pub fn public_member(&self) -> CommitteeMemberPublic {
        CommitteeMemberPublic {
            member_id: self.member_id.clone(),
            dual_sig_pk: self.dual_signer.public_key(),
            committee_kem_pk: self.committee_kem_kp.public_key(),
        }
    }

    /// Verifies that neither the committee `ML-KEM-768` subkey nor either half of the
    /// committee `DualPublicKey` aliases any external Sentinel transport or consensus public key.
    pub fn enforce_key_separation(&self, forbidden_external_pks: &[&[u8]]) -> Result<(), GossipError> {
        let kem_pk = self.committee_kem_kp.public_key();
        let dual_pk = self.dual_signer.public_key();
        for ext in forbidden_external_pks {
            if ext == &kem_pk.bytes.as_slice()
                || ext == &dual_pk.lattice.bytes.as_slice()
                || ext == &dual_pk.hash_based.bytes.as_slice()
            {
                return Err(GossipError::ConfigError(
                    "committee key violates domain separation against transport/consensus key"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    /// Exports the current 64-byte `ML-KEM-768` seed for sealed persistence.
    pub fn try_kem_secret_key(&self) -> Result<KemSecretKey, GossipError> {
        self.committee_kem_kp
            .try_secret_key()
            .map_err(|e| GossipError::CryptoError(format!("export committee KEM seed: {e}")))
    }

    /// Restores the `ML-KEM-768` subkey from a persisted 64-byte seed matching `expected_pk`.
    pub fn restore_kem_secret_key(
        &mut self,
        sk: &KemSecretKey,
        expected_pk: &KemPublicKey,
    ) -> Result<(), GossipError> {
        if sk.algorithm != KemAlgorithm::MlKem768 {
            return Err(GossipError::InvalidInput(
                "committee KEM secret key must be ML-KEM-768".into(),
            ));
        }
        let restored = MlKem768Keypair::from_secret_key_bytes(sk.as_bytes())
            .map_err(|e| GossipError::CryptoError(format!("restore committee KEM key: {e}")))?;
        if restored.public_key() != *expected_pk {
            return Err(GossipError::CryptoError(
                "restored committee KEM seed does not match snapshot public key".into(),
            ));
        }
        self.committee_kem_kp = restored;
        Ok(())
    }
}

#[derive(Clone, Zeroize)]
#[zeroize(drop)]
struct SenderRatchetChain {
    chain_key: [u8; 32],
    next_step: u64,
}

impl SenderRatchetChain {
    /// Advances the chain by one step, returning `(message_key, nonce_24)` and
    /// **immediately zeroizing** the pre-step `chain_key`.
    fn ratchet_step(&mut self) -> (Zeroizing<[u8; 32]>, [u8; 24]) {
        let step_bytes = self.next_step.to_be_bytes();
        let msg_key = Zeroizing::new(kmac256_32(&self.chain_key, &step_bytes, DOMAIN_MSG_KEY));
        let nonce_full = kmac256_32(&self.chain_key, &step_bytes, DOMAIN_MSG_NONCE);
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&nonce_full[..24]);

        let next_ck = kmac256_32(&self.chain_key, &step_bytes, DOMAIN_CHAIN_STEP);
        self.chain_key.zeroize();
        self.chain_key = next_ck;
        self.next_step = self
            .next_step
            .checked_add(1)
            .expect("committee sender ratchet step overflow");
        (msg_key, nonce)
    }
}

#[derive(Clone, Zeroize)]
#[zeroize(drop)]
struct SkippedKeyEntry {
    msg_key: [u8; 32],
    nonce: [u8; 24],
}

/// Encrypted confidential committee message produced by [`CommitteeGroupState::encrypt_message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitteeCiphertext {
    /// Network identifier.
    pub network: String,
    /// Membership generation counter.
    pub generation: u64,
    /// Intra-generation post-compromise recovery sub-epoch.
    pub sub_epoch: u64,
    /// Sender member identifier.
    pub sender_id: String,
    /// Per-sender zero-based ratchet step within `(generation, sub_epoch)`.
    pub step: u64,
    /// Application subject / topic bound into AEAD AAD.
    pub subject: String,
    /// `XChaCha20-Poly1305` authenticated ciphertext (`plaintext + 16-byte tag`).
    pub ciphertext: Vec<u8>,
}

/// Per-recipient `ML-KEM-768`-encapsulated `commit_entropy` inside a [`CommitteeKemUpdate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedCommitSecret {
    /// Target recipient `member_id`.
    pub recipient_id: String,
    /// Fresh `ML-KEM-768` ciphertext encapsulated to `recipient_id`'s current `committee_kem_pk`.
    pub kem_ciphertext: KemCiphertext,
    /// `XChaCha20-Poly1305` wrapped 32-byte `commit_entropy` (`48` bytes with tag).
    pub wrapped_commit_entropy: Vec<u8>,
}

/// Dual-signed (`ML-DSA-65` + `SLH-DSA-SHAKE-192f`) post-compromise recovery and/or
/// member-revocation rekey commit advancing the committee key schedule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitteeKemUpdate {
    /// Network identifier.
    pub network: String,
    /// Source membership generation.
    pub from_generation: u64,
    /// Source sub-epoch.
    pub from_sub_epoch: u64,
    /// Target membership generation (`from_generation` for pure PCR; `from_generation + 1` when revoking members).
    pub target_generation: u64,
    /// Target sub-epoch (`from_sub_epoch + 1` for pure PCR; `0` when `target_generation > from_generation`).
    pub target_sub_epoch: u64,
    /// Member authoring this PCR update.
    pub updater_id: String,
    /// Freshly rotated `ML-KEM-768` public key for `updater_id` (replaces their old key!).
    pub new_updater_kem_pk: KemPublicKey,
    /// Members permanently removed/revoked in this transition (empty for pure PCR update).
    pub removed_members: Vec<String>,
    /// Encrypted `commit_entropy` capsules for every remaining active member (excluding `updater_id`).
    pub wrapped_secrets: Vec<WrappedCommitSecret>,
    /// Dual signature (`ML-DSA-65` + `SLH-DSA-SHAKE-192f`) over canonical update transcript under `SignerRole::CommitteeUpdater`.
    pub signature: DualSignature,
}

impl CommitteeKemUpdate {
    fn signing_context(&self) -> SigningContext<'_> {
        SigningContext {
            protocol: COMMITTEE_PROTOCOL,
            version: COMMITTEE_VERSION,
            network: &self.network,
            role: SignerRole::CommitteeUpdater,
            object_type: "pcr-kem-update-v3",
        }
    }

    fn canonical_tbs_transcript(&self) -> Transcript {
        let mut t = Transcript::new(b"0x307:witan:committee:pcr-update:v3");
        t.append_bytes(b"network", self.network.as_bytes());
        t.append_u64(b"from_generation", self.from_generation);
        t.append_u64(b"from_sub_epoch", self.from_sub_epoch);
        t.append_u64(b"target_generation", self.target_generation);
        t.append_u64(b"target_sub_epoch", self.target_sub_epoch);
        t.append_bytes(b"updater_id", self.updater_id.as_bytes());
        t.append_bytes(b"new_updater_kem_pk", &self.new_updater_kem_pk.bytes);
        t.append_u64(b"removed_count", self.removed_members.len() as u64);
        for rem in &self.removed_members {
            t.append_bytes(b"removed_member", rem.as_bytes());
        }
        t.append_u64(b"wrapped_count", self.wrapped_secrets.len() as u64);
        for w in &self.wrapped_secrets {
            t.append_bytes(b"recipient_id", w.recipient_id.as_bytes());
            t.append_bytes(b"kem_ciphertext", &w.kem_ciphertext.bytes);
            t.append_bytes(b"wrapped_commit_entropy", &w.wrapped_commit_entropy);
        }
        t
    }
}

/// Monotonic high-water floor stored in tamper-evident host storage to detect and block
/// stale backup restorations (preventing ratchet-step nonce reuse and PCR/revocation rollback).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitteeFloor {
    /// Highest observed membership generation.
    pub generation: u64,
    /// Highest observed sub-epoch within `generation`.
    pub sub_epoch: u64,
    /// Minimum permissible `next_step` for the local sender within `(generation, sub_epoch)`.
    pub min_local_send_step: u64,
}

/// Serializable snapshot of [`CommitteeGroupState`] for crash/restart persistence
/// (always bind restoration through [`CommitteeGroupState::restore_from_snapshot`] with a
/// monotonic [`CommitteeFloor`]).
#[derive(Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct CommitteeSnapshot {
    network: String,
    local_member_id: String,
    generation: u64,
    sub_epoch: u64,
    epoch_init_secret: [u8; 32],
    #[zeroize(skip)]
    members: BTreeMap<String, CommitteeMemberPublic>,
    chains: Vec<(String, [u8; 32], u64)>,
}

/// Active confidential committee state machine for one validator member.
pub struct CommitteeGroupState {
    network: String,
    local_member_id: String,
    generation: u64,
    sub_epoch: u64,
    dual_policy: DualPolicy,
    /// One-way forward-only secret for deriving `(generation, sub_epoch + 1)`;
    /// **cannot** invert `KMAC256` to recover `sender_tree_base` or consumed message keys!
    epoch_init_secret: [u8; 32],
    members: BTreeMap<String, CommitteeMemberPublic>,
    sender_chains: BTreeMap<String, SenderRatchetChain>,
    skipped_keys: BTreeMap<(String, u64, u64, u64), SkippedKeyEntry>,
    skipped_order: VecDeque<(String, u64, u64, u64)>,
}

impl Drop for CommitteeGroupState {
    fn drop(&mut self) {
        self.epoch_init_secret.zeroize();
        self.sender_chains.clear();
        self.skipped_keys.clear();
        self.skipped_order.clear();
    }
}

impl core::fmt::Debug for CommitteeGroupState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CommitteeGroupState")
            .field("network", &self.network)
            .field("local_member_id", &self.local_member_id)
            .field("generation", &self.generation)
            .field("sub_epoch", &self.sub_epoch)
            .field("member_count", &self.members.len())
            .field("epoch_init_secret", &"[REDACTED]")
            .finish()
    }
}

impl CommitteeGroupState {
    /// Initializes a committee group at `(generation, sub_epoch = 0)` from a shared
    /// 32-byte bootstrap `initial_epoch_secret` (which the caller MUST zeroize after passing).
    pub fn new(
        network: impl Into<String>,
        local_member_id: impl Into<String>,
        generation: u64,
        initial_epoch_secret: &[u8; 32],
        roster: Vec<CommitteeMemberPublic>,
        dual_policy: DualPolicy,
    ) -> Result<Self, GossipError> {
        let network = network.into();
        let local_member_id = local_member_id.into();
        if network.is_empty() || local_member_id.is_empty() {
            return Err(GossipError::InvalidInput(
                "committee network and local_member_id must be non-empty".into(),
            ));
        }
        if roster.len() < 2 {
            return Err(GossipError::InvalidInput(
                "committee requires at least 2 members".into(),
            ));
        }

        let mut members = BTreeMap::new();
        for m in roster {
            if m.committee_kem_pk.algorithm != KemAlgorithm::MlKem768
                || m.committee_kem_pk.bytes.len() != KemAlgorithm::MlKem768.public_key_size()
            {
                return Err(GossipError::InvalidInput(format!(
                    "committee member {} must carry a valid ML-KEM-768 public key",
                    m.member_id
                )));
            }
            m.dual_sig_pk.validate(dual_policy).map_err(|e| {
                GossipError::InvalidInput(format!(
                    "committee member {} dual key failed policy: {e}",
                    m.member_id
                ))
            })?;
            if members.insert(m.member_id.clone(), m).is_some() {
                return Err(GossipError::InvalidInput(
                    "duplicate member_id in committee roster".into(),
                ));
            }
        }
        if !members.contains_key(&local_member_id) {
            return Err(GossipError::InvalidInput(
                "local_member_id is not present in committee roster".into(),
            ));
        }

        let mut state = Self {
            network,
            local_member_id,
            generation,
            sub_epoch: 0,
            dual_policy,
            epoch_init_secret: [0u8; 32],
            members,
            sender_chains: BTreeMap::new(),
            skipped_keys: BTreeMap::new(),
            skipped_order: VecDeque::new(),
        };
        state.install_epoch_secret(generation, 0, initial_epoch_secret);
        Ok(state)
    }

    fn roster_context_bytes(&self, generation: u64, sub_epoch: u64) -> Vec<u8> {
        let mut t = Transcript::new(b"0x307:witan:committee:roster-ctx:v3");
        t.append_bytes(b"network", self.network.as_bytes());
        t.append_u64(b"generation", generation);
        t.append_u64(b"sub_epoch", sub_epoch);
        t.append_u64(b"member_count", self.members.len() as u64);
        for (id, m) in &self.members {
            t.append_bytes(b"member_id", id.as_bytes());
            t.append_bytes(b"dual_pk", &m.dual_sig_pk.to_bytes());
            t.append_bytes(b"kem_pk", &m.committee_kem_pk.bytes);
        }
        t.as_bytes().to_vec()
    }

    /// Splits `epoch_secret` into one-way `sender_tree_base` (immediately zeroized after
    /// deriving per-member step-0 chain keys) and forward-only `epoch_init_secret`.
    fn install_epoch_secret(&mut self, generation: u64, sub_epoch: u64, epoch_secret: &[u8; 32]) {
        self.generation = generation;
        self.sub_epoch = sub_epoch;
        let roster_ctx = self.roster_context_bytes(generation, sub_epoch);

        let sender_tree_base =
            Zeroizing::new(kmac256_32(epoch_secret, &roster_ctx, DOMAIN_SENDER_BASE));
        let next_init = kmac256_32(epoch_secret, &roster_ctx, DOMAIN_INIT_SECRET);
        self.epoch_init_secret.zeroize();
        self.epoch_init_secret = next_init;

        self.sender_chains.clear();
        for member_id in self.members.keys() {
            let mut mt = Transcript::new(b"0x307:witan:committee:member-seed:v3");
            mt.append_u64(b"generation", generation);
            mt.append_u64(b"sub_epoch", sub_epoch);
            mt.append_bytes(b"member_id", member_id.as_bytes());
            let ck = kmac256_32(&*sender_tree_base, mt.as_bytes(), DOMAIN_MEMBER_CHAIN);
            self.sender_chains.insert(
                member_id.clone(),
                SenderRatchetChain {
                    chain_key: ck,
                    next_step: 0,
                },
            );
        }
    }

    /// Network this committee group belongs to.
    pub fn network(&self) -> &str {
        &self.network
    }

    /// Member id of the local committee member.
    pub fn local_member_id(&self) -> &str {
        &self.local_member_id
    }

    /// Current membership generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Current post-compromise recovery sub-epoch.
    pub fn sub_epoch(&self) -> u64 {
        self.sub_epoch
    }

    /// Active member roster.
    pub fn members(&self) -> &BTreeMap<String, CommitteeMemberPublic> {
        &self.members
    }

    /// Current monotonic floor required before persisting or after sending a message.
    pub fn current_floor(&self) -> CommitteeFloor {
        let min_local_send_step = self
            .sender_chains
            .get(&self.local_member_id)
            .map(|c| c.next_step)
            .unwrap_or(0);
        CommitteeFloor {
            generation: self.generation,
            sub_epoch: self.sub_epoch,
            min_local_send_step,
        }
    }

    /// Exports a crash-recovery snapshot and returns `(snapshot, updated_floor)`.
    ///
    /// Persist `updated_floor` in monotonic storage before writing `snapshot`.
    pub fn export_snapshot(&self) -> (CommitteeSnapshot, CommitteeFloor) {
        let floor = self.current_floor();
        let chains = self
            .sender_chains
            .iter()
            .map(|(id, c)| (id.clone(), c.chain_key, c.next_step))
            .collect();
        let snapshot = CommitteeSnapshot {
            network: self.network.clone(),
            local_member_id: self.local_member_id.clone(),
            generation: self.generation,
            sub_epoch: self.sub_epoch,
            epoch_init_secret: self.epoch_init_secret,
            members: self.members.clone(),
            chains,
        };
        (snapshot, floor)
    }

    /// Restores committee state from `snapshot`, failing closed with [`GossipError::ReplayDetected`]
    /// if `snapshot` is behind `monotonic_floor` (defeating stale backup-restoration nonce reuse and
    /// revocation/PCR rollback).
    pub fn restore_from_snapshot(
        snapshot: &CommitteeSnapshot,
        monotonic_floor: CommitteeFloor,
        dual_policy: DualPolicy,
    ) -> Result<Self, GossipError> {
        if (snapshot.generation, snapshot.sub_epoch)
            < (monotonic_floor.generation, monotonic_floor.sub_epoch)
        {
            return Err(GossipError::ReplayDetected);
        }

        let mut sender_chains = BTreeMap::new();
        for (id, ck, step) in &snapshot.chains {
            sender_chains.insert(
                id.clone(),
                SenderRatchetChain {
                    chain_key: *ck,
                    next_step: *step,
                },
            );
        }

        let local_step = sender_chains
            .get(&snapshot.local_member_id)
            .ok_or_else(|| {
                GossipError::InvalidInput("snapshot missing local_member_id sender chain".into())
            })?
            .next_step;

        if (snapshot.generation, snapshot.sub_epoch)
            == (monotonic_floor.generation, monotonic_floor.sub_epoch)
            && local_step < monotonic_floor.min_local_send_step
        {
            return Err(GossipError::ReplayDetected);
        }

        for m in snapshot.members.values() {
            m.dual_sig_pk.validate(dual_policy).map_err(|e| {
                GossipError::InvalidInput(format!("snapshot member failed DualPolicy: {e}"))
            })?;
        }

        Ok(Self {
            network: snapshot.network.clone(),
            local_member_id: snapshot.local_member_id.clone(),
            generation: snapshot.generation,
            sub_epoch: snapshot.sub_epoch,
            dual_policy,
            epoch_init_secret: snapshot.epoch_init_secret,
            members: snapshot.members.clone(),
            sender_chains,
            skipped_keys: BTreeMap::new(),
            skipped_order: VecDeque::new(),
        })
    }

    fn message_aad(
        network: &str,
        generation: u64,
        sub_epoch: u64,
        sender_id: &str,
        step: u64,
        subject: &str,
    ) -> Vec<u8> {
        let mut t = Transcript::new(b"0x307:witan:committee:msg-aad:v3");
        t.append_bytes(b"network", network.as_bytes());
        t.append_u64(b"generation", generation);
        t.append_u64(b"sub_epoch", sub_epoch);
        t.append_bytes(b"sender_id", sender_id.as_bytes());
        t.append_u64(b"step", step);
        t.append_bytes(b"subject", subject.as_bytes());
        t.as_bytes().to_vec()
    }

    /// Encrypts a confidential committee message using the local member's per-sender
    /// `KMAC256` ratchet, **immediately erasing** the pre-step chain key and one-time message key.
    pub fn encrypt_message(
        &mut self,
        subject: &str,
        plaintext: &[u8],
    ) -> Result<CommitteeCiphertext, GossipError> {
        let chain = self
            .sender_chains
            .get_mut(&self.local_member_id)
            .ok_or_else(|| GossipError::InvalidInput("local member has no active chain".into()))?;
        let step = chain.next_step;
        let (msg_key, nonce) = chain.ratchet_step();

        let aad = Self::message_aad(
            &self.network,
            self.generation,
            self.sub_epoch,
            &self.local_member_id,
            step,
            subject,
        );
        let cipher = XChaCha20Poly1305::new((&*msg_key).into());
        drop(msg_key); // Zeroizing<[u8; 32]> wiped immediately after key schedule expansion!
        let ciphertext = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| GossipError::CryptoError("committee AEAD encrypt failed".into()))?;

        Ok(CommitteeCiphertext {
            network: self.network.clone(),
            generation: self.generation,
            sub_epoch: self.sub_epoch,
            sender_id: self.local_member_id.clone(),
            step,
            subject: subject.to_string(),
            ciphertext,
        })
    }

    /// Decrypts a [`CommitteeCiphertext`] (including out-of-order packets within bounded skip window)
    /// and **permanently erases** the consumed one-time message key.
    pub fn decrypt_message(&mut self, env: &CommitteeCiphertext) -> Result<Vec<u8>, GossipError> {
        if env.network != self.network {
            return Err(GossipError::EnvelopeError(
                "committee message network mismatch".into(),
            ));
        }
        let aad = Self::message_aad(
            &env.network,
            env.generation,
            env.sub_epoch,
            &env.sender_id,
            env.step,
            &env.subject,
        );

        let key_tuple = (
            env.sender_id.clone(),
            env.generation,
            env.sub_epoch,
            env.step,
        );
        if let Some(skipped) = self.skipped_keys.remove(&key_tuple) {
            self.skipped_order.retain(|k| k != &key_tuple);
            let cipher = XChaCha20Poly1305::new((&skipped.msg_key).into());
            let nonce = skipped.nonce;
            drop(skipped); // ZeroizeOnDrop wipes cached skipped key immediately!
            return cipher
                .decrypt(
                    (&nonce).into(),
                    Payload {
                        msg: &env.ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| GossipError::CryptoError("committee AEAD decrypt failed".into()));
        }

        if env.generation != self.generation || env.sub_epoch != self.sub_epoch {
            return Err(GossipError::ReplayDetected);
        }

        let chain = self.sender_chains.get_mut(&env.sender_id).ok_or_else(|| {
            GossipError::EnvelopeError(format!("unknown or revoked committee sender {}", env.sender_id))
        })?;

        if env.step < chain.next_step {
            return Err(GossipError::ReplayDetected);
        }
        let delta = env.step - chain.next_step;
        if delta > MAX_SKIP_PER_SENDER {
            return Err(GossipError::EnvelopeError(format!(
                "committee message skipped {delta} steps (max {MAX_SKIP_PER_SENDER})"
            )));
        }

        let mut skipped_to_insert = Vec::with_capacity(delta as usize);
        while chain.next_step < env.step {
            let skipped_step = chain.next_step;
            let (mk, n) = chain.ratchet_step();
            skipped_to_insert.push((skipped_step, *mk, n));
        }
        let (target_mk, target_nonce) = chain.ratchet_step();

        for (skipped_step, mk_raw, n) in skipped_to_insert {
            while self.skipped_keys.len() >= MAX_TOTAL_SKIPPED_KEYS {
                if let Some(oldest) = self.skipped_order.pop_front() {
                    self.skipped_keys.remove(&oldest);
                } else {
                    break;
                }
            }
            let k = (
                env.sender_id.clone(),
                self.generation,
                self.sub_epoch,
                skipped_step,
            );
            self.skipped_order.push_back(k.clone());
            self.skipped_keys.insert(
                k,
                SkippedKeyEntry {
                    msg_key: mk_raw,
                    nonce: n,
                },
            );
        }

        let cipher = XChaCha20Poly1305::new((&*target_mk).into());
        drop(target_mk);
        cipher
            .decrypt(
                (&target_nonce).into(),
                Payload {
                    msg: &env.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| GossipError::CryptoError("committee AEAD decrypt failed".into()))
    }

    fn wrap_commit_entropy<R: CryptoRng + RngCore>(
        rng: &mut R,
        recipient: &CommitteeMemberPublic,
        commit_entropy: &[u8; 32],
        bind_ctx: &[u8],
    ) -> Result<WrappedCommitSecret, GossipError> {
        let (ct, ss) = MlKem768Keypair::encapsulate(rng, &recipient.committee_kem_pk)
            .map_err(|e| GossipError::CryptoError(format!("PCR KEM encapsulate: {e}")))?;
        let wrap_key = kmac256_kem_kdf::<32>(
            ss.as_bytes(),
            "ML-KEM-768",
            &recipient.committee_kem_pk.bytes,
            &ct.bytes,
            KemKdfRole::CommitteeEpoch,
            bind_ctx,
            DOMAIN_WRAP_KEY,
        );
        let wrap_nonce_full = kmac256_kem_kdf::<32>(
            ss.as_bytes(),
            "ML-KEM-768",
            &recipient.committee_kem_pk.bytes,
            &ct.bytes,
            KemKdfRole::CommitteeEpoch,
            bind_ctx,
            DOMAIN_WRAP_NONCE,
        );
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&wrap_nonce_full[..24]);

        let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
        let wrapped = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: commit_entropy.as_slice(),
                    aad: bind_ctx,
                },
            )
            .map_err(|_| GossipError::CryptoError("PCR wrap AEAD encrypt failed".into()))?;

        Ok(WrappedCommitSecret {
            recipient_id: recipient.member_id.clone(),
            kem_ciphertext: ct,
            wrapped_commit_entropy: wrapped,
        })
    }

    fn unwrap_commit_entropy(
        local_secret: &CommitteeMemberSecret,
        capsule: &WrappedCommitSecret,
        bind_ctx: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, GossipError> {
        let local_kem_pk = local_secret.committee_kem_kp.public_key();
        let ss = local_secret
            .committee_kem_kp
            .decapsulate(&capsule.kem_ciphertext)
            .map_err(|e| GossipError::CryptoError(format!("PCR KEM decapsulate: {e}")))?;
        let wrap_key = kmac256_kem_kdf::<32>(
            ss.as_bytes(),
            "ML-KEM-768",
            &local_kem_pk.bytes,
            &capsule.kem_ciphertext.bytes,
            KemKdfRole::CommitteeEpoch,
            bind_ctx,
            DOMAIN_WRAP_KEY,
        );
        let wrap_nonce_full = kmac256_kem_kdf::<32>(
            ss.as_bytes(),
            "ML-KEM-768",
            &local_kem_pk.bytes,
            &capsule.kem_ciphertext.bytes,
            KemKdfRole::CommitteeEpoch,
            bind_ctx,
            DOMAIN_WRAP_NONCE,
        );
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&wrap_nonce_full[..24]);

        let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
        let mut pt = cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &capsule.wrapped_commit_entropy,
                    aad: bind_ctx,
                },
            )
            .map_err(|_| GossipError::CryptoError("PCR wrap AEAD decrypt failed".into()))?;
        if pt.len() != 32 {
            pt.zeroize();
            return Err(GossipError::CryptoError(
                "unwrapped PCR commit_entropy length mismatch".into(),
            ));
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&pt);
        pt.zeroize();
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn wrap_bind_context(
        network: &str,
        from_gen: u64,
        from_sub: u64,
        target_gen: u64,
        target_sub: u64,
        updater_id: &str,
        new_updater_kem_pk: &KemPublicKey,
        removed_members: &[String],
    ) -> Vec<u8> {
        let mut t = Transcript::new(b"0x307:witan:committee:wrap-bind:v3");
        t.append_bytes(b"network", network.as_bytes());
        t.append_u64(b"from_gen", from_gen);
        t.append_u64(b"from_sub", from_sub);
        t.append_u64(b"target_gen", target_gen);
        t.append_u64(b"target_sub", target_sub);
        t.append_bytes(b"updater_id", updater_id.as_bytes());
        t.append_bytes(b"new_updater_kem_pk", &new_updater_kem_pk.bytes);
        t.append_u64(b"removed_count", removed_members.len() as u64);
        for r in removed_members {
            t.append_bytes(b"removed_member", r.as_bytes());
        }
        t.as_bytes().to_vec()
    }

    /// Generates and applies a dual-signed **Post-Compromise Recovery (`CommitteeKemUpdate`)**
    /// (optionally revoking `removed_members`), rotating `local_secret`'s dedicated `ML-KEM-768`
    /// subkey, mixing fresh 32-byte `commit_entropy`, advancing `(generation, sub_epoch)`, and
    /// zeroizing all prior epoch keys.
    pub fn create_pcr_update<R: CryptoRng + RngCore>(
        &mut self,
        local_secret: &mut CommitteeMemberSecret,
        removed_members: Vec<String>,
        rng: &mut R,
    ) -> Result<CommitteeKemUpdate, GossipError> {
        if local_secret.member_id != self.local_member_id {
            return Err(GossipError::InvalidInput(
                "CommitteeMemberSecret does not belong to local_member_id".into(),
            ));
        }
        for r in &removed_members {
            if r == &self.local_member_id || !self.members.contains_key(r) {
                return Err(GossipError::InvalidInput(format!(
                    "invalid removed_member `{r}` in PCR update"
                )));
            }
        }
        if self.members.len().saturating_sub(removed_members.len()) < 2 {
            return Err(GossipError::InvalidInput(
                "committee must retain at least 2 active members after revocation".into(),
            ));
        }

        let (target_generation, target_sub_epoch) = if removed_members.is_empty() {
            (self.generation, self.sub_epoch + 1)
        } else {
            (self.generation + 1, 0)
        };

        // 1. Rotate local member's dedicated ML-KEM-768 subkey (old keypair zeroizes on drop!).
        let new_kem_kp = MlKem768Keypair::generate(rng)
            .map_err(|e| GossipError::CryptoError(format!("PCR rotate ML-KEM-768: {e}")))?;
        let new_updater_kem_pk = new_kem_kp.public_key();

        // 2. Sample fresh 32-byte commit entropy.
        let mut commit_entropy = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut commit_entropy[..]);

        let bind_ctx = Self::wrap_bind_context(
            &self.network,
            self.generation,
            self.sub_epoch,
            target_generation,
            target_sub_epoch,
            &self.local_member_id,
            &new_updater_kem_pk,
            &removed_members,
        );

        let mut wrapped_secrets = Vec::new();
        for (id, member) in &self.members {
            if id == &self.local_member_id || removed_members.contains(id) {
                continue;
            }
            wrapped_secrets.push(Self::wrap_commit_entropy(
                rng,
                member,
                &commit_entropy,
                &bind_ctx,
            )?);
        }

        let placeholder_sig = DualSignature {
            lattice: pqc_sig::types::Signature::new(
                local_secret.dual_signer.public_key().lattice.algorithm,
                Vec::new(),
            ),
            hash_based: pqc_sig::types::Signature::new(
                local_secret.dual_signer.public_key().hash_based.algorithm,
                Vec::new(),
            ),
        };

        let mut update = CommitteeKemUpdate {
            network: self.network.clone(),
            from_generation: self.generation,
            from_sub_epoch: self.sub_epoch,
            target_generation,
            target_sub_epoch,
            updater_id: self.local_member_id.clone(),
            new_updater_kem_pk: new_updater_kem_pk.clone(),
            removed_members: removed_members.clone(),
            wrapped_secrets,
            signature: placeholder_sig,
        };

        let tbs = update.canonical_tbs_transcript();
        let sig_ctx = update.signing_context();
        update.signature = local_secret
            .dual_signer
            .sign_for_role_deterministic(&sig_ctx, tbs.as_bytes())
            .map_err(|e| GossipError::CryptoError(format!("PCR dual sign failed: {e}")))?;

        // 3. Commit state locally: install rotated ML-KEM-768 keypair, remove revoked members, advance epoch.
        local_secret.committee_kem_kp = new_kem_kp;
        self.advance_with_commit_entropy(
            &update,
            &tbs,
            &commit_entropy,
        );

        Ok(update)
    }

    /// Verifies and applies an incoming dual-signed [`CommitteeKemUpdate`] from a peer committee member.
    pub fn apply_pcr_update(
        &mut self,
        local_secret: &CommitteeMemberSecret,
        update: &CommitteeKemUpdate,
    ) -> Result<(), GossipError> {
        if local_secret.member_id != self.local_member_id {
            return Err(GossipError::InvalidInput(
                "CommitteeMemberSecret does not match local_member_id".into(),
            ));
        }
        if update.network != self.network {
            return Err(GossipError::EnvelopeError(
                "PCR update network mismatch".into(),
            ));
        }
        if update.from_generation != self.generation || update.from_sub_epoch != self.sub_epoch {
            return Err(GossipError::ReplayDetected);
        }
        let expected_target = if update.removed_members.is_empty() {
            (self.generation, self.sub_epoch + 1)
        } else {
            (self.generation + 1, 0)
        };
        if (update.target_generation, update.target_sub_epoch) != expected_target {
            return Err(GossipError::EnvelopeError(
                "PCR update target (generation, sub_epoch) invalid".into(),
            ));
        }
        if update.updater_id == self.local_member_id {
            return Err(GossipError::EnvelopeError(
                "cannot apply own PCR update as peer update".into(),
            ));
        }
        if update.removed_members.contains(&self.local_member_id) {
            return Err(GossipError::EnvelopeError(
                "local member was revoked in this committee update".into(),
            ));
        }
        if update.new_updater_kem_pk.algorithm != KemAlgorithm::MlKem768
            || update.new_updater_kem_pk.bytes.len() != KemAlgorithm::MlKem768.public_key_size()
        {
            return Err(GossipError::InvalidInput(
                "PCR update carries invalid ML-KEM-768 public key".into(),
            ));
        }

        let updater = self.members.get(&update.updater_id).ok_or_else(|| {
            GossipError::EnvelopeError(format!("unknown PCR updater {}", update.updater_id))
        })?;
        if bool::from(
            updater
                .committee_kem_pk
                .bytes
                .ct_eq(&update.new_updater_kem_pk.bytes),
        ) {
            return Err(GossipError::EnvelopeError(
                "PCR update failed to rotate updater ML-KEM-768 key".into(),
            ));
        }

        // 1. Verify dual signature (`ML-DSA-65` + `SLH-DSA-SHAKE-192f`) over canonical TBS transcript.
        let tbs = update.canonical_tbs_transcript();
        let sig_ctx = update.signing_context();
        updater
            .dual_sig_pk
            .verify_for_role(self.dual_policy, &sig_ctx, tbs.as_bytes(), &update.signature)
            .map_err(|_| GossipError::SignatureInvalid)?;

        // 2. Locate and decapsulate our wrapped commit_entropy capsule.
        let capsule = update
            .wrapped_secrets
            .iter()
            .find(|w| w.recipient_id == self.local_member_id)
            .ok_or_else(|| {
                GossipError::EnvelopeError("PCR update missing capsule for local_member_id".into())
            })?;

        let bind_ctx = Self::wrap_bind_context(
            &update.network,
            update.from_generation,
            update.from_sub_epoch,
            update.target_generation,
            update.target_sub_epoch,
            &update.updater_id,
            &update.new_updater_kem_pk,
            &update.removed_members,
        );
        let commit_entropy = Self::unwrap_commit_entropy(local_secret, capsule, &bind_ctx)?;

        // 3. Advance state and zeroize old epoch secrets.
        self.advance_with_commit_entropy(update, &tbs, &commit_entropy);
        Ok(())
    }

    fn advance_with_commit_entropy(
        &mut self,
        update: &CommitteeKemUpdate,
        tbs: &Transcript,
        commit_entropy: &[u8; 32],
    ) {
        for r in &update.removed_members {
            self.members.remove(r);
            self.skipped_keys.retain(|(s, _, _, _), _| s != r);
            self.skipped_order.retain(|(s, _, _, _)| s != r);
        }
        if let Some(updater) = self.members.get_mut(&update.updater_id) {
            updater.committee_kem_pk = update.new_updater_kem_pk.clone();
        }
        if update.target_generation > self.generation {
            // Generation boundary (revocation): purge all skipped keys from older generations.
            self.skipped_keys.clear();
            self.skipped_order.clear();
        }

        let tbs_digest = tbs.sha3_512_digest();
        let mut advance_t = Transcript::new(b"0x307:witan:committee:advance-input:v3");
        advance_t.append_bytes(b"commit_entropy", commit_entropy);
        advance_t.append_digest(b"update_tbs_digest", &tbs_digest);

        let next_epoch_secret = Zeroizing::new(kmac256_32(
            &self.epoch_init_secret,
            advance_t.as_bytes(),
            DOMAIN_EPOCH_ADVANCE,
        ));
        self.install_epoch_secret(
            update.target_generation,
            update.target_sub_epoch,
            &next_epoch_secret,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DeterministicKmacRng {
        state: [u8; 32],
        counter: u64,
    }

    impl DeterministicKmacRng {
        fn new(seed: u64) -> Self {
            let mut state = [0u8; 32];
            state[..8].copy_from_slice(&seed.to_be_bytes());
            Self { state, counter: 0 }
        }
    }

    impl RngCore for DeterministicKmacRng {
        fn next_u32(&mut self) -> u32 {
            let mut buf = [0u8; 4];
            self.fill_bytes(&mut buf);
            u32::from_le_bytes(buf)
        }

        fn next_u64(&mut self) -> u64 {
            let mut buf = [0u8; 8];
            self.fill_bytes(&mut buf);
            u64::from_le_bytes(buf)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(32) {
                let ctr = self.counter.to_be_bytes();
                self.counter += 1;
                let block = kmac256_32(&self.state, &ctr, b"0x307.witan.committee.test-rng");
                chunk.copy_from_slice(&block[..chunk.len()]);
            }
            self.state = kmac256_32(&self.state, &self.counter.to_be_bytes(), b"0x307.witan.committee.test-rng.rekey");
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for DeterministicKmacRng {}

    #[test]
    fn committee_forward_secrecy_pcr_out_of_order_restart_anti_rollback_and_revocation() {
        let mut rng = DeterministicKmacRng::new(0x0307_2026);
        let sentinel_transport_pk = [0xEEu8; 1184];
        let consensus_pk = [0xDDu8; 1952];

        let mut alice_sec = CommitteeMemberSecret::generate(
            &mut rng,
            "val-alice",
            "alice-lattice-hsm",
            "alice-hash-hsm",
            &[&sentinel_transport_pk, &consensus_pk],
        )
        .unwrap();
        let mut bob_sec = CommitteeMemberSecret::generate(
            &mut rng,
            "val-bob",
            "bob-lattice-hsm",
            "bob-hash-hsm",
            &[&sentinel_transport_pk, &consensus_pk],
        )
        .unwrap();
        let carol_sec = CommitteeMemberSecret::generate(
            &mut rng,
            "val-carol",
            "carol-lattice-hsm",
            "carol-hash-hsm",
            &[&sentinel_transport_pk, &consensus_pk],
        )
        .unwrap();

        // Key-separation violation is rejected!
        let alice_kem_bytes = alice_sec.public_member().committee_kem_pk.bytes.clone();
        assert!(alice_sec.enforce_key_separation(&[&alice_kem_bytes]).is_err());

        let roster = vec![
            alice_sec.public_member(),
            bob_sec.public_member(),
            carol_sec.public_member(),
        ];
        let bootstrap_secret = [0x7Au8; 32];

        let mut alice = CommitteeGroupState::new(
            "aethel-mainnet-1",
            "val-alice",
            1,
            &bootstrap_secret,
            roster.clone(),
            DualPolicy::PureShakeLevel3,
        )
        .unwrap();
        let mut bob = CommitteeGroupState::new(
            "aethel-mainnet-1",
            "val-bob",
            1,
            &bootstrap_secret,
            roster.clone(),
            DualPolicy::PureShakeLevel3,
        )
        .unwrap();
        let mut carol = CommitteeGroupState::new(
            "aethel-mainnet-1",
            "val-carol",
            1,
            &bootstrap_secret,
            roster,
            DualPolicy::PureShakeLevel3,
        )
        .unwrap();

        // ── 1. Forward Secrecy & Out-of-Order / Packet Loss ─────────────────
        let m0 = alice.encrypt_message("consensus.vote", b"early-secret-0").unwrap();
        let m1_dropped = alice.encrypt_message("consensus.vote", b"dropped-packet-1").unwrap();
        let m2 = alice.encrypt_message("consensus.vote", b"out-of-order-2").unwrap();
        let m3 = alice.encrypt_message("consensus.vote", b"out-of-order-3").unwrap();

        // Bob decrypts m0, then receives m3 BEFORE m2 while m1 is lost!
        assert_eq!(bob.decrypt_message(&m0).unwrap(), b"early-secret-0");
        assert_eq!(bob.decrypt_message(&m3).unwrap(), b"out-of-order-3");
        assert_eq!(bob.decrypt_message(&m2).unwrap(), b"out-of-order-2");
        // Replay of m2 or m0 MUST fail closed (skipped/consumed message key erased)!
        assert!(matches!(bob.decrypt_message(&m2), Err(GossipError::ReplayDetected)));
        assert!(matches!(bob.decrypt_message(&m0), Err(GossipError::ReplayDetected)));

        // Attacker compromises Bob's complete live state (and KEM seed) AFTER m0/m2/m3 were processed!
        let (compromised_bob_snap, compromised_floor) = bob.export_snapshot();
        let compromised_bob_kem_seed = bob_sec.try_kem_secret_key().unwrap();
        let mut attacker_clone = CommitteeGroupState::restore_from_snapshot(
            &compromised_bob_snap,
            compromised_floor,
            DualPolicy::PureShakeLevel3,
        )
        .unwrap();

        // Forward secrecy proof: captured current state CANNOT decrypt erased earlier messages m0, m2, m3!
        assert!(attacker_clone.decrypt_message(&m0).is_err());
        assert!(attacker_clone.decrypt_message(&m2).is_err());
        assert!(attacker_clone.decrypt_message(&m3).is_err());
        // (m1_dropped was never consumed on Bob before snapshot, and snapshot deliberately does NOT
        // persist skipped keys across snapshots, so even m1_dropped cannot be decrypted from snapshot!)
        assert!(attacker_clone.decrypt_message(&m1_dropped).is_err());

        // ── 2. Crash / Restart & Anti-Rollback Backup Protection ────────────
        let stale_backup = compromised_bob_snap;
        // Bob sends a message advancing his local send step & floor:
        let bob_msg = bob.encrypt_message("consensus.vote", b"bob-pre-pcr").unwrap();
        assert_eq!(alice.decrypt_message(&bob_msg).unwrap(), b"bob-pre-pcr");
        assert_eq!(carol.decrypt_message(&bob_msg).unwrap(), b"bob-pre-pcr");
        let (latest_bob_snap, latest_bob_floor) = bob.export_snapshot();

        // Attempting to restore `stale_backup` against `latest_bob_floor` MUST fail closed!
        assert!(matches!(
            CommitteeGroupState::restore_from_snapshot(
                &stale_backup,
                latest_bob_floor,
                DualPolicy::PureShakeLevel3,
            ),
            Err(GossipError::ReplayDetected)
        ));
        // Honest restart from `latest_bob_snap` succeeds:
        bob = CommitteeGroupState::restore_from_snapshot(
            &latest_bob_snap,
            latest_bob_floor,
            DualPolicy::PureShakeLevel3,
        )
        .unwrap();

        // ── 3. Post-Compromise Recovery (PCR): Bob cleans & rotates his ML-KEM-768 subkey ──
        let pcr_from_bob = bob
            .create_pcr_update(&mut bob_sec, Vec::new(), &mut rng)
            .expect("Bob issues dual-signed PCR KEM update");
        assert_eq!(bob.sub_epoch(), 1);
        alice.apply_pcr_update(&alice_sec, &pcr_from_bob).unwrap();
        carol.apply_pcr_update(&carol_sec, &pcr_from_bob).unwrap();

        // Even if the attacker holds `compromised_bob_kem_seed` + `attacker_clone`,
        // `pcr_from_bob` has NO capsule for `val-bob` (Bob generated `commit_entropy` locally
        // and rotated away from `compromised_bob_kem_seed`!), AND when Alice subsequently
        // issues an update or sends traffic in sub_epoch 1, the attacker is completely locked out!
        let _ = compromised_bob_kem_seed;
        let post_heal_msg = alice
            .encrypt_message("consensus.block", b"confidential-after-bob-healed")
            .unwrap();
        assert_eq!(
            bob.decrypt_message(&post_heal_msg).unwrap(),
            b"confidential-after-bob-healed"
        );
        assert_eq!(
            carol.decrypt_message(&post_heal_msg).unwrap(),
            b"confidential-after-bob-healed"
        );
        assert!(
            attacker_clone.decrypt_message(&post_heal_msg).is_err(),
            "post-compromise recovery must lock out the pre-heal state capture"
        );

        // ── 4. Revocation Rekey: Alice revokes Carol -> advances generation 1 -> 2 ──
        let revoke_carol = alice
            .create_pcr_update(&mut alice_sec, vec!["val-carol".to_string()], &mut rng)
            .expect("Alice revokes Carol and rekeys committee");
        assert_eq!(alice.generation(), 2);
        assert_eq!(alice.sub_epoch(), 0);
        bob.apply_pcr_update(&bob_sec, &revoke_carol).unwrap();
        assert!(carol.apply_pcr_update(&carol_sec, &revoke_carol).is_err());

        let gen2_msg = bob
            .encrypt_message("consensus.finality", b"post-carol-revocation")
            .unwrap();
        assert_eq!(
            alice.decrypt_message(&gen2_msg).unwrap(),
            b"post-carol-revocation"
        );
        assert!(
            carol.decrypt_message(&gen2_msg).is_err(),
            "revoked member Carol must not decrypt post-revocation generation-2 traffic"
        );
    }
}
