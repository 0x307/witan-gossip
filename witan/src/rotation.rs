//! Key rotation under a stable node id (`PurePqc` v2 `SHA3-512` default & `Hybrid` v1 `SHA-256` bridge).
//!
//! A [`KeyLineage`] keeps the inception node ID (`hex(SHA3-512(kem_pk || sig_pk))` in v2 `PurePqc`,
//! or `hex(SHA-256(kem_pk || sig_pk))` in v1 `Hybrid`) across an ordered chain of signed
//! [`KeyRotation`] records, with optional pre-rotation `next_key_commitment` recovery.

use pqc_sig::fips204::MlDsa65Keypair;
use serde::{Deserialize, Serialize};

use crate::error::GossipError;
use crate::identity::NodeIdentity;
use crate::profile::{digest_concat, sha3_512_concat, CryptoDigest, CryptoProfile};
use crate::types::GossipEnvelope;

/// ML-DSA-65 context for the previous key's authorization of a rotation.
pub const SIG_CTX_KEY_ROTATION: &[u8] = b"WITAN_KEY_ROTATION_V1";

/// ML-DSA-65 context for the new key's proof of possession in a rotation.
pub const SIG_CTX_KEY_POSSESSION: &[u8] = b"WITAN_KEY_POSSESSION_V1";

/// Domain tags for hybrid v1 [`KeyLineage`].
const STATE_DIGEST_TAG_V1: &[u8] = b"WITAN_KEY_STATE_V1";
const ROTATION_SIGNING_TAG: &[u8] = b"WITAN_KEY_ROTATION_RECORD_V1";
const COMMITMENT_TAG_V1: &[u8] = b"WITAN_NEXT_KEY_COMMITMENT_V1";

/// Domain tags for pure-PQC v2 (`SHA3-512`) [`KeyLineage`].
const STATE_DIGEST_TAG_PQC_V2: &[u8] = b"WITAN_KEY_STATE_PQC_V2";
const COMMITMENT_TAG_PQC_V2: &[u8] = b"WITAN_NEXT_KEY_COMMITMENT_PQC_V2";

/// ML-DSA-65 public key length in bytes.
const SIG_PK_LEN: usize = 1952;

/// Pure FIPS 203 ML-KEM-768 public key length in bytes.
const KEM_PK_LEN: usize = 1184;

/// Upper bound on a decoded lineage (4 MiB).
const MAX_LINEAGE_BYTES: usize = 4 * 1024 * 1024;

// ── Commitments ───────────────────────────────────────────────────────────────

/// Quantum-native FIPS 202 pre-rotation commitment (`64` bytes):
/// `SHA3-512("WITAN_NEXT_KEY_COMMITMENT_PQC_V2" || sig_pk)`.
pub fn key_commitment_pqc(sig_public_key: &[u8]) -> [u8; 64] {
    sha3_512_concat(&[COMMITMENT_TAG_PQC_V2, sig_public_key])
}

/// Transitional SHA-2 bridge pre-rotation commitment (`32` bytes):
/// `SHA-256("WITAN_NEXT_KEY_COMMITMENT_V1" || sig_pk)`.
#[cfg(feature = "hybrid")]
pub fn key_commitment_hybrid(sig_public_key: &[u8]) -> [u8; 32] {
    crate::profile::sha256_concat(&[COMMITMENT_TAG_V1, sig_public_key])
}

/// Profile-dispatched pre-rotation commitment.
pub fn key_commitment_for(
    profile: CryptoProfile,
    sig_public_key: &[u8],
) -> Result<CryptoDigest, GossipError> {
    let tag = match profile {
        CryptoProfile::PurePqc => COMMITMENT_TAG_PQC_V2,
        CryptoProfile::Hybrid => COMMITMENT_TAG_V1,
    };
    digest_concat(profile, &[tag, sig_public_key])
}

/// Default (`PurePqc` `SHA3-512`) pre-rotation commitment to a signing public key.
pub fn key_commitment(sig_public_key: &[u8]) -> CryptoDigest {
    CryptoDigest::Sha3_512(key_commitment_pqc(sig_public_key))
}

/// Profile-dispatched pre-rotation commitment for a 32-byte `ML-DSA-65` seed.
pub fn key_commitment_for_seed_with_profile(
    profile: CryptoProfile,
    sig_seed: &[u8],
) -> Result<CryptoDigest, GossipError> {
    let kp = MlDsa65Keypair::from_secret_key_bytes(sig_seed)
        .map_err(|e| GossipError::IdentityError(format!("SIG restore failed: {e}")))?;
    key_commitment_for(profile, &kp.public_key().bytes)
}

/// Default (`PurePqc` `SHA3-512`) pre-rotation commitment to the signing key `sig_seed` generates.
pub fn key_commitment_for_seed(sig_seed: &[u8]) -> Result<CryptoDigest, GossipError> {
    key_commitment_for_seed_with_profile(CryptoProfile::PurePqc, sig_seed)
}

// ── KeyRotation ───────────────────────────────────────────────────────────────

/// One signed step in a [`KeyLineage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotation {
    /// Record format version (`2` for `PurePqc`, `1` for `Hybrid`).
    pub version: u8,

    /// The stable node id this record rotates (`128`-char hex in v2, `64`-char hex in v1).
    pub node_id: String,

    /// Position in the chain. The inception state is 0; the first rotation is 1.
    pub sequence: u64,

    /// Digest of the state this record replaces (`SHA3-512` `64`B in v2, `SHA-256` `32`B in v1).
    pub prev_state_digest: CryptoDigest,

    /// New pure ML-KEM-768 public key, canonical bytes (1184 bytes).
    pub new_kem_public_key: Vec<u8>,

    /// New ML-DSA-65 public key (1952 bytes).
    pub new_sig_public_key: Vec<u8>,

    /// Key epoch label for the new keys.
    pub new_key_epoch: String,

    /// Commitment to the signing key the next rotation must reveal.
    pub next_key_commitment: Option<CryptoDigest>,

    /// Unix timestamp (ms) when the record was made. Informational.
    pub timestamp_unix_ms: u64,

    /// Previous key's signature, or empty when the previous state committed to this record's key.
    pub authorization: Vec<u8>,

    /// New key's signature (proof of possession).
    pub possession: Vec<u8>,
}

impl KeyRotation {
    /// The bytes both signatures cover: every field except the signatures, length-prefixed and domain-separated.
    pub fn signing_input(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            ROTATION_SIGNING_TAG.len()
                + 192
                + self.new_kem_public_key.len()
                + self.new_sig_public_key.len(),
        );
        out.extend_from_slice(ROTATION_SIGNING_TAG);
        out.push(self.version);
        put_bytes(&mut out, self.node_id.as_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(self.prev_state_digest.as_bytes());
        put_bytes(&mut out, &self.new_kem_public_key);
        put_bytes(&mut out, &self.new_sig_public_key);
        put_bytes(&mut out, self.new_key_epoch.as_bytes());
        put_commitment(&mut out, &self.next_key_commitment);
        out.extend_from_slice(&self.timestamp_unix_ms.to_be_bytes());
        out
    }
}

// ── KeyState ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
struct KeyState {
    sequence: u64,
    kem_public_key: Vec<u8>,
    sig_public_key: Vec<u8>,
    key_epoch: String,
    next_key_commitment: Option<CryptoDigest>,
}

impl KeyState {
    fn digest(&self, profile: CryptoProfile, node_id: &str) -> Result<CryptoDigest, GossipError> {
        let tag = match profile {
            CryptoProfile::PurePqc => STATE_DIGEST_TAG_PQC_V2,
            CryptoProfile::Hybrid => STATE_DIGEST_TAG_V1,
        };
        let mut buf = Vec::with_capacity(
            tag.len() + 192 + self.kem_public_key.len() + self.sig_public_key.len(),
        );
        buf.extend_from_slice(tag);
        put_bytes(&mut buf, node_id.as_bytes());
        buf.extend_from_slice(&self.sequence.to_be_bytes());
        put_bytes(&mut buf, &self.kem_public_key);
        put_bytes(&mut buf, &self.sig_public_key);
        put_bytes(&mut buf, self.key_epoch.as_bytes());
        put_commitment(&mut buf, &self.next_key_commitment);
        digest_concat(profile, &[&buf])
    }
}

// ── Wire structs (v1 exact SHA-256 layout & v2 SHA3-512 layout) ───────────────

#[derive(Serialize, Deserialize)]
struct KeyRotationWireV1 {
    version: u8,
    node_id: String,
    sequence: u64,
    prev_state_digest: [u8; 32],
    new_kem_public_key: Vec<u8>,
    new_sig_public_key: Vec<u8>,
    new_key_epoch: String,
    next_key_commitment: Option<[u8; 32]>,
    timestamp_unix_ms: u64,
    authorization: Vec<u8>,
    possession: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct LineageWireV1 {
    version: u8,
    inception_kem_public_key: Vec<u8>,
    inception_sig_public_key: Vec<u8>,
    inception_key_epoch: String,
    rotations: Vec<KeyRotationWireV1>,
}

#[derive(Serialize, Deserialize)]
struct KeyRotationWireV2 {
    version: u8,
    node_id: String,
    sequence: u64,
    prev_state_digest: ([u8; 32], [u8; 32]),
    new_kem_public_key: Vec<u8>,
    new_sig_public_key: Vec<u8>,
    new_key_epoch: String,
    next_key_commitment: Option<([u8; 32], [u8; 32])>,
    timestamp_unix_ms: u64,
    authorization: Vec<u8>,
    possession: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct LineageWireV2 {
    version: u8,
    inception_kem_public_key: Vec<u8>,
    inception_sig_public_key: Vec<u8>,
    inception_key_epoch: String,
    rotations: Vec<KeyRotationWireV2>,
}

// ── KeyLineage ────────────────────────────────────────────────────────────────

/// A stable node id and the verified chain of keys that have spoken for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLineage {
    profile: CryptoProfile,
    node_id: String,
    inception: KeyState,
    rotations: Vec<KeyRotation>,
    current: KeyState,
}

impl KeyLineage {
    /// Start a [`CryptoProfile::PurePqc`] lineage from inception public keys.
    pub fn inception(
        kem_public_key: &[u8],
        sig_public_key: &[u8],
        key_epoch: &str,
    ) -> Result<Self, GossipError> {
        Self::inception_with_profile(
            kem_public_key,
            sig_public_key,
            key_epoch,
            CryptoProfile::PurePqc,
        )
    }

    /// Start a lineage from inception public keys under `profile`.
    pub fn inception_with_profile(
        kem_public_key: &[u8],
        sig_public_key: &[u8],
        key_epoch: &str,
        profile: CryptoProfile,
    ) -> Result<Self, GossipError> {
        profile.ensure_compiled()?;
        check_key_lengths(kem_public_key, sig_public_key)?;
        let node_id = NodeIdentity::derive_node_id_for(profile, kem_public_key, sig_public_key)?;
        let state = KeyState {
            sequence: 0,
            kem_public_key: kem_public_key.to_vec(),
            sig_public_key: sig_public_key.to_vec(),
            key_epoch: key_epoch.to_string(),
            next_key_commitment: None,
        };
        Ok(Self {
            profile,
            node_id,
            inception: state.clone(),
            rotations: Vec::new(),
            current: state,
        })
    }

    /// Start a lineage from a never-rotated identity (preserving `identity.profile`).
    pub fn from_identity(identity: &NodeIdentity) -> Result<Self, GossipError> {
        let lineage = Self::inception_with_profile(
            &identity.kem_public_key_canonical_bytes()?,
            &identity.sig_public_key_bytes(),
            &identity.key_epoch,
            identity.profile,
        )?;
        if lineage.node_id != identity.node_id {
            return Err(GossipError::IdentityError(
                "identity node_id is not derived from its keys; supply its lineage".to_string(),
            ));
        }
        Ok(lineage)
    }

    /// Cryptographic profile (`PurePqc` v2 or `Hybrid` v1) of this lineage.
    pub fn profile(&self) -> CryptoProfile {
        self.profile
    }

    /// The stable node id.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Sequence of the current state (0 = never rotated).
    pub fn sequence(&self) -> u64 {
        self.current.sequence
    }

    /// Current ML-DSA-65 public key.
    pub fn current_sig_public_key(&self) -> &[u8] {
        &self.current.sig_public_key
    }

    /// Current pure ML-KEM-768 public key, canonical bytes (1184 bytes).
    pub fn current_kem_public_key(&self) -> &[u8] {
        &self.current.kem_public_key
    }

    /// Current key epoch label.
    pub fn current_key_epoch(&self) -> &str {
        &self.current.key_epoch
    }

    /// The commitment the next rotation must satisfy, if any.
    pub fn next_key_commitment(&self) -> Option<CryptoDigest> {
        self.current.next_key_commitment
    }

    /// The signing key the current one replaced, if the lineage has rotated.
    pub fn previous_sig_public_key(&self) -> Option<&[u8]> {
        match self.rotations.len() {
            0 => None,
            1 => Some(&self.inception.sig_public_key),
            n => Some(&self.rotations[n - 2].new_sig_public_key),
        }
    }

    /// The verified rotation records, oldest first.
    pub fn rotations(&self) -> &[KeyRotation] {
        &self.rotations
    }

    /// Verify `rotation` against the current state and, if valid, advance.
    pub fn apply(&mut self, rotation: KeyRotation) -> Result<(), GossipError> {
        if rotation.sequence >= 1 && rotation.sequence <= self.current.sequence {
            let existing = &self.rotations[(rotation.sequence - 1) as usize];
            if *existing == rotation {
                return Ok(());
            }
            return Err(GossipError::IdentityError(format!(
                "lineage fork: conflicting rotation at sequence {} for node {}",
                rotation.sequence, self.node_id
            )));
        }
        let next = self.verify_next(&rotation)?;
        self.rotations.push(rotation);
        self.current = next;
        Ok(())
    }

    /// Check that an envelope's sender is this lineage's node, speaking with its current signing key.
    pub fn check_envelope_sender(&self, envelope: &GossipEnvelope) -> Result<(), GossipError> {
        if envelope.sender_node_id != self.node_id {
            return Err(GossipError::IdentityError(format!(
                "sender {} is not lineage node {}",
                envelope.sender_node_id, self.node_id
            )));
        }
        if envelope.sender_public_key != self.current.sig_public_key {
            return Err(GossipError::IdentityError(format!(
                "sender key is not the current key for node {} (sequence {})",
                self.node_id, self.current.sequence
            )));
        }
        Ok(())
    }

    /// Encode to bincode for storage or distribution (`version == 2` for `PurePqc`, `version == 1` for `Hybrid`).
    pub fn encode(&self) -> Result<Vec<u8>, GossipError> {
        match self.profile {
            CryptoProfile::PurePqc => {
                let mut rotations = Vec::with_capacity(self.rotations.len());
                for r in &self.rotations {
                    let prev_state_digest = r.prev_state_digest.to_halves_64()?;
                    let next_key_commitment = r
                        .next_key_commitment
                        .as_ref()
                        .map(CryptoDigest::to_halves_64)
                        .transpose()?;
                    rotations.push(KeyRotationWireV2 {
                        version: r.version,
                        node_id: r.node_id.clone(),
                        sequence: r.sequence,
                        prev_state_digest,
                        new_kem_public_key: r.new_kem_public_key.clone(),
                        new_sig_public_key: r.new_sig_public_key.clone(),
                        new_key_epoch: r.new_key_epoch.clone(),
                        next_key_commitment,
                        timestamp_unix_ms: r.timestamp_unix_ms,
                        authorization: r.authorization.clone(),
                        possession: r.possession.clone(),
                    });
                }
                let wire = LineageWireV2 {
                    version: 2,
                    inception_kem_public_key: self.inception.kem_public_key.clone(),
                    inception_sig_public_key: self.inception.sig_public_key.clone(),
                    inception_key_epoch: self.inception.key_epoch.clone(),
                    rotations,
                };
                bincode::serialize(&wire).map_err(|e| {
                    GossipError::SerializationError(format!("bincode encode v2 failed: {e}"))
                })
            }
            CryptoProfile::Hybrid => {
                let mut rotations = Vec::with_capacity(self.rotations.len());
                for r in &self.rotations {
                    let Some(prev) = r.prev_state_digest.as_32() else {
                        return Err(GossipError::SerializationError(
                            "v1 lineage requires 32-byte prev_state_digest".to_string(),
                        ));
                    };
                    let next_key_commitment = match &r.next_key_commitment {
                        Some(c) => Some(*c.as_32().ok_or_else(|| {
                            GossipError::SerializationError(
                                "v1 lineage requires 32-byte next_key_commitment".to_string(),
                            )
                        })?),
                        None => None,
                    };
                    rotations.push(KeyRotationWireV1 {
                        version: r.version,
                        node_id: r.node_id.clone(),
                        sequence: r.sequence,
                        prev_state_digest: *prev,
                        new_kem_public_key: r.new_kem_public_key.clone(),
                        new_sig_public_key: r.new_sig_public_key.clone(),
                        new_key_epoch: r.new_key_epoch.clone(),
                        next_key_commitment,
                        timestamp_unix_ms: r.timestamp_unix_ms,
                        authorization: r.authorization.clone(),
                        possession: r.possession.clone(),
                    });
                }
                let wire = LineageWireV1 {
                    version: 1,
                    inception_kem_public_key: self.inception.kem_public_key.clone(),
                    inception_sig_public_key: self.inception.sig_public_key.clone(),
                    inception_key_epoch: self.inception.key_epoch.clone(),
                    rotations,
                };
                bincode::serialize(&wire).map_err(|e| {
                    GossipError::SerializationError(format!("bincode encode v1 failed: {e}"))
                })
            }
        }
    }

    /// Decode and verify a lineage (`version == 2` `PurePqc` or `version == 1` `Hybrid`).
    pub fn decode(bytes: &[u8]) -> Result<Self, GossipError> {
        use bincode::Options;
        if bytes.is_empty() {
            return Err(GossipError::SerializationError(
                "empty lineage bytes".to_string(),
            ));
        }
        if bytes.len() > MAX_LINEAGE_BYTES {
            return Err(GossipError::InvalidInput(format!(
                "lineage too large: {} > {MAX_LINEAGE_BYTES} bytes",
                bytes.len()
            )));
        }
        match bytes[0] {
            2 => {
                let wire: LineageWireV2 = bincode::DefaultOptions::new()
                    .with_fixint_encoding()
                    .with_limit(MAX_LINEAGE_BYTES as u64)
                    .deserialize(bytes)
                    .map_err(|e| {
                        GossipError::SerializationError(format!("bincode decode v2 failed: {e}"))
                    })?;
                let mut lineage = Self::inception_with_profile(
                    &wire.inception_kem_public_key,
                    &wire.inception_sig_public_key,
                    &wire.inception_key_epoch,
                    CryptoProfile::PurePqc,
                )?;
                for r in wire.rotations {
                    if r.sequence != lineage.current.sequence + 1 {
                        return Err(GossipError::IdentityError(format!(
                            "lineage out of order: expected sequence {}, got {}",
                            lineage.current.sequence + 1,
                            r.sequence
                        )));
                    }
                    lineage.apply(KeyRotation {
                        version: r.version,
                        node_id: r.node_id,
                        sequence: r.sequence,
                        prev_state_digest: CryptoDigest::from_halves_64(
                            r.prev_state_digest.0,
                            r.prev_state_digest.1,
                        ),
                        new_kem_public_key: r.new_kem_public_key,
                        new_sig_public_key: r.new_sig_public_key,
                        new_key_epoch: r.new_key_epoch,
                        next_key_commitment: r
                            .next_key_commitment
                            .map(|(lo, hi)| CryptoDigest::from_halves_64(lo, hi)),
                        timestamp_unix_ms: r.timestamp_unix_ms,
                        authorization: r.authorization,
                        possession: r.possession,
                    })?;
                }
                Ok(lineage)
            }
            1 => {
                CryptoProfile::Hybrid.ensure_compiled()?;
                let wire: LineageWireV1 = bincode::DefaultOptions::new()
                    .with_fixint_encoding()
                    .with_limit(MAX_LINEAGE_BYTES as u64)
                    .deserialize(bytes)
                    .map_err(|e| {
                        GossipError::SerializationError(format!("bincode decode v1 failed: {e}"))
                    })?;
                let mut lineage = Self::inception_with_profile(
                    &wire.inception_kem_public_key,
                    &wire.inception_sig_public_key,
                    &wire.inception_key_epoch,
                    CryptoProfile::Hybrid,
                )?;
                for r in wire.rotations {
                    if r.sequence != lineage.current.sequence + 1 {
                        return Err(GossipError::IdentityError(format!(
                            "lineage out of order: expected sequence {}, got {}",
                            lineage.current.sequence + 1,
                            r.sequence
                        )));
                    }
                    lineage.apply(KeyRotation {
                        version: r.version,
                        node_id: r.node_id,
                        sequence: r.sequence,
                        prev_state_digest: CryptoDigest::Sha256(r.prev_state_digest),
                        new_kem_public_key: r.new_kem_public_key,
                        new_sig_public_key: r.new_sig_public_key,
                        new_key_epoch: r.new_key_epoch,
                        next_key_commitment: r.next_key_commitment.map(CryptoDigest::Sha256),
                        timestamp_unix_ms: r.timestamp_unix_ms,
                        authorization: r.authorization,
                        possession: r.possession,
                    })?;
                }
                Ok(lineage)
            }
            v => Err(GossipError::IdentityError(format!(
                "unsupported lineage version: {v}"
            ))),
        }
    }

    /// Build and sign the rotation from `current` to `next`, apply it, and return the record.
    pub fn rotate(
        &mut self,
        current: &NodeIdentity,
        next: &NodeIdentity,
        next_key_commitment: Option<CryptoDigest>,
        now_ms: u64,
    ) -> Result<KeyRotation, GossipError> {
        if current.sig_public_key_bytes() != self.current.sig_public_key {
            return Err(GossipError::IdentityError(
                "rotating identity does not hold this lineage's current key".to_string(),
            ));
        }
        self.build_and_apply(Some(current), next, next_key_commitment, now_ms)
    }

    /// Rotate to the pre-committed key without the current key.
    pub fn recover(
        &mut self,
        next: &NodeIdentity,
        next_key_commitment: Option<CryptoDigest>,
        now_ms: u64,
    ) -> Result<KeyRotation, GossipError> {
        if self.current.next_key_commitment.is_none() {
            return Err(GossipError::IdentityError(
                "recovery needs a pre-rotation commitment; this lineage has none".to_string(),
            ));
        }
        self.build_and_apply(None, next, next_key_commitment, now_ms)
    }

    fn build_and_apply(
        &mut self,
        current: Option<&NodeIdentity>,
        next: &NodeIdentity,
        next_key_commitment: Option<CryptoDigest>,
        now_ms: u64,
    ) -> Result<KeyRotation, GossipError> {
        if let Some(c) = &next_key_commitment {
            if c.profile() != self.profile {
                return Err(GossipError::IdentityError(format!(
                    "commitment digest profile {:?} does not match lineage profile {:?}",
                    c.profile(),
                    self.profile
                )));
            }
        }
        let mut rotation = KeyRotation {
            version: self.profile.wire_version(),
            node_id: self.node_id.clone(),
            sequence: self.current.sequence + 1,
            prev_state_digest: self.current.digest(self.profile, &self.node_id)?,
            new_kem_public_key: next.kem_public_key_canonical_bytes()?,
            new_sig_public_key: next.sig_public_key_bytes(),
            new_key_epoch: next.key_epoch.clone(),
            next_key_commitment,
            timestamp_unix_ms: now_ms,
            authorization: Vec::new(),
            possession: Vec::new(),
        };
        let input = rotation.signing_input();
        if self.current.next_key_commitment.is_none() {
            let current = current.ok_or_else(|| {
                GossipError::IdentityError("rotation needs the current key".to_string())
            })?;
            rotation.authorization = current.sign(&input, SIG_CTX_KEY_ROTATION)?;
        }
        rotation.possession = next.sign(&input, SIG_CTX_KEY_POSSESSION)?;
        self.apply(rotation.clone())?;
        Ok(rotation)
    }

    /// Check `rotation` as the successor of the current state; return the new state.
    fn verify_next(&self, r: &KeyRotation) -> Result<KeyState, GossipError> {
        let fail = |msg: &str| Err(GossipError::IdentityError(format!("rotation rejected: {msg}")));

        if r.version != self.profile.wire_version() {
            return fail(&format!(
                "unsupported version {} for {:?} lineage",
                r.version, self.profile
            ));
        }
        if r.prev_state_digest.profile() != self.profile {
            return fail("prev_state_digest profile does not match lineage");
        }
        if let Some(c) = &r.next_key_commitment {
            if c.profile() != self.profile {
                return fail("next_key_commitment profile does not match lineage");
            }
        }
        if r.node_id != self.node_id {
            return fail("node_id does not match lineage");
        }
        if r.sequence != self.current.sequence + 1 {
            return fail(&format!(
                "expected sequence {}, got {}",
                self.current.sequence + 1,
                r.sequence
            ));
        }
        if r.prev_state_digest != self.current.digest(self.profile, &self.node_id)? {
            return fail("prev_state_digest does not match current state");
        }
        check_key_lengths(&r.new_kem_public_key, &r.new_sig_public_key)?;

        let input = r.signing_input();
        if !NodeIdentity::verify_external(
            &r.new_sig_public_key,
            &input,
            &r.possession,
            SIG_CTX_KEY_POSSESSION,
        )? {
            return fail("new key's proof of possession is invalid");
        }

        match self.current.next_key_commitment {
            Some(commitment) => {
                if key_commitment_for(self.profile, &r.new_sig_public_key)? != commitment {
                    return fail("new key does not match the pre-rotation commitment");
                }
                if !r.authorization.is_empty() {
                    return fail("authorization must be empty when a commitment is in force");
                }
            }
            None => {
                if !NodeIdentity::verify_external(
                    &self.current.sig_public_key,
                    &input,
                    &r.authorization,
                    SIG_CTX_KEY_ROTATION,
                )? {
                    return fail("previous key's authorization is invalid");
                }
            }
        }

        Ok(KeyState {
            sequence: r.sequence,
            kem_public_key: r.new_kem_public_key.clone(),
            sig_public_key: r.new_sig_public_key.clone(),
            key_epoch: r.new_key_epoch.clone(),
            next_key_commitment: r.next_key_commitment,
        })
    }
}

// ── Encoding helpers ──────────────────────────────────────────────────────────

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn put_commitment(out: &mut Vec<u8>, c: &Option<CryptoDigest>) {
    match c {
        Some(c) => {
            out.push(1);
            out.extend_from_slice(c.as_bytes());
        }
        None => out.push(0),
    }
}

fn check_key_lengths(kem_pk: &[u8], sig_pk: &[u8]) -> Result<(), GossipError> {
    if kem_pk.len() != KEM_PK_LEN {
        return Err(GossipError::IdentityError(format!(
            "invalid kem pk size: expected {KEM_PK_LEN}, got {}",
            kem_pk.len()
        )));
    }
    if sig_pk.len() != SIG_PK_LEN {
        return Err(GossipError::IdentityError(format!(
            "invalid sig pk size: expected {SIG_PK_LEN}, got {}",
            sig_pk.len()
        )));
    }
    Ok(())
}
