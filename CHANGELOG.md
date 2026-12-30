# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to the breaking-change and deprecation rules in
[`STABILITY.md`](./STABILITY.md) rather than strict SemVer prior to `1.0.0` — see that
document for what counts as breaking inside `0.x`.

## [0.3.3] - 2026-12-29

### Added

- `pex` module: `PeerExchangeTable` with proof-of-work admission, per-subnet and total peer
  limits, stale-peer eviction, and NAT reachability hints. Records are **not signed**: treat
  entries as hints and confirm identity in the handshake. The module docs list what is not checked.
- `prepare_forward_envelope` and `GossipEngine::prepare_forward_bytes` decrement `ttl` before
  rebroadcast, and stop at the final hop.
- `CommitteeMemberSecret::from_keys` loads separately provisioned committee keys.
  `CommitteeGroupState` gains `network()` and `local_member_id()`.

### Changed

- `GossipEngine` heartbeat now drops inactive peers from the mesh, and trims the mesh to `mesh_n`
  when it grows past `mesh_n_high`.

## [0.3.2] - 2026-12-18

### Fixed

- `wasi-abi` exports (deprecated, `wasm32` only): `wasi_alloc(0)` called the allocator with a
  zero-size layout, which is undefined behaviour, and a negative size panicked. It now returns
  null for any size of 0 or less. `wasi_free` and the input readers treat a null pointer or a
  non-positive length as empty instead of casting a negative length to `usize`.
- `Cargo.lock`: wasmtime 48.0.12 for the `wasmtime-test` harness (RUSTSEC-2026-0691, 0692,
  0693). The published crate does not depend on wasmtime.

## [0.3.1] - 2026-12-17

- Documentation and metadata refresh: README banner and links (0x307.com/crates). No API or code change.

## [0.3.0] - 2026-12-09

### Changed (Breaking Wire & Seed Migration — Pure Post-Quantum)
- **Zero Classical Cryptography:** Purged `pqc-kem 0.2` (`X25519` hybrid KEM, `x25519-dalek`, `curve25519-dalek`). `NodeIdentity`, `HandshakeManager`, and `KeyLineage` now use **pure FIPS 203 `ML-KEM-768`** (`64`-byte seed `[d || z]`, `1184`-byte public key, `1088`-byte ciphertext) and **`pqc-sig 0.5.3` (`ML-DSA-65`)**.
- **Migration note:** `kem_seed` / `kem_seed_hex` is now `64` bytes (`128` hex chars) instead of `96` bytes; canonical KEM public keys in `KeyLineage` and `node_id = SHA-256(mlkem768_pk || mldsa65_pk)` are `1184` bytes instead of `1216` bytes; `HKDF_INFO_SESSION` is `"witan-ml-kem-768-v2"`.
- `verify_envelope` now rejects future-dated timestamps outside `±replay_window_ms`, and `GossipEngine::verify_envelope_bytes` records verified `message_id`s in the deduplication cache.

### Added
- **Unified `witan::secure` Application-Security Pipeline**: `SecureFrame` (signed `timestamp`, `ttl`, `sender`, `boot_id`, `seq`, `key_epoch`, `credential_digest`), `SecureNode`, `AdmissionPolicy`, sliding `(sender, boot_id)` sequence replay defense, bounded LRU+TTL seen-cache, `AckBody` BFT `QuorumTracker`, and age-free `HistoricalVerifier` (`AsOfQuery`) for archived stream verification.

### Fixed

- README: the envelope's `payload_type` field is 4 bytes on the wire (bincode
  writes an enum as a `u32` variant index), not 1. The documented sizes are now
  the measured 5,403 bytes (empty payload) and 5,659 bytes (256-byte payload),
  up from about 5,400 and 5,656. Docs only; no code or wire change.

## [0.2.2]

### Added

- Key rotation under a stable node id. Before this, a node id was
  `SHA-256(kem_pk || sig_pk)`, so new keys meant a new id. That made it
  impossible to rotate a validator's keys and keep it in a validator set keyed
  by id. A new `rotation` module adds `KeyLineage` (the inception keys plus a
  signed chain of `KeyRotation` records) and `KeyRotation`. Each record is
  signed by the new key and authorized by the previous key, or by a
  pre-rotation commitment the previous state made. Lineages travel as bincode.
- API: `gossip_rotate_keys_under_id`, `gossip_init_with_lineage`,
  `gossip_get_key_lineage`, `gossip_verify_key_lineage`,
  `gossip_verify_envelope_from_lineage`, `gossip_key_commitment`, and
  `gossip_recover_lineage`. Engine: `GossipEngine::rotate_keys_under_id`.
  Identity: `NodeIdentity::kem_public_key_canonical_bytes`.
- Component: a second exported interface, `witan:gossip/key-lineage@0.1.0`,
  carries the same calls. `witan:gossip/gossip-protocol@0.1.0` is unchanged.
- Tests: golden vectors for envelope and lineage bytes. The envelope vector
  was checked against the published 0.2.1. CI also gained a host built from
  the 0.2.1 WIT that drives the new component, and a `cargo semver-checks`
  job against the latest published release.

### Unchanged

- No wire format changes and no changes to existing public items.
  `gossip_rotate_keys` still gives the node a new id. Rotated nodes send their
  stable id with their current key, which 0.2.1 peers already accept.

## [0.2.1] — 2026-09-10

### Changed

- `pqc-sig` dependency `0.3` → `0.4` (0.3.x is yanked from crates.io). No
  API or wire change.

## [0.2.0] — 2026-09-04

### Added

- Program artifacts: `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `STABILITY.md`,
  `NOTICE`, `PROVENANCE.md`, issue templates, and a `cargo-deny` workflow, run in CI weekly
  and on every push.
- Named maintainer recorded in `Cargo.toml` (Ed Johnson); Ken credited as original author.
- `LICENSE-APACHE`, `LICENSE-MIT`, `NOTICE`, and `SECURITY.md` now also ship inside the
  published package (`witan/`), not only at the repo root — `cargo package` cannot include
  files from outside the package directory, so the 0.1.0 `.crate` shipped without them.

### Removed

- **Breaking:** the `native-transport` feature and its four dependencies (`quinn`, `rustls`,
  `rcgen`, `tokio`) — dead code, referenced nowhere in `src/` or `tests/`. If you depended on
  `witan` with `features = ["native-transport"]`, that feature no longer exists; nothing in
  this crate ever used it, so there is no migration — drop the feature from your
  `Cargo.toml`.

### Fixed

- `rand` updated 0.8.5 → 0.8.8, resolving a RUSTSEC advisory for undefined behavior in
  `ThreadRng` (this crate uses `OsRng`, not the affected path, but a PQC crate should not
  carry a flagged RNG regardless).
- Removing `native-transport` also resolved a `cargo-deny` license rejection
  (`CDLA-Permissive-2.0`, pulled in transitively by `quinn`).
- `wasmtime-test` (dev-only, not published) was missing a `license` field.

## [0.1.0] — 2026-09-04

Initial publish.

### Added

- PQC gossip protocol engine: ML-KEM-768 + X25519 hybrid handshake, ML-DSA-65 envelope
  signing and verification, SHA-256 deduplication, BFT quorum tracking, replay protection,
  and TTL hop-count enforcement.
- WASM Component Model interface, exported as `witan:gossip/gossip-protocol@0.1.0`, built for
  `wasm32-wasip2`. `cargo component build` produces an equivalent component via
  `wasm32-wasip1` plus an adapter.
- Native Rust `rlib` for hosts that do not need the WASM sandbox boundary.
- `component` feature (default on) so a crate depending on this one from inside its own
  component can opt out with `default-features = false` and avoid inheriting this crate's
  exported interface into its own world.

### Deprecated

- `wasi-abi` feature — the hand-rolled ptr/len C-ABI (`gossip_*_wasi`) for `wasm32-wasip1`
  core-module hosts. Superseded by the Component Model interface, retained only for consumers
  who integrated against the raw ABI before the component export existed. Scheduled for
  removal; see CRA-9.

### Notes

- `wasm32-unknown-unknown` is not supported: it has no WASI wall clock, so the crate fails to
  build there rather than compiling and then panicking at runtime.
- The cryptographic core has not had a third-party audit. See [`STABILITY.md`](./STABILITY.md)
  for the support posture and [`SECURITY.md`](./SECURITY.md) for how to report a
  vulnerability.
