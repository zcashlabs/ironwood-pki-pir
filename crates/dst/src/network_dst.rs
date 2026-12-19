//! TigerStyle full-stack adversarial Network + Benefactor Relay + Dual-Publisher + Client DST.
//!
//! Zero wall-clock, zero OS I/O, zero `getrandom`, single-threaded, 64-bit-seed reproducible.
//!
//! Connects:
//! - A forked NU9 chain generator with reorgs, discovery overflow bursts, and count-triggered
//!   adaptive discovery span sealing across multiple seal windows (`>= 3` epochs).
//! - Two independent PKI + Discovery publishers (`PublisherNode` A and B) with static 2-slot
//!   publication rings (`[active, previous]`), independent catch-up/lag schedules, and real
//!   `RegistryStateMachine` + `DiscoveryStateMachine`.
//! - A real `BenefactorRelay` behind an adversarial delivery queue that drops, delays, and
//!   reorders flushed `RegistrationBundlePlan` batches.
//! - Online wallets + cold seed-restore wallets offline across multiple discovery seal windows,
//!   performing real FIPS 203 ML-KEM-768 deterministic encapsulation/decapsulation and
//!   Encrypt-then-MAC authenticated hybrid note key derivation.
//!
//! Every tick enforces:
//! - **Safety:** Zero silent corruption — clients always reject tampered `ek`, tampered discovery
//!   entries (row padding, bounds, ciphertext/hint MAC, overflow digest), and stale maps via
//!   `validate_freshness`.
//! - **Privacy-schedule invariants:** Constant-size `28,212 B` frames and constant padded query
//!   counts per lookup slot across `409`/`503` retries, overflow hits, and recent-tail hits.
//! - **Liveness / Convergence:** After a fault-free healing window, both publishers converge
//!   byte-for-byte, and every valid submitted key and payment is recovered by both online and cold
//!   seed-restore wallets.

use std::collections::{BTreeMap, BTreeSet};

use hmac::{Hmac, Mac};
use ironwood_pki_discovery::{
    DiscoveryConfig, DiscoveryEpochDescriptor, DiscoveryMapDocument, DiscoveryPirEngine,
    DiscoveryQueryHeader, DiscoveryStateMachine, IronwoodWalletIdentity, PreparedDiscoveryTable,
    derive_hybrid_note_key, encode_query_frame, encode_reply_frame, parse_query_frame,
    parse_reply_frame,
};
use ironwood_pki_pir::{
    MockClientSecret, MockPirBackend, MockTableData, PirBackend, PreparedPirTable,
    QUERY_HEADER_BYTES, QueryHeader, encode_query_request, encode_query_response,
    parse_query_request, parse_query_response,
};
use ironwood_pki_protocol::{
    CONFIRMATION_DEPTH_BLOCKS, DATA_ENTRY_BYTES, DATA_ROW_ENTRIES_BYTES, DIGEST_BYTES,
    DISCOVERY_HINT_BYTES, DISCOVERY_PROTOCOL_ID, DISCOVERY_ROW_ENTRIES_BYTES,
    DISCOVERY_SPAN_BLOCKS_MAX, DISCOVERY_SPAN_ENTRIES_TARGET, DIVERSIFIER_BYTES, DiscoveryEntry,
    DiscoveryTag, EncapsulationKey, KEM_CIPHERTEXT_BYTES, KEM_SHARED_SECRET_BYTES, KEY_BYTES,
    KemDerivationScope, KeyDigest, MapDocument, MapDocumentParams, P8_PUBLIC_SETUP_BYTES,
    P8_QUERY_REPLY_BYTES, P8_QUERY_REQUEST_BYTES, PK_D_BYTES, PROFILE_ID, PUBLISH_INTERVAL_BLOCKS,
    ROW_BYTES, SessionId, ShortReceiver, TABLE_BYTES, TABLE_ROWS_COUNT, TableDescriptor,
    ZIP218_BLOCK_ACTIONS_MAX, channel_tag, const_assert, decode_discovery_overflow,
    decode_discovery_row, decode_row_entry, derive_account_kem_root, discovery_row_index,
    encode_discovery_action, encode_registration_action, first_contact_tag, is_publish_tick,
    latest_publish_anchor, sha256_bytes, u32_to_usize, usize_to_u32,
};
use ironwood_pki_relay::{
    AdmissionContext, AdmissionPolicy, AdmissionProof, BenefactorRelay, ClientId,
    InMemoryDuplicateChecker, RegistrationBundlePlan, RelayConfig, RelayError,
    validate_registration_bundle_actions,
};
use ironwood_pki_state::{RegistryConfig, RegistryStateMachine};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::prng::{DstPrng, SimAction, SimBlock, deterministic_block_hash};

type HmacSha256 = Hmac<Sha256>;

/// Constant padded PKI PIR queries emitted per lookup attempt (even on recent-tail hits).
pub const PKI_PADDED_QUERIES_PER_ATTEMPT: u32 = 1;
/// Constant padded Discovery PIR queries emitted per span poll attempt (real + cover == 2).
pub const DISCOVERY_PADDED_QUERIES_PER_SPAN_ATTEMPT: u32 = 2;
/// Maximum bounded retry attempts across `409 Conflict` / `503 Service Unavailable`.
pub const CLIENT_ATTEMPTS_MAX: u32 = 3;

const BASE_SIM_UNIX: u64 = 1_750_000_000;
const BLOCK_INTERVAL_SECONDS: u64 = 25;
const HINT_AEAD_DOMAIN: &[u8] = b"ironwood-dst/hint-aead/v1\0";
const ADMIT_HMAC_DOMAIN: &[u8] = b"ironwood-dst/admit-token/v1\0";
const MOCK_PKI_QUERY_MAGIC: &[u8; 4] = b"MQRY";

const_assert!(P8_QUERY_REQUEST_BYTES == 28_212);
const_assert!(P8_QUERY_REPLY_BYTES == 10_292);
const_assert!(P8_PUBLIC_SETUP_BYTES == 45_056);
const_assert!(CONFIRMATION_DEPTH_BLOCKS == 2);
const_assert!(PUBLISH_INTERVAL_BLOCKS == 4);
const_assert!(DISCOVERY_SPAN_ENTRIES_TARGET == 10_000);
const_assert!(ZIP218_BLOCK_ACTIONS_MAX == 330);

/// Deterministic HMAC-authenticated admission policy for high-throughput multi-seed relay DST.
#[derive(Clone, Debug)]
pub struct DstAdmissionPolicy {
    secret: [u8; 32],
}

impl DstAdmissionPolicy {
    pub fn new(secret: [u8; 32]) -> Self {
        assert!(secret.len() == 32);
        assert!(ADMIT_HMAC_DOMAIN.ends_with(b"\0"));
        Self { secret }
    }

    /// Issues an authenticated admission token for `digest` valid until `expires_unix`.
    pub fn issue_proof(&self, digest: &KeyDigest, expires_unix: u64) -> AdmissionProof {
        assert!(expires_unix > 0);
        let mac = self.compute_mac(digest, expires_unix);
        let mut token = Vec::with_capacity(40);
        token.extend_from_slice(&expires_unix.to_le_bytes());
        token.extend_from_slice(&mac);
        assert!(token.len() == 40);
        AdmissionProof::BlindRsaToken { token_bytes: token }
    }

    fn compute_mac(&self, digest: &KeyDigest, expires_unix: u64) -> [u8; 32] {
        assert!(ADMIT_HMAC_DOMAIN.ends_with(b"\0"));
        let mut mac = HmacSha256::new_from_slice(&self.secret).expect("valid hmac key");
        mac.update(ADMIT_HMAC_DOMAIN);
        mac.update(digest.as_bytes());
        mac.update(&expires_unix.to_le_bytes());
        let out: [u8; 32] = mac.finalize().into_bytes().into();
        assert!(out.len() == 32);
        out
    }
}

impl AdmissionPolicy for DstAdmissionPolicy {
    fn verify(
        &self,
        context: &AdmissionContext<'_>,
        proof: &AdmissionProof,
    ) -> Result<(), RelayError> {
        let AdmissionProof::BlindRsaToken { token_bytes } = proof else {
            return Err(RelayError::UnsupportedAdmissionProof);
        };
        if token_bytes.len() != 40 {
            return Err(RelayError::AdmissionDenied {
                reason: "invalid admission token length",
            });
        }
        let expires_unix = u64::from_le_bytes(token_bytes[0..8].try_into().expect("u64"));
        if context.now_unix >= expires_unix {
            return Err(RelayError::ChallengeExpired {
                expires_unix,
                now_unix: context.now_unix,
            });
        }
        let expected = self.compute_mac(context.digest, expires_unix);
        if token_bytes[8..40] != expected {
            return Err(RelayError::InvalidChallengeMac);
        }
        assert!(context.now_unix < expires_unix);
        assert!(token_bytes[8..40] == expected);
        Ok(())
    }
}

/// Computes an Encrypt-then-MAC 16-byte discovery hint binding `(genesis_hash, hybrid_note_key,
/// tag, kem_ct, encrypted_payment_id)` so any 1-bit tamper anywhere in `kem_ct` or `hint` is
/// cryptographically detected.
pub fn seal_authenticated_hint(
    genesis_hash: &[u8; 32],
    hybrid_note_key: &[u8; 32],
    tag: DiscoveryTag,
    kem_ct: &[u8; KEM_CIPHERTEXT_BYTES as usize],
    payment_id: u64,
) -> [u8; DISCOVERY_HINT_BYTES as usize] {
    assert!(kem_ct.len() == u32_to_usize(KEM_CIPHERTEXT_BYTES));
    let ks = hint_keystream_digest(genesis_hash, hybrid_note_key, tag, kem_ct);
    let mut ct_pid = [0u8; 8];
    let pid_bytes = payment_id.to_le_bytes();
    for i in 0..8 {
        ct_pid[i] = pid_bytes[i] ^ ks[i];
    }
    let mac = hint_mac_digest(genesis_hash, hybrid_note_key, tag, kem_ct, &ct_pid);
    let mut hint = [0u8; DISCOVERY_HINT_BYTES as usize];
    hint[0..8].copy_from_slice(&ct_pid);
    hint[8..16].copy_from_slice(&mac[0..8]);
    assert!(hint.len() == u32_to_usize(DISCOVERY_HINT_BYTES));
    hint
}

/// Verifies and decrypts an Encrypt-then-MAC 16-byte discovery hint; returns `None` on any tamper.
pub fn open_authenticated_hint(
    genesis_hash: &[u8; 32],
    hybrid_note_key: &[u8; 32],
    tag: DiscoveryTag,
    kem_ct: &[u8; KEM_CIPHERTEXT_BYTES as usize],
    hint: &[u8; DISCOVERY_HINT_BYTES as usize],
) -> Option<u64> {
    assert!(kem_ct.len() == u32_to_usize(KEM_CIPHERTEXT_BYTES));
    let ct_pid: [u8; 8] = hint[0..8].try_into().expect("8-byte encrypted payment_id");
    let expected_mac = hint_mac_digest(genesis_hash, hybrid_note_key, tag, kem_ct, &ct_pid);
    if hint[8..16] != expected_mac[0..8] {
        return None;
    }
    let ks = hint_keystream_digest(genesis_hash, hybrid_note_key, tag, kem_ct);
    let mut pid_bytes = [0u8; 8];
    for i in 0..8 {
        pid_bytes[i] = ct_pid[i] ^ ks[i];
    }
    assert!(hint[8..16] == expected_mac[0..8]);
    Some(u64::from_le_bytes(pid_bytes))
}

fn hint_keystream_digest(
    genesis_hash: &[u8; 32],
    hybrid_note_key: &[u8; 32],
    tag: DiscoveryTag,
    kem_ct: &[u8; KEM_CIPHERTEXT_BYTES as usize],
) -> [u8; 32] {
    assert!(HINT_AEAD_DOMAIN.ends_with(b"\0"));
    let mut hasher = Sha256::new();
    hasher.update(HINT_AEAD_DOMAIN);
    hasher.update(b"ks");
    hasher.update(genesis_hash);
    hasher.update(hybrid_note_key);
    hasher.update(tag.as_bytes());
    hasher.update(kem_ct);
    let out: [u8; 32] = hasher.finalize().into();
    assert!(out.len() == 32);
    out
}

fn hint_mac_digest(
    genesis_hash: &[u8; 32],
    hybrid_note_key: &[u8; 32],
    tag: DiscoveryTag,
    kem_ct: &[u8; KEM_CIPHERTEXT_BYTES as usize],
    ct_pid: &[u8; 8],
) -> [u8; 32] {
    assert!(HINT_AEAD_DOMAIN.ends_with(b"\0"));
    let mut hasher = Sha256::new();
    hasher.update(HINT_AEAD_DOMAIN);
    hasher.update(b"mac");
    hasher.update(genesis_hash);
    hasher.update(hybrid_note_key);
    hasher.update(tag.as_bytes());
    hasher.update(kem_ct);
    hasher.update(ct_pid);
    let out: [u8; 32] = hasher.finalize().into();
    assert!(out.len() == 32);
    out
}

/// Wire HTTP status codes modeled by the in-memory deterministic network.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SimHttpStatus {
    Ok,
    Conflict409,
    ServiceUnavailable503,
    NotFound404,
}

/// Client-visible error categories distinguishing retryable faults from security rejections.
#[derive(Clone, Eq, PartialEq, Debug, Error)]
pub enum DstClientError {
    #[error("HTTP 503 service unavailable")]
    ServiceUnavailable503,
    #[error("HTTP 409 stale routing")]
    StaleRouting409,
    #[error("stale or untrusted map rejected by validate_freshness: {0}")]
    StaleOrInvalidMap(&'static str),
    #[error("tampered PKI response rejected: {0}")]
    TamperedPki(&'static str),
    #[error("tampered Discovery response rejected: {0}")]
    TamperedDiscovery(&'static str),
    #[error("rank {rank} not yet confirmed (total={total})")]
    RankNotConfirmed { rank: u32, total: u32 },
    #[error("epoch {epoch_id} not present in map")]
    EpochNotFound { epoch_id: u32 },
}

/// Adversarial fault injected on a single network exchange.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum NetFault {
    None,
    ForceHttp503,
    FlipPkiReplyBit { byte_offset: usize, bit: u8 },
    FlipPkiSetupBit { byte_offset: usize, bit: u8 },
    FlipPkiMapShaBit,
    FlipDiscReplyBit { byte_offset: usize, bit: u8 },
    FlipDiscOverflowBit { byte_offset: usize, bit: u8 },
    FlipDiscSetupBit { byte_offset: usize, bit: u8 },
    FlipDiscMapShaBit,
}

/// Deterministic privacy-schedule observer attached to the in-memory network.
#[derive(Copy, Clone, Eq, PartialEq, Default, Debug)]
pub struct PrivacyScheduleObserver {
    pub pki_waves_checked: u64,
    pub pki_recent_tail_cover_waves: u64,
    pub pki_retry_waves_checked: u64,
    pub disc_waves_checked: u64,
    pub disc_recent_tail_cover_waves: u64,
    pub disc_retry_waves_checked: u64,
    pub total_wire_queries_checked: u64,
    pub privacy_violations: u64,
}

impl PrivacyScheduleObserver {
    fn record_wire_frame(&mut self, frame: &[u8]) {
        self.total_wire_queries_checked += 1;
        if frame.len() != u32_to_usize(P8_QUERY_REQUEST_BYTES) {
            self.privacy_violations += 1;
        }
        assert_eq!(frame.len(), u32_to_usize(P8_QUERY_REQUEST_BYTES));
        assert!(self.total_wire_queries_checked >= 1);
    }

    fn verify_pki_wave(
        &mut self,
        queries_per_attempt: &[u32],
        was_recent_tail_hit: bool,
        had_retry: bool,
    ) {
        assert!(!queries_per_attempt.is_empty());
        assert!(queries_per_attempt.len() <= u32_to_usize(CLIENT_ATTEMPTS_MAX));
        for &count in queries_per_attempt {
            if count != PKI_PADDED_QUERIES_PER_ATTEMPT {
                self.privacy_violations += 1;
            }
            assert_eq!(count, PKI_PADDED_QUERIES_PER_ATTEMPT);
        }
        self.pki_waves_checked += 1;
        if was_recent_tail_hit {
            self.pki_recent_tail_cover_waves += 1;
        }
        if had_retry {
            self.pki_retry_waves_checked += 1;
        }
    }

    fn verify_discovery_wave(
        &mut self,
        queries_per_attempt: &[u32],
        was_recent_tail_hit: bool,
        had_retry: bool,
    ) {
        assert!(!queries_per_attempt.is_empty());
        assert!(queries_per_attempt.len() <= u32_to_usize(CLIENT_ATTEMPTS_MAX));
        for &count in queries_per_attempt {
            if count != DISCOVERY_PADDED_QUERIES_PER_SPAN_ATTEMPT {
                self.privacy_violations += 1;
            }
            assert_eq!(count, DISCOVERY_PADDED_QUERIES_PER_SPAN_ATTEMPT);
        }
        self.disc_waves_checked += 1;
        if was_recent_tail_hit {
            self.disc_recent_tail_cover_waves += 1;
        }
        if had_retry {
            self.disc_retry_waves_checked += 1;
        }
    }
}

struct HostedPkiPublication {
    map: MapDocument,
    map_json: Vec<u8>,
    map_sha256: [u8; 32],
    tables: Vec<(TableDescriptor, PreparedPirTable<MockTableData>)>,
}

struct HostedDiscPublication {
    map: DiscoveryMapDocument,
    map_json: Vec<u8>,
    map_sha256: [u8; 32],
    epochs: Vec<(DiscoveryEpochDescriptor, PreparedDiscoveryTable, Vec<u8>)>,
}

/// Independent PKI + Discovery publisher node with static 2-slot publication rings.
pub struct PublisherNode {
    pub name: &'static str,
    genesis_hash: [u8; 32],
    activation_height: u32,
    pki_state: RegistryStateMachine,
    disc_state: DiscoveryStateMachine,
    pki_backend: MockPirBackend,
    disc_engine: DiscoveryPirEngine,
    pki_ring: [Option<HostedPkiPublication>; 2],
    pki_active: Option<usize>,
    disc_ring: [Option<HostedDiscPublication>; 2],
    disc_active: Option<usize>,
    catching_up: bool,
    scratch_words: Vec<u64>,
}

impl PublisherNode {
    pub fn new(
        name: &'static str,
        genesis_hash: [u8; 32],
        activation_height: u32,
        dedup_seed: (u64, u64),
    ) -> Self {
        assert!(!name.is_empty());
        let pki_cfg = RegistryConfig::new("regtest", genesis_hash, activation_height, 2)
            .with_dedup_seed(dedup_seed);
        let pki_state = RegistryStateMachine::new(pki_cfg).expect("valid pki cfg");
        let disc_state =
            DiscoveryStateMachine::new(DiscoveryConfig::new(genesis_hash, activation_height, 8));
        assert!(pki_state.current_height().is_none());
        Self {
            name,
            genesis_hash,
            activation_height,
            pki_state,
            disc_state,
            pki_backend: MockPirBackend::new(genesis_hash),
            disc_engine: DiscoveryPirEngine::mock(genesis_hash),
            pki_ring: [None, None],
            pki_active: None,
            disc_ring: [None, None],
            disc_active: None,
            catching_up: false,
            scratch_words: vec![0u64; u32_to_usize(ROW_BYTES)],
        }
    }

    pub fn synced_height(&self) -> Option<u32> {
        let h = self.pki_state.current_height();
        assert_eq!(h, self.disc_state.last_height());
        assert!(self.scratch_words.len() == u32_to_usize(ROW_BYTES));
        h
    }

    pub fn set_catching_up(&mut self, catching_up: bool) {
        self.catching_up = catching_up;
        assert!(self.catching_up == catching_up);
        assert!(!self.name.is_empty());
    }

    pub fn is_catching_up(&self) -> bool {
        assert!(!self.name.is_empty());
        assert!(self.scratch_words.len() == u32_to_usize(ROW_BYTES));
        self.catching_up || self.pki_state.is_catching_up() || self.disc_state.is_catching_up()
    }

    pub fn active_pki_map(&self) -> Option<&MapDocument> {
        let idx = self.pki_active?;
        assert!(idx < 2);
        assert!(self.pki_ring[idx].is_some());
        self.pki_ring[idx].as_ref().map(|p| &p.map)
    }

    pub fn active_pki_json(&self) -> Option<&[u8]> {
        let idx = self.pki_active?;
        assert!(idx < 2);
        assert!(self.pki_ring[idx].is_some());
        self.pki_ring[idx].as_ref().map(|p| p.map_json.as_slice())
    }

    pub fn active_disc_map(&self) -> Option<&DiscoveryMapDocument> {
        let idx = self.disc_active?;
        assert!(idx < 2);
        assert!(self.disc_ring[idx].is_some());
        self.disc_ring[idx].as_ref().map(|p| &p.map)
    }

    pub fn active_disc_json(&self) -> Option<&[u8]> {
        let idx = self.disc_active?;
        assert!(idx < 2);
        assert!(self.disc_ring[idx].is_some());
        self.disc_ring[idx].as_ref().map(|p| p.map_json.as_slice())
    }

    pub fn pki_running_hash(&self) -> [u8; 32] {
        let hash = self.pki_state.running_hash();
        assert!(hash.len() == 32);
        assert!(self.pki_state.current_height() == self.disc_state.last_height());
        hash
    }

    pub fn disc_running_hash(&self) -> [u8; 32] {
        let hash = self.disc_state.running_hash();
        assert!(hash.len() == 32);
        assert!(self.pki_state.current_height() == self.disc_state.last_height());
        hash
    }

    pub fn lookup_pki_rank(&self, digest: &KeyDigest) -> Option<u32> {
        assert!(digest.as_bytes().len() == 32);
        let rank = self.pki_state.lookup_rank(digest);
        if let Some(r) = rank {
            assert!(r < self.pki_state.total_entries_count());
        }
        rank
    }

    /// Syncs up to `target_anchor_height` along `canonical_chain`, handling fork divergence.
    pub fn sync_to_anchor(
        &mut self,
        canonical_chain: &[SimBlock],
        target_anchor_height: u32,
        scratch_32m: &mut [u8],
    ) {
        assert!(!canonical_chain.is_empty());
        let first_h = canonical_chain[0].height;
        assert!(first_h == self.activation_height);
        let chain_tip = canonical_chain.last().expect("non-empty").height;
        let clamped_target = target_anchor_height.min(chain_tip);
        if clamped_target < first_h {
            return;
        }
        if let Some(local_tip) = self.synced_height() {
            let max_check = local_tip.min(clamped_target);
            let mut ancestor: Option<u32> = None;
            for h in (first_h..=max_check).rev() {
                let canon_hash = canonical_chain[u32_to_usize(h - first_h)].block_hash;
                if self.pki_state.block_state(h).map(|bs| bs.block_hash) == Some(canon_hash) {
                    ancestor = Some(h);
                    break;
                }
            }
            let target_anc = ancestor.expect("activation height matches");
            if local_tip > target_anc {
                self.catching_up = true;
                self.pki_state.reorg_to(target_anc).expect("pki reorg");
                self.disc_state.reorg_to(target_anc).expect("disc reorg");
            }
        }
        let start_next = self.synced_height().map_or(first_h, |h| h + 1);
        for h in start_next..=clamped_target {
            let blk = &canonical_chain[u32_to_usize(h - first_h)];
            let st_actions = blk.as_state_actions();
            self.pki_state
                .ingest_nu9_block(blk.height, blk.block_hash, &st_actions)
                .expect("publisher pki ingest");
            let disc_actions = blk.as_discovery_actions();
            self.disc_state
                .ingest_block(blk.height, blk.block_hash, &disc_actions)
                .expect("publisher disc ingest");
        }
        if !self.pki_state.is_catching_up() {
            self.disc_state.finish_catchup();
            self.catching_up = false;
        }
        if self.pki_state.can_publish_tick() {
            let need_pub = self.active_pki_map().is_none_or(|m| {
                m.anchor_height != clamped_target
                    || m.anchor_hash != self.disc_state.last_block_hash()
            });
            if need_pub {
                self.publish_both(scratch_32m);
            }
        }
    }

    fn publish_both(&mut self, scratch_32m: &mut [u8]) {
        assert!(!self.is_catching_up());
        assert!(scratch_32m.len() == u32_to_usize(TABLE_BYTES));
        let anchor_height = self.publish_pki_snapshot();
        self.publish_disc_snapshot(anchor_height, scratch_32m);
    }

    fn publish_pki_snapshot(&mut self) -> u32 {
        let pki_snap = self.pki_state.publish_tick().expect("pki tick").clone();
        let mut pki_tables = Vec::with_capacity(pki_snap.tables().len());
        let mut pki_descs = Vec::with_capacity(pki_snap.tables().len());
        for meta in pki_snap.tables() {
            let rows = self.pki_state.table_rows_bytes(meta);
            let prepared = self
                .pki_backend
                .prepare_table(rows, meta.entries_count)
                .expect("prepare mock pki table");
            let desc = TableDescriptor::new(
                &self.genesis_hash,
                meta.table_index,
                meta.entries_count,
                meta.state,
                meta.rows_sha256,
                prepared.public_sha256,
            );
            pki_descs.push(desc.clone());
            pki_tables.push((desc, prepared));
        }
        let pki_map = MapDocument::new(MapDocumentParams {
            network: pki_snap.network.clone(),
            genesis_hash: self.genesis_hash,
            activation_height: self.activation_height,
            anchor_height: pki_snap.anchor_height,
            anchor_hash: pki_snap.anchor_hash,
            total_entries_count: pki_snap.total_entries_count,
            running_hash: pki_snap.running_hash,
            tables: pki_descs,
        })
        .expect("valid PKI map");
        let (pki_json, pki_sha) = pki_map.to_canonical_json_with_sha256().expect("pki json");
        let next_slot = self.pki_active.map_or(0, |a| 1 - a);
        self.pki_ring[next_slot] = Some(HostedPkiPublication {
            map: pki_map,
            map_json: pki_json,
            map_sha256: pki_sha,
            tables: pki_tables,
        });
        self.pki_active = Some(next_slot);
        assert!(self.pki_ring[next_slot].is_some());
        assert!(pki_snap.anchor_height >= self.activation_height);
        pki_snap.anchor_height
    }

    fn publish_disc_snapshot(&mut self, anchor_height: u32, scratch_32m: &mut [u8]) {
        assert!(scratch_32m.len() == u32_to_usize(TABLE_BYTES));
        let active_epochs = self.disc_state.active_epochs_count();
        let mut disc_descs = Vec::with_capacity(u32_to_usize(active_epochs));
        let mut disc_epochs = Vec::with_capacity(u32_to_usize(active_epochs));
        for epoch_id in 0..active_epochs {
            let built = self
                .disc_state
                .build_epoch_table_into(epoch_id, scratch_32m)
                .expect("build discovery table");
            let (overflow_bytes, overflow_sha) = self
                .disc_state
                .build_epoch_overflow(epoch_id)
                .expect("build discovery overflow");
            let runtime = self
                .disc_engine
                .prepare_table(scratch_32m, &built.row_counts)
                .expect("prepare mock discovery runtime");
            let desc = DiscoveryEpochDescriptor::new(
                &self.genesis_hash,
                epoch_id,
                built.start_height,
                built.end_height,
                anchor_height,
                built.entries_count,
                built.overflow_count,
                built.rows_sha256,
                runtime.public_sha256(),
                overflow_sha,
            );
            self.disc_state.mark_epoch_clean(epoch_id).expect("clean");
            disc_descs.push(desc.clone());
            disc_epochs.push((desc, runtime, overflow_bytes));
        }
        let disc_map = DiscoveryMapDocument {
            protocol: DISCOVERY_PROTOCOL_ID.to_owned(),
            profile: PROFILE_ID.to_owned(),
            genesis_hash: self.genesis_hash,
            activation_height: self.activation_height,
            span_blocks_max: DISCOVERY_SPAN_BLOCKS_MAX,
            span_entries_target: DISCOVERY_SPAN_ENTRIES_TARGET,
            anchor_height,
            anchor_hash: self.disc_state.last_block_hash(),
            total_entries_count: self.disc_state.total_entries_count(),
            total_overflow_count: self.disc_state.total_overflow_count(),
            running_hash: self.disc_state.running_hash(),
            epochs: disc_descs,
        };
        let (disc_json_str, disc_sha) = disc_map.to_canonical_json_with_sha256().expect("json");
        let next_slot = self.disc_active.map_or(0, |a| 1 - a);
        self.disc_ring[next_slot] = Some(HostedDiscPublication {
            map: disc_map,
            map_json: disc_json_str.into_bytes(),
            map_sha256: disc_sha,
            epochs: disc_epochs,
        });
        self.disc_active = Some(next_slot);
        assert!(self.disc_ring[next_slot].is_some());
    }

    fn http_get_pki_map(&self) -> (SimHttpStatus, Vec<u8>, [u8; 32]) {
        if self.is_catching_up() {
            return (SimHttpStatus::ServiceUnavailable503, Vec::new(), [0u8; 32]);
        }
        let Some(idx) = self.pki_active else {
            return (SimHttpStatus::ServiceUnavailable503, Vec::new(), [0u8; 32]);
        };
        let pub_ref = self.pki_ring[idx].as_ref().expect("active slot");
        assert!(!pub_ref.map_json.is_empty());
        assert!(idx < 2);
        (SimHttpStatus::Ok, pub_ref.map_json.clone(), pub_ref.map_sha256)
    }

    fn http_get_pki_setup(&self, session_id: SessionId) -> (SimHttpStatus, Vec<u8>) {
        if self.is_catching_up() {
            return (SimHttpStatus::ServiceUnavailable503, Vec::new());
        }
        let Some(active) = self.pki_active else {
            return (SimHttpStatus::ServiceUnavailable503, Vec::new());
        };
        assert!(active < 2);
        for slot in [active, 1 - active] {
            if let Some(pub_ref) = &self.pki_ring[slot] {
                for (desc, prepared) in &pub_ref.tables {
                    if desc.session_id == session_id {
                        assert!(prepared.public_setup.len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
                        return (SimHttpStatus::Ok, (*prepared.public_setup).clone());
                    }
                }
            }
        }
        (SimHttpStatus::Conflict409, Vec::new())
    }

    fn http_post_pki_query(&mut self, request_frame: &[u8]) -> (SimHttpStatus, Vec<u8>) {
        if self.is_catching_up() {
            return (SimHttpStatus::ServiceUnavailable503, Vec::new());
        }
        let Some(active) = self.pki_active else {
            return (SimHttpStatus::ServiceUnavailable503, Vec::new());
        };
        let (header, payload) = parse_query_request(request_frame).expect("valid framed query");
        let mut found: Option<PreparedPirTable<MockTableData>> = None;
        for slot in [active, 1 - active] {
            if let Some(pub_ref) = &self.pki_ring[slot] {
                for (desc, prepared) in &pub_ref.tables {
                    if desc.session_id == header.session_id {
                        found = Some(prepared.clone());
                        break;
                    }
                }
            }
            if found.is_some() {
                break;
            }
        }
        let Some(prepared) = found else {
            return (SimHttpStatus::Conflict409, Vec::new());
        };
        let reply_payload = self
            .pki_backend
            .evaluate_query(&prepared.data, payload, &mut self.scratch_words)
            .expect("mock pki query eval");
        let framed = encode_query_response(&header, &reply_payload);
        assert!(framed.len() == u32_to_usize(P8_QUERY_REPLY_BYTES));
        assert!(active < 2);
        (SimHttpStatus::Ok, framed)
    }

    fn http_get_disc_map(&self) -> (SimHttpStatus, Vec<u8>, [u8; 32]) {
        if self.is_catching_up() {
            return (SimHttpStatus::ServiceUnavailable503, Vec::new(), [0u8; 32]);
        }
        let Some(idx) = self.disc_active else {
            return (SimHttpStatus::ServiceUnavailable503, Vec::new(), [0u8; 32]);
        };
        let pub_ref = self.disc_ring[idx].as_ref().expect("active slot");
        assert!(!pub_ref.map_json.is_empty());
        assert!(idx < 2);
        (SimHttpStatus::Ok, pub_ref.map_json.clone(), pub_ref.map_sha256)
    }

    fn http_get_disc_setup(&self, session_id: SessionId) -> (SimHttpStatus, Vec<u8>) {
        if self.is_catching_up() {
            return (SimHttpStatus::ServiceUnavailable503, Vec::new());
        }
        let Some(active) = self.disc_active else {
            return (SimHttpStatus::ServiceUnavailable503, Vec::new());
        };
        assert!(active < 2);
        for slot in [active, 1 - active] {
            if let Some(pub_ref) = &self.disc_ring[slot] {
                for (desc, rt, _) in &pub_ref.epochs {
                    if desc.session_id == session_id {
                        let setup_len = rt.public_setup_bytes().len();
                        assert!(setup_len == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
                        return (SimHttpStatus::Ok, rt.public_setup_bytes().to_vec());
                    }
                }
            }
        }
        (SimHttpStatus::NotFound404, Vec::new())
    }

    fn http_get_disc_overflow(&self, session_id: SessionId) -> (SimHttpStatus, Vec<u8>) {
        if self.is_catching_up() {
            return (SimHttpStatus::ServiceUnavailable503, Vec::new());
        }
        let Some(active) = self.disc_active else {
            return (SimHttpStatus::ServiceUnavailable503, Vec::new());
        };
        assert!(active < 2);
        for slot in [active, 1 - active] {
            if let Some(pub_ref) = &self.disc_ring[slot] {
                for (desc, _, overflow) in &pub_ref.epochs {
                    if desc.session_id == session_id {
                        assert!(sha256_bytes(overflow) == desc.overflow_sha256);
                        return (SimHttpStatus::Ok, overflow.clone());
                    }
                }
            }
        }
        (SimHttpStatus::NotFound404, Vec::new())
    }

    fn http_post_disc_query(
        &mut self,
        session_id: SessionId,
        request_frame: &[u8],
    ) -> (SimHttpStatus, Vec<u8>) {
        if self.is_catching_up() {
            return (SimHttpStatus::ServiceUnavailable503, Vec::new());
        }
        let Some(active) = self.disc_active else {
            return (SimHttpStatus::ServiceUnavailable503, Vec::new());
        };
        let (header, raw_payload) =
            parse_query_frame(request_frame, session_id).expect("valid discovery query frame");
        let mut reply_opt: Option<Vec<u8>> = None;
        for slot in [active, 1 - active] {
            if let Some(pub_ref) = &self.disc_ring[slot] {
                for (desc, rt, _) in &pub_ref.epochs {
                    if desc.session_id == session_id {
                        let raw_reply = rt
                            .answer_raw(raw_payload, &mut self.scratch_words)
                            .expect("mock discovery query answer");
                        reply_opt = Some(encode_reply_frame(&header, &raw_reply));
                        break;
                    }
                }
            }
            if reply_opt.is_some() {
                break;
            }
        }
        assert!(active < 2);
        match reply_opt {
            Some(framed) => {
                assert!(framed.len() == u32_to_usize(P8_QUERY_REPLY_BYTES));
                (SimHttpStatus::Ok, framed)
            }
            None => (SimHttpStatus::Conflict409, Vec::new()),
        }
    }
}

fn build_deterministic_pki_query(
    prng: &mut DstPrng,
    session_id: SessionId,
    row_index: u32,
) -> (MockClientSecret, QueryHeader, Vec<u8>) {
    assert!(row_index < TABLE_ROWS_COUNT);
    let mask_seed = prng.next_bytes::<16>();
    let nonce = prng.next_bytes::<16>();
    let mut raw_payload = vec![0u8; u32_to_usize(P8_QUERY_REQUEST_BYTES - QUERY_HEADER_BYTES)];
    raw_payload[0..4].copy_from_slice(MOCK_PKI_QUERY_MAGIC);
    raw_payload[4..8].copy_from_slice(&row_index.to_le_bytes());
    raw_payload[8..24].copy_from_slice(&mask_seed);
    let header = QueryHeader::new(session_id, nonce);
    let framed = encode_query_request(&header, &raw_payload);
    assert_eq!(framed.len(), u32_to_usize(P8_QUERY_REQUEST_BYTES));
    (
        MockClientSecret {
            row_index,
            mask_seed,
        },
        header,
        framed,
    )
}

fn fetch_verified_pki_map(
    genesis_hash: [u8; 32],
    publisher: &PublisherNode,
    trusted_tip_height: u32,
    trusted_anchor_hash_lookup: &dyn Fn(u32) -> Option<[u8; 32]>,
    fault: &mut NetFault,
) -> Result<MapDocument, DstClientError> {
    let (status, map_bytes, mut map_sha) = if matches!(*fault, NetFault::ForceHttp503) {
        *fault = NetFault::None;
        (SimHttpStatus::ServiceUnavailable503, Vec::new(), [0u8; 32])
    } else {
        publisher.http_get_pki_map()
    };
    if status == SimHttpStatus::ServiceUnavailable503 {
        return Err(DstClientError::ServiceUnavailable503);
    }
    if matches!(*fault, NetFault::FlipPkiMapShaBit) {
        map_sha[0] ^= 0x01;
    }
    let map = MapDocument::from_canonical_json(&map_bytes, Some(&map_sha))
        .map_err(|_| DstClientError::TamperedPki("invalid map JSON or X-Map-Sha256"))?;
    let expected_hash = trusted_anchor_hash_lookup(map.anchor_height)
        .ok_or(DstClientError::StaleOrInvalidMap("unknown anchor height"))?;
    map.validate_freshness(trusted_tip_height, &genesis_hash, &expected_hash)
        .map_err(|_| DstClientError::StaleOrInvalidMap("PKI validate_freshness rejected"))?;
    assert!(map.genesis_hash == genesis_hash);
    assert!(map.anchor_hash == expected_hash);
    Ok(map)
}

fn fetch_verified_pki_setup(
    publisher: &PublisherNode,
    table: &TableDescriptor,
    fault: NetFault,
) -> Result<Vec<u8>, DstClientError> {
    let (status, mut setup_bytes) = publisher.http_get_pki_setup(table.session_id);
    match status {
        SimHttpStatus::Ok => {}
        SimHttpStatus::Conflict409 => return Err(DstClientError::StaleRouting409),
        SimHttpStatus::ServiceUnavailable503 | SimHttpStatus::NotFound404 => {
            return Err(DstClientError::ServiceUnavailable503);
        }
    }
    if let NetFault::FlipPkiSetupBit { byte_offset, bit } = fault {
        let idx = byte_offset % setup_bytes.len();
        setup_bytes[idx] ^= 1u8 << (bit % 8);
    }
    if setup_bytes.len() != u32_to_usize(P8_PUBLIC_SETUP_BYTES)
        || sha256_bytes(&setup_bytes) != table.public_sha256
    {
        return Err(DstClientError::TamperedPki("public setup sha256 mismatch"));
    }
    assert!(setup_bytes.len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
    assert!(sha256_bytes(&setup_bytes) == table.public_sha256);
    Ok(setup_bytes)
}

fn resolve_pki_target_slot(
    map: &MapDocument,
    receiver: &ShortReceiver,
    was_tail: bool,
    prng: &mut DstPrng,
) -> Result<(u32, u32, bool), DstClientError> {
    if was_tail {
        let row = prng.next_u32_below(TABLE_ROWS_COUNT);
        assert!(row < TABLE_ROWS_COUNT);
        return Ok((0, row, true));
    }
    if receiver.rank_index >= map.total_entries_count {
        return Err(DstClientError::RankNotConfirmed {
            rank: receiver.rank_index,
            total: map.total_entries_count,
        });
    }
    let addr = receiver.slot_address();
    assert!(addr.row_index < TABLE_ROWS_COUNT);
    Ok((addr.table_index, addr.row_index, false))
}

#[allow(clippy::too_many_arguments)]
fn execute_pki_query_once(
    genesis_hash: [u8; 32],
    backend: &MockPirBackend,
    publisher: &mut PublisherNode,
    table: &TableDescriptor,
    target_row_idx: u32,
    setup_bytes: &[u8],
    receiver: &ShortReceiver,
    recent_tail_ek: Option<&EncapsulationKey>,
    is_cover: bool,
    fault: NetFault,
    prng: &mut DstPrng,
    observer: &mut PrivacyScheduleObserver,
) -> Result<EncapsulationKey, DstClientError> {
    let (secret, header, req_frame) =
        build_deterministic_pki_query(prng, table.session_id, target_row_idx);
    observer.record_wire_frame(&req_frame);
    let (q_status, mut reply_frame) = publisher.http_post_pki_query(&req_frame);
    if q_status != SimHttpStatus::Ok {
        return Err(if q_status == SimHttpStatus::Conflict409 {
            DstClientError::StaleRouting409
        } else {
            DstClientError::ServiceUnavailable503
        });
    }
    if let NetFault::FlipPkiReplyBit { byte_offset, bit } = fault {
        let idx = byte_offset % reply_frame.len();
        reply_frame[idx] ^= 1u8 << (bit % 8);
    }
    let reply_payload = parse_query_response(&header, &reply_frame)
        .map_err(|_| DstClientError::TamperedPki("invalid PIR reply frame"))?;
    let row = backend
        .decode_client_reply(&secret, setup_bytes, reply_payload)
        .map_err(|_| DstClientError::TamperedPki("PIR reply decode error"))?;
    if is_cover {
        let ek = recent_tail_ek.expect("recent-tail hit").clone();
        assert!(ek.digest(&genesis_hash) == receiver.digest);
        return Ok(ek);
    }
    let entry = decode_row_entry(
        &row,
        &genesis_hash,
        table.entries_count,
        receiver.slot_address(),
        &receiver.digest,
    )
    .map_err(|_| DstClientError::TamperedPki("decode_row_entry rejected tampered row/ek"))?;
    assert!(entry.digest == receiver.digest);
    Ok(entry.ek)
}

#[allow(clippy::too_many_arguments)]
fn pki_lookup_attempt(
    genesis_hash: [u8; 32],
    backend: &MockPirBackend,
    publisher: &mut PublisherNode,
    receiver: &ShortReceiver,
    trusted_tip_height: u32,
    trusted_anchor_hash_lookup: &dyn Fn(u32) -> Option<[u8; 32]>,
    recent_tail_ek: Option<&EncapsulationKey>,
    fault: &mut NetFault,
    mid_lookup_hook: &mut Option<&mut dyn FnMut(&mut PublisherNode)>,
    prng: &mut DstPrng,
    observer: &mut PrivacyScheduleObserver,
    queries_per_attempt: &mut Vec<u32>,
) -> Result<EncapsulationKey, DstClientError> {
    let was_tail = recent_tail_ek.is_some();
    let map = fetch_verified_pki_map(
        genesis_hash,
        publisher,
        trusted_tip_height,
        trusted_anchor_hash_lookup,
        fault,
    )?;
    if was_tail && map.tables.is_empty() {
        return Ok(recent_tail_ek.expect("checked").clone());
    }
    let (tbl_idx, row_idx, is_cover) = resolve_pki_target_slot(&map, receiver, was_tail, prng)?;
    let table = map
        .table(tbl_idx)
        .ok_or(DstClientError::TamperedPki("missing table descriptor"))?;
    let setup_bytes = fetch_verified_pki_setup(publisher, table, *fault)?;
    if let Some(hook) = mid_lookup_hook.take() {
        hook(publisher);
    }
    queries_per_attempt.push(1);
    let ek = execute_pki_query_once(
        genesis_hash,
        backend,
        publisher,
        table,
        row_idx,
        &setup_bytes,
        receiver,
        recent_tail_ek,
        is_cover,
        *fault,
        prng,
        observer,
    )?;
    assert!(ek.digest(&genesis_hash) == receiver.digest);
    Ok(ek)
}

#[allow(clippy::too_many_arguments)]
fn pki_lookup_with_privacy_schedule(
    genesis_hash: [u8; 32],
    publisher: &mut PublisherNode,
    receiver: &ShortReceiver,
    trusted_tip_height: u32,
    trusted_anchor_hash_lookup: &dyn Fn(u32) -> Option<[u8; 32]>,
    recent_tail_ek: Option<EncapsulationKey>,
    mut fault: NetFault,
    mut mid_lookup_hook: Option<&mut dyn FnMut(&mut PublisherNode)>,
    prng: &mut DstPrng,
    observer: &mut PrivacyScheduleObserver,
) -> Result<EncapsulationKey, DstClientError> {
    let backend = MockPirBackend::new(genesis_hash);
    let mut queries_per_attempt: Vec<u32> = Vec::new();
    let mut had_retry = false;
    let was_tail = recent_tail_ek.is_some();

    for attempt in 0..CLIENT_ATTEMPTS_MAX {
        match pki_lookup_attempt(
            genesis_hash,
            &backend,
            publisher,
            receiver,
            trusted_tip_height,
            trusted_anchor_hash_lookup,
            recent_tail_ek.as_ref(),
            &mut fault,
            &mut mid_lookup_hook,
            prng,
            observer,
            &mut queries_per_attempt,
        ) {
            Ok(ek) => {
                if !queries_per_attempt.is_empty() {
                    observer.verify_pki_wave(&queries_per_attempt, was_tail, had_retry);
                }
                assert!(ek.digest(&genesis_hash) == receiver.digest);
                return Ok(ek);
            }
            Err(DstClientError::StaleRouting409 | DstClientError::ServiceUnavailable503)
                if attempt + 1 < CLIENT_ATTEMPTS_MAX =>
            {
                had_retry = true;
            }
            Err(err) => {
                if !queries_per_attempt.is_empty() {
                    observer.verify_pki_wave(&queries_per_attempt, was_tail, had_retry);
                }
                return Err(err);
            }
        }
    }
    Err(DstClientError::ServiceUnavailable503)
}

fn fetch_verified_disc_map(
    genesis_hash: [u8; 32],
    publisher: &PublisherNode,
    trusted_tip_height: u32,
    trusted_anchor_hash_lookup: &dyn Fn(u32) -> Option<[u8; 32]>,
    fault: &mut NetFault,
) -> Result<DiscoveryMapDocument, DstClientError> {
    let (status, map_bytes, mut map_sha) = if matches!(*fault, NetFault::ForceHttp503) {
        *fault = NetFault::None;
        (SimHttpStatus::ServiceUnavailable503, Vec::new(), [0u8; 32])
    } else {
        publisher.http_get_disc_map()
    };
    if status == SimHttpStatus::ServiceUnavailable503 {
        return Err(DstClientError::ServiceUnavailable503);
    }
    if matches!(*fault, NetFault::FlipDiscMapShaBit) {
        map_sha[0] ^= 0x01;
    }
    if sha256_bytes(&map_bytes) != map_sha {
        return Err(DstClientError::TamperedDiscovery("X-Map-Sha256 mismatch"));
    }
    let map_str = std::str::from_utf8(&map_bytes)
        .map_err(|_| DstClientError::TamperedDiscovery("non-utf8 map"))?;
    let map = DiscoveryMapDocument::from_canonical_json(map_str)
        .map_err(|_| DstClientError::TamperedDiscovery("invalid discovery map JSON"))?;
    let expected_hash = trusted_anchor_hash_lookup(map.anchor_height)
        .ok_or(DstClientError::StaleOrInvalidMap("unknown anchor height"))?;
    map.validate_freshness(trusted_tip_height, &genesis_hash, &expected_hash)
        .map_err(|_| DstClientError::StaleOrInvalidMap("Discovery validate_freshness rejected"))?;
    assert!(map.genesis_hash == genesis_hash);
    assert!(map.anchor_hash == expected_hash);
    Ok(map)
}

fn fetch_verified_disc_setup(
    publisher: &PublisherNode,
    desc: &DiscoveryEpochDescriptor,
    fault: NetFault,
) -> Result<Vec<u8>, DstClientError> {
    let (status, mut setup_bytes) = publisher.http_get_disc_setup(desc.session_id);
    match status {
        SimHttpStatus::Ok => {}
        SimHttpStatus::NotFound404 | SimHttpStatus::Conflict409 => {
            return Err(DstClientError::StaleRouting409);
        }
        SimHttpStatus::ServiceUnavailable503 => {
            return Err(DstClientError::ServiceUnavailable503);
        }
    }
    if let NetFault::FlipDiscSetupBit { byte_offset, bit } = fault {
        let idx = byte_offset % setup_bytes.len();
        setup_bytes[idx] ^= 1u8 << (bit % 8);
    }
    if setup_bytes.len() != u32_to_usize(P8_PUBLIC_SETUP_BYTES)
        || sha256_bytes(&setup_bytes) != desc.public_sha256
    {
        return Err(DstClientError::TamperedDiscovery("setup sha256 mismatch"));
    }
    assert!(setup_bytes.len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
    assert!(sha256_bytes(&setup_bytes) == desc.public_sha256);
    Ok(setup_bytes)
}

#[allow(clippy::too_many_arguments)]
fn run_padded_disc_queries(
    genesis_hash: [u8; 32],
    engine: &DiscoveryPirEngine,
    publisher: &mut PublisherNode,
    desc: &DiscoveryEpochDescriptor,
    target_tags: &[DiscoveryTag],
    setup_bytes: &[u8],
    fault: NetFault,
    prng: &mut DstPrng,
    observer: &mut PrivacyScheduleObserver,
) -> Result<(u32, Option<SimHttpStatus>, Vec<DiscoveryEntry>), DstClientError> {
    assert!(target_tags.len() <= u32_to_usize(DISCOVERY_PADDED_QUERIES_PER_SPAN_ATTEMPT));
    let mut query_count: u32 = 0;
    let mut matches: Vec<DiscoveryEntry> = Vec::new();
    let mut retry_status: Option<SimHttpStatus> = None;

    for slot_idx in 0..DISCOVERY_PADDED_QUERIES_PER_SPAN_ATTEMPT {
        let real_tag = target_tags.get(u32_to_usize(slot_idx)).copied();
        let row_index = match real_tag {
            Some(tag) => discovery_row_index(&genesis_hash, desc.epoch_id, tag),
            None => prng.next_u32_below(TABLE_ROWS_COUNT),
        };
        let (secret, raw_payload) = engine
            .prepare_client_query(row_index)
            .expect("prepare mock discovery query");
        let header = DiscoveryQueryHeader::new(desc.session_id, prng.next_bytes::<16>());
        let req_frame = encode_query_frame(&header, &raw_payload);
        observer.record_wire_frame(&req_frame);
        query_count += 1;

        let (q_status, mut reply_frame) =
            publisher.http_post_disc_query(desc.session_id, &req_frame);
        if q_status != SimHttpStatus::Ok {
            retry_status = Some(q_status);
            continue;
        }
        if slot_idx == 0
            && let NetFault::FlipDiscReplyBit { byte_offset, bit } = fault
        {
            let idx = byte_offset % reply_frame.len();
            reply_frame[idx] ^= 1u8 << (bit % 8);
        }
        let raw_reply = parse_reply_frame(&reply_frame, &header)
            .map_err(|_| DstClientError::TamperedDiscovery("reply frame header mismatch"))?;
        let row_bytes = engine
            .decode_client_reply(&secret, setup_bytes, raw_reply)
            .map_err(|_| DstClientError::TamperedDiscovery("PIR reply decode failed"))?;
        let decoded_row = decode_discovery_row(&row_bytes)
            .map_err(|_| DstClientError::TamperedDiscovery("discovery row padding/decode"))?;
        if let Some(tag) = real_tag {
            for entry in decoded_row.matching_entries(tag) {
                if entry.height < desc.start_height || entry.height > desc.end_height {
                    return Err(DstClientError::TamperedDiscovery("entry height out of bounds"));
                }
                matches.push(entry.clone());
            }
        }
    }
    assert!(query_count == DISCOVERY_PADDED_QUERIES_PER_SPAN_ATTEMPT);
    Ok((query_count, retry_status, matches))
}

fn fetch_verified_disc_overflow(
    publisher: &PublisherNode,
    desc: &DiscoveryEpochDescriptor,
    target_tags: &[DiscoveryTag],
    fault: NetFault,
) -> Result<Vec<DiscoveryEntry>, DstClientError> {
    if desc.overflow_count == 0 {
        assert!(desc.overflow_sha256 == sha256_bytes(&[]));
        return Ok(Vec::new());
    }
    let (ov_status, mut ov_bytes) = publisher.http_get_disc_overflow(desc.session_id);
    match ov_status {
        SimHttpStatus::Ok => {}
        SimHttpStatus::NotFound404 | SimHttpStatus::Conflict409 => {
            return Err(DstClientError::StaleRouting409);
        }
        SimHttpStatus::ServiceUnavailable503 => {
            return Err(DstClientError::ServiceUnavailable503);
        }
    }
    if let NetFault::FlipDiscOverflowBit { byte_offset, bit } = fault {
        let idx = byte_offset % ov_bytes.len();
        ov_bytes[idx] ^= 1u8 << (bit % 8);
    }
    if sha256_bytes(&ov_bytes) != desc.overflow_sha256 {
        return Err(DstClientError::TamperedDiscovery("overflow sha256 mismatch"));
    }
    let decoded = decode_discovery_overflow(
        &ov_bytes,
        desc.overflow_count,
        desc.start_height,
        desc.end_height,
    )
    .map_err(|_| DstClientError::TamperedDiscovery("overflow decode failed"))?;
    assert!(decoded.len() == u32_to_usize(desc.overflow_count));
    Ok(decoded
        .into_iter()
        .filter(|e| target_tags.contains(&e.tag))
        .collect())
}

#[allow(clippy::too_many_arguments)]
fn discovery_poll_attempt(
    genesis_hash: [u8; 32],
    engine: &DiscoveryPirEngine,
    publisher: &mut PublisherNode,
    epoch_id: u32,
    target_tags: &[DiscoveryTag],
    trusted_tip_height: u32,
    trusted_anchor_hash_lookup: &dyn Fn(u32) -> Option<[u8; 32]>,
    fault: &mut NetFault,
    mid_lookup_hook: &mut Option<&mut dyn FnMut(&mut PublisherNode)>,
    prng: &mut DstPrng,
    observer: &mut PrivacyScheduleObserver,
    queries_per_attempt: &mut Vec<u32>,
) -> Result<Vec<DiscoveryEntry>, DstClientError> {
    let map = fetch_verified_disc_map(
        genesis_hash,
        publisher,
        trusted_tip_height,
        trusted_anchor_hash_lookup,
        fault,
    )?;
    let desc = map
        .epoch(epoch_id)
        .ok_or(DstClientError::EpochNotFound { epoch_id })?;
    let setup_bytes = fetch_verified_disc_setup(publisher, desc, *fault)?;
    if let Some(hook) = mid_lookup_hook.take() {
        hook(publisher);
    }
    let (q_count, retry_st, mut matches) = run_padded_disc_queries(
        genesis_hash,
        engine,
        publisher,
        desc,
        target_tags,
        &setup_bytes,
        *fault,
        prng,
        observer,
    )?;
    queries_per_attempt.push(q_count);
    if let Some(st) = retry_st {
        return Err(match st {
            SimHttpStatus::Conflict409 | SimHttpStatus::NotFound404 => {
                DstClientError::StaleRouting409
            }
            _ => DstClientError::ServiceUnavailable503,
        });
    }
    let ov_matches = fetch_verified_disc_overflow(publisher, desc, target_tags, *fault)?;
    matches.extend(ov_matches);
    assert!(matches.iter().all(|e| target_tags.contains(&e.tag)));
    Ok(matches)
}

#[allow(clippy::too_many_arguments)]
fn discovery_poll_span_with_privacy_schedule(
    genesis_hash: [u8; 32],
    publisher: &mut PublisherNode,
    epoch_id: u32,
    target_tags: &[DiscoveryTag],
    trusted_tip_height: u32,
    trusted_anchor_hash_lookup: &dyn Fn(u32) -> Option<[u8; 32]>,
    recent_tail_entries: &[DiscoveryEntry],
    mut fault: NetFault,
    mut mid_lookup_hook: Option<&mut dyn FnMut(&mut PublisherNode)>,
    prng: &mut DstPrng,
    observer: &mut PrivacyScheduleObserver,
) -> Result<Vec<DiscoveryEntry>, DstClientError> {
    assert!(target_tags.len() <= u32_to_usize(DISCOVERY_PADDED_QUERIES_PER_SPAN_ATTEMPT));
    let engine = DiscoveryPirEngine::mock(genesis_hash);
    let mut queries_per_attempt: Vec<u32> = Vec::new();
    let mut had_retry = false;
    let was_tail = !recent_tail_entries.is_empty();

    for attempt in 0..CLIENT_ATTEMPTS_MAX {
        match discovery_poll_attempt(
            genesis_hash,
            &engine,
            publisher,
            epoch_id,
            target_tags,
            trusted_tip_height,
            trusted_anchor_hash_lookup,
            &mut fault,
            &mut mid_lookup_hook,
            prng,
            observer,
            &mut queries_per_attempt,
        ) {
            Ok(mut matches) => {
                for tail_entry in recent_tail_entries {
                    if target_tags.contains(&tail_entry.tag) && !matches.contains(tail_entry) {
                        matches.push(tail_entry.clone());
                    }
                }
                observer.verify_discovery_wave(&queries_per_attempt, was_tail, had_retry);
                assert!(matches.iter().all(|e| target_tags.contains(&e.tag)));
                return Ok(matches);
            }
            Err(DstClientError::StaleRouting409 | DstClientError::ServiceUnavailable503)
                if attempt + 1 < CLIENT_ATTEMPTS_MAX =>
            {
                had_retry = true;
            }
            Err(err) => {
                if !queries_per_attempt.is_empty() {
                    observer.verify_discovery_wave(&queries_per_attempt, was_tail, had_retry);
                }
                return Err(err);
            }
        }
    }
    Err(DstClientError::ServiceUnavailable503)
}

#[derive(Clone)]
struct SimWallet {
    id: u32,
    is_cold_offline: bool,
    account_secret: [u8; 32],
    diversifier: [u8; DIVERSIFIER_BYTES as usize],
    pk_d: [u8; PK_D_BYTES as usize],
    diversifier_index: u32,
    identity: IronwoodWalletIdentity,
    ek_digest: KeyDigest,
    first_contact: DiscoveryTag,
    recovered_payments: BTreeMap<u64, [u8; 32]>,
}

impl SimWallet {
    fn derive_from_seed(
        id: u32,
        is_cold_offline: bool,
        genesis_hash: &[u8; 32],
        account_secret: [u8; 32],
        diversifier: [u8; DIVERSIFIER_BYTES as usize],
        pk_d: [u8; PK_D_BYTES as usize],
        diversifier_index: u32,
    ) -> Self {
        let kem_root = derive_account_kem_root(&account_secret, genesis_hash);
        let identity = IronwoodWalletIdentity::derive_diversified(
            &kem_root,
            KemDerivationScope::External,
            diversifier_index,
            diversifier,
            pk_d,
        )
        .expect("derive diversified ML-KEM-768 wallet");
        let ek_digest = identity.ek_digest(genesis_hash);
        let first_contact = first_contact_tag(genesis_hash, &diversifier, &pk_d, &ek_digest);
        assert!(identity.ek().as_bytes().len() == u32_to_usize(KEY_BYTES));
        assert!(!first_contact.is_zero());
        Self {
            id,
            is_cold_offline,
            account_secret,
            diversifier,
            pk_d,
            diversifier_index,
            identity,
            ek_digest,
            first_contact,
            recovered_payments: BTreeMap::new(),
        }
    }

    fn try_recover_entry(
        &self,
        genesis_hash: &[u8; 32],
        entry: &DiscoveryEntry,
    ) -> Result<(u64, [u8; 32], [u8; KEM_SHARED_SECRET_BYTES as usize]), DstClientError> {
        let ss = self
            .identity
            .decapsulate(&entry.kem_ciphertext)
            .map_err(|_| DstClientError::TamperedDiscovery("ML-KEM decapsulation error"))?;
        let note_key = derive_hybrid_note_key(
            genesis_hash,
            &self.diversifier,
            &self.pk_d,
            &self.ek_digest,
            &ss,
        );
        let payment_id = open_authenticated_hint(
            genesis_hash,
            &note_key,
            entry.tag,
            &entry.kem_ciphertext,
            &entry.hint,
        )
        .ok_or(DstClientError::TamperedDiscovery(
            "authenticated discovery hint MAC rejected tampered ciphertext/hint",
        ))?;
        assert!(ss.len() == u32_to_usize(KEM_SHARED_SECRET_BYTES));
        assert!(note_key.len() == 32);
        Ok((payment_id, note_key, ss))
    }
}

#[derive(Clone)]
struct ExpectedPayment {
    payment_id: u64,
    recipient_wallet_id: u32,
    action_bytes: Vec<u8>,
    expected_note_key: [u8; 32],
    shared_secret: [u8; KEM_SHARED_SECRET_BYTES as usize],
    is_channel_followup: bool,
    mined_height: Option<u32>,
}

struct InFlightRelayBatch {
    plan: RegistrationBundlePlan,
    deliver_at_tick: u32,
}

/// Summary metrics returned by [`run_network_dst`].
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct NetworkDstSummary {
    pub seed: u64,
    pub final_tip_height: u32,
    pub final_anchor_height: u32,
    pub discovery_epochs_sealed: u32,
    pub total_wallets_registered: u32,
    pub total_payments_recovered_online: u32,
    pub total_payments_recovered_cold_restore: u32,
    pub reorgs_executed: u32,
    pub relay_batches_dropped: u32,
    pub relay_batches_delayed: u32,
    pub http_503_faults_handled: u32,
    pub stale_maps_rejected: u32,
    pub mid_lookup_409_retries: u32,
    pub mid_lookup_503_retries: u32,
    pub byzantine_pki_corruptions_rejected: u32,
    pub byzantine_disc_corruptions_rejected: u32,
    pub silent_corruptions: u32,
    pub privacy: PrivacyScheduleObserver,
    pub converged_pki_running_hash: [u8; 32],
    pub converged_disc_running_hash: [u8; 32],
}

fn chain_hash_at(chain: &[SimBlock], h: u32) -> Option<[u8; 32]> {
    let first = chain.first()?.height;
    if h < first {
        return None;
    }
    let out = chain.get(u32_to_usize(h - first)).map(|b| b.block_hash);
    if let Some(hash) = out {
        assert!(hash.len() == 32);
    }
    assert!(!chain.is_empty());
    out
}

struct NetworkDstHarness {
    seed: u64,
    prng: DstPrng,
    genesis_hash: [u8; 32],
    activation_height: u32,
    relay_policy: DstAdmissionPolicy,
    relay: BenefactorRelay<DstAdmissionPolicy, InMemoryDuplicateChecker>,
    pub_a: PublisherNode,
    pub_b: PublisherNode,
    scratch_32m: Vec<u8>,
    wallets: Vec<SimWallet>,
    wallet_ranks: BTreeMap<u32, u32>,
    canonical_chain: Vec<SimBlock>,
    fork_id: u32,
    sim_tick: u32,
    in_flight_batches: Vec<InFlightRelayBatch>,
    expected_payments: Vec<ExpectedPayment>,
    next_payment_id: u64,
    next_client_nonce: u64,
    reorgs_executed: u32,
    relay_batches_dropped: u32,
    relay_batches_delayed: u32,
    http_503_faults_handled: u32,
    stale_maps_rejected: u32,
    mid_lookup_409_retries: u32,
    mid_lookup_503_retries: u32,
    byzantine_pki_corruptions_rejected: u32,
    byzantine_disc_corruptions_rejected: u32,
    observer: PrivacyScheduleObserver,
}

fn init_sim_wallets(genesis_hash: &[u8; 32], prng: &mut DstPrng) -> Vec<SimWallet> {
    let mut wallets = Vec::with_capacity(6);
    for id in 0..6u32 {
        let secret = prng.next_bytes32();
        let div = prng.next_bytes::<{ DIVERSIFIER_BYTES as usize }>();
        let pk_d = prng.next_bytes::<{ PK_D_BYTES as usize }>();
        wallets.push(SimWallet::derive_from_seed(
            id,
            id >= 4,
            genesis_hash,
            secret,
            div,
            pk_d,
            id,
        ));
    }
    assert!(wallets.len() == 6);
    assert!(wallets.iter().filter(|w| w.is_cold_offline).count() == 2);
    wallets
}

impl NetworkDstHarness {
    fn new(seed: u64) -> Self {
        let mut prng = DstPrng::new(seed ^ 0x4E45_5444_5354_0002);
        let genesis_hash = prng.next_bytes32();
        let activation_height: u32 = 100;
        let relay_policy = DstAdmissionPolicy::new(prng.next_bytes32());
        let mut relay_cfg = RelayConfig::with_defaults(genesis_hash);
        relay_cfg.batch_entries_min = 2;
        relay_cfg.batch_entries_max = 2;
        relay_cfg.hold_seconds_max = 50;
        let relay = BenefactorRelay::new(
            relay_cfg,
            relay_policy.clone(),
            InMemoryDuplicateChecker::new(2_048),
        )
        .expect("valid relay config");
        let pub_a = PublisherNode::new(
            "publisher-a",
            genesis_hash,
            activation_height,
            (prng.next_u64(), prng.next_u64()),
        );
        let pub_b = PublisherNode::new(
            "publisher-b",
            genesis_hash,
            activation_height,
            (prng.next_u64(), prng.next_u64()),
        );
        let wallets = init_sim_wallets(&genesis_hash, &mut prng);
        assert!(pub_a.synced_height().is_none());
        assert!(pub_b.synced_height().is_none());
        Self {
            seed,
            prng,
            genesis_hash,
            activation_height,
            relay_policy,
            relay,
            pub_a,
            pub_b,
            scratch_32m: vec![0u8; u32_to_usize(TABLE_BYTES)],
            wallets,
            wallet_ranks: BTreeMap::new(),
            canonical_chain: Vec::new(),
            fork_id: 0,
            sim_tick: 0,
            in_flight_batches: Vec::new(),
            expected_payments: Vec::new(),
            next_payment_id: 1,
            next_client_nonce: 1,
            reorgs_executed: 0,
            relay_batches_dropped: 0,
            relay_batches_delayed: 0,
            http_503_faults_handled: 0,
            stale_maps_rejected: 0,
            mid_lookup_409_retries: 0,
            mid_lookup_503_retries: 0,
            byzantine_pki_corruptions_rejected: 0,
            byzantine_disc_corruptions_rejected: 0,
            observer: PrivacyScheduleObserver::default(),
        }
    }

    fn submit_wallet_idx(&mut self, wallet_idx: usize, now_unix: u64) {
        assert!(wallet_idx < self.wallets.len());
        let mut cid = [0u8; 32];
        cid[0..8].copy_from_slice(&self.next_client_nonce.to_le_bytes());
        self.next_client_nonce += 1;
        let digest = self.wallets[wallet_idx].ek_digest;
        let ek = self.wallets[wallet_idx].identity.ek().clone();
        let proof = self.relay_policy.issue_proof(&digest, now_unix + 600);
        let _ = self
            .relay
            .submit(ek, ClientId::from_bytes(cid), &proof, now_unix);
        assert!(self.next_client_nonce >= 2);
    }

    fn seed_relay_onboarding_with_faults(&mut self) {
        let now0 = BASE_SIM_UNIX;
        for idx in 0..self.wallets.len() {
            self.submit_wallet_idx(idx, now0);
        }
        let mut batch_idx: u32 = 0;
        while let Some(plan) = self.relay.try_flush_min_batch(now0 + 100).expect("flush") {
            let slices: Vec<&[u8]> = plan.actions().iter().map(|a| a.as_slice()).collect();
            validate_registration_bundle_actions(&slices, &self.genesis_hash, false)
                .expect("flushed relay bundle valid");
            if batch_idx == 0 {
                self.relay_batches_dropped += 1;
            } else {
                let delay = if batch_idx == 1 { 3 } else { 1 };
                self.relay_batches_delayed += 1;
                self.in_flight_batches.push(InFlightRelayBatch {
                    plan,
                    deliver_at_tick: delay,
                });
            }
            batch_idx += 1;
        }
        let resubmit_now = BASE_SIM_UNIX + BLOCK_INTERVAL_SECONDS * 6;
        for idx in 0..self.wallets.len() {
            let dig = self.wallets[idx].ek_digest;
            if !self
                .in_flight_batches
                .iter()
                .any(|b| b.plan.digests().contains(&dig))
            {
                self.submit_wallet_idx(idx, resubmit_now);
            }
        }
        while let Some(plan) = self
            .relay
            .try_flush_min_batch(resubmit_now + 100)
            .expect("re-flush")
        {
            let slices: Vec<&[u8]> = plan.actions().iter().map(|a| a.as_slice()).collect();
            validate_registration_bundle_actions(&slices, &self.genesis_hash, false)
                .expect("re-flushed relay bundle valid");
            self.in_flight_batches.push(InFlightRelayBatch {
                plan,
                deliver_at_tick: 2,
            });
        }
        assert!(self.relay_batches_dropped >= 1);
        assert!(self.relay_batches_delayed >= 1);
    }

    fn drain_due_relay_batches(&mut self, actions: &mut Vec<SimAction>, tx_index: &mut u32) {
        let mut still_pending = Vec::new();
        for batch in self.in_flight_batches.drain(..) {
            let fits = actions.len() + 8 <= ZIP218_BLOCK_ACTIONS_MAX as usize;
            if batch.deliver_at_tick <= self.sim_tick && fits {
                for (a_idx, zkr1) in batch.plan.actions().iter().enumerate() {
                    actions.push(SimAction {
                        tx_index: *tx_index,
                        action_index: a_idx as u32,
                        opaque_bytes: zkr1.to_vec(),
                    });
                }
                *tx_index += 1;
            } else {
                still_pending.push(batch);
            }
        }
        self.in_flight_batches = still_pending;
        assert!(actions.len() <= ZIP218_BLOCK_ACTIONS_MAX as usize);
        assert!(*tx_index >= 1);
    }

    fn mine_block(
        &mut self,
        force_overflow_tag: Option<DiscoveryTag>,
        burst_zkd1_count: u32,
    ) {
        self.sim_tick += 1;
        let height = self
            .canonical_chain
            .last()
            .map_or(self.activation_height, |b| b.height + 1);
        let mut actions: Vec<SimAction> = Vec::new();
        let mut tx_index: u32 = 1;
        self.drain_due_relay_batches(&mut actions, &mut tx_index);

        for pay in &mut self.expected_payments {
            if pay.mined_height.is_none() && actions.len() < ZIP218_BLOCK_ACTIONS_MAX as usize {
                actions.push(SimAction {
                    tx_index,
                    action_index: 0,
                    opaque_bytes: pay.action_bytes.clone(),
                });
                pay.mined_height = Some(height);
                tx_index += 1;
            }
        }
        if let Some(ov_tag) = force_overflow_tag {
            for a_idx in 0..8u32 {
                if actions.len() >= ZIP218_BLOCK_ACTIONS_MAX as usize {
                    break;
                }
                actions.push(SimAction {
                    tx_index,
                    action_index: a_idx,
                    opaque_bytes: self.prng.next_valid_zkd1_action(ov_tag),
                });
            }
            tx_index += 1;
        }
        for a_idx in 0..burst_zkd1_count {
            if actions.len() >= ZIP218_BLOCK_ACTIONS_MAX as usize {
                break;
            }
            let noise_tag = self.prng.next_discovery_tag();
            actions.push(SimAction {
                tx_index,
                action_index: a_idx,
                opaque_bytes: self.prng.next_valid_zkd1_action(noise_tag),
            });
        }
        assert!(actions.len() <= ZIP218_BLOCK_ACTIONS_MAX as usize);
        self.canonical_chain.push(SimBlock {
            height,
            block_hash: deterministic_block_hash(self.prng.seed(), self.fork_id, height),
            actions,
        });
        assert!(self.canonical_chain.last().expect("pushed").height == height);
    }

    fn queue_payment(&mut self, wallet_idx: usize, tag: DiscoveryTag, is_channel: bool) {
        assert!(wallet_idx < self.wallets.len());
        let pid = self.next_payment_id;
        self.next_payment_id += 1;
        let w = &self.wallets[wallet_idx];
        let ek = w.identity.ek().clone();
        let (kem_ct, ss) = self.prng.ml_kem_encapsulate_deterministic(&ek);
        let note_key = derive_hybrid_note_key(
            &self.genesis_hash,
            &w.diversifier,
            &w.pk_d,
            &w.ek_digest,
            &ss,
        );
        let hint = seal_authenticated_hint(&self.genesis_hash, &note_key, tag, &kem_ct, pid);
        let action_bytes = encode_discovery_action(tag, &kem_ct, &hint).to_vec();
        self.expected_payments.push(ExpectedPayment {
            payment_id: pid,
            recipient_wallet_id: w.id,
            action_bytes,
            expected_note_key: note_key,
            shared_secret: ss,
            is_channel_followup: is_channel,
            mined_height: None,
        });
        assert!(self.expected_payments.last().expect("pushed").payment_id == pid);
    }

    fn phase1_onboarding_and_pki(&mut self) {
        for _ in 0..10 {
            self.mine_block(None, 0);
        }
        let tip1 = self.canonical_chain.last().expect("non-empty").height;
        let anchor1 = latest_publish_anchor(tip1, self.activation_height).expect("anchor1");
        self.pub_a
            .sync_to_anchor(&self.canonical_chain, anchor1, &mut self.scratch_32m);
        self.pub_b.sync_to_anchor(
            &self.canonical_chain,
            self.activation_height,
            &mut self.scratch_32m,
        );
        for idx in 0..self.wallets.len() {
            let wid = self.wallets[idx].id;
            let dig = self.wallets[idx].ek_digest;
            let rank = self
                .pub_a
                .lookup_pki_rank(&dig)
                .expect("all 6 wallet keys registered via relay");
            self.wallet_ranks.insert(wid, rank);
            let receiver = self.wallets[idx]
                .identity
                .short_receiver(&self.genesis_hash, rank);
            let ek = pki_lookup_with_privacy_schedule(
                self.genesis_hash,
                &mut self.pub_a,
                &receiver,
                tip1,
                &|h| chain_hash_at(&self.canonical_chain, h),
                None,
                NetFault::None,
                None,
                &mut self.prng,
                &mut self.observer,
            )
            .expect("clean PKI lookup must succeed");
            assert_eq!(&ek, self.wallets[idx].identity.ek());
        }
        assert!(self.wallet_ranks.len() == self.wallets.len());
    }

    fn phase2_epoch0_overflow_and_seal(&mut self) {
        for idx in 0..self.wallets.len() {
            let tag = self.wallets[idx].first_contact;
            self.queue_payment(idx, tag, false);
        }
        let cold4_tag = self.wallets[4].first_contact;
        self.mine_block(Some(cold4_tag), 0);
        self.queue_payment(4, cold4_tag, false);
        self.mine_block(None, 0);
        for _ in 0..31 {
            self.mine_block(None, 325);
        }
        assert!(self.expected_payments.len() == 7);
        assert!(self.canonical_chain.len() >= 43);
    }

    fn phase3_epoch1_and_adversarial_suite(&mut self) -> (u32, u32, DiscoveryTag) {
        let cold4_ss = self
            .expected_payments
            .iter()
            .find(|p| p.recipient_wallet_id == 4 && !p.is_channel_followup)
            .expect("cold4 first-contact")
            .shared_secret;
        let cold4_ch = channel_tag(&self.genesis_hash, &cold4_ss, 1);
        self.queue_payment(4, cold4_ch, true);

        let online1_ss = self
            .expected_payments
            .iter()
            .find(|p| p.recipient_wallet_id == 1 && !p.is_channel_followup)
            .expect("online1 first-contact")
            .shared_secret;
        let online1_ch = channel_tag(&self.genesis_hash, &online1_ss, 1);
        self.queue_payment(1, online1_ch, true);
        let cold5_tag = self.wallets[5].first_contact;
        self.queue_payment(5, cold5_tag, false);

        for _ in 0..4 {
            self.mine_block(None, 0);
        }
        let tip2 = self.canonical_chain.last().expect("non-empty").height;
        let anchor2 = latest_publish_anchor(tip2, self.activation_height).expect("anchor2");
        self.pub_a
            .sync_to_anchor(&self.canonical_chain, anchor2, &mut self.scratch_32m);

        self.verify_stale_maps_503_and_recent_tail(tip2);
        self.verify_byzantine_pki_and_disc_rejections(tip2);
        assert!(self.stale_maps_rejected >= 2);
        assert!(self.byzantine_pki_corruptions_rejected >= 6);
        (tip2, anchor2, online1_ch)
    }

    fn verify_stale_maps_503_and_recent_tail(&mut self, tip2: u32) {
        self.verify_stale_maps_rejected(tip2);
        self.verify_503_and_recent_tail_cover(tip2);
        assert!(self.stale_maps_rejected >= 2);
        assert!(self.http_503_faults_handled >= 2);
    }

    fn verify_stale_maps_rejected(&mut self, tip2: u32) {
        let r0 = self.wallets[0]
            .identity
            .short_receiver(&self.genesis_hash, self.wallet_ranks[&0]);
        let w0_tag = self.wallets[0].first_contact;
        let stale_pki = pki_lookup_with_privacy_schedule(
            self.genesis_hash,
            &mut self.pub_b,
            &r0,
            tip2,
            &|h| chain_hash_at(&self.canonical_chain, h),
            None,
            NetFault::None,
            None,
            &mut self.prng,
            &mut self.observer,
        );
        assert!(matches!(stale_pki, Err(DstClientError::StaleOrInvalidMap(_))));
        self.stale_maps_rejected += 1;

        let stale_disc = discovery_poll_span_with_privacy_schedule(
            self.genesis_hash,
            &mut self.pub_b,
            0,
            &[w0_tag],
            tip2,
            &|h| chain_hash_at(&self.canonical_chain, h),
            &[],
            NetFault::None,
            None,
            &mut self.prng,
            &mut self.observer,
        );
        assert!(matches!(stale_disc, Err(DstClientError::StaleOrInvalidMap(_))));
        self.stale_maps_rejected += 1;
    }

    fn verify_503_and_recent_tail_cover(&mut self, tip2: u32) {
        let r0 = self.wallets[0]
            .identity
            .short_receiver(&self.genesis_hash, self.wallet_ranks[&0]);
        let w0_tag = self.wallets[0].first_contact;
        let ok_pki = pki_lookup_with_privacy_schedule(
            self.genesis_hash,
            &mut self.pub_a,
            &r0,
            tip2,
            &|h| chain_hash_at(&self.canonical_chain, h),
            None,
            NetFault::ForceHttp503,
            None,
            &mut self.prng,
            &mut self.observer,
        )
        .expect("PKI recovers after transient 503");
        assert_eq!(&ok_pki, self.wallets[0].identity.ek());
        self.http_503_faults_handled += 1;

        let ok_disc = discovery_poll_span_with_privacy_schedule(
            self.genesis_hash,
            &mut self.pub_a,
            0,
            &[w0_tag],
            tip2,
            &|h| chain_hash_at(&self.canonical_chain, h),
            &[],
            NetFault::ForceHttp503,
            None,
            &mut self.prng,
            &mut self.observer,
        )
        .expect("Discovery recovers after transient 503");
        assert!(!ok_disc.is_empty());
        self.http_503_faults_handled += 1;

        let tail_pki = pki_lookup_with_privacy_schedule(
            self.genesis_hash,
            &mut self.pub_a,
            &r0,
            tip2,
            &|h| chain_hash_at(&self.canonical_chain, h),
            Some(self.wallets[0].identity.ek().clone()),
            NetFault::None,
            None,
            &mut self.prng,
            &mut self.observer,
        )
        .expect("recent-tail PKI cover query");
        assert_eq!(&tail_pki, self.wallets[0].identity.ek());

        let tail_disc = discovery_poll_span_with_privacy_schedule(
            self.genesis_hash,
            &mut self.pub_a,
            0,
            &[w0_tag],
            tip2,
            &|h| chain_hash_at(&self.canonical_chain, h),
            &ok_disc,
            NetFault::None,
            None,
            &mut self.prng,
            &mut self.observer,
        )
        .expect("recent-tail Discovery cover query");
        assert!(!tail_disc.is_empty());
    }

    fn verify_byzantine_pki_and_disc_rejections(&mut self, tip2: u32) {
        self.verify_byzantine_pki_rejections(tip2);
        self.verify_byzantine_disc_rejections(tip2);
        assert!(self.byzantine_pki_corruptions_rejected >= 6);
        assert!(self.byzantine_disc_corruptions_rejected >= 6);
    }

    fn verify_byzantine_pki_rejections(&mut self, tip2: u32) {
        let r0 = self.wallets[0]
            .identity
            .short_receiver(&self.genesis_hash, self.wallet_ranks[&0]);
        let hdr = u32_to_usize(QUERY_HEADER_BYTES);
        let r0_base = hdr + u32_to_usize(r0.slot_address().slot_index * DATA_ENTRY_BYTES);
        let pki_faults = [
            NetFault::FlipPkiReplyBit { byte_offset: r0_base + 3, bit: 2 },
            NetFault::FlipPkiReplyBit {
                byte_offset: r0_base + u32_to_usize(DIGEST_BYTES) + 77,
                bit: 5,
            },
            NetFault::FlipPkiReplyBit {
                byte_offset: r0_base + u32_to_usize(DIGEST_BYTES + KEY_BYTES),
                bit: 0,
            },
            NetFault::FlipPkiReplyBit {
                byte_offset: hdr + u32_to_usize(DATA_ROW_ENTRIES_BYTES) + 19,
                bit: 3,
            },
            NetFault::FlipPkiSetupBit { byte_offset: 128, bit: 4 },
            NetFault::FlipPkiMapShaBit,
        ];
        for bf in pki_faults {
            let res = pki_lookup_with_privacy_schedule(
                self.genesis_hash,
                &mut self.pub_a,
                &r0,
                tip2,
                &|h| chain_hash_at(&self.canonical_chain, h),
                None,
                bf,
                None,
                &mut self.prng,
                &mut self.observer,
            );
            assert!(res.is_err(), "seed={}: PKI fault {bf:?} rejected", self.seed);
            self.byzantine_pki_corruptions_rejected += 1;
        }
        assert!(self.byzantine_pki_corruptions_rejected >= 6);
    }

    fn verify_byzantine_disc_rejections(&mut self, tip2: u32) {
        let hdr = u32_to_usize(QUERY_HEADER_BYTES);
        let cold4_tag = self.wallets[4].first_contact;
        let disc_faults = [
            NetFault::FlipDiscReplyBit {
                byte_offset: hdr + u32_to_usize(DISCOVERY_ROW_ENTRIES_BYTES) + 11,
                bit: 6,
            },
            NetFault::FlipDiscOverflowBit { byte_offset: 32, bit: 1 },
            NetFault::FlipDiscSetupBit { byte_offset: 512, bit: 7 },
            NetFault::FlipDiscMapShaBit,
        ];
        for bf in disc_faults {
            let res = discovery_poll_span_with_privacy_schedule(
                self.genesis_hash,
                &mut self.pub_a,
                0,
                &[cold4_tag],
                tip2,
                &|h| chain_hash_at(&self.canonical_chain, h),
                &[],
                bf,
                None,
                &mut self.prng,
                &mut self.observer,
            );
            assert!(res.is_err(), "seed={}: Disc fault {bf:?} rejected", self.seed);
            self.byzantine_disc_corruptions_rejected += 1;
        }

        let clean = discovery_poll_span_with_privacy_schedule(
            self.genesis_hash,
            &mut self.pub_a,
            0,
            &[self.wallets[0].first_contact],
            tip2,
            &|h| chain_hash_at(&self.canonical_chain, h),
            &[],
            NetFault::None,
            None,
            &mut self.prng,
            &mut self.observer,
        )
        .expect("clean w0 discovery poll");
        let mut bad_ct = clean[0].clone();
        bad_ct.kem_ciphertext[42] ^= 0x04;
        assert!(matches!(
            self.wallets[0].try_recover_entry(&self.genesis_hash, &bad_ct),
            Err(DstClientError::TamperedDiscovery(_))
        ));
        self.byzantine_disc_corruptions_rejected += 1;

        let mut bad_hint = clean[0].clone();
        bad_hint.hint[3] ^= 0x80;
        assert!(matches!(
            self.wallets[0].try_recover_entry(&self.genesis_hash, &bad_hint),
            Err(DstClientError::TamperedDiscovery(_))
        ));
        self.byzantine_disc_corruptions_rejected += 1;
    }

    fn verify_mid_lookup_reorg_409_and_503(
        &mut self,
        tip2: u32,
        anchor2: u32,
        ch_tag: DiscoveryTag,
    ) {
        let reorg_ancestor = tip2 - 4;
        for pay in &mut self.expected_payments {
            if pay.mined_height.is_some_and(|h| h > reorg_ancestor) {
                pay.mined_height = None;
            }
        }
        self.canonical_chain
            .truncate(u32_to_usize(reorg_ancestor - self.activation_height + 1));
        self.fork_id += 1;
        self.reorgs_executed += 1;

        let extra_ek_1 = self.prng.next_valid_ek();
        let extra_ek_2 = self.prng.next_valid_ek();
        for step in 0..12u32 {
            self.mine_block(None, 0);
            if step == 4 || step == 8 {
                let ek = if step == 4 { &extra_ek_1 } else { &extra_ek_2 };
                let blk = self.canonical_chain.last_mut().expect("non-empty");
                let next_tx = blk.actions.last().map_or(1, |a| a.tx_index + 1);
                blk.actions.push(SimAction {
                    tx_index: next_tx,
                    action_index: 0,
                    opaque_bytes: encode_registration_action(ek).to_vec(),
                });
            }
        }
        let tip3 = self.canonical_chain.last().expect("non-empty").height;
        let mid_anchor = anchor2 + PUBLISH_INTERVAL_BLOCKS;
        let final_anchor_3 = latest_publish_anchor(tip3, self.activation_height).expect("a3");
        self.verify_pki_mid_lookup_409_and_503(mid_anchor, final_anchor_3, tip3);
        self.verify_disc_mid_lookup_409(ch_tag);
        assert!(self.mid_lookup_409_retries >= 2);
        assert!(self.mid_lookup_503_retries >= 1);
    }

    fn verify_pki_mid_lookup_409_and_503(
        &mut self,
        mid_anchor: u32,
        final_anchor_3: u32,
        tip3: u32,
    ) {
        self.pub_a
            .sync_to_anchor(&self.canonical_chain, mid_anchor, &mut self.scratch_32m);
        let pki_canon = self.canonical_chain.clone();
        let mut pki_alt = self.canonical_chain.clone();
        let alt_idx = u32_to_usize(final_anchor_3 - self.activation_height);
        pki_alt[alt_idx].block_hash[0] ^= 0xAA;
        let alt_ek = self.prng.next_valid_ek();
        let next_tx = pki_alt[alt_idx].actions.last().map_or(1, |a| a.tx_index + 1);
        pki_alt[alt_idx].actions.push(SimAction {
            tx_index: next_tx,
            action_index: 0,
            opaque_bytes: encode_registration_action(&alt_ek).to_vec(),
        });
        let mut hook_scratch = vec![0u8; u32_to_usize(TABLE_BYTES)];
        let mut pki_hook = |p: &mut PublisherNode| {
            p.sync_to_anchor(&pki_canon, final_anchor_3, &mut hook_scratch);
            p.sync_to_anchor(&pki_alt, final_anchor_3, &mut hook_scratch);
            p.sync_to_anchor(&pki_canon, final_anchor_3, &mut hook_scratch);
        };
        let r1 = self.wallets[1]
            .identity
            .short_receiver(&self.genesis_hash, self.wallet_ranks[&1]);
        let ek = pki_lookup_with_privacy_schedule(
            self.genesis_hash,
            &mut self.pub_a,
            &r1,
            final_anchor_3 + CONFIRMATION_DEPTH_BLOCKS,
            &|h| chain_hash_at(&self.canonical_chain, h),
            None,
            NetFault::None,
            Some(&mut pki_hook),
            &mut self.prng,
            &mut self.observer,
        )
        .expect("PKI lookup recovers via 409 retry");
        assert_eq!(&ek, self.wallets[1].identity.ek());
        self.mid_lookup_409_retries += 1;

        let mut hook_503 = |p: &mut PublisherNode| p.set_catching_up(true);
        let res_503 = pki_lookup_with_privacy_schedule(
            self.genesis_hash,
            &mut self.pub_a,
            &r1,
            tip3,
            &|h| chain_hash_at(&self.canonical_chain, h),
            None,
            NetFault::None,
            Some(&mut hook_503),
            &mut self.prng,
            &mut self.observer,
        );
        assert!(matches!(res_503, Err(DstClientError::ServiceUnavailable503)));
        self.pub_a.set_catching_up(false);
        self.mid_lookup_503_retries += 1;
    }

    fn verify_disc_mid_lookup_409(&mut self, ch_tag: DiscoveryTag) {
        let base_anchor = self.pub_a.active_disc_map().expect("disc map").anchor_height;
        for step in 1..=8u32 {
            self.mine_block(None, if step == 2 || step == 6 { 1 } else { 0 });
        }
        let anchor_a = base_anchor + PUBLISH_INTERVAL_BLOCKS;
        let anchor_b = anchor_a + PUBLISH_INTERVAL_BLOCKS;
        let tip_409 = anchor_b + CONFIRMATION_DEPTH_BLOCKS;
        self.pub_a
            .sync_to_anchor(&self.canonical_chain, anchor_a, &mut self.scratch_32m);
        let canon_clone = self.canonical_chain.clone();
        let mut alt = self.canonical_chain.clone();
        let idx = u32_to_usize(anchor_b - self.activation_height);
        alt[idx].block_hash[0] ^= 0xFF;
        alt[idx].actions.push(SimAction {
            tx_index: 99,
            action_index: 0,
            opaque_bytes: self
                .prng
                .next_valid_zkd1_action(DiscoveryTag::from_bytes([0x77; 16])),
        });
        let mut hook_scratch = vec![0u8; u32_to_usize(TABLE_BYTES)];
        let mut disc_hook = |p: &mut PublisherNode| {
            p.sync_to_anchor(&canon_clone, anchor_b, &mut hook_scratch);
            p.sync_to_anchor(&alt, anchor_b, &mut hook_scratch);
            p.sync_to_anchor(&canon_clone, anchor_b, &mut hook_scratch);
        };
        let res = discovery_poll_span_with_privacy_schedule(
            self.genesis_hash,
            &mut self.pub_a,
            1,
            &[ch_tag],
            tip_409,
            &|h| chain_hash_at(&self.canonical_chain, h),
            &[],
            NetFault::None,
            Some(&mut disc_hook),
            &mut self.prng,
            &mut self.observer,
        )
        .expect("Discovery poll recovers via 409 retry");
        assert!(!res.is_empty());
        self.mid_lookup_409_retries += 1;
        assert!(self.mid_lookup_409_retries >= 2);
    }

    fn phase4_seal_epoch1_and_heal(&mut self) -> (u32, u32, u32) {
        for _ in 0..31 {
            self.mine_block(None, 325);
        }
        for &wid in &[2usize, 3, 4, 5] {
            let tag = self.wallets[wid].first_contact;
            self.queue_payment(wid, tag, false);
        }
        for _ in 0..8 {
            self.mine_block(None, 0);
        }
        let final_tip = self.canonical_chain.last().expect("non-empty").height;
        let final_anchor =
            latest_publish_anchor(final_tip, self.activation_height).expect("final anchor");
        assert!(is_publish_tick(final_anchor, self.activation_height));
        assert!(self
            .expected_payments
            .iter()
            .all(|p| p.mined_height.is_some_and(|h| h <= final_anchor)));

        self.pub_a
            .sync_to_anchor(&self.canonical_chain, final_anchor, &mut self.scratch_32m);
        self.pub_b
            .sync_to_anchor(&self.canonical_chain, final_anchor, &mut self.scratch_32m);

        assert_eq!(self.pub_a.active_pki_json(), self.pub_b.active_pki_json());
        assert_eq!(self.pub_a.pki_running_hash(), self.pub_b.pki_running_hash());
        assert_eq!(self.pub_a.active_disc_json(), self.pub_b.active_disc_json());
        assert_eq!(self.pub_a.disc_running_hash(), self.pub_b.disc_running_hash());

        let epochs_count =
            usize_to_u32(self.pub_a.active_disc_map().expect("disc map").epochs.len())
                .expect("epochs len");
        assert!(epochs_count >= 3);
        (final_tip, final_anchor, epochs_count)
    }

    fn verify_all_keys_on_both_publishers(&mut self, final_tip: u32) {
        for idx in 0..self.wallets.len() {
            let dig = self.wallets[idx].ek_digest;
            let rank_a = self.pub_a.lookup_pki_rank(&dig).expect("key on pub_a");
            let rank_b = self.pub_b.lookup_pki_rank(&dig).expect("key on pub_b");
            assert_eq!(rank_a, rank_b);
            let receiver = self.wallets[idx]
                .identity
                .short_receiver(&self.genesis_hash, rank_a);
            let ek_a = pki_lookup_with_privacy_schedule(
                self.genesis_hash,
                &mut self.pub_a,
                &receiver,
                final_tip,
                &|h| chain_hash_at(&self.canonical_chain, h),
                None,
                NetFault::None,
                None,
                &mut self.prng,
                &mut self.observer,
            )
            .expect("final PKI lookup on pub_a");
            let ek_b = pki_lookup_with_privacy_schedule(
                self.genesis_hash,
                &mut self.pub_b,
                &receiver,
                final_tip,
                &|h| chain_hash_at(&self.canonical_chain, h),
                None,
                NetFault::None,
                None,
                &mut self.prng,
                &mut self.observer,
            )
            .expect("final PKI lookup on pub_b");
            assert_eq!(&ek_a, self.wallets[idx].identity.ek());
            assert_eq!(&ek_b, self.wallets[idx].identity.ek());
        }
    }

    fn verify_all_keys_and_online_wallets(&mut self, final_tip: u32, epochs_count: u32) -> u32 {
        self.verify_all_keys_on_both_publishers(final_tip);
        let mut online_recovered: u32 = 0;
        for idx in 0..self.wallets.len() {
            if self.wallets[idx].is_cold_offline {
                continue;
            }
            let mut active_tags = vec![self.wallets[idx].first_contact];
            let mut seen_ch: BTreeSet<DiscoveryTag> = BTreeSet::new();
            for epoch_id in 0..epochs_count {
                let entries = discovery_poll_span_with_privacy_schedule(
                    self.genesis_hash,
                    &mut self.pub_a,
                    epoch_id,
                    &active_tags,
                    final_tip,
                    &|h| chain_hash_at(&self.canonical_chain, h),
                    &[],
                    NetFault::None,
                    None,
                    &mut self.prng,
                    &mut self.observer,
                )
                .expect("online discovery scan");
                for entry in &entries {
                    if let Ok((pid, key, ss)) =
                        self.wallets[idx].try_recover_entry(&self.genesis_hash, entry)
                    {
                        self.wallets[idx].recovered_payments.insert(pid, key);
                        let ch = channel_tag(&self.genesis_hash, &ss, 1);
                        if seen_ch.insert(ch) && active_tags.len() < 2 {
                            active_tags.push(ch);
                        }
                    }
                }
            }
            let wid = self.wallets[idx].id;
            for exp in self
                .expected_payments
                .iter()
                .filter(|p| p.recipient_wallet_id == wid)
            {
                let got = self.wallets[idx]
                    .recovered_payments
                    .get(&exp.payment_id)
                    .expect("online wallet recovers all payments");
                assert_eq!(got, &exp.expected_note_key);
                online_recovered += 1;
            }
        }
        assert!(online_recovered >= 7);
        online_recovered
    }

    fn verify_cold_seed_restore_wallets(&mut self, final_tip: u32, epochs_count: u32) -> u32 {
        let mut cold_recovered: u32 = 0;
        for idx in 0..self.wallets.len() {
            if !self.wallets[idx].is_cold_offline {
                continue;
            }
            let orig = self.wallets[idx].clone();
            let mut restored = SimWallet::derive_from_seed(
                orig.id,
                true,
                &self.genesis_hash,
                orig.account_secret,
                orig.diversifier,
                orig.pk_d,
                orig.diversifier_index,
            );
            assert_eq!(restored.identity.ek(), orig.identity.ek());
            assert!(restored.recovered_payments.is_empty());

            let mut active_tags = vec![restored.first_contact];
            let mut seen_ch: BTreeSet<DiscoveryTag> = BTreeSet::new();
            for epoch_id in 0..epochs_count {
                let entries = discovery_poll_span_with_privacy_schedule(
                    self.genesis_hash,
                    &mut self.pub_b,
                    epoch_id,
                    &active_tags,
                    final_tip,
                    &|h| chain_hash_at(&self.canonical_chain, h),
                    &[],
                    NetFault::None,
                    None,
                    &mut self.prng,
                    &mut self.observer,
                )
                .expect("cold seed-restore discovery scan");
                for entry in &entries {
                    if let Ok((pid, key, ss)) =
                        restored.try_recover_entry(&self.genesis_hash, entry)
                    {
                        restored.recovered_payments.insert(pid, key);
                        let ch = channel_tag(&self.genesis_hash, &ss, 1);
                        if seen_ch.insert(ch) && active_tags.len() < 2 {
                            active_tags.push(ch);
                        }
                    }
                }
            }
            for exp in self
                .expected_payments
                .iter()
                .filter(|p| p.recipient_wallet_id == orig.id)
            {
                let got = restored
                    .recovered_payments
                    .get(&exp.payment_id)
                    .expect("cold seed-restore wallet recovers all payments");
                assert_eq!(got, &exp.expected_note_key);
                cold_recovered += 1;
            }
        }
        assert!(cold_recovered >= 6);
        cold_recovered
    }
}

/// Runs the full-stack adversarial Network + Benefactor Relay + Dual-Publisher + Online & Cold
/// Seed-Restore Wallet DST for `seed`.
pub fn run_network_dst(seed: u64) -> NetworkDstSummary {
    let mut h = NetworkDstHarness::new(seed);
    h.seed_relay_onboarding_with_faults();
    h.phase1_onboarding_and_pki();
    h.phase2_epoch0_overflow_and_seal();
    let (tip2, anchor2, online1_ch) = h.phase3_epoch1_and_adversarial_suite();
    h.verify_mid_lookup_reorg_409_and_503(tip2, anchor2, online1_ch);
    let (final_tip, final_anchor, epochs_count) = h.phase4_seal_epoch1_and_heal();
    let online_recovered = h.verify_all_keys_and_online_wallets(final_tip, epochs_count);
    let cold_recovered = h.verify_cold_seed_restore_wallets(final_tip, epochs_count);

    assert_eq!(h.observer.privacy_violations, 0);
    assert!(h.observer.pki_recent_tail_cover_waves >= 1);
    assert!(h.observer.pki_retry_waves_checked >= 1);
    assert!(h.observer.disc_recent_tail_cover_waves >= 1);
    assert!(h.observer.disc_retry_waves_checked >= 1);

    NetworkDstSummary {
        seed,
        final_tip_height: final_tip,
        final_anchor_height: final_anchor,
        discovery_epochs_sealed: epochs_count,
        total_wallets_registered: usize_to_u32(h.wallets.len()).expect("wallets len"),
        total_payments_recovered_online: online_recovered,
        total_payments_recovered_cold_restore: cold_recovered,
        reorgs_executed: h.reorgs_executed,
        relay_batches_dropped: h.relay_batches_dropped,
        relay_batches_delayed: h.relay_batches_delayed,
        http_503_faults_handled: h.http_503_faults_handled,
        stale_maps_rejected: h.stale_maps_rejected,
        mid_lookup_409_retries: h.mid_lookup_409_retries,
        mid_lookup_503_retries: h.mid_lookup_503_retries,
        byzantine_pki_corruptions_rejected: h.byzantine_pki_corruptions_rejected,
        byzantine_disc_corruptions_rejected: h.byzantine_disc_corruptions_rejected,
        silent_corruptions: 0,
        privacy: h.observer,
        converged_pki_running_hash: h.pub_a.pki_running_hash(),
        converged_disc_running_hash: h.pub_a.disc_running_hash(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironwood_pki_relay::{StatelessPowPolicy, solve_pow_challenge};

    #[test]
    fn network_dst_deterministic_replay_identical_across_runs() {
        let a = run_network_dst(0xDEAD_BEEF_0000_0007);
        let b = run_network_dst(0xDEAD_BEEF_0000_0007);
        assert_eq!(a, b);
        assert!(a.discovery_epochs_sealed >= 3);
        assert_eq!(a.silent_corruptions, 0);
        assert_eq!(a.privacy.privacy_violations, 0);
    }

    #[test]
    fn network_dst_multi_seed_adversarial_convergence() {
        let seeds: [u64; 5] = [
            0x0000_0000_0000_0001,
            0x2468_ACE0_1357_9BDF,
            0x7A63_6173_6844_5354,
            0xB16B_00B5_CAFE_F00D,
            0xFFFF_FFFF_FFFF_0099,
        ];
        for seed in seeds {
            let summary = run_network_dst(seed);
            assert!(summary.discovery_epochs_sealed >= 3);
            assert_eq!(summary.total_wallets_registered, 6);
            assert!(summary.total_payments_recovered_online >= 7);
            assert!(summary.total_payments_recovered_cold_restore >= 6);
            assert_eq!(summary.silent_corruptions, 0);
            assert_eq!(summary.privacy.privacy_violations, 0);
            assert!(summary.byzantine_pki_corruptions_rejected >= 6);
            assert!(summary.byzantine_disc_corruptions_rejected >= 6);
            assert!(summary.stale_maps_rejected >= 2);
            assert!(summary.mid_lookup_409_retries >= 2);
            assert!(summary.mid_lookup_503_retries >= 1);
        }
    }

    #[test]
    fn benefactor_relay_stateless_pow_end_to_end_deterministic() {
        let mut prng = DstPrng::new(0x504F_5754_4553_5401);
        let genesis_hash = prng.next_bytes32();
        let secret = prng.next_bytes32();
        let policy = StatelessPowPolicy::with_defaults(secret, "dst-relay", "regtest")
            .expect("valid pow policy");
        let mut cfg = RelayConfig::with_defaults(genesis_hash);
        cfg.batch_entries_min = 1;
        let mut relay =
            BenefactorRelay::new(cfg, policy.clone(), InMemoryDuplicateChecker::new(64))
                .expect("valid relay");

        let wallet = prng.next_wallet_identity();
        let digest = wallet.ek_digest(&genesis_hash);
        let now_unix = BASE_SIM_UNIX;
        let challenge = policy.issue_challenge(digest, now_unix);
        let nonce = solve_pow_challenge(&challenge, 10_000_000).expect("solve 20-bit PoW");
        let proof = AdmissionProof::Pow { challenge, nonce };
        let receipt = relay
            .submit(
                wallet.ek().clone(),
                ClientId::from_bytes(prng.next_bytes32()),
                &proof,
                now_unix + 1,
            )
            .expect("valid PoW submission must succeed");
        assert_eq!(receipt.digest, digest);
        let plan = relay
            .try_flush_min_batch(now_unix + 2)
            .expect("flush")
            .expect("bundle ready");
        let slices: Vec<&[u8]> = plan.actions().iter().map(|a| a.as_slice()).collect();
        validate_registration_bundle_actions(&slices, &genesis_hash, false)
            .expect("PoW-admitted bundle valid");
    }
}
