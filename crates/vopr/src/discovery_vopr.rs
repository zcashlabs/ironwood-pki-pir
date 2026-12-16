//! Minimal genesis-replay oracle, deterministic fault-injection simulator, and E2E PIR
//! verification for NU9 Payment Discovery PIR (`ZKD1`, `ironwood-pki-discovery`).

use std::collections::BTreeMap;
use std::sync::Arc;

use ironwood_pki_discovery::{
    BlockAction as DiscoveryBlockAction, DiscoveryConfig, DiscoveryEpochDescriptor, DiscoveryError,
    DiscoveryMapDocument, DiscoveryPirClient, DiscoveryPirEngine, DiscoveryPirHost,
    DiscoveryStateMachine, discovery_running_hash_initial, discovery_running_hash_update,
};
use ironwood_pki_protocol::{
    DISCOVERY_ACTION_BYTES, DISCOVERY_ROW_ENTRIES_COUNT_MAX, DISCOVERY_SPAN_BLOCKS_MAX,
    DISCOVERY_SPAN_ENTRIES_TARGET, DiscoveryActionOutcome, DiscoveryEntry, DiscoveryTag,
    FINALITY_DEPTH_BLOCKS, ROW_BYTES, SessionId, TABLE_ROWS_COUNT, TableState,
    ZIP218_BLOCK_ACTIONS_MAX, ZIP218_BLOCK_DELIVERY_BYTES_MAX, const_assert, discovery_row_index,
    discovery_session_id, div_floor_u32, encode_discovery_overflow, encode_discovery_row,
    encode_registration_action, is_discovery_span_sealed, parse_discovery_action, sha256_bytes,
    u32_to_usize, usize_to_u32, verify_discovery_row_zero_padding,
};
use sha2::{Digest, Sha256};

use crate::prng::{SimAction, SimBlock, VoprPrng, deterministic_block_hash};

const_assert!(DISCOVERY_SPAN_BLOCKS_MAX == 3_456);
const_assert!(DISCOVERY_SPAN_ENTRIES_TARGET == 10_000);
const_assert!(DISCOVERY_ROW_ENTRIES_COUNT_MAX == 7);
const_assert!(FINALITY_DEPTH_BLOCKS == 1_000);
const_assert!(ROW_BYTES == 8_192);

/// Recomputed adaptive span state from `DiscoveryGenesisOracle`.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct OracleDiscoveryEpoch {
    pub epoch_id: u32,
    pub start_height: u32,
    pub end_height: u32,
    pub closed: bool,
    pub entries_count: u32,
    pub overflow_count: u32,
    pub rows: BTreeMap<u32, Vec<DiscoveryEntry>>,
    pub overflow_entries: Vec<DiscoveryEntry>,
}

impl OracleDiscoveryEpoch {
    /// Recomputes the exact SHA-256 of this span's lossless public overflow payload.
    pub fn expected_overflow_sha256(&self) -> [u8; 32] {
        assert!(self.overflow_entries.len() == u32_to_usize(self.overflow_count));
        let bytes = encode_discovery_overflow(&self.overflow_entries);
        let digest = sha256_bytes(&bytes);
        assert!(digest.len() == 32);
        digest
    }
    /// Recomputes one expected `8,192 B` discovery row and verifies strict `0x00` padding.
    pub fn expected_row(&self, row_index: u32) -> [u8; ROW_BYTES as usize] {
        assert!(row_index < TABLE_ROWS_COUNT);
        let slice: &[DiscoveryEntry] = self.rows.get(&row_index).map_or(&[], Vec::as_slice);
        let count = usize_to_u32(slice.len()).expect("row count fits u32");
        assert!(count <= DISCOVERY_ROW_ENTRIES_COUNT_MAX);
        let mut row = [0u8; ROW_BYTES as usize];
        encode_discovery_row(&mut row, slice);
        verify_discovery_row_zero_padding(&row, count)
            .expect("oracle discovery row must satisfy strict 0x00 padding");
        row
    }

    /// Recomputes the exact SHA-256 of the full 32 MiB zero-padded discovery epoch table.
    pub fn expected_rows_sha256(&self) -> [u8; 32] {
        assert!(self.rows.len() <= u32_to_usize(TABLE_ROWS_COUNT));
        let mut hasher = Sha256::new();
        let zero_row = [0u8; ROW_BYTES as usize];
        for row_index in 0..TABLE_ROWS_COUNT {
            if self.rows.contains_key(&row_index) {
                let row = self.expected_row(row_index);
                hasher.update(row);
            } else {
                hasher.update(zero_row);
            }
        }
        let digest: [u8; 32] = hasher.finalize().into();
        assert!(digest.len() == 32);
        digest
    }
}

/// Complete canonical Discovery state recomputed from genesis with zero cached state.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct OracleDiscoverySnapshot {
    pub anchor_height: u32,
    pub anchor_hash: [u8; 32],
    pub total_entries_count: u32,
    pub total_overflow_count: u64,
    pub running_hash: [u8; 32],
    pub epochs: Vec<OracleDiscoveryEpoch>,
}

/// Minimal unoptimized genesis-replay oracle for NU9 Payment Discovery (`ZKD1`).
#[derive(Clone, Debug)]
pub struct DiscoveryGenesisOracle {
    genesis_hash: [u8; 32],
    activation_height: u32,
    blocks: Vec<SimBlock>,
}

impl DiscoveryGenesisOracle {
    /// Creates an empty Discovery genesis-replay oracle.
    pub fn new(genesis_hash: [u8; 32], activation_height: u32) -> Self {
        assert!(genesis_hash.len() == 32);
        let oracle = Self {
            genesis_hash,
            activation_height,
            blocks: Vec::new(),
        };
        assert!(oracle.blocks.is_empty());
        oracle
    }

    /// Returns stored canonical blocks from activation height onward.
    pub fn blocks(&self) -> &[SimBlock] {
        assert!(self.genesis_hash.len() == 32);
        if let Some(first) = self.blocks.first() {
            assert!(first.height == self.activation_height);
        }
        &self.blocks
    }

    /// Appends one canonical block in strict contiguous height order.
    pub fn push_block(&mut self, block: SimBlock) {
        let expected_height = match self.blocks.last() {
            None => self.activation_height,
            Some(prev) => prev.height + 1,
        };
        assert!(block.height == expected_height);
        self.blocks.push(block);
        assert!(self.blocks.last().expect("pushed").height == expected_height);
    }

    /// Truncates canonical history to preserve `common_ancestor_height` INCLUSIVELY.
    pub fn truncate_to(&mut self, common_ancestor_height: u32) {
        assert!(common_ancestor_height >= self.activation_height);
        let keep_len = u32_to_usize(common_ancestor_height - self.activation_height + 1);
        assert!(keep_len <= self.blocks.len());
        self.blocks.truncate(keep_len);
        assert!(self.blocks.last().expect("non-empty").height == common_ancestor_height);
    }

    /// Recomputes all adaptive discovery spans, row buckets, overflow counts, and `running_hash`
    /// from activation genesis with zero cached state.
    pub fn recompute(&self) -> OracleDiscoverySnapshot {
        assert!(!self.blocks.is_empty());
        let mut epochs: Vec<OracleDiscoveryEpoch> = Vec::new();
        let mut total_entries_count: u32 = 0;
        let mut total_overflow_count: u64 = 0;
        let mut running_hash = discovery_running_hash_initial();

        for block in &self.blocks {
            if block.height < self.activation_height {
                continue;
            }
            let open_new = epochs.last().is_none_or(|ep| ep.closed);
            if open_new {
                let next_id = usize_to_u32(epochs.len()).expect("next epoch id fits u32");
                epochs.push(OracleDiscoveryEpoch {
                    epoch_id: next_id,
                    start_height: block.height,
                    end_height: block.height,
                    closed: false,
                    entries_count: 0,
                    overflow_count: 0,
                    rows: BTreeMap::new(),
                    overflow_entries: Vec::new(),
                });
            }
            let epoch = epochs.last_mut().expect("active span exists");
            epoch.end_height = block.height;
            let epoch_id = epoch.epoch_id;
            for action in &block.actions {
                if let DiscoveryActionOutcome::Valid(payload) =
                    parse_discovery_action(&action.opaque_bytes)
                {
                    let entry =
                        payload.to_entry(block.height, action.tx_index, action.action_index);
                    if entry.is_all_zero() {
                        continue;
                    }
                    let row_idx = discovery_row_index(&self.genesis_hash, epoch_id, entry.tag);
                    let bucket = epoch.rows.entry(row_idx).or_default();
                    if usize_to_u32(bucket.len()).expect("bucket len fits u32")
                        >= DISCOVERY_ROW_ENTRIES_COUNT_MAX
                    {
                        epoch.overflow_entries.push(entry.clone());
                        epoch.overflow_count += 1;
                        total_overflow_count += 1;
                        running_hash = discovery_running_hash_update(&running_hash, &entry);
                    } else {
                        bucket.push(entry.clone());
                        epoch.entries_count += 1;
                        total_entries_count += 1;
                        running_hash = discovery_running_hash_update(&running_hash, &entry);
                    }
                }
            }
            let total_indexed = epoch.entries_count + epoch.overflow_count;
            epoch.closed =
                is_discovery_span_sealed(epoch.start_height, epoch.end_height, total_indexed);
        }
        let tip = self.blocks.last().expect("non-empty");
        assert!(tip.height >= self.activation_height);
        OracleDiscoverySnapshot {
            anchor_height: tip.height,
            anchor_hash: tip.block_hash,
            total_entries_count,
            total_overflow_count,
            running_hash,
            epochs,
        }
    }
}

/// Configuration for one deterministic Discovery PIR-VOPR run.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DiscoveryVoprConfig {
    pub seed: u64,
    pub blocks_count: u32,
    pub activation_height: u32,
    pub inject_burst_sealing: bool,
    pub inject_reorgs: bool,
    pub inject_crashes: bool,
}

impl DiscoveryVoprConfig {
    /// Standard randomized Discovery VOPR config with a traffic burst exercising count-triggered
    /// adaptive span sealing (`>= 10,000` entries), reorgs across the seal boundary, and crashes.
    pub fn standard(seed: u64, blocks_count: u32) -> Self {
        assert!(blocks_count >= 40);
        const { assert!(DISCOVERY_SPAN_ENTRIES_TARGET == 10_000) };
        Self {
            seed,
            blocks_count,
            activation_height: 100,
            inject_burst_sealing: true,
            inject_reorgs: true,
            inject_crashes: true,
        }
    }

    /// Deep finality & reorg config (`1,160` blocks with initial burst -> count-sealed `span 0`
    /// transitions `Open -> Closed -> Final`, exercising depth `1,000` reorgs + depth `1,001`
    /// rejection).
    pub fn finality_and_deep_reorgs(seed: u64) -> Self {
        const { assert!(DISCOVERY_SPAN_ENTRIES_TARGET == 10_000) };
        const { assert!(FINALITY_DEPTH_BLOCKS == 1_000) };
        Self {
            seed,
            blocks_count: 1_160,
            activation_height: 100,
            inject_burst_sealing: true,
            inject_reorgs: true,
            inject_crashes: true,
        }
    }

    /// Low-traffic daily span sealing & finality config (`4,480` sparse blocks -> day-sealed
    /// `span 0` closes at block `3,456`, rolls back across the day boundary, and transitions
    /// `Open -> Closed -> Final` at block `4,456`).
    pub fn daily_time_seal_and_finality(seed: u64) -> Self {
        const { assert!(DISCOVERY_SPAN_BLOCKS_MAX == 3_456) };
        const { assert!(FINALITY_DEPTH_BLOCKS == 1_000) };
        Self {
            seed,
            blocks_count: DISCOVERY_SPAN_BLOCKS_MAX + FINALITY_DEPTH_BLOCKS + 24,
            activation_height: 100,
            inject_burst_sealing: false,
            inject_reorgs: true,
            inject_crashes: true,
        }
    }
}

/// Summary metrics emitted after a deterministic Discovery VOPR run completes cleanly.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DiscoveryVoprSummary {
    pub seed: u64,
    pub final_height: u32,
    pub final_entries_count: u32,
    pub final_overflow_count: u64,
    pub active_epochs_count: u32,
    pub publications_verified_count: u32,
    pub reorgs_executed_count: u32,
    pub max_reorg_depth_executed: u32,
    pub crashes_recovered_count: u32,
    pub final_epoch_observed: bool,
}

struct DiscoveryPublisherNode {
    state: DiscoveryStateMachine,
    host: Arc<DiscoveryPirHost>,
}

impl DiscoveryPublisherNode {
    fn new(genesis_hash: [u8; 32], activation_height: u32, epochs_capacity: u32) -> Self {
        assert!(epochs_capacity >= 1);
        let cfg = DiscoveryConfig::new(genesis_hash, activation_height, epochs_capacity);
        let state = DiscoveryStateMachine::new(cfg);
        let host = Arc::new(DiscoveryPirHost::new(DiscoveryPirEngine::mock(genesis_hash)));
        assert!(state.total_entries_count() == 0);
        Self { state, host }
    }
}

/// Runs the single-threaded 64-bit-seed deterministic Discovery PIR-VOPR simulator.
pub fn run_discovery_vopr(cfg: DiscoveryVoprConfig) -> DiscoveryVoprSummary {
    assert!(cfg.blocks_count >= 16);
    let epochs_capacity = div_floor_u32(cfg.blocks_count, DISCOVERY_SPAN_BLOCKS_MAX) + 4;
    assert!(epochs_capacity >= 4);

    let mut prng = VoprPrng::new(cfg.seed ^ 0x4449_5343_564f_5052);
    let genesis_hash = prng.next_bytes32();
    let hot_tag = prng.next_discovery_tag();
    let mut driver = DiscoverySimDriver {
        cfg,
        genesis_hash,
        epochs_capacity,
        hot_tag,
        prng,
        oracle: DiscoveryGenesisOracle::new(genesis_hash, cfg.activation_height),
        pub_a: DiscoveryPublisherNode::new(genesis_hash, cfg.activation_height, epochs_capacity),
        pub_b: DiscoveryPublisherNode::new(genesis_hash, cfg.activation_height, epochs_capacity),
        final_anchors: BTreeMap::new(),
        fork_id: 0,
        publications_verified: 0,
        reorgs_executed: 0,
        max_reorg_depth: 0,
        crashes_recovered: 0,
    };
    driver.run_all_blocks();
    driver.into_summary()
}

struct DiscoverySimDriver {
    cfg: DiscoveryVoprConfig,
    genesis_hash: [u8; 32],
    epochs_capacity: u32,
    hot_tag: DiscoveryTag,
    prng: VoprPrng,
    oracle: DiscoveryGenesisOracle,
    pub_a: DiscoveryPublisherNode,
    pub_b: DiscoveryPublisherNode,
    final_anchors: BTreeMap<u32, ([u8; 32], SessionId)>,
    fork_id: u32,
    publications_verified: u32,
    reorgs_executed: u32,
    max_reorg_depth: u32,
    crashes_recovered: u32,
}

impl DiscoverySimDriver {
    fn run_all_blocks(&mut self) {
        assert!(self.cfg.blocks_count >= 16);
        assert!(self.pub_a.state.last_height().is_none());

        for offset in 0..self.cfg.blocks_count {
            let height = self.cfg.activation_height + offset;
            let burst_block = self.cfg.inject_burst_sealing && offset < 33;
            let force_hot_overflow =
                !burst_block && (offset < 6 || offset == 35 || offset == DISCOVERY_SPAN_BLOCKS_MAX);
            let block = generate_discovery_sim_block(
                &mut self.prng,
                height,
                self.fork_id,
                self.hot_tag,
                burst_block,
                force_hot_overflow,
            );
            let prev_epochs = self.pub_a.state.active_epochs_count();
            self.ingest_block_everywhere(block);

            let span_changed = self.pub_a.state.active_epochs_count() != prev_epochs;
            let span_just_sealed = self.pub_a.state.active_epochs_count() > 0
                && self
                    .pub_a
                    .state
                    .epoch_bounds(self.pub_a.state.active_epochs_count() - 1)
                    .expect("last span exists")
                    .2;
            let is_boundary = span_changed || span_just_sealed;
            if is_boundary
                || offset.is_multiple_of(256)
                || offset + 1 == self.cfg.blocks_count
            {
                self.verify_publication(is_boundary || offset + 1 == self.cfg.blocks_count);
            }
            self.maybe_inject_reorg(height, offset);
            self.maybe_inject_crash(offset);
        }
        assert!(self.publications_verified >= 1);
    }

    fn ingest_block_everywhere(&mut self, block: SimBlock) {
        let seed = self.cfg.seed;
        let disc_actions = to_discovery_actions(&block);
        let out_a = self
            .pub_a
            .state
            .ingest_block(block.height, block.block_hash, &disc_actions)
            .unwrap_or_else(|e| panic!("seed={seed} discovery pub_a ingest failed: {e}"));
        let out_b = self
            .pub_b
            .state
            .ingest_block(block.height, block.block_hash, &disc_actions)
            .unwrap_or_else(|e| panic!("seed={seed} discovery pub_b ingest failed: {e}"));
        assert!(
            out_a == out_b,
            "seed={seed} height={} discovery pub_a/pub_b ingest mismatch",
            block.height
        );
        self.oracle.push_block(block);
        assert!(self.pub_a.state.total_entries_count() == self.pub_b.state.total_entries_count());
    }

    fn verify_publication(&mut self, check_full_rows_sha: bool) {
        let seed = self.cfg.seed;
        let map_a = self
            .pub_a
            .host
            .publish_from_state(&mut self.pub_a.state)
            .unwrap_or_else(|e| panic!("seed={seed} discovery host_a publish failed: {e}"));
        let map_b = self
            .pub_b
            .host
            .publish_from_state(&mut self.pub_b.state)
            .unwrap_or_else(|e| panic!("seed={seed} discovery host_b publish failed: {e}"));
        assert!(
            map_a == map_b,
            "seed={seed} height={} discovery map pub_a != pub_b",
            map_a.anchor_height
        );

        let oracle_snap = self.oracle.recompute();
        assert!(
            map_a.total_entries_count == oracle_snap.total_entries_count,
            "seed={seed} discovery total_entries_count mismatch"
        );
        assert!(
            map_a.total_overflow_count == oracle_snap.total_overflow_count,
            "seed={seed} discovery total_overflow_count mismatch"
        );
        assert!(
            map_a.running_hash == oracle_snap.running_hash,
            "seed={seed} discovery running_hash mismatch"
        );
        assert!(
            map_a.epochs.len() == oracle_snap.epochs.len(),
            "seed={seed} discovery epochs count mismatch"
        );

        for (desc, o_epoch) in map_a.epochs.iter().zip(oracle_snap.epochs.iter()) {
            self.verify_epoch_against_oracle(&map_a, desc, o_epoch, check_full_rows_sha);
        }
        self.publications_verified += 1;
    }

    fn verify_epoch_against_oracle(
        &mut self,
        map: &DiscoveryMapDocument,
        desc: &DiscoveryEpochDescriptor,
        o_epoch: &OracleDiscoveryEpoch,
        check_full_rows_sha: bool,
    ) {
        let seed = self.cfg.seed;
        assert!(desc.epoch_id == o_epoch.epoch_id);
        assert!(
            desc.start_height == o_epoch.start_height && desc.end_height == o_epoch.end_height,
            "seed={seed} epoch={} bounds mismatch vs oracle",
            desc.epoch_id
        );
        assert!(
            desc.entries_count == o_epoch.entries_count,
            "seed={seed} epoch={} entries_count mismatch",
            desc.epoch_id
        );
        assert!(
            desc.overflow_count == o_epoch.overflow_count,
            "seed={seed} epoch={} overflow_count mismatch",
            desc.epoch_id
        );
        let expected_state = DiscoveryEpochDescriptor::span_state(
            desc.start_height,
            desc.end_height,
            desc.entries_count,
            desc.overflow_count,
            map.anchor_height,
        );
        assert!(desc.state == expected_state);
        let expected_ovf_sha = o_epoch.expected_overflow_sha256();
        assert!(
            desc.overflow_sha256 == expected_ovf_sha,
            "seed={seed} epoch={} overflow_sha256 mismatch vs oracle",
            desc.epoch_id
        );

        if check_full_rows_sha {
            let expected_sha = o_epoch.expected_rows_sha256();
            assert!(
                desc.rows_sha256 == expected_sha,
                "seed={seed} epoch={} rows_sha256 mismatch vs oracle",
                desc.epoch_id
            );
            let expected_sid = discovery_session_id(
                &self.genesis_hash,
                desc.epoch_id,
                &expected_sha,
                &desc.public_sha256,
                &expected_ovf_sha,
            );
            assert!(
                desc.session_id == expected_sid,
                "seed={seed} epoch={} session_id mismatch vs oracle",
                desc.epoch_id
            );
        }

        if desc.state == TableState::Final {
            self.record_or_verify_final_anchor(desc);
        }
    }

    fn record_or_verify_final_anchor(&mut self, desc: &DiscoveryEpochDescriptor) {
        let seed = self.cfg.seed;
        assert!(desc.state == TableState::Final);
        match self.final_anchors.get(&desc.epoch_id) {
            None => {
                self.final_anchors
                    .insert(desc.epoch_id, (desc.rows_sha256, desc.session_id));
            }
            Some(&(prev_sha, prev_sid)) => {
                assert!(
                    desc.rows_sha256 == prev_sha,
                    "seed={seed} final epoch={} rows_sha256 mutated!",
                    desc.epoch_id
                );
                assert!(
                    desc.session_id == prev_sid,
                    "seed={seed} final epoch={} session_id mutated!",
                    desc.epoch_id
                );
            }
        }
    }

    fn maybe_inject_reorg(&mut self, height: u32, offset: u32) {
        assert!(height == self.cfg.activation_height + offset);
        if !self.cfg.inject_reorgs || offset == 0 {
            return;
        }
        let depth = match offset {
            8 => Some(1),
            16 => Some(2),
            36 => Some(10),
            140 => Some(100),
            640 => Some(500),
            1_130 => Some(999),
            1_140 => Some(1_000),
            3_460 => Some(10),
            4_470 => Some(1_000),
            _ => None,
        };
        if let Some(d) = depth
            && d <= offset
            && d <= FINALITY_DEPTH_BLOCKS
        {
            self.execute_discovery_reorg(height, d);
        }
        if offset == FINALITY_DEPTH_BLOCKS + 10 {
            let too_deep = height - FINALITY_DEPTH_BLOCKS - 1;
            let res = self.pub_a.state.reorg_to(too_deep);
            assert!(
                matches!(res, Err(DiscoveryError::ReorgBeyondFinality { .. })),
                "seed={} depth 1001 discovery reorg must be rejected",
                self.cfg.seed
            );
        }
    }

    fn execute_discovery_reorg(&mut self, tip_height: u32, depth: u32) {
        let seed = self.cfg.seed;
        assert!(depth >= 1);
        assert!(depth <= FINALITY_DEPTH_BLOCKS);
        let h_common = tip_height - depth;

        let out_a = self
            .pub_a
            .state
            .reorg_to(h_common)
            .unwrap_or_else(|e| panic!("seed={seed} depth={depth} discovery pub_a reorg: {e}"));
        let out_b = self
            .pub_b
            .state
            .reorg_to(h_common)
            .unwrap_or_else(|e| panic!("seed={seed} depth={depth} discovery pub_b reorg: {e}"));
        assert!(out_a == out_b);
        assert!(self.pub_a.state.is_catching_up());

        self.oracle.truncate_to(h_common);
        let oracle_after = self.oracle.recompute();
        assert!(self.pub_a.state.total_entries_count() == oracle_after.total_entries_count);
        assert!(self.pub_a.state.total_overflow_count() == oracle_after.total_overflow_count);
        assert!(self.pub_a.state.running_hash() == oracle_after.running_hash);

        self.fork_id += 1;
        let mut h = h_common + 1;
        while h <= tip_height {
            let offset = h - self.cfg.activation_height;
            let burst_block = self.cfg.inject_burst_sealing && offset < 33;
            let block = generate_discovery_sim_block(
                &mut self.prng,
                h,
                self.fork_id,
                self.hot_tag,
                burst_block,
                !burst_block && h == h_common + 1,
            );
            self.ingest_block_everywhere(block);
            h += 1;
        }
        self.pub_a.state.finish_catchup();
        self.pub_b.state.finish_catchup();
        self.verify_publication(true);

        self.reorgs_executed += 1;
        if depth > self.max_reorg_depth {
            self.max_reorg_depth = depth;
        }
    }

    fn maybe_inject_crash(&mut self, offset: u32) {
        if !self.cfg.inject_crashes {
            return;
        }
        assert!(offset < self.cfg.blocks_count);
        if offset == 40 || offset == 200 || offset == 1_150 || offset == 3_470 {
            let seed = self.cfg.seed;
            self.pub_b = DiscoveryPublisherNode::new(
                self.genesis_hash,
                self.cfg.activation_height,
                self.epochs_capacity,
            );
            for block in self.oracle.blocks() {
                let actions = to_discovery_actions(block);
                self.pub_b
                    .state
                    .ingest_block(block.height, block.block_hash, &actions)
                    .unwrap_or_else(|e| panic!("seed={seed} discovery pub_b crash replay: {e}"));
            }
            assert!(self.pub_b.state.running_hash() == self.pub_a.state.running_hash());
            assert!(
                self.pub_b.state.total_overflow_count() == self.pub_a.state.total_overflow_count()
            );
            self.crashes_recovered += 1;
        }
    }

    fn into_summary(self) -> DiscoveryVoprSummary {
        let final_height = self.pub_a.state.last_height().expect("ingested blocks");
        assert!(self.pub_a.state.running_hash() == self.pub_b.state.running_hash());
        assert!(self.publications_verified >= 1);
        DiscoveryVoprSummary {
            seed: self.cfg.seed,
            final_height,
            final_entries_count: self.pub_a.state.total_entries_count(),
            final_overflow_count: self.pub_a.state.total_overflow_count(),
            active_epochs_count: self.pub_a.state.active_epochs_count(),
            publications_verified_count: self.publications_verified,
            reorgs_executed_count: self.reorgs_executed,
            max_reorg_depth_executed: self.max_reorg_depth,
            crashes_recovered_count: self.crashes_recovered,
            final_epoch_observed: !self.final_anchors.is_empty(),
        }
    }
}

/// End-to-end Discovery PIR verification over in-process HTTP (`DiscoveryPirClient` against
/// `DiscoveryPirHost`) using both fast `Mock` and real `NativeP8` encrypted PIR round-trips.
pub async fn run_discovery_e2e_roundtrip(seed: u64, use_native_p8: bool) -> u32 {
    let mut prng = VoprPrng::new(seed ^ 0x4449_5343_4532_4500);
    let genesis_hash = prng.next_bytes32();
    let activation_height: u32 = 100;
    let target_tag = prng.next_discovery_tag();
    let other_tag = prng.next_discovery_tag();

    let mut state =
        DiscoveryStateMachine::new(DiscoveryConfig::new(genesis_hash, activation_height, 2));
    let mut actions = Vec::new();
    for tx_idx in 1..=3u32 {
        actions.push(DiscoveryBlockAction {
            tx_index: tx_idx,
            action_index: 0,
            opaque_bytes: prng.next_valid_zkd1_action(target_tag),
        });
    }
    actions.push(DiscoveryBlockAction {
        tx_index: 4,
        action_index: 0,
        opaque_bytes: prng.next_valid_zkd1_action(other_tag),
    });
    let hash = deterministic_block_hash(prng.seed(), 0, activation_height);
    state
        .ingest_block(activation_height, hash, &actions)
        .expect("ingest discovery e2e block");

    let host_engine = if use_native_p8 {
        DiscoveryPirEngine::native_p8(genesis_hash)
    } else {
        DiscoveryPirEngine::mock(genesis_hash)
    };
    let client_engine = if use_native_p8 {
        DiscoveryPirEngine::native_p8(genesis_hash)
    } else {
        DiscoveryPirEngine::mock(genesis_hash)
    };

    let host = Arc::new(DiscoveryPirHost::new(host_engine));
    host.publish_from_state(&mut state)
        .expect("publish discovery e2e snapshot");
    let mut client = DiscoveryPirClient::new_router(Arc::clone(&host).router(), client_engine);

    let found_target = client
        .query_tag(0, target_tag)
        .await
        .unwrap_or_else(|e| panic!("seed={seed} discovery query target_tag failed: {e}"));
    assert!(found_target.len() == 3);
    assert!(found_target.iter().all(|e| e.tag == target_tag));

    let found_other = client
        .query_tag(0, other_tag)
        .await
        .unwrap_or_else(|e| panic!("seed={seed} discovery query other_tag failed: {e}"));
    assert!(found_other.len() == 1);
    assert!(found_other[0].tag == other_tag);

    usize_to_u32(found_target.len() + found_other.len()).expect("count fits u32")
}

fn generate_discovery_sim_block(
    prng: &mut VoprPrng,
    height: u32,
    fork_id: u32,
    hot_tag: DiscoveryTag,
    burst_block: bool,
    force_hot_overflow: bool,
) -> SimBlock {
    assert!(height >= 1);
    let mut actions = Vec::new();
    let mut used_bytes: u32 = 0;
    let mut tx_index: u32 = 1;

    let zkd_count = if burst_block {
        320
    } else if force_hot_overflow {
        4
    } else {
        prng.next_u32_range(0, 2)
    };
    for idx in 0..zkd_count {
        if used_bytes + DISCOVERY_ACTION_BYTES > ZIP218_BLOCK_DELIVERY_BYTES_MAX
            || usize_to_u32(actions.len()).expect("len fits u32") >= ZIP218_BLOCK_ACTIONS_MAX
        {
            break;
        }
        let use_hot = (burst_block && idx == 0)
            || (!burst_block && (force_hot_overflow || prng.chance(1, 5)));
        let tag = if use_hot {
            hot_tag
        } else {
            prng.next_discovery_tag()
        };
        let payload = prng.next_valid_zkd1_action(tag);
        used_bytes += usize_to_u32(payload.len()).expect("len fits u32");
        actions.push(SimAction {
            tx_index,
            action_index: 0,
            opaque_bytes: payload,
        });
        tx_index += 1;
    }

    if !burst_block && prng.chance(1, 3) {
        let extra = match prng.next_u32_below(3) {
            0 => prng.next_malformed_zkd1_action(),
            1 => encode_registration_action(&prng.next_valid_ek()).to_vec(),
            _ => prng.next_ignored_action(),
        };
        let extra_len = usize_to_u32(extra.len()).expect("len fits u32");
        if used_bytes + extra_len <= ZIP218_BLOCK_DELIVERY_BYTES_MAX {
            used_bytes += extra_len;
            actions.push(SimAction {
                tx_index,
                action_index: 0,
                opaque_bytes: extra,
            });
        }
    }

    assert!(used_bytes <= ZIP218_BLOCK_DELIVERY_BYTES_MAX);
    SimBlock {
        height,
        block_hash: deterministic_block_hash(prng.seed(), fork_id, height),
        actions,
    }
}

fn to_discovery_actions(block: &SimBlock) -> Vec<DiscoveryBlockAction> {
    assert!(block.height >= 1);
    let out: Vec<DiscoveryBlockAction> = block
        .actions
        .iter()
        .map(|a| DiscoveryBlockAction {
            tx_index: a.tx_index,
            action_index: a.action_index,
            opaque_bytes: a.opaque_bytes.clone(),
        })
        .collect();
    assert!(out.len() == block.actions.len());
    out
}
