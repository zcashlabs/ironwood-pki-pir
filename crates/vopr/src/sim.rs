//! Seeded deterministic fault-injection simulator (PIR-VOPR) for ZIP-XXXX PKI PIR.
//!
//! Drives two independent publishers (Publisher A continuous; Publisher B with simulated crashes,
//! restarts, and mid-catch-up pauses) alongside `PkiGenesisOracle` across random NU9 workloads,
//! slot crossings (`5 -> 6`), table crossings (`24,575 -> 24,576`), finality sealing (`1,000`
//! blocks), and reorgs of depth `1..=1,000`.

use std::collections::BTreeMap;
use std::sync::Arc;

use ironwood_pki_pir::{MockPirBackend, PirError, QueryHost, QueryHostConfig};
use ironwood_pki_protocol::{
    DATA_ROW_ENTRIES_COUNT_MAX, DATA_TABLE_ENTRIES_COUNT_MAX, EncapsulationKey,
    FINALITY_DEPTH_BLOCKS, MUTABLE_TABLES_DIFF_MAX, MapDocument, PUBLISH_INTERVAL_BLOCKS,
    REPLAY_BLOCKS_PER_TICK_MAX, ROW_BYTES, RegistrationActionOutcome, SessionId, TableState,
    const_assert, div_ceil_u32, encode_registration_action, is_publish_tick,
    parse_registration_action, u32_to_usize, usize_to_u32, verify_table_zero_padding,
};
use ironwood_pki_state::{
    BLOCK_VALID_KEYS_MAX, BlockAction, RegistryConfig, RegistryStateMachine, ReplayBlock,
    StateError,
};

use crate::oracle::{OracleSnapshot, PkiGenesisOracle};
use crate::prng::{
    BlockGenProfile, SimAction, SimBlock, VoprPrng, deterministic_block_hash,
    generate_pki_sim_block,
};

const_assert!(DATA_ROW_ENTRIES_COUNT_MAX == 6);
const_assert!(DATA_TABLE_ENTRIES_COUNT_MAX == 24_576);
const_assert!(FINALITY_DEPTH_BLOCKS == 1_000);
const_assert!(MUTABLE_TABLES_DIFF_MAX == 2);
const_assert!(REPLAY_BLOCKS_PER_TICK_MAX == 256);

/// Explicit reorg depths exercised by the deterministic simulator (ZIP-XXXX §8).
pub const MANDATORY_REORG_DEPTHS: [u32; 7] = [1, 2, 10, 100, 500, 999, 1_000];

/// Configuration for one deterministic PIR-VOPR simulation run.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PkiVoprConfig {
    pub seed: u64,
    pub blocks_count: u32,
    pub data_tables_capacity_max: u32,
    pub activation_height: u32,
    pub fast_fill_mode: bool,
    pub inject_reorgs: bool,
    pub inject_crashes: bool,
    pub verify_oracle_hashes_every_tick: bool,
}

impl PkiVoprConfig {
    /// Returns a standard randomized VOPR configuration for `seed` and `blocks_count`.
    pub fn standard(seed: u64, blocks_count: u32) -> Self {
        assert!(blocks_count >= PUBLISH_INTERVAL_BLOCKS);
        const { assert!(PUBLISH_INTERVAL_BLOCKS == 4) };
        Self {
            seed,
            blocks_count,
            data_tables_capacity_max: 2,
            activation_height: 100,
            fast_fill_mode: false,
            inject_reorgs: true,
            inject_crashes: true,
            verify_oracle_hashes_every_tick: true,
        }
    }

    /// Returns a boundary-crossing configuration covering slot `5 -> 6`, table `24,575 -> 24,576`,
    /// finality at `1,000` blocks, and deep reorgs up to depth `1,000`.
    pub fn boundary_and_finality(seed: u64) -> Self {
        const { assert!(DATA_TABLE_ENTRIES_COUNT_MAX == 24_576) };
        const { assert!(FINALITY_DEPTH_BLOCKS == 1_000) };
        Self {
            seed,
            blocks_count: 1_960,
            data_tables_capacity_max: 3,
            activation_height: 100,
            fast_fill_mode: true,
            inject_reorgs: true,
            inject_crashes: true,
            verify_oracle_hashes_every_tick: false,
        }
    }
}

/// Summary metrics emitted after a deterministic PIR-VOPR run completes cleanly.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PkiVoprSummary {
    pub seed: u64,
    pub final_height: u32,
    pub final_entries_count: u32,
    pub final_tables_count: u32,
    pub ticks_verified_count: u32,
    pub oracle_hash_checks_count: u32,
    pub reorgs_executed_count: u32,
    pub max_reorg_depth_executed: u32,
    pub crashes_recovered_count: u32,
    pub slot_boundary_crossed: bool,
    pub table_boundary_crossed: bool,
    pub final_table_observed: bool,
}

struct PublisherNode {
    state: RegistryStateMachine,
    host: Arc<QueryHost<MockPirBackend>>,
}

impl PublisherNode {
    fn new(
        genesis_hash: [u8; 32],
        activation_height: u32,
        data_tables_capacity_max: u32,
        dedup_seed: (u64, u64),
    ) -> Self {
        let reg_cfg = RegistryConfig::new(
            "regtest",
            genesis_hash,
            activation_height,
            data_tables_capacity_max,
        )
        .with_dedup_seed(dedup_seed);
        let state = RegistryStateMachine::new(reg_cfg).expect("valid vopr registry config");
        let host_cfg = QueryHostConfig::new(data_tables_capacity_max);
        let host = QueryHost::new(MockPirBackend::new(genesis_hash), host_cfg)
            .expect("valid vopr host config");
        assert!(state.total_entries_count() == 0);
        assert!(!host.is_ready());
        Self { state, host }
    }
}

struct PkiSimDriver {
    cfg: PkiVoprConfig,
    genesis_hash: [u8; 32],
    prng: VoprPrng,
    oracle: PkiGenesisOracle,
    pub_a: PublisherNode,
    pub_b: PublisherNode,
    known_keys: Vec<EncapsulationKey>,
    final_anchors: BTreeMap<u32, ([u8; 32], SessionId)>,
    fork_id: u32,
    ticks_verified: u32,
    oracle_hash_checks: u32,
    reorgs_executed: u32,
    max_reorg_depth: u32,
    crashes_recovered: u32,
    slot_boundary_crossed: bool,
    table_boundary_crossed: bool,
}

/// Runs the single-threaded 64-bit-seed deterministic PIR-VOPR simulator end-to-end.
pub fn run_pki_vopr(cfg: PkiVoprConfig) -> PkiVoprSummary {
    assert!(cfg.blocks_count >= PUBLISH_INTERVAL_BLOCKS);
    assert!(cfg.data_tables_capacity_max >= 1);

    let mut prng = VoprPrng::new(cfg.seed);
    let genesis_hash = prng.next_bytes32();
    let seed_a = next_dedup_seed(&mut prng);
    let seed_b = next_dedup_seed(&mut prng);
    let oracle = PkiGenesisOracle::new(genesis_hash, cfg.activation_height);
    let pub_a = PublisherNode::new(
        genesis_hash,
        cfg.activation_height,
        cfg.data_tables_capacity_max,
        seed_a,
    );
    let pub_b = PublisherNode::new(
        genesis_hash,
        cfg.activation_height,
        cfg.data_tables_capacity_max,
        seed_b,
    );

    let mut driver = PkiSimDriver {
        cfg,
        genesis_hash,
        prng,
        oracle,
        pub_a,
        pub_b,
        known_keys: Vec::new(),
        final_anchors: BTreeMap::new(),
        fork_id: 0,
        ticks_verified: 0,
        oracle_hash_checks: 0,
        reorgs_executed: 0,
        max_reorg_depth: 0,
        crashes_recovered: 0,
        slot_boundary_crossed: false,
        table_boundary_crossed: false,
    };

    driver.execute_all_blocks();
    driver.into_summary()
}

impl PkiSimDriver {
    fn execute_all_blocks(&mut self) {
        assert!(self.cfg.blocks_count >= PUBLISH_INTERVAL_BLOCKS);
        assert!(self.pub_a.state.current_height().is_none());

        let mut offset: u32 = 0;
        while offset < self.cfg.blocks_count {
            if self.cfg.fast_fill_mode && offset == 9 && self.cfg.blocks_count > 900 {
                self.fast_sync_ramp_blocks(9, 896);
                offset = 896;
                continue;
            }
            let height = self.cfg.activation_height + offset;
            let prev_entries = self.pub_a.state.total_entries_count();
            let block = self.generate_next_block(height, prev_entries);
            self.ingest_canonical_block(block);
            self.record_boundary_crossings(prev_entries);

            if is_publish_tick(height, self.cfg.activation_height) {
                self.verify_publish_tick(height, false);
            }
            self.maybe_inject_reorg(height, offset);
            self.maybe_inject_crash(height, offset);
            offset += 1;
        }

        let tip_height = self.cfg.activation_height + self.cfg.blocks_count - 1;
        if !is_publish_tick(tip_height, self.cfg.activation_height) {
            self.advance_to_next_tick(tip_height);
        }
        assert!(self.ticks_verified >= 1);
    }

    fn fast_sync_ramp_blocks(&mut self, start_offset: u32, end_offset_exclusive: u32) {
        assert!(start_offset < end_offset_exclusive);
        let target_height = self.cfg.activation_height + end_offset_exclusive - 1;
        self.pub_a.state.begin_catch_up(target_height);
        self.pub_b.state.begin_catch_up(target_height);
        assert!(self.pub_a.state.is_catching_up());

        let mut batch: Vec<SimBlock> = Vec::with_capacity(u32_to_usize(REPLAY_BLOCKS_PER_TICK_MAX));
        let mut entries_est = self.pub_a.state.total_entries_count();
        for offset in start_offset..end_offset_exclusive {
            let height = self.cfg.activation_height + offset;
            let block = self.generate_next_block(height, entries_est);
            entries_est = entries_est.saturating_add(BLOCK_VALID_KEYS_MAX);
            batch.push(block);
            if batch.len() == u32_to_usize(REPLAY_BLOCKS_PER_TICK_MAX) {
                self.feed_replacement_chunks(&batch);
                batch.clear();
            }
        }
        if !batch.is_empty() {
            self.feed_replacement_chunks(&batch);
        }
        assert!(!self.pub_a.state.is_catching_up());
        assert!(!self.pub_b.state.is_catching_up());
    }

    fn advance_to_next_tick(&mut self, from_height: u32) {
        assert!(from_height >= self.cfg.activation_height);
        let mut h = from_height;
        for _ in 0..PUBLISH_INTERVAL_BLOCKS {
            h += 1;
            let prev = self.pub_a.state.total_entries_count();
            let block = self.generate_next_block(h, prev);
            self.ingest_canonical_block(block);
            self.record_boundary_crossings(prev);
            if is_publish_tick(h, self.cfg.activation_height) {
                self.verify_publish_tick(h, true);
                assert!(self.ticks_verified >= 1);
                return;
            }
        }
        unreachable!("publish tick must occur within PUBLISH_INTERVAL_BLOCKS");
    }

    fn generate_next_block(&mut self, height: u32, prev_entries: u32) -> SimBlock {
        assert!(height >= self.cfg.activation_height);
        let cap_entries = self.cfg.data_tables_capacity_max * DATA_TABLE_ENTRIES_COUNT_MAX;
        assert!(prev_entries <= cap_entries);

        let profile = if self.cfg.fast_fill_mode {
            fast_fill_block_profile(self.fork_id, height, prev_entries, cap_entries)
        } else {
            let max_room = (cap_entries - prev_entries).min(BLOCK_VALID_KEYS_MAX);
            let target_max = max_room.min(if self.prng.chance(1, 5) { 27 } else { 8 });
            BlockGenProfile {
                fork_id: self.fork_id,
                target_valid_keys_min: 0,
                target_valid_keys_max: target_max,
                inject_faults: true,
            }
        };
        generate_pki_sim_block(&mut self.prng, height, profile, &mut self.known_keys)
    }

    fn ingest_canonical_block(&mut self, block: SimBlock) {
        let actions = block.as_block_actions();
        let out_a = self
            .pub_a
            .state
            .ingest_block(block.height, block.block_hash, &actions)
            .unwrap_or_else(|e| panic!("seed={} pub_a ingest failed: {e}", self.cfg.seed));
        let out_b = self
            .pub_b
            .state
            .ingest_block(block.height, block.block_hash, &actions)
            .unwrap_or_else(|e| panic!("seed={} pub_b ingest failed: {e}", self.cfg.seed));
        assert!(
            out_a == out_b,
            "seed={} height={} pub_a/pub_b ingest divergence",
            self.cfg.seed,
            block.height
        );
        self.oracle.push_block(block);
        assert!(self.pub_a.state.total_entries_count() == self.pub_b.state.total_entries_count());
    }

    fn record_boundary_crossings(&mut self, prev_entries: u32) {
        let now = self.pub_a.state.total_entries_count();
        assert!(now >= prev_entries);
        if prev_entries < DATA_ROW_ENTRIES_COUNT_MAX && now >= DATA_ROW_ENTRIES_COUNT_MAX {
            self.slot_boundary_crossed = true;
        }
        if prev_entries < DATA_TABLE_ENTRIES_COUNT_MAX && now >= DATA_TABLE_ENTRIES_COUNT_MAX {
            self.table_boundary_crossed = true;
        }
        assert!(self.pub_a.state.total_entries_count() == now);
    }

    fn verify_publish_tick(&mut self, height: u32, force_full_oracle_hash: bool) {
        let seed = self.cfg.seed;
        assert!(is_publish_tick(height, self.cfg.activation_height));

        let snap_a = self
            .pub_a
            .state
            .publish_tick()
            .unwrap_or_else(|e| panic!("seed={seed} height={height} pub_a publish failed: {e}"))
            .clone();
        let snap_b = self
            .pub_b
            .state
            .publish_tick()
            .unwrap_or_else(|e| panic!("seed={seed} height={height} pub_b publish failed: {e}"))
            .clone();
        assert!(
            snap_a.total_entries_count == snap_b.total_entries_count,
            "seed={seed} height={height} snapshot total_entries_count mismatch"
        );
        assert!(
            snap_a.running_hash == snap_b.running_hash,
            "seed={seed} height={height} snapshot running_hash mismatch"
        );

        let map_a = self
            .pub_a
            .host
            .publish_from_state(&self.pub_a.state, &snap_a)
            .unwrap_or_else(|e| panic!("seed={seed} height={height} host_a publish failed: {e}"));
        let map_b = self
            .pub_b
            .host
            .publish_from_state(&self.pub_b.state, &snap_b)
            .unwrap_or_else(|e| panic!("seed={seed} height={height} host_b publish failed: {e}"));
        assert!(
            map_a == map_b,
            "seed={seed} height={height} pub_a vs pub_b MapDocument mismatch"
        );
        self.verify_mutable_tables_bound(&snap_a, height);

        let offset = height - self.cfg.activation_height;
        let run_oracle = force_full_oracle_hash
            || self.cfg.verify_oracle_hashes_every_tick
            || snap_a.dirty_tables_count > 0
            || offset <= 16
            || (896..=964).contains(&offset)
            || offset >= 1_900;
        let check_full_hashes = force_full_oracle_hash
            || self.cfg.verify_oracle_hashes_every_tick
            || snap_a.dirty_tables_count > 0
            || offset >= 1_908;
        if run_oracle {
            self.verify_against_oracle(&map_a, &snap_a, check_full_hashes);
        }
        self.verify_final_table_immutability(&map_a);
        self.ticks_verified += 1;
    }

    fn verify_mutable_tables_bound(
        &self,
        snap_a: &ironwood_pki_state::PublishedSnapshot,
        height: u32,
    ) {
        let seed = self.cfg.seed;
        assert!(snap_a.anchor_height == height);
        for meta in snap_a.tables() {
            let bytes = self.pub_a.state.table_rows_bytes(meta);
            verify_table_zero_padding(bytes, meta.entries_count).unwrap_or_else(|e| {
                panic!(
                    "seed={seed} height={height} table={} padding check failed: {e}",
                    meta.table_index
                )
            });
            let bytes_b = self
                .pub_b
                .state
                .snapshot_table_bytes(
                    self.pub_b.state.active_snapshot().expect("pub_b active"),
                    meta.table_index,
                )
                .expect("pub_b table bytes");
            assert!(
                bytes == bytes_b,
                "seed={seed} height={height} table={} raw bytes pub_a != pub_b",
                meta.table_index
            );
        }
        if self.reorgs_executed == 0 {
            assert!(
                snap_a.dirty_tables_count <= MUTABLE_TABLES_DIFF_MAX,
                "seed={seed} height={height} dirty_tables_count={} exceeded {}",
                snap_a.dirty_tables_count,
                MUTABLE_TABLES_DIFF_MAX
            );
        }
    }

    fn verify_against_oracle(
        &mut self,
        map: &MapDocument,
        snap: &ironwood_pki_state::PublishedSnapshot,
        check_full_hashes: bool,
    ) {
        let seed = self.cfg.seed;
        let oracle_snap = self.oracle.recompute();
        assert!(
            map.anchor_height == oracle_snap.anchor_height,
            "seed={seed} anchor_height mismatch"
        );
        assert!(
            map.anchor_hash == oracle_snap.anchor_hash,
            "seed={seed} anchor_hash mismatch"
        );
        assert!(
            map.total_entries_count == oracle_snap.total_entries_count(),
            "seed={seed} total_entries_count mismatch"
        );
        assert!(
            map.running_hash == oracle_snap.running_hash,
            "seed={seed} running_hash mismatch"
        );
        assert!(
            usize_to_u32(map.tables.len()).expect("tables len fits u32")
                == oracle_snap.tables_count(),
            "seed={seed} tables count mismatch"
        );

        for desc in &map.tables {
            let expected_count = oracle_snap.table_entries_count(desc.table_index);
            let expected_state = oracle_snap.table_state(desc.table_index);
            assert!(
                desc.entries_count == expected_count,
                "seed={seed} table={} entries_count mismatch",
                desc.table_index
            );
            assert!(
                desc.state == expected_state,
                "seed={seed} table={} state mismatch",
                desc.table_index
            );
            self.verify_table_rows_against_oracle(&oracle_snap, snap, desc, check_full_hashes);
        }
        if check_full_hashes {
            self.oracle_hash_checks += 1;
        }
    }

    fn verify_table_rows_against_oracle(
        &self,
        oracle_snap: &OracleSnapshot,
        snap: &ironwood_pki_state::PublishedSnapshot,
        desc: &ironwood_pki_protocol::TableDescriptor,
        check_full_hashes: bool,
    ) {
        let seed = self.cfg.seed;
        let meta = snap.table(desc.table_index).expect("table meta exists");
        let raw_table = self.pub_a.state.table_rows_bytes(meta);

        let occupied_rows = div_ceil_u32(desc.entries_count, DATA_ROW_ENTRIES_COUNT_MAX);
        let sample_rows = [0, occupied_rows - 1];
        for row_idx in sample_rows {
            let expected_row = oracle_snap.expected_row(desc.table_index, row_idx);
            let start = u32_to_usize(row_idx) * u32_to_usize(ROW_BYTES);
            let end = start + u32_to_usize(ROW_BYTES);
            assert!(
                raw_table[start..end] == expected_row[..],
                "seed={seed} table={} row={row_idx} byte mismatch vs oracle",
                desc.table_index
            );
        }

        if check_full_hashes {
            let expected_sha = oracle_snap.expected_table_rows_sha256(desc.table_index);
            assert!(
                desc.rows_sha256 == expected_sha,
                "seed={seed} table={} rows_sha256 mismatch vs oracle",
                desc.table_index
            );
            let expected_sid = oracle_snap.expected_session_id(
                &self.genesis_hash,
                desc.table_index,
                &expected_sha,
                &desc.public_sha256,
            );
            assert!(
                desc.session_id == expected_sid,
                "seed={seed} table={} session_id mismatch vs oracle",
                desc.table_index
            );
        }
    }

    fn verify_final_table_immutability(&mut self, map: &MapDocument) {
        let seed = self.cfg.seed;
        assert!(map.genesis_hash == self.genesis_hash);
        for desc in &map.tables {
            if desc.state == TableState::Final {
                match self.final_anchors.get(&desc.table_index) {
                    None => {
                        self.final_anchors
                            .insert(desc.table_index, (desc.rows_sha256, desc.session_id));
                    }
                    Some(&(prev_rows_sha, prev_session_id)) => {
                        assert!(
                            desc.rows_sha256 == prev_rows_sha,
                            "seed={seed} final table={} rows_sha256 mutated!",
                            desc.table_index
                        );
                        assert!(
                            desc.session_id == prev_session_id,
                            "seed={seed} final table={} session_id mutated!",
                            desc.table_index
                        );
                    }
                }
            }
        }
        assert!(self.final_anchors.len() <= map.tables.len());
    }

    fn maybe_inject_reorg(&mut self, height: u32, offset: u32) {
        assert!(height == self.cfg.activation_height + offset);
        assert!(offset < self.cfg.blocks_count);
        if !self.cfg.inject_reorgs || offset == 0 {
            return;
        }
        let planned_depth = planned_reorg_depth(offset, self.cfg.fast_fill_mode);
        let depth = match planned_depth {
            Some(d) => Some(d),
            None if !self.cfg.fast_fill_mode && self.prng.chance(1, 14) => {
                let max_d = offset.min(FINALITY_DEPTH_BLOCKS);
                Some(self.prng.next_u32_range(1, max_d))
            }
            None => None,
        };
        if let Some(d) = depth
            && d <= offset
            && d <= FINALITY_DEPTH_BLOCKS
        {
            self.execute_reorg(height, d);
        }
        if offset == FINALITY_DEPTH_BLOCKS + 4 {
            self.assert_overdeep_reorg_rejected(height);
        }
    }

    fn execute_reorg(&mut self, tip_height: u32, depth: u32) {
        let seed = self.cfg.seed;
        assert!(depth >= 1);
        assert!(depth <= FINALITY_DEPTH_BLOCKS);
        let h_common = tip_height - depth;

        let surviving_key = first_valid_key_in_block(
            self.oracle.blocks(),
            h_common,
            self.cfg.activation_height,
        );
        let evicted_key = first_valid_key_in_block(
            self.oracle.blocks(),
            h_common + 1,
            self.cfg.activation_height,
        );

        let out_a = self
            .pub_a
            .state
            .reorg_to(h_common)
            .unwrap_or_else(|e| panic!("seed={seed} depth={depth} pub_a reorg failed: {e}"));
        let out_b = self
            .pub_b
            .state
            .reorg_to(h_common)
            .unwrap_or_else(|e| panic!("seed={seed} depth={depth} pub_b reorg failed: {e}"));
        assert!(out_a == out_b, "seed={seed} depth={depth} reorg outcome mismatch");
        assert!(out_a.is_catching_up);
        assert!(matches!(
            self.pub_a.state.publish_tick(),
            Err(StateError::CatchingUp { .. })
        ));

        self.oracle.truncate_to(h_common);
        let oracle_after = self.oracle.recompute();
        assert!(
            self.pub_a.state.total_entries_count() == oracle_after.total_entries_count(),
            "seed={seed} depth={depth} h_common inclusive count mismatch"
        );
        assert!(
            self.pub_a.state.running_hash() == oracle_after.running_hash,
            "seed={seed} depth={depth} running_hash restoration mismatch"
        );
        self.assert_reorg_key_membership(
            surviving_key.as_ref(),
            evicted_key.as_ref(),
            &oracle_after,
        );

        self.replay_replacement_fork(h_common, tip_height, evicted_key, surviving_key);
        self.reorgs_executed += 1;
        if depth > self.max_reorg_depth {
            self.max_reorg_depth = depth;
        }
    }

    fn assert_reorg_key_membership(
        &self,
        surviving: Option<&EncapsulationKey>,
        evicted: Option<&EncapsulationKey>,
        oracle_after: &OracleSnapshot,
    ) {
        let seed = self.cfg.seed;
        if let Some(ek) = surviving {
            let digest = ek.digest(&self.genesis_hash);
            assert!(
                self.pub_a.state.lookup_rank(&digest).is_some(),
                "seed={seed} key at h_common must survive inclusive truncation"
            );
        }
        if let Some(ek) = evicted {
            let digest = ek.digest(&self.genesis_hash);
            let present_earlier = oracle_after.entries.iter().any(|(d, _)| *d == digest);
            if !present_earlier {
                assert!(
                    self.pub_a.state.lookup_rank(&digest).is_none(),
                    "seed={seed} key introduced at h_common+1 must be evicted"
                );
            }
        }
        assert!(self.pub_a.state.total_entries_count() == self.pub_b.state.total_entries_count());
    }

    fn replay_replacement_fork(
        &mut self,
        h_common: u32,
        tip_height: u32,
        evicted_key: Option<EncapsulationKey>,
        surviving_key: Option<EncapsulationKey>,
    ) {
        let seed = self.cfg.seed;
        self.fork_id += 1;
        let mut replacement_blocks: Vec<SimBlock> =
            Vec::with_capacity(u32_to_usize(tip_height - h_common));

        let mut h = h_common + 1;
        while h <= tip_height {
            let prev = self.pub_a.state.total_entries_count();
            let mut block = if h == h_common + 1 {
                build_fork_reappearance_block(
                    &mut self.prng,
                    h,
                    self.fork_id,
                    evicted_key.as_ref(),
                    surviving_key.as_ref(),
                )
            } else {
                self.generate_next_block(h, prev)
            };
            if self.cfg.fast_fill_mode && h > h_common + 1 {
                block = generate_pki_sim_block(
                    &mut self.prng,
                    h,
                    BlockGenProfile {
                        fork_id: self.fork_id,
                        target_valid_keys_min: 0,
                        target_valid_keys_max: 2,
                        inject_faults: true,
                    },
                    &mut self.known_keys,
                );
            }
            replacement_blocks.push(block);
            h += 1;
        }

        self.feed_replacement_chunks(&replacement_blocks);
        assert!(
            !self.pub_a.state.is_catching_up(),
            "seed={seed} pub_a must exit catch-up once tip_height is replayed"
        );
        assert!(
            !self.pub_b.state.is_catching_up(),
            "seed={seed} pub_b must exit catch-up once tip_height is replayed"
        );
        if is_publish_tick(tip_height, self.cfg.activation_height) {
            self.verify_publish_tick(tip_height, true);
        }
    }

    fn feed_replacement_chunks(&mut self, blocks: &[SimBlock]) {
        let seed = self.cfg.seed;
        assert!(!blocks.is_empty());
        let mut idx: usize = 0;
        while idx < blocks.len() {
            let chunk_len = (blocks.len() - idx).min(u32_to_usize(REPLAY_BLOCKS_PER_TICK_MAX));
            let slice = &blocks[idx..idx + chunk_len];
            let action_vecs: Vec<Vec<BlockAction<'_>>> =
                slice.iter().map(SimBlock::as_block_actions).collect();
            let replay_blocks: Vec<ReplayBlock<'_>> = slice
                .iter()
                .zip(action_vecs.iter())
                .map(|(b, acts)| ReplayBlock {
                    height: b.height,
                    block_hash: b.block_hash,
                    actions: acts,
                })
                .collect();

            self.pub_a
                .state
                .replay_blocks_tick(&replay_blocks)
                .unwrap_or_else(|e| panic!("seed={seed} pub_a replay failed: {e}"));
            self.pub_b
                .state
                .replay_blocks_tick(&replay_blocks)
                .unwrap_or_else(|e| panic!("seed={seed} pub_b replay failed: {e}"));
            for b in slice {
                self.oracle.push_block(b.clone());
            }
            idx += chunk_len;
        }
        assert!(idx == blocks.len());
    }

    fn assert_overdeep_reorg_rejected(&mut self, tip_height: u32) {
        let seed = self.cfg.seed;
        let too_deep = tip_height - FINALITY_DEPTH_BLOCKS - 1;
        let before_count = self.pub_a.state.total_entries_count();
        let res = self.pub_a.state.reorg_to(too_deep);
        assert!(
            matches!(res, Err(StateError::ReorgExceedsFinalityDepth { .. })),
            "seed={seed} depth 1001 reorg must be rejected, got {res:?}"
        );
        assert!(self.pub_a.state.total_entries_count() == before_count);
    }

    fn maybe_inject_crash(&mut self, height: u32, offset: u32) {
        assert!(height == self.cfg.activation_height + offset);
        if !self.cfg.inject_crashes || offset < 4 {
            return;
        }
        let should_crash = if self.cfg.fast_fill_mode {
            offset == 8 || offset == 940 || offset == 1_940
        } else {
            self.prng.chance(1, 20)
        };
        if should_crash {
            self.crash_and_recover_publisher_b(height);
        }
        assert!(self.pub_a.state.current_height() == self.pub_b.state.current_height());
    }

    fn crash_and_recover_publisher_b(&mut self, target_height: u32) {
        let seed = self.cfg.seed;
        let fresh_dedup_seed = next_dedup_seed(&mut self.prng);
        self.pub_b = PublisherNode::new(
            self.genesis_hash,
            self.cfg.activation_height,
            self.cfg.data_tables_capacity_max,
            fresh_dedup_seed,
        );
        self.pub_b.state.begin_catch_up(target_height);
        assert!(self.pub_b.state.is_catching_up());
        assert!(matches!(
            self.pub_b.state.publish_tick(),
            Err(StateError::CatchingUp { .. })
        ));
        if let Some(snap_a) = self.pub_a.state.active_snapshot() {
            let err = self.pub_b.host.publish_from_state(&self.pub_b.state, snap_a);
            assert!(matches!(err, Err(PirError::ServiceUnavailable)));
            assert!(!self.pub_b.host.is_ready());
        }

        let all_blocks = self.oracle.blocks();
        let mut cursor: usize = 0;
        while cursor < all_blocks.len() {
            let remaining = all_blocks.len() - cursor;
            let pause_cap = if self.prng.chance(1, 3) { 19 } else { 256 };
            let chunk = remaining.min(pause_cap).min(u32_to_usize(REPLAY_BLOCKS_PER_TICK_MAX));
            let slice = &all_blocks[cursor..cursor + chunk];
            let action_vecs: Vec<Vec<BlockAction<'_>>> =
                slice.iter().map(SimBlock::as_block_actions).collect();
            let replay_blocks: Vec<ReplayBlock<'_>> = slice
                .iter()
                .zip(action_vecs.iter())
                .map(|(b, acts)| ReplayBlock {
                    height: b.height,
                    block_hash: b.block_hash,
                    actions: acts,
                })
                .collect();
            let out = self
                .pub_b
                .state
                .replay_blocks_tick(&replay_blocks)
                .unwrap_or_else(|e| panic!("seed={seed} pub_b crash replay failed: {e}"));
            cursor += chunk;
            if cursor < all_blocks.len() {
                assert!(out.is_catching_up);
            }
        }
        assert!(!self.pub_b.state.is_catching_up());
        assert!(
            self.pub_b.state.running_hash() == self.pub_a.state.running_hash(),
            "seed={seed} pub_b running_hash diverged after crash recovery"
        );
        self.crashes_recovered += 1;
    }

    fn into_summary(self) -> PkiVoprSummary {
        let final_height = self.pub_a.state.current_height().expect("ingested blocks");
        let final_entries = self.pub_a.state.total_entries_count();
        let final_tables = div_ceil_u32(final_entries, DATA_TABLE_ENTRIES_COUNT_MAX);
        assert!(self.pub_a.state.running_hash() == self.pub_b.state.running_hash());
        assert!(self.ticks_verified >= 1);
        PkiVoprSummary {
            seed: self.cfg.seed,
            final_height,
            final_entries_count: final_entries,
            final_tables_count: final_tables,
            ticks_verified_count: self.ticks_verified,
            oracle_hash_checks_count: self.oracle_hash_checks,
            reorgs_executed_count: self.reorgs_executed,
            max_reorg_depth_executed: self.max_reorg_depth,
            crashes_recovered_count: self.crashes_recovered,
            slot_boundary_crossed: self.slot_boundary_crossed,
            table_boundary_crossed: self.table_boundary_crossed,
            final_table_observed: !self.final_anchors.is_empty(),
        }
    }
}

fn next_dedup_seed(prng: &mut VoprPrng) -> (u64, u64) {
    let k0 = prng.next_u64();
    let k1 = prng.next_u64();
    assert!(size_of_val(&k0) == 8);
    assert!(size_of_val(&k1) == 8);
    (k0, k1)
}

fn fast_fill_block_profile(
    fork_id: u32,
    height: u32,
    prev_entries: u32,
    cap_entries: u32,
) -> BlockGenProfile {
    assert!(prev_entries <= cap_entries);
    let target_fill = DATA_TABLE_ENTRIES_COUNT_MAX + 64;
    let remaining = target_fill.saturating_sub(prev_entries);
    let profile = if remaining > 0 {
        let keys = remaining.min(BLOCK_VALID_KEYS_MAX);
        let near_boundary = prev_entries + 64 >= DATA_TABLE_ENTRIES_COUNT_MAX;
        BlockGenProfile {
            fork_id,
            target_valid_keys_min: keys,
            target_valid_keys_max: keys,
            inject_faults: near_boundary,
        }
    } else if height.is_multiple_of(32) {
        BlockGenProfile {
            fork_id,
            target_valid_keys_min: 1,
            target_valid_keys_max: 2,
            inject_faults: true,
        }
    } else {
        BlockGenProfile {
            fork_id,
            target_valid_keys_min: 0,
            target_valid_keys_max: 0,
            inject_faults: false,
        }
    };
    assert!(profile.target_valid_keys_max <= BLOCK_VALID_KEYS_MAX);
    profile
}

fn planned_reorg_depth(offset: u32, fast_fill_mode: bool) -> Option<u32> {
    assert!(MANDATORY_REORG_DEPTHS.len() == 7);
    assert!(MANDATORY_REORG_DEPTHS[6] == FINALITY_DEPTH_BLOCKS);
    if !fast_fill_mode {
        return match offset {
            8 => Some(1),
            16 => Some(2),
            28 => Some(10),
            116 => Some(100),
            _ => None,
        };
    }
    match offset {
        920 => Some(1),
        928 => Some(2),
        948 => Some(10),
        1_060 => Some(100),
        1_560 => Some(500),
        1_932 => Some(999),
        1_948 => Some(1_000),
        _ => None,
    }
}

fn first_valid_key_in_block(
    blocks: &[SimBlock],
    height: u32,
    activation_height: u32,
) -> Option<EncapsulationKey> {
    assert!(height >= activation_height);
    let idx = u32_to_usize(height - activation_height);
    assert!(idx < blocks.len());
    let block = &blocks[idx];
    for action in &block.actions {
        if let RegistrationActionOutcome::Valid(ek_ref) =
            parse_registration_action(&action.opaque_bytes)
        {
            return Some(ek_ref.to_owned_key());
        }
    }
    None
}

fn build_fork_reappearance_block(
    prng: &mut VoprPrng,
    height: u32,
    fork_id: u32,
    evicted_key: Option<&EncapsulationKey>,
    surviving_key: Option<&EncapsulationKey>,
) -> SimBlock {
    assert!(fork_id >= 1);
    let mut actions = Vec::new();
    let mut tx_index: u32 = 1;
    if let Some(ek) = evicted_key {
        actions.push(SimAction {
            tx_index,
            action_index: 0,
            opaque_bytes: encode_registration_action(ek).to_vec(),
        });
        tx_index += 1;
    }
    if let Some(ek) = surviving_key {
        actions.push(SimAction {
            tx_index,
            action_index: 0,
            opaque_bytes: encode_registration_action(ek).to_vec(),
        });
        tx_index += 1;
    }
    let fresh = prng.next_valid_ek();
    actions.push(SimAction {
        tx_index,
        action_index: 0,
        opaque_bytes: encode_registration_action(&fresh).to_vec(),
    });
    let block_hash = deterministic_block_hash(prng.seed(), fork_id, height);
    assert!(!actions.is_empty());
    SimBlock {
        height,
        block_hash,
        actions,
    }
}
