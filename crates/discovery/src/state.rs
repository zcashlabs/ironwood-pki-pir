//! Single-owner NU9 Payment Discovery state machine (`DiscoveryStateMachine`) with static
//! pre-allocation, bounded `7`-slot rows + explicit overflow counter, `1,001`-slot finality ring,
//! and inclusive `h_common` truncate-and-replay reorg recovery.

use ironwood_pki_protocol::{
    BLOCK_STATE_RING_SLOTS_COUNT, DISCOVERY_ACTION_BYTES, DISCOVERY_ENTRY_BYTES,
    DISCOVERY_ROW_ENTRIES_COUNT_MAX, DISCOVERY_SPAN_ENTRIES_HARD_MAX, DiscoveryActionOutcome,
    DiscoveryEntry, FINALITY_DEPTH_BLOCKS, REPLAY_BLOCKS_PER_TICK_MAX, ROW_BYTES, TABLE_BYTES,
    TABLE_ROWS_COUNT, TableState, ZIP218_BLOCK_ACTIONS_MAX, ZIP218_BLOCK_DELIVERY_BYTES_MAX,
    const_assert, decode_discovery_row, discovery_row_index, encode_discovery_overflow,
    encode_discovery_row, is_discovery_span_sealed, parse_discovery_action, sha256_bytes,
    u32_to_usize, usize_to_u32, verify_discovery_table_zero_padding,
};
use sha2::{Digest, Sha256};

use crate::chain::{BlockAction, ChainBlockSource, validate_block_actions};
use crate::error::DiscoveryError;
use crate::map::DiscoveryEpochDescriptor;

/// Maximum valid `ZKD1` actions per NU9 block under ZIP 218 (`330` Ironwood actions/block).
pub const DISCOVERY_ACTIONS_PER_BLOCK_MAX: u32 = ZIP218_BLOCK_ACTIONS_MAX;
/// Hard upper bound on accepted `ZKD1` entries in one adaptive discovery span (`10,329`).
pub const DISCOVERY_EPOCH_ENTRIES_MAX: u32 = DISCOVERY_SPAN_ENTRIES_HARD_MAX;
/// Domain separator for the sequential discovery `running_hash`.
pub const DISCOVERY_RUNNING_HASH_DOMAIN: &[u8] = b"zcash/ironwood/discovery/v1/hash\0";

const_assert!(
    DISCOVERY_ACTIONS_PER_BLOCK_MAX * DISCOVERY_ACTION_BYTES <= ZIP218_BLOCK_DELIVERY_BYTES_MAX
);
const_assert!(DISCOVERY_EPOCH_ENTRIES_MAX == 10_329);
const_assert!(DISCOVERY_EPOCH_ENTRIES_MAX <= TABLE_ROWS_COUNT * DISCOVERY_ROW_ENTRIES_COUNT_MAX);
const_assert!(BLOCK_STATE_RING_SLOTS_COUNT == FINALITY_DEPTH_BLOCKS + 1);

/// Computes the initial all-zero discovery `running_hash`.
#[inline]
pub const fn discovery_running_hash_initial() -> [u8; 32] {
    [0u8; 32]
}

/// Updates the sequential discovery `running_hash` with one accepted `DiscoveryEntry`.
pub fn discovery_running_hash_update(prev: &[u8; 32], entry: &DiscoveryEntry) -> [u8; 32] {
    assert!(DISCOVERY_RUNNING_HASH_DOMAIN.ends_with(b"\0"));
    let encoded = entry.to_bytes();
    assert!(encoded.len() == u32_to_usize(DISCOVERY_ENTRY_BYTES));

    let mut hasher = Sha256::new();
    hasher.update(DISCOVERY_RUNNING_HASH_DOMAIN);
    hasher.update(prev);
    hasher.update(encoded);
    hasher.finalize().into()
}

/// Startup configuration establishing all static memory bounds for `DiscoveryStateMachine`.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub struct DiscoveryConfig {
    pub genesis_hash: [u8; 32],
    pub activation_height: u32,
    pub epochs_capacity_max: u32,
    pub entries_capacity_max: u32,
}

impl DiscoveryConfig {
    /// Creates a config with full worst-case entry capacity for `epochs_capacity_max` epochs.
    pub fn new(genesis_hash: [u8; 32], activation_height: u32, epochs_capacity_max: u32) -> Self {
        assert!(epochs_capacity_max >= 1);
        let entries_capacity_max = epochs_capacity_max
            .checked_mul(DISCOVERY_EPOCH_ENTRIES_MAX)
            .expect("entries_capacity_max overflow");
        assert!(entries_capacity_max >= DISCOVERY_EPOCH_ENTRIES_MAX);
        Self {
            genesis_hash,
            activation_height,
            epochs_capacity_max,
            entries_capacity_max,
        }
    }
}

/// One fixed slot in the `1,001`-slot finality ring buffer (`height % 1,001`).
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
struct DiscoveryBlockState {
    occupied: bool,
    height: u32,
    block_hash: [u8; 32],
    epoch_id: Option<u32>,
    epoch_closed_after_block: bool,
    total_entries_count: u32,
    total_overflow_count: u64,
    block_overflow_count: u32,
    running_hash: [u8; 32],
}

impl DiscoveryBlockState {
    const EMPTY: Self = Self {
        occupied: false,
        height: 0,
        block_hash: [0u8; 32],
        epoch_id: None,
        epoch_closed_after_block: false,
        total_entries_count: 0,
        total_overflow_count: 0,
        block_overflow_count: 0,
        running_hash: [0u8; 32],
    };
}

/// Internal log record pairing an accepted `DiscoveryEntry` with its exact table coordinates.
#[derive(Clone, Eq, PartialEq, Debug)]
struct IndexedEntry {
    entry: DiscoveryEntry,
    epoch_id: u32,
    row_index: u32,
    slot_index: u32,
}

/// Internal log record for a lossless overflow entry retained outside the 7-slot PIR row.
#[derive(Clone, Eq, PartialEq, Debug)]
struct IndexedOverflow {
    entry: DiscoveryEntry,
    epoch_id: u32,
}

/// Pre-allocated per-span bucket index (`4,096` rows x `7` slots each).
struct EpochIndex {
    start_height: u32,
    end_height: u32,
    closed: bool,
    entries_count: u32,
    overflow_count: u32,
    dirty: bool,
    row_counts: Box<[u8; TABLE_ROWS_COUNT as usize]>,
    row_slots: Box<[[u32; DISCOVERY_ROW_ENTRIES_COUNT_MAX as usize]; TABLE_ROWS_COUNT as usize]>,
}

impl EpochIndex {
    fn new_empty() -> Self {
        let row_counts: Box<[u8; TABLE_ROWS_COUNT as usize]> =
            vec![0u8; u32_to_usize(TABLE_ROWS_COUNT)]
                .into_boxed_slice()
                .try_into()
                .expect("row_counts length equals TABLE_ROWS_COUNT");
        let row_slots: Box<
            [[u32; DISCOVERY_ROW_ENTRIES_COUNT_MAX as usize]; TABLE_ROWS_COUNT as usize],
        > = vec![
            [0u32; DISCOVERY_ROW_ENTRIES_COUNT_MAX as usize];
            u32_to_usize(TABLE_ROWS_COUNT)
        ]
        .into_boxed_slice()
        .try_into()
        .expect("row_slots length equals TABLE_ROWS_COUNT");
        assert!(row_counts.len() == u32_to_usize(TABLE_ROWS_COUNT));
        assert!(row_slots.len() == u32_to_usize(TABLE_ROWS_COUNT));
        Self {
            start_height: 0,
            end_height: 0,
            closed: false,
            entries_count: 0,
            overflow_count: 0,
            dirty: true,
            row_counts,
            row_slots,
        }
    }
}

/// Summary returned from ingesting a single block into `DiscoveryStateMachine`.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub struct IngestBlockOutcome {
    pub height: u32,
    pub epoch_id: Option<u32>,
    pub accepted_entries_count: u32,
    pub overflow_entries_count: u32,
    pub malformed_actions_count: u32,
    pub total_entries_count: u32,
}

/// Summary returned from an inclusive `h_common` truncate-and-replay reorg.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub struct ReorgOutcome {
    pub common_ancestor_height: u32,
    pub truncated_blocks_count: u32,
    pub truncated_entries_count: u32,
    pub truncated_overflow_count: u64,
}

/// Deterministic summary of one adaptive span's materialized 32 MiB table.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct BuiltEpochTable {
    pub epoch_id: u32,
    pub start_height: u32,
    pub end_height: u32,
    pub entries_count: u32,
    pub overflow_count: u32,
    pub state: TableState,
    pub rows_sha256: [u8; 32],
    pub row_counts: [u8; TABLE_ROWS_COUNT as usize],
}

/// Single mutable owner of NU9 Payment Discovery state across spans, lossless overflow, and reorgs.
pub struct DiscoveryStateMachine {
    config: DiscoveryConfig,
    entries: Vec<IndexedEntry>,
    overflow_entries: Vec<IndexedOverflow>,
    ring: Box<[DiscoveryBlockState; BLOCK_STATE_RING_SLOTS_COUNT as usize]>,
    epochs: Vec<EpochIndex>,
    active_epochs_count: u32,
    last_height: Option<u32>,
    last_block_hash: [u8; 32],
    running_hash: [u8; 32],
    total_overflow_count: u64,
    malformed_actions_total: u64,
    catching_up: bool,
}

impl DiscoveryStateMachine {
    /// Allocates all bounded buffers up front so ingestion and reorgs perform zero heap growth.
    pub fn new(config: DiscoveryConfig) -> Self {
        assert!(config.epochs_capacity_max >= 1);
        assert!(config.entries_capacity_max >= 1);

        let entries = Vec::with_capacity(u32_to_usize(config.entries_capacity_max));
        let overflow_entries = Vec::new();
        let ring: Box<[DiscoveryBlockState; BLOCK_STATE_RING_SLOTS_COUNT as usize]> =
            vec![DiscoveryBlockState::EMPTY; u32_to_usize(BLOCK_STATE_RING_SLOTS_COUNT)]
                .into_boxed_slice()
                .try_into()
                .expect("ring length equals BLOCK_STATE_RING_SLOTS_COUNT");
        let mut epochs = Vec::with_capacity(u32_to_usize(config.epochs_capacity_max));
        for _ in 0..config.epochs_capacity_max {
            epochs.push(EpochIndex::new_empty());
        }

        assert!(epochs.len() == u32_to_usize(config.epochs_capacity_max));
        assert!(entries.capacity() >= u32_to_usize(config.entries_capacity_max));
        Self {
            config,
            entries,
            overflow_entries,
            ring,
            epochs,
            active_epochs_count: 0,
            last_height: None,
            last_block_hash: [0u8; 32],
            running_hash: discovery_running_hash_initial(),
            total_overflow_count: 0,
            malformed_actions_total: 0,
            catching_up: false,
        }
    }

    /// Returns the static startup configuration.
    #[inline]
    pub fn config(&self) -> DiscoveryConfig {
        assert!(self.config.epochs_capacity_max >= 1);
        assert!(self.config.entries_capacity_max >= 1);
        self.config
    }

    /// Returns the last ingested block height, if any.
    #[inline]
    pub fn last_height(&self) -> Option<u32> {
        assert!(self.active_epochs_count <= self.config.epochs_capacity_max);
        assert!(self.entries.len() <= u32_to_usize(self.config.entries_capacity_max));
        self.last_height
    }

    /// Returns the last ingested block hash (zeros before the first block).
    #[inline]
    pub fn last_block_hash(&self) -> [u8; 32] {
        assert!(self.last_block_hash.len() == 32);
        assert!(self.active_epochs_count <= self.config.epochs_capacity_max);
        self.last_block_hash
    }

    /// Returns the total accepted `ZKD1` entries indexed across all active epochs.
    #[inline]
    pub fn total_entries_count(&self) -> u32 {
        let count = usize_to_u32(self.entries.len()).expect("entries length fits in u32");
        assert!(count <= self.config.entries_capacity_max);
        assert!(self.entries.capacity() >= u32_to_usize(self.config.entries_capacity_max));
        count
    }

    /// Returns the cumulative explicit overflow counter (entries dropped due to 7-slot row cap).
    #[inline]
    pub fn total_overflow_count(&self) -> u64 {
        assert!(self.active_epochs_count <= self.config.epochs_capacity_max);
        assert!(self.entries.len() <= u32_to_usize(self.config.entries_capacity_max));
        self.total_overflow_count
    }

    /// Returns the cumulative count of malformed `ZKD1` actions observed.
    #[inline]
    pub fn malformed_actions_total(&self) -> u64 {
        assert!(self.active_epochs_count <= self.config.epochs_capacity_max);
        assert!(self.entries.len() <= u32_to_usize(self.config.entries_capacity_max));
        self.malformed_actions_total
    }

    /// Returns the current sequential discovery `running_hash`.
    #[inline]
    pub fn running_hash(&self) -> [u8; 32] {
        assert!(self.running_hash.len() == 32);
        assert!(self.active_epochs_count <= self.config.epochs_capacity_max);
        self.running_hash
    }

    /// Returns the number of active epochs (`0..active_epochs_count`).
    #[inline]
    pub fn active_epochs_count(&self) -> u32 {
        assert!(self.active_epochs_count <= self.config.epochs_capacity_max);
        assert!(self.epochs.len() == u32_to_usize(self.config.epochs_capacity_max));
        self.active_epochs_count
    }

    /// Returns `true` while the state machine is replaying after a reorg.
    #[inline]
    pub fn is_catching_up(&self) -> bool {
        assert!(self.active_epochs_count <= self.config.epochs_capacity_max);
        assert!(self.entries.len() <= u32_to_usize(self.config.entries_capacity_max));
        self.catching_up
    }

    /// Clears the catch-up flag once replay has reached the desired chain anchor.
    pub fn finish_catchup(&mut self) {
        assert!(self.active_epochs_count <= self.config.epochs_capacity_max);
        assert!(self.total_entries_count() <= self.config.entries_capacity_max);
        self.catching_up = false;
    }

    /// Returns whether `epoch_id` currently needs table re-materialization.
    pub fn is_epoch_dirty(&self, epoch_id: u32) -> Result<bool, DiscoveryError> {
        if epoch_id >= self.active_epochs_count {
            return Err(DiscoveryError::EpochNotFound { epoch_id });
        }
        assert!(epoch_id < self.config.epochs_capacity_max);
        assert!(epoch_id < self.active_epochs_count);
        Ok(self.epochs[u32_to_usize(epoch_id)].dirty)
    }

    /// Marks `epoch_id` as clean after its table has been published.
    pub fn mark_epoch_clean(&mut self, epoch_id: u32) -> Result<(), DiscoveryError> {
        if epoch_id >= self.active_epochs_count {
            return Err(DiscoveryError::EpochNotFound { epoch_id });
        }
        assert!(epoch_id < self.config.epochs_capacity_max);
        self.epochs[u32_to_usize(epoch_id)].dirty = false;
        assert!(!self.epochs[u32_to_usize(epoch_id)].dirty);
        Ok(())
    }

    /// Returns `(entries_count, overflow_count)` for an active epoch.
    pub fn epoch_counts(&self, epoch_id: u32) -> Result<(u32, u32), DiscoveryError> {
        if epoch_id >= self.active_epochs_count {
            return Err(DiscoveryError::EpochNotFound { epoch_id });
        }
        let epoch = &self.epochs[u32_to_usize(epoch_id)];
        assert!(epoch.entries_count <= self.total_entries_count());
        assert!(u64::from(epoch.overflow_count) <= self.total_overflow_count);
        Ok((epoch.entries_count, epoch.overflow_count))
    }

    /// Returns `(start_height, end_height, closed)` for an active adaptive span.
    pub fn epoch_bounds(&self, epoch_id: u32) -> Result<(u32, u32, bool), DiscoveryError> {
        if epoch_id >= self.active_epochs_count {
            return Err(DiscoveryError::EpochNotFound { epoch_id });
        }
        let epoch = &self.epochs[u32_to_usize(epoch_id)];
        assert!(epoch.start_height <= epoch.end_height);
        let total_indexed = epoch.entries_count + epoch.overflow_count;
        assert!(
            epoch.closed
                == is_discovery_span_sealed(epoch.start_height, epoch.end_height, total_indexed)
        );
        Ok((epoch.start_height, epoch.end_height, epoch.closed))
    }

    /// Returns the lifecycle state (`Open`, `Closed`, or `Final`) of an active span at `anchor`.
    pub fn epoch_state_at(
        &self,
        epoch_id: u32,
        anchor_height: u32,
    ) -> Result<TableState, DiscoveryError> {
        if epoch_id >= self.active_epochs_count {
            return Err(DiscoveryError::EpochNotFound { epoch_id });
        }
        let epoch = &self.epochs[u32_to_usize(epoch_id)];
        assert!(epoch.start_height <= epoch.end_height);
        Ok(DiscoveryEpochDescriptor::span_state(
            epoch.start_height,
            epoch.end_height,
            epoch.entries_count,
            epoch.overflow_count,
            anchor_height,
        ))
    }

    /// Finds the active span ID covering block `height`, if ingested post-activation.
    pub fn epoch_for_height(&self, height: u32) -> Option<u32> {
        let active = u32_to_usize(self.active_epochs_count);
        if active == 0 || height < self.config.activation_height {
            return None;
        }
        let slice = &self.epochs[..active];
        let idx = slice.partition_point(|ep| ep.end_height < height);
        let ep = slice.get(idx)?;
        if height < ep.start_height || height > ep.end_height {
            return None;
        }
        let epoch_id = usize_to_u32(idx).expect("epoch_id fits u32");
        assert!(epoch_id < self.active_epochs_count);
        Some(epoch_id)
    }

    /// Resolves `(epoch_id, opens_new_epoch)` for a post-activation block without mutating state.
    fn target_span_for_block(&self, height: u32) -> Option<(u32, bool)> {
        assert!(self.active_epochs_count <= self.config.epochs_capacity_max);
        if height < self.config.activation_height {
            return None;
        }
        if self.active_epochs_count == 0 {
            return Some((0, true));
        }
        let last_id = self.active_epochs_count - 1;
        let last_epoch = &self.epochs[u32_to_usize(last_id)];
        assert!(height == last_epoch.end_height + 1);
        if last_epoch.closed {
            Some((last_id + 1, true))
        } else {
            Some((last_id, false))
        }
    }

    /// Ingests one canonical block's non-coinbase Ironwood actions, indexing valid `ZKD1`
    /// discovery payloads into the current adaptive count-or-day span (`<= 10,000` target entries
    /// or `<= 3,456` blocks).
    pub fn ingest_block(
        &mut self,
        height: u32,
        block_hash: [u8; 32],
        actions: &[BlockAction],
    ) -> Result<IngestBlockOutcome, DiscoveryError> {
        self.validate_next_height(height)?;
        let _opaque_bytes = validate_block_actions(height, actions)?;

        let span_target = self.target_span_for_block(height);
        let mut accepted_entries_count: u32 = 0;
        let mut overflow_entries_count: u32 = 0;
        let mut malformed_actions_count: u32 = 0;
        let mut epoch_closed_after_block = false;

        if let Some((epoch_id, opens_new_epoch)) = span_target {
            self.validate_epoch_and_entry_capacity(height, epoch_id, actions)?;
            if opens_new_epoch {
                let epoch = &mut self.epochs[u32_to_usize(epoch_id)];
                assert!(epoch.entries_count == 0);
                assert!(epoch.overflow_count == 0);
                epoch.start_height = height;
                epoch.end_height = height;
                epoch.closed = false;
                epoch.dirty = true;
                self.active_epochs_count = epoch_id + 1;
            } else {
                let epoch = &mut self.epochs[u32_to_usize(epoch_id)];
                assert!(height == epoch.end_height + 1);
                epoch.end_height = height;
            }
            let counts = self.ingest_epoch_actions(height, epoch_id, actions)?;
            accepted_entries_count = counts.0;
            overflow_entries_count = counts.1;
            malformed_actions_count = counts.2;

            let epoch = &mut self.epochs[u32_to_usize(epoch_id)];
            let total_indexed = epoch.entries_count + epoch.overflow_count;
            let sealed =
                is_discovery_span_sealed(epoch.start_height, epoch.end_height, total_indexed);
            epoch.closed = sealed;
            epoch_closed_after_block = sealed;
        }

        let slot_idx = u32_to_usize(height % BLOCK_STATE_RING_SLOTS_COUNT);
        self.ring[slot_idx] = DiscoveryBlockState {
            occupied: true,
            height,
            block_hash,
            epoch_id: span_target.map(|(eid, _)| eid),
            epoch_closed_after_block,
            total_entries_count: self.total_entries_count(),
            total_overflow_count: self.total_overflow_count,
            block_overflow_count: overflow_entries_count,
            running_hash: self.running_hash,
        };
        self.last_height = Some(height);
        self.last_block_hash = block_hash;

        assert!(self.ring[slot_idx].height == height);
        assert!(self.total_entries_count() <= self.config.entries_capacity_max);
        Ok(IngestBlockOutcome {
            height,
            epoch_id: span_target.map(|(eid, _)| eid),
            accepted_entries_count,
            overflow_entries_count,
            malformed_actions_count,
            total_entries_count: self.total_entries_count(),
        })
    }

    /// Validates that `height` advances contiguously from `self.last_height`.
    fn validate_next_height(&self, height: u32) -> Result<(), DiscoveryError> {
        assert!(self.active_epochs_count <= self.config.epochs_capacity_max);
        if let Some(prev_height) = self.last_height {
            let expected_height =
                prev_height.checked_add(1).ok_or(DiscoveryError::InvalidHeight {
                    expected_height: u32::MAX,
                    actual_height: height,
                })?;
            if height != expected_height {
                return Err(DiscoveryError::InvalidHeight {
                    expected_height,
                    actual_height: height,
                });
            }
            assert!(height == prev_height + 1);
        }
        Ok(())
    }

    /// Pre-checks epoch capacity and projected entry capacity before mutating state.
    fn validate_epoch_and_entry_capacity(
        &self,
        height: u32,
        epoch_id: u32,
        actions: &[BlockAction],
    ) -> Result<(), DiscoveryError> {
        if epoch_id >= self.config.epochs_capacity_max {
            return Err(DiscoveryError::EpochCapacityExceeded {
                epoch_id,
                epochs_capacity_max: self.config.epochs_capacity_max,
            });
        }
        let planned_insertions = self.count_planned_block_insertions(height, epoch_id, actions);
        let projected_total = self.total_entries_count().saturating_add(planned_insertions);
        if projected_total > self.config.entries_capacity_max {
            return Err(DiscoveryError::EntryCapacityExceeded {
                entries_count: projected_total,
                entries_capacity_max: self.config.entries_capacity_max,
            });
        }
        assert!(epoch_id < self.config.epochs_capacity_max);
        assert!(projected_total <= self.config.entries_capacity_max);
        Ok(())
    }

    /// Pure pre-flight count of non-overflowing valid `ZKD1` insertions for atomic `ingest_block`.
    fn count_planned_block_insertions(
        &self,
        height: u32,
        epoch_id: u32,
        actions: &[BlockAction],
    ) -> u32 {
        assert!(epoch_id < self.config.epochs_capacity_max);
        let epoch = &self.epochs[u32_to_usize(epoch_id)];
        let cap = u32_to_usize(DISCOVERY_ACTIONS_PER_BLOCK_MAX);
        let mut row_deltas: [(u32, u8); DISCOVERY_ACTIONS_PER_BLOCK_MAX as usize] =
            [(0, 0); DISCOVERY_ACTIONS_PER_BLOCK_MAX as usize];
        let mut tracked_rows: usize = 0;
        let mut planned: u32 = 0;

        for action in actions {
            let DiscoveryActionOutcome::Valid(payload) =
                parse_discovery_action(&action.opaque_bytes)
            else {
                continue;
            };
            let entry = payload.to_entry(height, action.tx_index, action.action_index);
            if entry.is_all_zero() {
                continue;
            }
            let row = discovery_row_index(&self.config.genesis_hash, epoch_id, entry.tag);
            let base = u32::from(epoch.row_counts[u32_to_usize(row)]);
            let existing = row_deltas[..tracked_rows].iter_mut().find(|(r, _)| *r == row);
            let delta = match existing {
                Some((_, d)) => {
                    if base + u32::from(*d) < DISCOVERY_ROW_ENTRIES_COUNT_MAX {
                        *d += 1;
                        planned += 1;
                    }
                    continue;
                }
                None => 0u32,
            };
            if base + delta < DISCOVERY_ROW_ENTRIES_COUNT_MAX {
                assert!(tracked_rows < cap);
                row_deltas[tracked_rows] = (row, 1);
                tracked_rows += 1;
                planned += 1;
            }
        }
        assert!(planned <= DISCOVERY_ACTIONS_PER_BLOCK_MAX);
        planned
    }

    /// Processes all actions in one post-activation block belonging to `epoch_id`.
    fn ingest_epoch_actions(
        &mut self,
        height: u32,
        epoch_id: u32,
        actions: &[BlockAction],
    ) -> Result<(u32, u32, u32), DiscoveryError> {
        assert!(epoch_id < self.config.epochs_capacity_max);
        let mut accepted: u32 = 0;
        let mut overflowed: u32 = 0;
        let mut malformed: u32 = 0;

        for action in actions {
            match parse_discovery_action(&action.opaque_bytes) {
                DiscoveryActionOutcome::Ignored => {}
                DiscoveryActionOutcome::MalformedLength { .. } => {
                    malformed += 1;
                    self.malformed_actions_total += 1;
                }
                DiscoveryActionOutcome::Valid(payload) => {
                    let entry =
                        payload.to_entry(height, action.tx_index, action.action_index);
                    if entry.is_all_zero() {
                        malformed += 1;
                        self.malformed_actions_total += 1;
                        continue;
                    }
                    let placed = self.insert_discovery_entry(epoch_id, entry)?;
                    if placed {
                        accepted += 1;
                    } else {
                        overflowed += 1;
                    }
                }
            }
        }
        let actions_count = usize_to_u32(actions.len()).expect("actions length fits in u32");
        assert!(accepted + overflowed + malformed <= actions_count);
        Ok((accepted, overflowed, malformed))
    }

    /// Inserts one validated `DiscoveryEntry` into `epoch_id`, or increments overflow if its
    /// target row already holds `DISCOVERY_ROW_ENTRIES_COUNT_MAX (7)` entries.
    fn insert_discovery_entry(
        &mut self,
        epoch_id: u32,
        entry: DiscoveryEntry,
    ) -> Result<bool, DiscoveryError> {
        let row_index = discovery_row_index(&self.config.genesis_hash, epoch_id, entry.tag);
        assert!(row_index < TABLE_ROWS_COUNT);
        let current_len = self.total_entries_count();
        let epoch_idx = u32_to_usize(epoch_id);
        let row_count = u32::from(self.epochs[epoch_idx].row_counts[u32_to_usize(row_index)]);
        assert!(row_count <= DISCOVERY_ROW_ENTRIES_COUNT_MAX);

        if row_count == DISCOVERY_ROW_ENTRIES_COUNT_MAX {
            self.running_hash = discovery_running_hash_update(&self.running_hash, &entry);
            self.overflow_entries.push(IndexedOverflow { entry, epoch_id });
            let epoch = &mut self.epochs[u32_to_usize(epoch_id)];
            epoch.overflow_count = epoch.overflow_count.saturating_add(1);
            epoch.dirty = true;
            self.total_overflow_count = self.total_overflow_count.saturating_add(1);
            assert!(self.overflow_entries.len() as u64 == self.total_overflow_count);
            return Ok(false);
        }

        if current_len >= self.config.entries_capacity_max {
            return Err(DiscoveryError::EntryCapacityExceeded {
                entries_count: current_len,
                entries_capacity_max: self.config.entries_capacity_max,
            });
        }

        self.running_hash = discovery_running_hash_update(&self.running_hash, &entry);
        let entry_idx = current_len;
        self.entries.push(IndexedEntry {
            entry,
            epoch_id,
            row_index,
            slot_index: row_count,
        });
        let epoch = &mut self.epochs[u32_to_usize(epoch_id)];
        epoch.row_slots[u32_to_usize(row_index)][u32_to_usize(row_count)] = entry_idx;
        epoch.row_counts[u32_to_usize(row_index)] = (row_count + 1) as u8;
        epoch.entries_count += 1;
        epoch.dirty = true;
        Ok(true)
    }

    /// Truncates state back to `common_ancestor_height` INCLUSIVELY, restoring entry counts,
    /// row buckets, overflow counters, and `running_hash`, while asserting no `Final` epoch
    /// is ever mutated.
    pub fn reorg_to(
        &mut self,
        common_ancestor_height: u32,
    ) -> Result<ReorgOutcome, DiscoveryError> {
        let tip_height = self.last_height.ok_or(DiscoveryError::InvalidReorgAncestor {
            common_ancestor_height,
            tip_height: 0,
        })?;
        if common_ancestor_height > tip_height {
            return Err(DiscoveryError::InvalidReorgAncestor {
                common_ancestor_height,
                tip_height,
            });
        }
        let depth = tip_height - common_ancestor_height;
        if depth > FINALITY_DEPTH_BLOCKS {
            return Err(DiscoveryError::ReorgBeyondFinality {
                common_ancestor_height,
                tip_height,
                depth,
            });
        }
        let ancestor_slot_idx = u32_to_usize(common_ancestor_height % BLOCK_STATE_RING_SLOTS_COUNT);
        let ancestor_slot = self.ring[ancestor_slot_idx];
        if !ancestor_slot.occupied || ancestor_slot.height != common_ancestor_height {
            return Err(DiscoveryError::InvalidReorgAncestor {
                common_ancestor_height,
                tip_height,
            });
        }
        if depth == 0 {
            return Ok(ReorgOutcome {
                common_ancestor_height,
                truncated_blocks_count: 0,
                truncated_entries_count: 0,
                truncated_overflow_count: 0,
            });
        }

        self.verify_reorg_finality(common_ancestor_height, tip_height)?;
        let _ring_overflow = self.rollback_ring_slots(common_ancestor_height, tip_height)?;
        let truncated_entries =
            self.rollback_entries_tail(tip_height, ancestor_slot.total_entries_count)?;
        let truncated_overflow =
            self.rollback_overflow_tail(tip_height, ancestor_slot.total_overflow_count)?;
        self.rollback_span_metadata(common_ancestor_height, &ancestor_slot);

        self.running_hash = ancestor_slot.running_hash;
        self.total_overflow_count = ancestor_slot.total_overflow_count;
        self.last_height = Some(common_ancestor_height);
        self.last_block_hash = ancestor_slot.block_hash;
        self.catching_up = true;

        assert!(self.total_entries_count() == ancestor_slot.total_entries_count);
        assert!(self.total_overflow_count == ancestor_slot.total_overflow_count);
        assert!(self.overflow_entries.len() as u64 == self.total_overflow_count);
        Ok(ReorgOutcome {
            common_ancestor_height,
            truncated_blocks_count: depth,
            truncated_entries_count: truncated_entries,
            truncated_overflow_count: truncated_overflow,
        })
    }

    /// Resets any completely rolled-back spans and restores the common ancestor span's bounds.
    fn rollback_span_metadata(
        &mut self,
        common_ancestor_height: u32,
        ancestor_slot: &DiscoveryBlockState,
    ) {
        let new_active_epochs = match ancestor_slot.epoch_id {
            Some(eid) => eid + 1,
            None => 0,
        };
        assert!(new_active_epochs <= self.active_epochs_count);
        for eid in new_active_epochs..self.active_epochs_count {
            let epoch = &mut self.epochs[u32_to_usize(eid)];
            assert!(epoch.entries_count == 0);
            assert!(epoch.overflow_count == 0);
            epoch.start_height = 0;
            epoch.end_height = 0;
            epoch.closed = false;
            epoch.dirty = true;
        }
        if let Some(anc_eid) = ancestor_slot.epoch_id {
            let epoch = &mut self.epochs[u32_to_usize(anc_eid)];
            if epoch.end_height != common_ancestor_height
                || epoch.closed != ancestor_slot.epoch_closed_after_block
            {
                epoch.end_height = common_ancestor_height;
                epoch.closed = ancestor_slot.epoch_closed_after_block;
                epoch.dirty = true;
            }
            assert!(epoch.start_height <= epoch.end_height);
            let total_indexed = epoch.entries_count + epoch.overflow_count;
            assert!(
                epoch.closed
                    == is_discovery_span_sealed(epoch.start_height, epoch.end_height, total_indexed)
            );
        }
        self.active_epochs_count = new_active_epochs;
    }

    /// Pre-checks that no block in `(common_ancestor_height + 1)..=tip_height` belongs to a
    /// finalized span so `reorg_to` is strictly atomic on `FinalEpochMutation`.
    fn verify_reorg_finality(
        &self,
        common_ancestor_height: u32,
        tip_height: u32,
    ) -> Result<(), DiscoveryError> {
        assert!(common_ancestor_height < tip_height);
        for height in (common_ancestor_height + 1)..=tip_height {
            let slot_idx = u32_to_usize(height % BLOCK_STATE_RING_SLOTS_COUNT);
            let slot = self.ring[slot_idx];
            assert!(slot.occupied);
            assert!(slot.height == height);
            if let Some(epoch_id) = slot.epoch_id {
                let state = self.epoch_state_at(epoch_id, tip_height)?;
                if state.is_final() {
                    return Err(DiscoveryError::FinalEpochMutation { epoch_id });
                }
            }
        }
        Ok(())
    }

    /// Invalidates ring slots strictly above `common_ancestor_height`.
    fn rollback_ring_slots(
        &mut self,
        common_ancestor_height: u32,
        tip_height: u32,
    ) -> Result<u64, DiscoveryError> {
        assert!(common_ancestor_height < tip_height);
        let mut overflow_seen: u64 = 0;

        for height in ((common_ancestor_height + 1)..=tip_height).rev() {
            let slot_idx = u32_to_usize(height % BLOCK_STATE_RING_SLOTS_COUNT);
            let slot = self.ring[slot_idx];
            assert!(slot.occupied);
            assert!(slot.height == height);
            if let Some(epoch_id) = slot.epoch_id {
                let state = self.epoch_state_at(epoch_id, tip_height)?;
                if state.is_final() {
                    return Err(DiscoveryError::FinalEpochMutation { epoch_id });
                }
                overflow_seen += u64::from(slot.block_overflow_count);
            }
            self.ring[slot_idx] = DiscoveryBlockState::EMPTY;
        }
        Ok(overflow_seen)
    }

    /// Pops lossless overflow entries above `target_overflow_count` in reverse canonical order.
    fn rollback_overflow_tail(
        &mut self,
        tip_height: u32,
        target_overflow_count: u64,
    ) -> Result<u64, DiscoveryError> {
        let current = self.overflow_entries.len() as u64;
        assert!(target_overflow_count <= current);
        let truncated = current - target_overflow_count;

        for _ in 0..truncated {
            let popped = self
                .overflow_entries
                .pop()
                .expect("overflow_entries length matches target delta");
            let epoch = &mut self.epochs[u32_to_usize(popped.epoch_id)];
            let finality_boundary =
                u64::from(epoch.end_height) + u64::from(FINALITY_DEPTH_BLOCKS);
            if epoch.closed && finality_boundary <= u64::from(tip_height) {
                return Err(DiscoveryError::FinalEpochMutation {
                    epoch_id: popped.epoch_id,
                });
            }
            assert!(epoch.overflow_count >= 1);
            epoch.overflow_count -= 1;
            epoch.dirty = true;
        }
        assert!(self.overflow_entries.len() as u64 == target_overflow_count);
        Ok(truncated)
    }

    /// Pops indexed entries above `target_entries_count` in reverse canonical order.
    fn rollback_entries_tail(
        &mut self,
        tip_height: u32,
        target_entries_count: u32,
    ) -> Result<u32, DiscoveryError> {
        let current = self.total_entries_count();
        assert!(target_entries_count <= current);
        let truncated = current - target_entries_count;

        for _ in 0..truncated {
            let indexed = self.entries.pop().expect("entries length matches target delta");
            let epoch = &mut self.epochs[u32_to_usize(indexed.epoch_id)];
            let finality_boundary =
                u64::from(epoch.end_height) + u64::from(FINALITY_DEPTH_BLOCKS);
            if epoch.closed && finality_boundary <= u64::from(tip_height) {
                return Err(DiscoveryError::FinalEpochMutation {
                    epoch_id: indexed.epoch_id,
                });
            }
            let row_usize = u32_to_usize(indexed.row_index);
            let count = u32::from(epoch.row_counts[row_usize]);
            assert!(count == indexed.slot_index + 1);
            epoch.row_counts[row_usize] = indexed.slot_index as u8;
            epoch.row_slots[row_usize][u32_to_usize(indexed.slot_index)] = 0;
            epoch.entries_count -= 1;
            epoch.dirty = true;
        }
        assert!(self.total_entries_count() == target_entries_count);
        Ok(truncated)
    }

    /// Materializes `epoch_id`'s canonical `32 MiB` Discovery PIR table into `table_out`,
    /// verifies strict `0x00` padding across all `4,096` rows, and computes `rows_sha256`.
    pub fn build_epoch_table_into(
        &self,
        epoch_id: u32,
        table_out: &mut [u8],
    ) -> Result<BuiltEpochTable, DiscoveryError> {
        let anchor_height = self.last_height.ok_or(DiscoveryError::ServiceUnavailable)?;
        if epoch_id >= self.active_epochs_count {
            return Err(DiscoveryError::EpochNotFound { epoch_id });
        }
        assert!(table_out.len() == u32_to_usize(TABLE_BYTES));

        table_out.fill(0u8);
        let epoch = &self.epochs[u32_to_usize(epoch_id)];
        let row_len = u32_to_usize(ROW_BYTES);
        let mut row_entries: Vec<DiscoveryEntry> =
            Vec::with_capacity(u32_to_usize(DISCOVERY_ROW_ENTRIES_COUNT_MAX));

        for row_index in 0..TABLE_ROWS_COUNT {
            let count = u32::from(epoch.row_counts[u32_to_usize(row_index)]);
            assert!(count <= DISCOVERY_ROW_ENTRIES_COUNT_MAX);
            if count == 0 {
                continue;
            }
            row_entries.clear();
            for slot in 0..count {
                let entry_idx = epoch.row_slots[u32_to_usize(row_index)][u32_to_usize(slot)];
                row_entries.push(self.entries[u32_to_usize(entry_idx)].entry.clone());
            }
            let start = u32_to_usize(row_index) * row_len;
            let row_slice: &mut [u8; ROW_BYTES as usize] = (&mut table_out
                [start..(start + row_len)])
                .try_into()
                .expect("row slice equals ROW_BYTES");
            encode_discovery_row(row_slice, &row_entries);
            debug_assert!(decode_discovery_row(row_slice).is_ok());
        }

        verify_discovery_table_zero_padding(table_out, &epoch.row_counts)?;
        let rows_sha256 = sha256_bytes(table_out);
        let state = DiscoveryEpochDescriptor::span_state(
            epoch.start_height,
            epoch.end_height,
            epoch.entries_count,
            epoch.overflow_count,
            anchor_height,
        );
        assert!(rows_sha256 == sha256_bytes(table_out));
        Ok(BuiltEpochTable {
            epoch_id,
            start_height: epoch.start_height,
            end_height: epoch.end_height,
            entries_count: epoch.entries_count,
            overflow_count: epoch.overflow_count,
            state,
            rows_sha256,
            row_counts: *epoch.row_counts,
        })
    }

    /// Serializes `epoch_id`'s lossless public overflow entries in canonical chain order and
    /// returns `(overflow_bytes, overflow_sha256)`.
    pub fn build_epoch_overflow(
        &self,
        epoch_id: u32,
    ) -> Result<(Vec<u8>, [u8; 32]), DiscoveryError> {
        if epoch_id >= self.active_epochs_count {
            return Err(DiscoveryError::EpochNotFound { epoch_id });
        }
        let expected_count = self.epochs[u32_to_usize(epoch_id)].overflow_count;
        if expected_count == 0 {
            return Ok((Vec::new(), sha256_bytes(&[])));
        }
        let mut span_overflow = Vec::with_capacity(u32_to_usize(expected_count));
        for item in &self.overflow_entries {
            if item.epoch_id == epoch_id {
                span_overflow.push(item.entry.clone());
            }
        }
        assert!(span_overflow.len() == u32_to_usize(expected_count));
        let encoded = encode_discovery_overflow(&span_overflow);
        let digest = sha256_bytes(&encoded);
        assert!(encoded.len() == u32_to_usize(expected_count * DISCOVERY_ENTRY_BYTES));
        Ok((encoded, digest))
    }

    /// Pulls up to `max_blocks` (capped at `REPLAY_BLOCKS_PER_TICK_MAX`) blocks from `source`.
    ///
    /// Marks `catching_up = true` whenever the local tip trails `source.tip_height()` or diverges
    /// above it, clearing `catching_up` only once local state reaches `tip_height`.
    pub fn sync_from_source(
        &mut self,
        source: &dyn ChainBlockSource,
        max_blocks: u32,
    ) -> Result<u32, DiscoveryError> {
        assert!(source.genesis_hash() == self.config.genesis_hash);
        let tip_height = source.tip_height()?;
        let bound = max_blocks.min(REPLAY_BLOCKS_PER_TICK_MAX);
        assert!(bound <= REPLAY_BLOCKS_PER_TICK_MAX);

        if let Some(last) = self.last_height
            && tip_height < last
        {
            self.catching_up = true;
            return Err(DiscoveryError::ChainSource(format!(
                "source tip {tip_height} is below local height {last}; reorg required"
            )));
        }

        if self.last_height != Some(tip_height) {
            self.catching_up = true;
        }

        let mut synced_count: u32 = 0;
        for _ in 0..bound {
            let next_height = match self.last_height {
                Some(h) => h + 1,
                None => 0,
            };
            if next_height > tip_height {
                break;
            }
            let block = source.block_actions(next_height)?;
            let _outcome = self.ingest_block(block.height, block.block_hash, &block.actions)?;
            synced_count += 1;
        }

        if self.last_height == Some(tip_height) {
            self.catching_up = false;
        }
        Ok(synced_count)
    }
}
