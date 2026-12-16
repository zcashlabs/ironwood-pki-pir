//! Single-owner deterministic ZIP-XXXX / NU9 PKI registry state machine.
//!
//! Owns all mutable registry state with zero steady-state heap allocations:
//! - Contiguous pre-allocated `(KeyDigest, EncapsulationKey)` store up to
//!   `data_tables_capacity_max * 24_576`.
//! - Fixed `1,001`-slot `FinalityRing` preserving `h_common` inclusively across `1,000`-block
//!   reorgs.
//! - Startup-keyed open-addressing `DedupIndex` bounded by `DEDUP_PROBE_STEPS_MAX = 64`.
//! - Static 2-slot `PublicationRing` (`[active, previous]`) backed by a pre-allocated 32 MiB
//!   `TableBufferPool`.

use ironwood_pki_protocol::{
    BLOCK_OPAQUE_BYTES_MAX, DATA_ROW_ENTRIES_COUNT_MAX, DATA_TABLE_ENTRIES_COUNT_MAX,
    EncapsulationKey, EncapsulationKeyRef, FINALITY_DEPTH_BLOCKS, KeyDigest, MAX_DELIVERY_LEN,
    MUTABLE_TABLES_DIFF_MAX, PUBLISH_INTERVAL_BLOCKS, REPLAY_BLOCKS_PER_TICK_MAX, ROW_BYTES,
    RegistrationActionOutcome, RegistrationMalformedReason, TABLE_BYTES, TableState,
    ZIP218_BLOCK_ACTIONS_MAX, ZIP218_BLOCK_DELIVERY_BYTES_MAX, div_ceil_u32, div_floor_u32,
    is_publish_tick, is_valid_fips203_ek_bytes, parse_registration_action, running_hash_initial,
    running_hash_update, sha256_bytes, u32_to_usize, usize_to_u32, verify_table_zero_padding,
    write_data_entry_slot,
};

use crate::config::{REORG_MUTABLE_TABLES_MAX, RegistryConfig, RegistryMetrics};
use crate::dedup::DedupIndex;
use crate::error::StateError;
use crate::publication::{PublicationRing, PublishedSnapshot, PublishedTableMeta, TableBufferPool};
use crate::ring::{BlockState, FinalityRing};

/// Stored canonical registry entry at contiguous `rank_index`.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct StoredEntry {
    pub digest: KeyDigest,
    pub ek: EncapsulationKey,
}

/// Borrowed view of one non-coinbase NU9 Ironwood action's `opaque_bytes` in a block.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct BlockAction<'a> {
    pub tx_index: u32,
    pub action_index: u32,
    pub opaque_bytes: &'a [u8],
}

/// Borrowed canonical block input for bounded replay ticks (`REPLAY_BLOCKS_PER_TICK_MAX = 256`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ReplayBlock<'a> {
    pub height: u32,
    pub block_hash: [u8; 32],
    pub actions: &'a [BlockAction<'a>],
}

/// Summary returned after deterministically ingesting one canonical block.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct IngestBlockOutcome {
    pub height: u32,
    pub total_entries_count: u32,
    pub accepted_entries_count: u32,
    pub duplicate_entries_count: u32,
    pub malformed_actions_count: u32,
    pub ignored_actions_count: u32,
    pub running_hash: [u8; 32],
    pub publish_tick_ready: bool,
}

/// Summary returned after executing truncate-and-replay reorg rollback to `common_ancestor_height`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ReorgOutcome {
    pub previous_height: u32,
    pub common_ancestor_height: u32,
    pub reorg_depth_blocks: u32,
    pub evicted_entries_count: u32,
    pub total_entries_count: u32,
    pub running_hash: [u8; 32],
    pub is_catching_up: bool,
}

/// Summary returned after executing one bounded replay tick (`<= REPLAY_BLOCKS_PER_TICK_MAX`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ReplayTickOutcome {
    pub blocks_ingested_count: u32,
    pub accepted_entries_count: u32,
    pub current_height: Option<u32>,
    pub is_catching_up: bool,
    pub publish_tick_ready: bool,
}

#[derive(Copy, Clone, Eq, PartialEq, Default, Debug)]
struct TableLifecycle {
    close_height: Option<u32>,
    finalized_rows_sha256: Option<[u8; 32]>,
    invalidated_by_reorg: bool,
}

struct BlockParseBatch<'a> {
    accepted: [Option<(KeyDigest, EncapsulationKeyRef<'a>)>; ZIP218_BLOCK_ACTIONS_MAX as usize],
    accepted_count: u32,
    duplicate_count: u32,
    malformed_length_count: u32,
    invalid_fips203_count: u32,
    ignored_count: u32,
}

/// Single mutable state owner for the ZIP-XXXX / NU9 on-chain ML-KEM PKI PIR registry.
pub struct RegistryStateMachine {
    config: RegistryConfig,
    entries_capacity_max: u32,
    entries: Vec<StoredEntry>,
    dedup: DedupIndex,
    finality_ring: FinalityRing,
    table_lifecycle: Box<[TableLifecycle]>,
    buffer_pool: TableBufferPool,
    publications: PublicationRing,
    running_hash: [u8; 32],
    current_height: Option<u32>,
    catch_up_target_height: Option<u32>,
    reorg_since_last_publish: bool,
    metrics: RegistryMetrics,
}

impl RegistryStateMachine {
    /// Initializes the registry state machine, statically allocating all buffers once at startup.
    pub fn new(config: RegistryConfig) -> Result<Self, StateError> {
        let entries_capacity_max = config.validate()?;
        let dedup = DedupIndex::new(entries_capacity_max, config.dedup_seed)?;
        let finality_ring = FinalityRing::new();
        let entries = Vec::with_capacity(u32_to_usize(entries_capacity_max));
        let table_lifecycle =
            vec![TableLifecycle::default(); u32_to_usize(config.data_tables_capacity_max)]
                .into_boxed_slice();

        let extra_staging = config
            .data_tables_capacity_max
            .min(REORG_MUTABLE_TABLES_MAX);
        let pool_slots_count = config.data_tables_capacity_max + extra_staging;
        let buffer_pool = TableBufferPool::new(pool_slots_count);
        let publications = PublicationRing::new(
            &config.network,
            config.genesis_hash,
            config.activation_height,
            config.data_tables_capacity_max,
        );

        assert!(entries.capacity() == u32_to_usize(entries_capacity_max));
        assert!(buffer_pool.slots_count() == pool_slots_count);
        Ok(Self {
            config,
            entries_capacity_max,
            entries,
            dedup,
            finality_ring,
            table_lifecycle,
            buffer_pool,
            publications,
            running_hash: running_hash_initial(),
            current_height: None,
            catch_up_target_height: None,
            reorg_since_last_publish: false,
            metrics: RegistryMetrics::default(),
        })
    }

    /// Returns the immutable startup configuration.
    #[inline]
    pub fn config(&self) -> &RegistryConfig {
        assert!(self.config.data_tables_capacity_max >= 1);
        assert!(self.entries_capacity_max >= DATA_TABLE_ENTRIES_COUNT_MAX);
        &self.config
    }

    /// Returns monotonic operational counters.
    #[inline]
    pub fn metrics(&self) -> &RegistryMetrics {
        assert!(self.entries.len() <= u32_to_usize(self.entries_capacity_max));
        assert!(self.dedup.len() == self.entries.len() as u32);
        &self.metrics
    }

    /// Returns the height of the latest ingested canonical block (`anchor_height`), if any.
    #[inline]
    pub fn current_height(&self) -> Option<u32> {
        if let Some(height) = self.current_height {
            assert!(self.finality_ring.get(height).is_some());
        }
        assert!(self.dedup.len() == self.entries.len() as u32);
        self.current_height
    }

    /// Returns the 32-byte block hash of the latest ingested canonical block, if any.
    #[inline]
    pub fn current_block_hash(&self) -> Option<[u8; 32]> {
        let height = self.current_height?;
        let state = self
            .finality_ring
            .get(height)
            .expect("current_height must always exist in finality ring");
        assert!(state.height == height);
        assert!(state.total_entries_count == self.total_entries_count());
        Some(state.block_hash)
    }

    /// Returns the current number of unique registered entries (`0..=entries_capacity_max`).
    #[inline]
    pub fn total_entries_count(&self) -> u32 {
        let count = self.entries.len() as u32;
        assert!(count <= self.entries_capacity_max);
        assert!(self.dedup.len() == count);
        count
    }

    /// Returns the static startup capacity in entries (`data_tables_capacity_max * 24,576`).
    #[inline]
    pub fn entries_capacity_max(&self) -> u32 {
        assert!(self.entries.capacity() == u32_to_usize(self.entries_capacity_max));
        assert!(self.entries_capacity_max >= DATA_TABLE_ENTRIES_COUNT_MAX);
        self.entries_capacity_max
    }

    /// Returns the sequential SHA-256 `running_hash` over `entries[0..total_entries_count)`.
    #[inline]
    pub fn running_hash(&self) -> [u8; 32] {
        if self.entries.is_empty() {
            assert!(self.running_hash == running_hash_initial());
        }
        assert!(self.dedup.len() == self.entries.len() as u32);
        self.running_hash
    }

    /// Returns `true` while startup or reorg catch-up is in progress (HTTP layer MUST serve 503).
    #[inline]
    pub fn is_catching_up(&self) -> bool {
        let Some(target) = self.catch_up_target_height else {
            return false;
        };
        let behind = match self.current_height {
            None => true,
            Some(height) => height < target,
        };
        assert!(behind, "catch_up_target_height must clear immediately once reached");
        assert!(self.dedup.len() == self.entries.len() as u32);
        behind
    }

    /// Returns the target anchor height currently being caught up to, if catching up.
    #[inline]
    pub fn catch_up_target_height(&self) -> Option<u32> {
        if let Some(target) = self.catch_up_target_height {
            assert!(self.current_height.is_none_or(|h| h < target));
        }
        assert!(self.dedup.len() == self.entries.len() as u32);
        self.catch_up_target_height
    }

    /// Sets or monotonically raises the catch-up target anchor height.
    ///
    /// Never lowers an active catch-up target or drops below the last published `anchor_height`,
    /// preserving Invariant I5 finality monotonicity. While `current_height < effective_target`,
    /// `is_catching_up()` returns `true` and `publish_tick()` refuses to emit partial state.
    pub fn begin_catch_up(&mut self, target_anchor_height: u32) {
        let mut effective_target = target_anchor_height;
        if let Some(existing) = self.catch_up_target_height {
            effective_target = effective_target.max(existing);
        }
        if let Some(active) = self.publications.active() {
            effective_target = effective_target.max(active.anchor_height);
        }

        let already_reached = self
            .current_height
            .is_some_and(|height| height >= effective_target);
        if already_reached {
            self.catch_up_target_height = None;
            assert!(!self.is_catching_up());
        } else {
            self.catch_up_target_height = Some(effective_target);
            assert!(self.is_catching_up());
            assert!(self.catch_up_target_height == Some(effective_target));
        }
        assert!(self.dedup.len() == self.entries.len() as u32);
    }

    /// Returns `true` iff `publish_tick()` is ready to emit a snapshot at `current_height`.
    #[inline]
    pub fn can_publish_tick(&self) -> bool {
        if self.is_catching_up() {
            return false;
        }
        let Some(height) = self.current_height else {
            return false;
        };
        let aligned = is_publish_tick(height, self.config.activation_height);
        if aligned {
            assert!(height >= self.config.activation_height);
        }
        assert!(self.finality_ring.get(height).is_some());
        aligned
    }

    /// Returns the stored canonical `(KeyDigest, EncapsulationKey)` at `rank_index`, if occupied.
    pub fn entry(&self, rank_index: u32) -> Option<&StoredEntry> {
        let total = self.total_entries_count();
        if rank_index < total {
            let entry = &self.entries[u32_to_usize(rank_index)];
            assert!(self.dedup.get(&entry.digest) == Some(rank_index));
            Some(entry)
        } else {
            assert!(rank_index >= total);
            None
        }
    }

    /// Looks up `digest` in the startup-keyed deduplication index (`<= 64` probe steps).
    #[inline]
    pub fn lookup_rank(&self, digest: &KeyDigest) -> Option<u32> {
        let rank = self.dedup.get(digest);
        if let Some(rank_index) = rank {
            assert!(rank_index < self.total_entries_count());
            assert!(self.entries[u32_to_usize(rank_index)].digest == *digest);
        }
        rank
    }

    /// Returns the recorded `BlockState` for `height` if present in the 1,001-slot finality ring.
    #[inline]
    pub fn block_state(&self, height: u32) -> Option<BlockState> {
        let state = self.finality_ring.get(height);
        if let Some(block_state) = state {
            assert!(block_state.height == height);
            assert!(block_state.total_entries_count <= self.entries_capacity_max);
        }
        state
    }

    /// Returns the recorded closing height of `table_index`, if that table is currently full.
    pub fn table_close_height(&self, table_index: u32) -> Option<u32> {
        let idx = u32_to_usize(table_index);
        assert!(self.table_lifecycle.len() == u32_to_usize(self.config.data_tables_capacity_max));
        if idx < self.table_lifecycle.len() {
            let close_height = self.table_lifecycle[idx].close_height;
            if let Some(ch) = close_height {
                assert!(self.current_height.is_some_and(|h| ch <= h));
            }
            close_height
        } else {
            None
        }
    }

    /// Derives the current lifecycle `TableState` of `table_index` at `current_height`, if active.
    pub fn table_state(&self, table_index: u32) -> Option<TableState> {
        let anchor_height = self.current_height?;
        let total = self.total_entries_count();
        let tables_count = div_ceil_u32(total, DATA_TABLE_ENTRIES_COUNT_MAX);
        if table_index >= tables_count {
            return None;
        }
        let entries_count = table_entries_count_for_total(total, table_index);
        let close_height = self.table_lifecycle[u32_to_usize(table_index)].close_height;
        let state = TableState::from_geometry(entries_count, close_height, anchor_height);
        assert!(entries_count >= 1);
        assert!(entries_count <= DATA_TABLE_ENTRIES_COUNT_MAX);
        Some(state)
    }

    /// Returns the active (most recently published) snapshot in the static 2-slot ring.
    #[inline]
    pub fn active_snapshot(&self) -> Option<&PublishedSnapshot> {
        let active = self.publications.active();
        if let Some(snap) = active {
            assert!(is_publish_tick(snap.anchor_height, snap.activation_height));
            assert!(snap.genesis_hash == self.config.genesis_hash);
        }
        active
    }

    /// Returns the previous snapshot retained across the last 4-block tick boundary.
    #[inline]
    pub fn previous_snapshot(&self) -> Option<&PublishedSnapshot> {
        let prev = self.publications.previous();
        if let Some(snap) = prev {
            assert!(is_publish_tick(snap.anchor_height, snap.activation_height));
            assert!(snap.genesis_hash == self.config.genesis_hash);
        }
        prev
    }

    /// Returns the immutable 32 MiB (`TABLE_BYTES`) raw row buffer for a published table.
    #[inline]
    pub fn table_rows_bytes(&self, table: &PublishedTableMeta) -> &[u8] {
        let bytes = self.buffer_pool.bytes(table.buffer_slot);
        assert!(bytes.len() == u32_to_usize(TABLE_BYTES));
        assert!(table.entries_count <= DATA_TABLE_ENTRIES_COUNT_MAX);
        bytes
    }

    /// Convenience lookup returning the 32 MiB raw row buffer for `table_index` in `snapshot`.
    pub fn snapshot_table_bytes(
        &self,
        snapshot: &PublishedSnapshot,
        table_index: u32,
    ) -> Option<&[u8]> {
        let meta = snapshot.table(table_index)?;
        let bytes = self.table_rows_bytes(meta);
        assert!(meta.table_index == table_index);
        assert!(bytes.len() == u32_to_usize(TABLE_BYTES));
        Some(bytes)
    }

    /// Ingests a block under the legacy aggregate byte limit. Use `ingest_nu9_block`
    /// for the NU9 action limit and per-entry length checks.
    pub fn ingest_block(
        &mut self,
        height: u32,
        block_hash: [u8; 32],
        actions: &[BlockAction<'_>],
    ) -> Result<IngestBlockOutcome, StateError> {
        self.ingest_bounded(height, block_hash, actions, BLOCK_OPAQUE_BYTES_MAX)
    }

    /// The NU9 ZIP has no legacy 32 KiB aggregate limit. Validate ZIP 218 and the
    /// individual entry sizes before admitting the full set of ordered actions.
    pub fn ingest_nu9_block(
        &mut self,
        height: u32,
        block_hash: [u8; 32],
        actions: &[BlockAction<'_>],
    ) -> Result<IngestBlockOutcome, StateError> {
        if actions.len() > ZIP218_BLOCK_ACTIONS_MAX as usize
            || actions
                .iter()
                .any(|a| !(1..=MAX_DELIVERY_LEN as usize).contains(&a.opaque_bytes.len()))
        {
            return Err(StateError::InvalidDeliveryBounds);
        }
        self.ingest_bounded(height, block_hash, actions, ZIP218_BLOCK_DELIVERY_BYTES_MAX)
    }

    fn ingest_bounded(
        &mut self,
        height: u32,
        block_hash: [u8; 32],
        actions: &[BlockAction<'_>],
        limit: u32,
    ) -> Result<IngestBlockOutcome, StateError> {
        assert!(self.entries.capacity() == u32_to_usize(self.entries_capacity_max));
        self.validate_block_height(height)?;
        validate_block_actions_bounds(actions, limit)?;

        let batch = self.collect_block_entries(height, actions);
        let new_total = self
            .total_entries_count()
            .checked_add(batch.accepted_count)
            .expect("accepted_count <= 330 cannot overflow u32");
        if new_total > self.entries_capacity_max {
            return Err(StateError::CapacityExceeded {
                required_entries_count: new_total,
                capacity_entries_max: self.entries_capacity_max,
            });
        }

        self.commit_block_entries(height, &batch)?;
        self.record_ingested_block_state(height, block_hash, &batch);

        assert!(self.total_entries_count() == new_total);
        assert!(self.entries.capacity() == u32_to_usize(self.entries_capacity_max));

        Ok(IngestBlockOutcome {
            height,
            total_entries_count: new_total,
            accepted_entries_count: batch.accepted_count,
            duplicate_entries_count: batch.duplicate_count,
            malformed_actions_count: batch.malformed_length_count + batch.invalid_fips203_count,
            ignored_actions_count: batch.ignored_count,
            running_hash: self.running_hash,
            publish_tick_ready: self.can_publish_tick(),
        })
    }

    /// Ingests a bounded batch of up to `REPLAY_BLOCKS_PER_TICK_MAX = 256` canonical blocks.
    pub fn replay_blocks_tick(
        &mut self,
        blocks: &[ReplayBlock<'_>],
    ) -> Result<ReplayTickOutcome, StateError> {
        let requested = usize_to_u32(blocks.len()).unwrap_or(u32::MAX);
        if requested > REPLAY_BLOCKS_PER_TICK_MAX {
            return Err(StateError::ReplayTickLimitExceeded {
                requested_blocks_count: requested,
                max_blocks_per_tick: REPLAY_BLOCKS_PER_TICK_MAX,
            });
        }
        assert!(requested <= REPLAY_BLOCKS_PER_TICK_MAX);

        let mut accepted_entries_count: u32 = 0;
        for block in blocks {
            let outcome = self.ingest_block(block.height, block.block_hash, block.actions)?;
            accepted_entries_count += outcome.accepted_entries_count;
        }

        assert!(self.dedup.len() == self.total_entries_count());
        Ok(ReplayTickOutcome {
            blocks_ingested_count: requested,
            accepted_entries_count,
            current_height: self.current_height,
            is_catching_up: self.is_catching_up(),
            publish_tick_ready: self.can_publish_tick(),
        })
    }

    /// Truncates canonical state back to `common_ancestor_height` INCLUSIVELY (ZIP-XXXX §4.2).
    ///
    /// Restores `(total_entries_count, running_hash)`, evicts truncated digests from the keyed
    /// dedup table, invalidates ring slots `> common_ancestor_height`, resets unfinalized table
    /// `close_height`s, asserts no `"final"` table was mutated, and enters catch-up mode until
    /// replacement blocks reach the previous tip height.
    pub fn reorg_to(&mut self, common_ancestor_height: u32) -> Result<ReorgOutcome, StateError> {
        let (previous_height, ancestor_state) =
            self.validate_reorg_target(common_ancestor_height)?;
        let reorg_depth_blocks = previous_height - common_ancestor_height;
        let old_count = self.total_entries_count();
        let target_count = ancestor_state.total_entries_count;
        assert!(target_count <= old_count);

        self.evict_entries_above(target_count);
        self.running_hash = ancestor_state.running_hash;
        let invalidated = self
            .finality_ring
            .invalidate_above(common_ancestor_height, previous_height);
        assert!(invalidated <= reorg_depth_blocks);

        self.current_height = Some(common_ancestor_height);
        self.reset_tables_after_reorg(common_ancestor_height, target_count);

        let evicted_entries_count = old_count - target_count;
        if common_ancestor_height < previous_height {
            self.reorg_since_last_publish = true;
            self.metrics.reorgs_count += 1;
            self.metrics.entries_evicted_by_reorg_count += u64::from(evicted_entries_count);
            let target = self
                .catch_up_target_height
                .map_or(previous_height, |prev| prev.max(previous_height));
            self.catch_up_target_height = Some(target);
        }

        assert!(self.dedup.len() == target_count);
        assert!(self.finality_ring.get(common_ancestor_height) == Some(ancestor_state));
        Ok(ReorgOutcome {
            previous_height,
            common_ancestor_height,
            reorg_depth_blocks,
            evicted_entries_count,
            total_entries_count: target_count,
            running_hash: self.running_hash,
            is_catching_up: self.is_catching_up(),
        })
    }

    /// Emits a deterministic `PublishedSnapshot` unconditionally at every 4-block tick into the
    /// static 2-slot publication ring (`[active, previous]`).
    ///
    /// Rebuilds only dirty/unsealed 32 MiB table row arrays (asserting strict `0x00` padding
    /// before computing `rows_sha256`) and verifies paired invariants I1–I6.
    pub fn publish_tick(&mut self) -> Result<&PublishedSnapshot, StateError> {
        if let Some(target_height) = self.catch_up_target_height {
            return Err(StateError::CatchingUp {
                current_height: self.current_height,
                target_height,
            });
        }
        let Some(anchor_height) = self.current_height else {
            return Err(StateError::NotAtPublishTick {
                current_height: None,
                activation_height: self.config.activation_height,
            });
        };
        if !is_publish_tick(anchor_height, self.config.activation_height) {
            return Err(StateError::NotAtPublishTick {
                current_height: Some(anchor_height),
                activation_height: self.config.activation_height,
            });
        }

        let block_state = self
            .finality_ring
            .get(anchor_height)
            .expect("anchor_height must exist in finality ring");
        assert!(block_state.total_entries_count == self.total_entries_count());
        assert!(block_state.running_hash == self.running_hash);

        self.publish_tick_into_ring(anchor_height, block_state.block_hash);
        let active = self
            .publications
            .active()
            .expect("committed snapshot must be active");
        assert!(active.anchor_height == anchor_height);
        Ok(active)
    }

    fn validate_block_height(&self, height: u32) -> Result<(), StateError> {
        match self.current_height {
            None => {
                if height > self.config.activation_height {
                    return Err(StateError::FirstBlockAboveActivation {
                        activation_height: self.config.activation_height,
                        actual_height: height,
                    });
                }
                assert!(height <= self.config.activation_height);
                assert!(self.entries.is_empty());
                Ok(())
            }
            Some(prev_height) => {
                let expected_height = prev_height.checked_add(1).expect("block height u32 wrap");
                if height != expected_height {
                    return Err(StateError::NonContiguousBlockHeight {
                        expected_height,
                        actual_height: height,
                    });
                }
                assert!(height == prev_height + 1);
                assert!(self.finality_ring.get(prev_height).is_some());
                Ok(())
            }
        }
    }

    fn collect_block_entries<'a>(
        &self,
        height: u32,
        actions: &[BlockAction<'a>],
    ) -> BlockParseBatch<'a> {
        let mut batch = BlockParseBatch {
            accepted: [None; ZIP218_BLOCK_ACTIONS_MAX as usize],
            accepted_count: 0,
            duplicate_count: 0,
            malformed_length_count: 0,
            invalid_fips203_count: 0,
            ignored_count: 0,
        };
        if height < self.config.activation_height {
            batch.ignored_count = usize_to_u32(actions.len()).expect("actions count fits in u32");
            assert!(batch.accepted_count == 0);
            assert!(self.total_entries_count() == 0);
            return batch;
        }

        for action in actions {
            match parse_registration_action(action.opaque_bytes) {
                RegistrationActionOutcome::Ignored => {
                    batch.ignored_count += 1;
                }
                RegistrationActionOutcome::Malformed(RegistrationMalformedReason::InvalidLength {
                    ..
                }) => {
                    batch.malformed_length_count += 1;
                }
                RegistrationActionOutcome::Malformed(
                    RegistrationMalformedReason::InvalidMlKemModulus { .. },
                ) => {
                    batch.invalid_fips203_count += 1;
                }
                RegistrationActionOutcome::Valid(ek_ref) => {
                    let digest = ek_ref.digest(&self.config.genesis_hash);
                    if self.dedup.contains(&digest) || batch_contains_digest(&batch, &digest) {
                        batch.duplicate_count += 1;
                    } else {
                        assert!(batch.accepted_count < ZIP218_BLOCK_ACTIONS_MAX);
                        batch.accepted[u32_to_usize(batch.accepted_count)] = Some((digest, ek_ref));
                        batch.accepted_count += 1;
                    }
                }
            }
        }

        assert!(batch.accepted_count <= ZIP218_BLOCK_ACTIONS_MAX);
        assert!(
            u64::from(batch.accepted_count)
                + u64::from(batch.duplicate_count)
                + u64::from(batch.malformed_length_count)
                + u64::from(batch.invalid_fips203_count)
                + u64::from(batch.ignored_count)
                == actions.len() as u64
        );
        batch
    }

    fn commit_block_entries(
        &mut self,
        height: u32,
        batch: &BlockParseBatch<'_>,
    ) -> Result<(), StateError> {
        let base_rank = self.total_entries_count();
        assert!(base_rank + batch.accepted_count <= self.entries_capacity_max);

        // Insert into dedup index first so ProbeLimitExceeded rolls back atomically.
        for offset in 0..batch.accepted_count {
            let (digest, _) = batch.accepted[u32_to_usize(offset)]
                .expect("batch slot below accepted_count must be populated");
            let rank_index = base_rank + offset;
            match self.dedup.insert(digest, rank_index) {
                Ok(inserted) => assert!(inserted, "pre-checked unique digest must insert"),
                Err(err) => {
                    for rollback_offset in (0..offset).rev() {
                        let (prev_digest, _) = batch.accepted[u32_to_usize(rollback_offset)]
                            .expect("rolled-back batch slot must be populated");
                        self.dedup.remove(&prev_digest, base_rank + rollback_offset);
                    }
                    return Err(err);
                }
            }
        }

        for offset in 0..batch.accepted_count {
            let (digest, ek_ref) = batch.accepted[u32_to_usize(offset)]
                .expect("batch slot below accepted_count must be populated");
            let rank_index = base_rank + offset;
            let table_index = div_floor_u32(rank_index, DATA_TABLE_ENTRIES_COUNT_MAX);
            let rank_in_table = rank_index % DATA_TABLE_ENTRIES_COUNT_MAX;
            let lifecycle = &mut self.table_lifecycle[u32_to_usize(table_index)];
            assert!(lifecycle.close_height.is_none());
            assert!(lifecycle.finalized_rows_sha256.is_none());

            let ek = ek_ref.to_owned_key();
            assert!(self.entries.len() < self.entries.capacity());
            self.entries.push(StoredEntry { digest, ek });
            self.running_hash = running_hash_update(&self.running_hash, &digest);

            if rank_in_table + 1 == DATA_TABLE_ENTRIES_COUNT_MAX {
                lifecycle.close_height = Some(height);
                assert!((table_index + 1) * DATA_TABLE_ENTRIES_COUNT_MAX == rank_index + 1);
            }
        }

        assert!(self.entries.len() == u32_to_usize(base_rank + batch.accepted_count));
        Ok(())
    }

    fn record_ingested_block_state(
        &mut self,
        height: u32,
        block_hash: [u8; 32],
        batch: &BlockParseBatch<'_>,
    ) {
        let total_entries_count = self.total_entries_count();
        let state = BlockState {
            height,
            block_hash,
            total_entries_count,
            running_hash: self.running_hash,
        };
        self.finality_ring.record(state);
        self.current_height = Some(height);

        if let Some(target_height) = self.catch_up_target_height
            && height >= target_height
        {
            self.catch_up_target_height = None;
        }

        self.metrics.blocks_ingested_count += 1;
        self.metrics.actions_ignored_count += u64::from(batch.ignored_count);
        self.metrics.actions_malformed_length_count += u64::from(batch.malformed_length_count);
        self.metrics.actions_invalid_fips203_count += u64::from(batch.invalid_fips203_count);
        self.metrics.entries_duplicate_count += u64::from(batch.duplicate_count);
        self.metrics.entries_accepted_count += u64::from(batch.accepted_count);

        assert!(self.finality_ring.get(height) == Some(state));
        assert!(self.current_height == Some(height));
    }

    fn validate_reorg_target(
        &self,
        common_ancestor_height: u32,
    ) -> Result<(u32, BlockState), StateError> {
        let previous_height = self.current_height.ok_or(StateError::NoBlocksIngested)?;
        if common_ancestor_height > previous_height {
            return Err(StateError::CommonAncestorAboveTip {
                common_ancestor_height,
                current_height: previous_height,
            });
        }
        let reorg_depth_blocks = previous_height - common_ancestor_height;
        if reorg_depth_blocks > FINALITY_DEPTH_BLOCKS {
            return Err(StateError::ReorgExceedsFinalityDepth {
                reorg_depth_blocks,
                finality_depth_blocks: FINALITY_DEPTH_BLOCKS,
            });
        }
        self.verify_reorg_height_preserves_final_tables(common_ancestor_height)?;
        let ancestor_state = self
            .finality_ring
            .get(common_ancestor_height)
            .ok_or(StateError::CommonAncestorNotInRing {
                common_ancestor_height,
            })?;
        assert!(ancestor_state.height == common_ancestor_height);
        assert!(ancestor_state.total_entries_count <= self.total_entries_count());

        self.assert_reorg_count_preserves_final_tables(
            common_ancestor_height,
            ancestor_state.total_entries_count,
        );
        Ok((previous_height, ancestor_state))
    }

    fn verify_reorg_height_preserves_final_tables(
        &self,
        common_ancestor_height: u32,
    ) -> Result<(), StateError> {
        assert!(self.table_lifecycle.len() == u32_to_usize(self.config.data_tables_capacity_max));
        for (idx_usize, lifecycle) in self.table_lifecycle.iter().enumerate() {
            if lifecycle.finalized_rows_sha256.is_some() {
                let table_index = idx_usize as u32;
                let close_height = lifecycle
                    .close_height
                    .expect("finalized table must always have close_height");
                if common_ancestor_height < close_height {
                    return Err(StateError::ReorgViolatesFinality {
                        common_ancestor_height,
                        finalized_table_index: table_index,
                        close_height,
                    });
                }
                assert!(common_ancestor_height >= close_height);
            }
        }
        Ok(())
    }

    fn assert_reorg_count_preserves_final_tables(
        &self,
        common_ancestor_height: u32,
        target_count: u32,
    ) {
        assert!(self.table_lifecycle.len() == u32_to_usize(self.config.data_tables_capacity_max));
        for (idx_usize, lifecycle) in self.table_lifecycle.iter().enumerate() {
            if lifecycle.finalized_rows_sha256.is_some() {
                let table_index = idx_usize as u32;
                let close_height = lifecycle
                    .close_height
                    .expect("finalized table must always have close_height");
                let required_end = (table_index + 1) * DATA_TABLE_ENTRIES_COUNT_MAX;
                assert!(common_ancestor_height >= close_height);
                assert!(target_count >= required_end);
            }
        }
    }

    fn evict_entries_above(&mut self, target_count: u32) {
        let old_count = self.total_entries_count();
        assert!(target_count <= old_count);
        for rank_index in (target_count..old_count).rev() {
            let digest = self.entries[u32_to_usize(rank_index)].digest;
            self.dedup.remove(&digest, rank_index);
        }
        self.entries.truncate(u32_to_usize(target_count));
        assert!(self.entries.len() == u32_to_usize(target_count));
        assert!(self.entries.capacity() == u32_to_usize(self.entries_capacity_max));
    }

    fn reset_tables_after_reorg(&mut self, common_ancestor_height: u32, target_count: u32) {
        let active_snapshot = self.publications.active();
        for table_index in 0..self.config.data_tables_capacity_max {
            let lifecycle = &mut self.table_lifecycle[u32_to_usize(table_index)];
            let new_table_entries = table_entries_count_for_total(target_count, table_index);

            if let Some(close_height) = lifecycle.close_height
                && close_height > common_ancestor_height
            {
                assert!(lifecycle.finalized_rows_sha256.is_none());
                assert!(new_table_entries < DATA_TABLE_ENTRIES_COUNT_MAX);
                lifecycle.close_height = None;
            }

            let prev_published_entries = active_snapshot
                .and_then(|snap| snap.table(table_index))
                .map_or(0, |meta| meta.entries_count);
            if new_table_entries < prev_published_entries {
                assert!(lifecycle.finalized_rows_sha256.is_none());
                lifecycle.invalidated_by_reorg = true;
            }
        }
        assert!(self.dedup.len() == target_count);
    }

    fn publish_tick_into_ring(&mut self, anchor_height: u32, anchor_hash: [u8; 32]) {
        let prev_active_height = self.publications.active().map(|snap| snap.anchor_height);
        let write_slot_index = self.publications.next_write_slot_index();
        self.publications
            .retire_slot(write_slot_index, &mut self.buffer_pool);

        let total_entries_count = self.total_entries_count();
        let tables_count = div_ceil_u32(total_entries_count, DATA_TABLE_ENTRIES_COUNT_MAX);
        assert!(tables_count <= self.config.data_tables_capacity_max);

        let mut dirty_tables_count: u32 = 0;
        for table_index in 0..tables_count {
            let table_meta = self.prepare_published_table(anchor_height, table_index);
            if table_meta.rebuilt_on_tick {
                dirty_tables_count += 1;
            }
            let target_slot = self.publications.slot_mut(write_slot_index);
            assert!(target_slot.tables.len() < target_slot.tables.capacity());
            target_slot.tables.push(table_meta);
        }

        // Clear any lingering reorg flags on tables that are now empty after truncation.
        for table_index in tables_count..self.config.data_tables_capacity_max {
            self.table_lifecycle[u32_to_usize(table_index)].invalidated_by_reorg = false;
        }

        let is_contiguous_single_tick = prev_active_height
            .is_some_and(|prev_h| anchor_height == prev_h + PUBLISH_INTERVAL_BLOCKS);
        if is_contiguous_single_tick && !self.reorg_since_last_publish {
            assert!(dirty_tables_count <= MUTABLE_TABLES_DIFF_MAX);
        }

        let target_slot = self.publications.slot_mut(write_slot_index);
        target_slot.anchor_height = anchor_height;
        target_slot.anchor_hash = anchor_hash;
        target_slot.total_entries_count = total_entries_count;
        target_slot.running_hash = self.running_hash;
        target_slot.dirty_tables_count = dirty_tables_count;

        verify_snapshot_invariants(target_slot, &self.config, total_entries_count);
        self.publications.commit_slot(write_slot_index);

        self.reorg_since_last_publish = false;
        self.metrics.ticks_published_count += 1;
        self.metrics.tables_rebuilt_count += u64::from(dirty_tables_count);
    }

    fn prepare_published_table(
        &mut self,
        anchor_height: u32,
        table_index: u32,
    ) -> PublishedTableMeta {
        let total = self.total_entries_count();
        let entries_count = table_entries_count_for_total(total, table_index);
        assert!(entries_count >= 1);
        assert!(entries_count <= DATA_TABLE_ENTRIES_COUNT_MAX);

        let prev_meta = self
            .publications
            .active()
            .and_then(|snap| snap.table(table_index))
            .copied();
        let lifecycle = self.table_lifecycle[u32_to_usize(table_index)];
        let state = TableState::from_geometry(entries_count, lifecycle.close_height, anchor_height);

        let can_reuse_unmodified = prev_meta.is_some_and(|prev| {
            !lifecycle.invalidated_by_reorg && prev.entries_count == entries_count
        });

        let (buffer_slot, rows_sha256, rebuilt_on_tick) = if can_reuse_unmodified {
            let prev = prev_meta.expect("can_reuse_unmodified requires prev_meta");
            self.buffer_pool.retain(prev.buffer_slot);
            (prev.buffer_slot, prev.rows_sha256, false)
        } else {
            assert!(lifecycle.finalized_rows_sha256.is_none());
            let new_slot = self.buffer_pool.acquire_free();
            let sha = self.build_table_buffer(
                table_index,
                entries_count,
                new_slot,
                prev_meta,
                lifecycle.invalidated_by_reorg,
            );
            (new_slot, sha, true)
        };

        let lifecycle_mut = &mut self.table_lifecycle[u32_to_usize(table_index)];
        if lifecycle_mut.finalized_rows_sha256.is_some() {
            assert!(state.is_final());
        }
        if state.is_final() {
            if let Some(expected_sha) = lifecycle_mut.finalized_rows_sha256 {
                assert!(rows_sha256 == expected_sha);
                assert!(!rebuilt_on_tick);
            } else {
                lifecycle_mut.finalized_rows_sha256 = Some(rows_sha256);
            }
        }
        lifecycle_mut.invalidated_by_reorg = false;

        PublishedTableMeta {
            table_index,
            entries_count,
            state,
            close_height: lifecycle_mut.close_height,
            rows_sha256,
            rebuilt_on_tick,
            buffer_slot,
        }
    }

    fn build_table_buffer(
        &mut self,
        table_index: u32,
        entries_count: u32,
        target_slot: u32,
        prev_meta: Option<PublishedTableMeta>,
        invalidated_by_reorg: bool,
    ) -> [u8; 32] {
        assert!(entries_count >= 1);
        assert!(entries_count <= DATA_TABLE_ENTRIES_COUNT_MAX);

        let write_start = match prev_meta {
            Some(prev) if !invalidated_by_reorg && prev.entries_count < entries_count => {
                self.buffer_pool.copy_slot(prev.buffer_slot, target_slot);
                prev.entries_count
            }
            _ => {
                self.buffer_pool.bytes_mut(target_slot).fill(0u8);
                0
            }
        };

        let table_base_rank = table_index * DATA_TABLE_ENTRIES_COUNT_MAX;
        let row_bytes_usize = u32_to_usize(ROW_BYTES);
        let genesis_hash = self.config.genesis_hash;
        let buffer = self.buffer_pool.bytes_mut(target_slot);

        for local_rank in write_start..entries_count {
            let global_rank = table_base_rank + local_rank;
            let row_index = div_floor_u32(local_rank, DATA_ROW_ENTRIES_COUNT_MAX);
            let slot_index = local_rank % DATA_ROW_ENTRIES_COUNT_MAX;
            let row_start = u32_to_usize(row_index) * row_bytes_usize;
            let row_buf: &mut [u8; ROW_BYTES as usize] = (&mut buffer
                [row_start..(row_start + row_bytes_usize)])
                .try_into()
                .expect("row slice equals ROW_BYTES");

            let entry = &self.entries[u32_to_usize(global_rank)];
            assert!(is_valid_fips203_ek_bytes(entry.ek.as_bytes()));
            write_data_entry_slot(
                row_buf,
                table_index,
                row_index,
                slot_index,
                &entry.digest,
                &entry.ek,
                &genesis_hash,
            );
        }

        // Paired negative-space Invariant I3 before computing rows_sha256.
        assert!(verify_table_zero_padding(buffer, entries_count).is_ok());
        sha256_bytes(buffer)
    }
}

fn validate_block_actions_bounds(
    actions: &[BlockAction<'_>],
    limit: u32,
) -> Result<(), StateError> {
    let mut total_opaque_bytes: u64 = 0;
    let mut prev_coord: Option<(u32, u32)> = None;

    for action in actions {
        let curr_coord = (action.tx_index, action.action_index);
        if let Some((prev_tx, prev_action)) = prev_coord
            && curr_coord <= (prev_tx, prev_action)
        {
            return Err(StateError::NonCanonicalActionOrder {
                prev_tx_index: prev_tx,
                prev_action_index: prev_action,
                curr_tx_index: action.tx_index,
                curr_action_index: action.action_index,
            });
        }
        prev_coord = Some(curr_coord);

        total_opaque_bytes = total_opaque_bytes.saturating_add(action.opaque_bytes.len() as u64);
        if total_opaque_bytes > u64::from(limit) {
            return Err(StateError::BlockOpaqueBytesExceeded {
                block_opaque_bytes: total_opaque_bytes,
                limit_bytes: limit,
            });
        }
    }

    assert!(total_opaque_bytes <= u64::from(limit));
    assert!(actions.is_empty() == prev_coord.is_none());
    Ok(())
}

fn batch_contains_digest(batch: &BlockParseBatch<'_>, digest: &KeyDigest) -> bool {
    assert!(batch.accepted_count <= ZIP218_BLOCK_ACTIONS_MAX);
    for idx in 0..batch.accepted_count {
        let (existing, _) = batch.accepted[u32_to_usize(idx)]
            .expect("batch slot below accepted_count must be populated");
        if existing == *digest {
            return true;
        }
    }
    assert!(batch.accepted[u32_to_usize(batch.accepted_count)..].iter().all(Option::is_none));
    false
}

fn table_entries_count_for_total(total_entries_count: u32, table_index: u32) -> u32 {
    let table_start = u64::from(table_index) * u64::from(DATA_TABLE_ENTRIES_COUNT_MAX);
    let total_u64 = u64::from(total_entries_count);
    let count = if total_u64 <= table_start {
        0
    } else {
        let remaining = total_u64 - table_start;
        remaining.min(u64::from(DATA_TABLE_ENTRIES_COUNT_MAX)) as u32
    };
    assert!(count <= DATA_TABLE_ENTRIES_COUNT_MAX);
    if count > 0 {
        assert!(table_start + u64::from(count) <= total_u64);
    }
    count
}

fn verify_snapshot_invariants(
    snapshot: &PublishedSnapshot,
    config: &RegistryConfig,
    expected_total_entries: u32,
) {
    assert!(snapshot.total_entries_count == expected_total_entries);
    assert!(snapshot.genesis_hash == config.genesis_hash);
    assert!(is_publish_tick(snapshot.anchor_height, snapshot.activation_height));

    if expected_total_entries == 0 {
        assert!(snapshot.tables.is_empty());
        assert!(snapshot.running_hash == running_hash_initial());
        return;
    }

    let expected_tables = div_ceil_u32(expected_total_entries, DATA_TABLE_ENTRIES_COUNT_MAX);
    assert!(snapshot.tables.len() == u32_to_usize(expected_tables));

    let mut summed_entries: u32 = 0;
    let mut saw_non_final = false;
    for (idx_usize, table) in snapshot.tables.iter().enumerate() {
        let idx = idx_usize as u32;
        assert!(table.table_index == idx);
        assert!(table.entries_count >= 1);
        assert!(table.entries_count <= DATA_TABLE_ENTRIES_COUNT_MAX);
        if idx + 1 < expected_tables {
            assert!(table.entries_count == DATA_TABLE_ENTRIES_COUNT_MAX);
            assert!(table.state != TableState::Open);
        }
        if table.state.is_final() {
            assert!(!saw_non_final);
        } else {
            saw_non_final = true;
        }
        summed_entries += table.entries_count;
    }
    assert!(summed_entries == expected_total_entries);
}
