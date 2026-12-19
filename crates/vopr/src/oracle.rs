//! Minimal unoptimized genesis-replay reference oracle for ZIP-XXXX PKI PIR.
//!
//! Stores the full canonical block list and recomputes unique `(digest, ek)` ranks, `running_hash`,
//! per-table closing heights, expected `8,192 B` rows, and `rows_sha256` from genesis on demand.
//! Zero optimization, zero ring buffers, zero incremental caches.

use std::collections::HashSet;

use ironwood_pki_protocol::{
    DATA_ROW_ENTRIES_COUNT_MAX, DATA_TABLE_ENTRIES_COUNT_MAX, DataEntry, EncapsulationKey,
    KeyDigest, ROW_BYTES, RegistrationActionOutcome, SessionId, TABLE_ROWS_COUNT, TableState,
    div_ceil_u32, div_floor_u32, encode_data_row, parse_registration_action, running_hash_initial,
    running_hash_update, u32_to_usize, usize_to_u32, verify_row_zero_padding,
};
use sha2::{Digest, Sha256};

use crate::prng::SimBlock;

/// Complete canonical state recomputed from genesis by `PkiGenesisOracle`.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct OracleSnapshot {
    pub genesis_hash: [u8; 32],
    pub anchor_height: u32,
    pub anchor_hash: [u8; 32],
    pub entries: Vec<(KeyDigest, EncapsulationKey)>,
    pub reg_heights: Vec<u32>,
    pub running_hash: [u8; 32],
    pub table_close_heights: Vec<Option<u32>>,
}

impl OracleSnapshot {
    /// Looks up the exact canonical `(rank_index, reg_height)` of `digest` in this snapshot.
    pub fn lookup_rank_and_height(&self, digest: &KeyDigest) -> Option<(u32, u32)> {
        assert!(self.entries.len() == self.reg_heights.len());
        for (idx, (d, _)) in self.entries.iter().enumerate() {
            if d == digest {
                let rank = usize_to_u32(idx).expect("rank fits u32");
                let reg_height = self.reg_heights[idx];
                assert!(reg_height <= self.anchor_height);
                return Some((rank, reg_height));
            }
        }
        None
    }

    /// Returns the total count of unique registered entries (`0..=u32::MAX`).
    pub fn total_entries_count(&self) -> u32 {
        let count = usize_to_u32(self.entries.len()).expect("entries count fits u32");
        assert!(u32_to_usize(count) == self.entries.len());
        assert!(self.anchor_hash.len() == 32);
        count
    }

    /// Returns the number of active PIR data tables (`ceil(total_entries_count / 24,576)`).
    pub fn tables_count(&self) -> u32 {
        let count = div_ceil_u32(self.total_entries_count(), DATA_TABLE_ENTRIES_COUNT_MAX);
        assert!(u32_to_usize(count) == self.table_close_heights.len());
        assert!(count * DATA_TABLE_ENTRIES_COUNT_MAX >= self.total_entries_count());
        count
    }

    /// Returns the exact entry count residing in `table_index`.
    pub fn table_entries_count(&self, table_index: u32) -> u32 {
        let total = self.total_entries_count();
        let table_start = table_index * DATA_TABLE_ENTRIES_COUNT_MAX;
        assert!(table_start < total);
        let remaining = total - table_start;
        let count = remaining.min(DATA_TABLE_ENTRIES_COUNT_MAX);
        assert!(count >= 1);
        assert!(count <= DATA_TABLE_ENTRIES_COUNT_MAX);
        count
    }

    /// Returns the expected `TableState` (`Open`, `Closed`, `Final`) for `table_index`.
    pub fn table_state(&self, table_index: u32) -> TableState {
        let entries_count = self.table_entries_count(table_index);
        let close_height = self.table_close_heights[u32_to_usize(table_index)];
        let state = TableState::from_geometry(entries_count, close_height, self.anchor_height);
        assert!(u32_to_usize(table_index) < self.table_close_heights.len());
        assert!(entries_count <= DATA_TABLE_ENTRIES_COUNT_MAX);
        state
    }

    /// Recomputes one expected canonical `8,192 B` PIR row directly from genesis entries.
    pub fn expected_row(&self, table_index: u32, row_index: u32) -> [u8; ROW_BYTES as usize] {
        assert!(table_index < self.tables_count());
        assert!(row_index < TABLE_ROWS_COUNT);
        let table_entries = self.table_entries_count(table_index);
        let base_rank =
            table_index * DATA_TABLE_ENTRIES_COUNT_MAX + row_index * DATA_ROW_ENTRIES_COUNT_MAX;
        let mut row_entries = Vec::with_capacity(u32_to_usize(DATA_ROW_ENTRIES_COUNT_MAX));
        for slot_index in 0..DATA_ROW_ENTRIES_COUNT_MAX {
            let rank_in_table = row_index * DATA_ROW_ENTRIES_COUNT_MAX + slot_index;
            if rank_in_table >= table_entries {
                break;
            }
            let rank_index = base_rank + slot_index;
            let (digest, ek) = &self.entries[u32_to_usize(rank_index)];
            let entry = DataEntry::new(&self.genesis_hash, ek.clone(), rank_index);
            assert!(entry.digest == *digest);
            row_entries.push(entry);
        }
        let mut row = [0u8; ROW_BYTES as usize];
        encode_data_row(&mut row, table_index, row_index, &row_entries, &self.genesis_hash);
        let row_count = usize_to_u32(row_entries.len()).expect("row entries count fits u32");
        verify_row_zero_padding(&row, row_count)
            .expect("oracle row must satisfy strict 0x00 padding");
        row
    }

    /// Recomputes the exact SHA-256 of the full 32 MiB zero-padded table from genesis entries.
    pub fn expected_table_rows_sha256(&self, table_index: u32) -> [u8; 32] {
        assert!(table_index < self.tables_count());
        let table_entries = self.table_entries_count(table_index);
        let occupied_rows = div_ceil_u32(table_entries, DATA_ROW_ENTRIES_COUNT_MAX);
        assert!(occupied_rows <= TABLE_ROWS_COUNT);

        let mut hasher = Sha256::new();
        for row_index in 0..occupied_rows {
            let row = self.expected_row(table_index, row_index);
            hasher.update(row);
        }
        let zero_row = [0u8; ROW_BYTES as usize];
        for _ in occupied_rows..TABLE_ROWS_COUNT {
            hasher.update(zero_row);
        }
        let digest: [u8; 32] = hasher.finalize().into();
        assert!(digest.len() == 32);
        digest
    }

    /// Computes the expected content-addressed `SessionId` given `rows_sha256` and `public_sha256`.
    pub fn expected_session_id(
        &self,
        genesis_hash: &[u8; 32],
        table_index: u32,
        rows_sha256: &[u8; 32],
        public_sha256: &[u8; 32],
    ) -> SessionId {
        assert!(table_index < self.tables_count());
        assert!(genesis_hash.len() == 32);
        SessionId::compute(genesis_hash, table_index, rows_sha256, public_sha256)
    }
}

/// Dead-simple genesis-replay reference oracle storing only canonical blocks.
#[derive(Clone, Debug)]
pub struct PkiGenesisOracle {
    genesis_hash: [u8; 32],
    activation_height: u32,
    blocks: Vec<SimBlock>,
}

impl PkiGenesisOracle {
    /// Creates an empty genesis-replay oracle scoped to `(genesis_hash, activation_height)`.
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

    /// Returns the configured activation height for this oracle.
    pub fn activation_height(&self) -> u32 {
        assert!(self.genesis_hash.len() == 32);
        self.activation_height
    }

    /// Returns the stored canonical blocks from activation height onward.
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
        assert!(self.blocks.last().expect("just pushed").height == expected_height);
    }

    /// Truncates canonical history to preserve `common_ancestor_height` INCLUSIVELY.
    pub fn truncate_to(&mut self, common_ancestor_height: u32) {
        assert!(common_ancestor_height >= self.activation_height);
        let keep_len = u32_to_usize(common_ancestor_height - self.activation_height + 1);
        assert!(keep_len <= self.blocks.len());
        self.blocks.truncate(keep_len);
        assert!(self.blocks.last().expect("non-empty").height == common_ancestor_height);
    }

    /// Recomputes complete registry state from activation genesis with zero cached state.
    pub fn recompute(&self) -> OracleSnapshot {
        assert!(!self.blocks.is_empty());
        let mut seen: HashSet<KeyDigest> = HashSet::new();
        let mut entries: Vec<(KeyDigest, EncapsulationKey)> = Vec::new();
        let mut reg_heights: Vec<u32> = Vec::new();
        let mut running_hash = running_hash_initial();
        let mut table_close_heights: Vec<Option<u32>> = Vec::new();

        for block in &self.blocks {
            for action in &block.actions {
                if let RegistrationActionOutcome::Valid(ek_ref) =
                    parse_registration_action(&action.opaque_bytes)
                {
                    let digest = ek_ref.digest(&self.genesis_hash);
                    if seen.insert(digest) {
                        let rank_index = usize_to_u32(entries.len()).expect("rank fits u32");
                        entries.push((digest, ek_ref.to_owned_key()));
                        reg_heights.push(block.height);
                        running_hash = running_hash_update(&running_hash, &digest);
                        record_oracle_table_close(
                            &mut table_close_heights,
                            rank_index,
                            block.height,
                        );
                    }
                }
            }
        }
        let tip = self.blocks.last().expect("checked non-empty");
        assert!(entries.len() == seen.len());
        assert!(entries.len() == reg_heights.len());
        OracleSnapshot {
            genesis_hash: self.genesis_hash,
            anchor_height: tip.height,
            anchor_hash: tip.block_hash,
            entries,
            reg_heights,
            running_hash,
            table_close_heights,
        }
    }
}

fn record_oracle_table_close(
    table_close_heights: &mut Vec<Option<u32>>,
    rank_index: u32,
    block_height: u32,
) {
    let table_index = div_floor_u32(rank_index, DATA_TABLE_ENTRIES_COUNT_MAX);
    let rank_in_table = rank_index % DATA_TABLE_ENTRIES_COUNT_MAX;
    if rank_in_table == 0 {
        assert!(table_close_heights.len() == u32_to_usize(table_index));
        table_close_heights.push(None);
    }
    assert!(u32_to_usize(table_index) < table_close_heights.len());
    if rank_in_table + 1 == DATA_TABLE_ENTRIES_COUNT_MAX {
        assert!(table_close_heights[u32_to_usize(table_index)].is_none());
        table_close_heights[u32_to_usize(table_index)] = Some(block_height);
    }
}
