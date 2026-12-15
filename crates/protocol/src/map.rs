//! Canonical `/registry/v1/map` document, table descriptors, and freshness rules (ZIP-XXXX §5.3).

use serde::{Deserialize, Serialize};

use crate::constants::{
    CONFIRMATION_DEPTH_BLOCKS, DATA_TABLE_ENTRIES_COUNT_MAX, FINALITY_DEPTH_BLOCKS, PROFILE_ID,
    PROTOCOL_ID, PUBLISH_INTERVAL_BLOCKS,
};
use crate::error::ProtocolError;
use crate::hex32;
use crate::math::{div_ceil_u32, div_floor_u32, u32_to_usize};
use crate::types::{SessionId, running_hash_initial, sha256_bytes};

/// Lifecycle state of a fixed-geometry 32 MiB PIR data table.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TableState {
    /// Table currently holds fewer than `DATA_TABLE_ENTRIES_COUNT_MAX` entries and accepts appends.
    Open,
    /// Table is full (`24,576` entries) but closed within `FINALITY_DEPTH_BLOCKS` of anchor.
    Closed,
    /// Table is full and `close_height + FINALITY_DEPTH_BLOCKS <= anchor_height` (immutable).
    Final,
}

impl TableState {
    /// Derives the canonical table state from entry count, optional closing height, and anchor.
    pub fn from_geometry(
        entries_count: u32,
        close_height: Option<u32>,
        anchor_height: u32,
    ) -> Self {
        assert!(entries_count <= DATA_TABLE_ENTRIES_COUNT_MAX);
        if entries_count < DATA_TABLE_ENTRIES_COUNT_MAX {
            assert!(close_height.is_none());
            return Self::Open;
        }
        let closed_at = close_height.expect("full table must record its closing block height");
        assert!(closed_at <= anchor_height);
        let finality_boundary = u64::from(closed_at) + u64::from(FINALITY_DEPTH_BLOCKS);
        if finality_boundary <= u64::from(anchor_height) {
            Self::Final
        } else {
            Self::Closed
        }
    }

    /// Returns `true` iff this table is finalized and immutable forever.
    #[inline]
    pub fn is_final(self) -> bool {
        matches!(self, Self::Final)
    }
}

/// Returns `true` iff `anchor_height` falls on an unconditional 4-block publication tick.
#[inline]
pub fn is_publish_tick(anchor_height: u32, activation_height: u32) -> bool {
    const { assert!(PUBLISH_INTERVAL_BLOCKS > 0) };
    let aligned = anchor_height >= activation_height
        && (anchor_height - activation_height).is_multiple_of(PUBLISH_INTERVAL_BLOCKS);
    if aligned {
        assert!(anchor_height >= activation_height);
    }
    aligned
}

/// Computes the latest unconditional publication tick anchor height for a given chain `tip_height`.
///
/// Returns `None` if `tip_height < activation_height + CONFIRMATION_DEPTH_BLOCKS`.
pub fn latest_publish_anchor(tip_height: u32, activation_height: u32) -> Option<u32> {
    const { assert!(PUBLISH_INTERVAL_BLOCKS > 0) };
    let raw_anchor = tip_height.checked_sub(CONFIRMATION_DEPTH_BLOCKS)?;
    if raw_anchor < activation_height {
        return None;
    }
    let delta = raw_anchor - activation_height;
    let ticks_elapsed = div_floor_u32(delta, PUBLISH_INTERVAL_BLOCKS);
    let anchor_height = activation_height + ticks_elapsed * PUBLISH_INTERVAL_BLOCKS;
    assert!(is_publish_tick(anchor_height, activation_height));
    assert!(anchor_height <= raw_anchor);
    assert!(raw_anchor - anchor_height < PUBLISH_INTERVAL_BLOCKS);
    Some(anchor_height)
}

/// Per-table entry in `/registry/v1/map` (ZIP-XXXX §5.3).
#[derive(Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
pub struct TableDescriptor {
    pub table_index: u32,
    pub entries_count: u32,
    pub state: TableState,
    #[serde(with = "hex32")]
    pub rows_sha256: [u8; 32],
    #[serde(with = "hex32")]
    pub public_sha256: [u8; 32],
    pub session_id: SessionId,
}

impl TableDescriptor {
    /// Constructs a `TableDescriptor` and computes its content-addressed `session_id`.
    pub fn new(
        genesis_hash: &[u8; 32],
        table_index: u32,
        entries_count: u32,
        state: TableState,
        rows_sha256: [u8; 32],
        public_sha256: [u8; 32],
    ) -> Self {
        assert!(entries_count >= 1);
        assert!(entries_count <= DATA_TABLE_ENTRIES_COUNT_MAX);
        if entries_count < DATA_TABLE_ENTRIES_COUNT_MAX {
            assert!(state == TableState::Open);
        } else {
            assert!(state != TableState::Open);
        }

        let session_id =
            SessionId::compute(genesis_hash, table_index, &rows_sha256, &public_sha256);
        Self {
            table_index,
            entries_count,
            state,
            rows_sha256,
            public_sha256,
            session_id,
        }
    }
}

/// Parameters for constructing a validated canonical `MapDocument`.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct MapDocumentParams {
    pub network: String,
    pub genesis_hash: [u8; 32],
    pub activation_height: u32,
    pub anchor_height: u32,
    pub anchor_hash: [u8; 32],
    pub total_entries_count: u32,
    pub running_hash: [u8; 32],
    pub tables: Vec<TableDescriptor>,
}

/// Canonical `/registry/v1/map` document published unconditionally every 4 blocks (ZIP-XXXX §5.3).
#[derive(Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
pub struct MapDocument {
    pub protocol: String,
    pub profile: String,
    pub network: String,
    #[serde(with = "hex32")]
    pub genesis_hash: [u8; 32],
    pub activation_height: u32,
    pub anchor_height: u32,
    #[serde(with = "hex32")]
    pub anchor_hash: [u8; 32],
    pub total_entries_count: u32,
    #[serde(with = "hex32")]
    pub running_hash: [u8; 32],
    pub tables: Vec<TableDescriptor>,
}

impl MapDocument {
    /// Builds a `MapDocument` with canonical `protocol`/`profile` identifiers and validates all
    /// structural invariants before returning.
    pub fn new(params: MapDocumentParams) -> Result<Self, ProtocolError> {
        let doc = Self {
            protocol: PROTOCOL_ID.to_owned(),
            profile: PROFILE_ID.to_owned(),
            network: params.network,
            genesis_hash: params.genesis_hash,
            activation_height: params.activation_height,
            anchor_height: params.anchor_height,
            anchor_hash: params.anchor_hash,
            total_entries_count: params.total_entries_count,
            running_hash: params.running_hash,
            tables: params.tables,
        };
        doc.validate_invariants()?;
        assert!(doc.protocol == PROTOCOL_ID);
        assert!(doc.profile == PROFILE_ID);
        Ok(doc)
    }

    /// Returns the descriptor for `table_index` if present.
    pub fn table(&self, table_index: u32) -> Option<&TableDescriptor> {
        let idx = u32_to_usize(table_index);
        if idx < self.tables.len() {
            let descriptor = &self.tables[idx];
            assert!(descriptor.table_index == table_index);
            assert!(descriptor.entries_count <= DATA_TABLE_ENTRIES_COUNT_MAX);
            Some(descriptor)
        } else {
            None
        }
    }

    /// Validates all structural invariants (protocol/profile, 4-block tick alignment, contiguous
    /// table ordering, entry count sum == `total_entries_count`, finality monotonicity, and
    /// content-addressed `session_id`s).
    pub fn validate_invariants(&self) -> Result<(), ProtocolError> {
        if self.protocol != PROTOCOL_ID {
            return Err(ProtocolError::InvalidMapInvariant {
                reason: "protocol identifier mismatch",
            });
        }
        if self.profile != PROFILE_ID {
            return Err(ProtocolError::InvalidMapInvariant {
                reason: "PIR profile identifier mismatch",
            });
        }
        if self.network.is_empty() {
            return Err(ProtocolError::InvalidMapInvariant {
                reason: "network identifier must not be empty",
            });
        }
        if !is_publish_tick(self.anchor_height, self.activation_height) {
            return Err(ProtocolError::InvalidMapInvariant {
                reason: "anchor_height is not aligned to PUBLISH_INTERVAL_BLOCKS",
            });
        }
        self.validate_tables_invariants()
    }

    fn validate_tables_invariants(&self) -> Result<(), ProtocolError> {
        if self.total_entries_count == 0 {
            if !self.tables.is_empty() {
                return Err(ProtocolError::InvalidMapInvariant {
                    reason: "empty registry must publish zero tables",
                });
            }
            if self.running_hash != running_hash_initial() {
                return Err(ProtocolError::InvalidMapInvariant {
                    reason: "empty registry must have all-zero running_hash",
                });
            }
            assert!(self.tables.is_empty());
            assert!(self.total_entries_count == 0);
            return Ok(());
        }

        let expected_tables = div_ceil_u32(self.total_entries_count, DATA_TABLE_ENTRIES_COUNT_MAX);
        if self.tables.len() != u32_to_usize(expected_tables) {
            return Err(ProtocolError::InvalidMapInvariant {
                reason: "table count does not match total_entries_count geometry",
            });
        }

        let mut summed_entries: u32 = 0;
        let mut saw_non_final = false;
        for (idx_usize, table) in self.tables.iter().enumerate() {
            let idx = idx_usize as u32;
            let is_last = idx + 1 == expected_tables;
            self.validate_single_table(table, idx, is_last, saw_non_final)?;
            if !table.state.is_final() {
                saw_non_final = true;
            }
            summed_entries = summed_entries.checked_add(table.entries_count).ok_or(
                ProtocolError::InvalidMapInvariant {
                    reason: "sum of table entries_count overflowed u32",
                },
            )?;
        }

        if summed_entries != self.total_entries_count {
            return Err(ProtocolError::InvalidMapInvariant {
                reason: "sum of table entries_count does not equal total_entries_count",
            });
        }
        assert!(summed_entries == self.total_entries_count);
        Ok(())
    }

    fn validate_single_table(
        &self,
        table: &TableDescriptor,
        expected_index: u32,
        is_last: bool,
        saw_non_final: bool,
    ) -> Result<(), ProtocolError> {
        assert!(expected_index < self.tables.len() as u32);
        if table.table_index != expected_index {
            return Err(ProtocolError::InvalidMapInvariant {
                reason: "tables must be strictly ordered by contiguous table_index",
            });
        }
        if table.entries_count == 0 || table.entries_count > DATA_TABLE_ENTRIES_COUNT_MAX {
            return Err(ProtocolError::InvalidMapInvariant {
                reason: "table entries_count out of valid range 1..=24576",
            });
        }
        if !is_last && table.entries_count != DATA_TABLE_ENTRIES_COUNT_MAX {
            return Err(ProtocolError::InvalidMapInvariant {
                reason: "non-finalized leading table must be completely full",
            });
        }
        let is_full = table.entries_count == DATA_TABLE_ENTRIES_COUNT_MAX;
        if is_full && table.state == TableState::Open {
            return Err(ProtocolError::InvalidMapInvariant {
                reason: "full table cannot remain in open state",
            });
        }
        if !is_full && table.state != TableState::Open {
            return Err(ProtocolError::InvalidMapInvariant {
                reason: "partial table must be in open state",
            });
        }
        if saw_non_final && table.state.is_final() {
            return Err(ProtocolError::InvalidMapInvariant {
                reason: "final table cannot follow a non-final earlier table",
            });
        }
        let expected_session = SessionId::compute(
            &self.genesis_hash,
            table.table_index,
            &table.rows_sha256,
            &table.public_sha256,
        );
        if table.session_id != expected_session {
            return Err(ProtocolError::InvalidMapInvariant {
                reason: "table session_id does not match content-addressed hash",
            });
        }
        assert!(table.session_id == expected_session);
        Ok(())
    }

    /// Verifies genesis hash, anchor hash, and 4-block tick freshness against an independent
    /// chain view (ZIP-XXXX §6.1 step 1).
    pub fn validate_freshness(
        &self,
        tip_height: u32,
        expected_genesis_hash: &[u8; 32],
        expected_anchor_hash: &[u8; 32],
    ) -> Result<(), ProtocolError> {
        self.validate_invariants()?;
        if self.genesis_hash != *expected_genesis_hash {
            return Err(ProtocolError::MapFreshnessError {
                reason: "genesis_hash does not match expected network",
            });
        }
        if self.anchor_hash != *expected_anchor_hash {
            return Err(ProtocolError::MapFreshnessError {
                reason: "anchor_hash does not match independent chain view",
            });
        }
        let raw_anchor = tip_height
            .checked_sub(CONFIRMATION_DEPTH_BLOCKS)
            .ok_or(ProtocolError::MapFreshnessError {
                reason: "chain tip_height is below CONFIRMATION_DEPTH_BLOCKS",
            })?;
        if self.anchor_height > raw_anchor {
            return Err(ProtocolError::MapFreshnessError {
                reason: "map anchor_height exceeds tip - CONFIRMATION_DEPTH_BLOCKS",
            });
        }
        let lag_blocks = raw_anchor - self.anchor_height;
        if lag_blocks > PUBLISH_INTERVAL_BLOCKS {
            return Err(ProtocolError::MapFreshnessError {
                reason: "map anchor_height is stale by more than one PUBLISH_INTERVAL_BLOCKS tick",
            });
        }
        assert!(self.anchor_height <= raw_anchor);
        assert!(lag_blocks <= PUBLISH_INTERVAL_BLOCKS);
        Ok(())
    }

    /// Serializes this map into compact canonical JSON (no whitespace) after verifying invariants.
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate_invariants()?;
        let bytes = serde_json::to_vec(self).map_err(|err| ProtocolError::InvalidMapJson {
            reason: err.to_string(),
        })?;
        assert!(!bytes.is_empty());
        assert!(bytes[0] == b'{');
        Ok(bytes)
    }

    /// Serializes this map into compact canonical JSON and computes its `X-Map-Sha256` digest.
    pub fn to_canonical_json_with_sha256(&self) -> Result<(Vec<u8>, [u8; 32]), ProtocolError> {
        let bytes = self.to_canonical_json()?;
        let sha256 = sha256_bytes(&bytes);
        assert!(!bytes.is_empty());
        assert!(sha256 == sha256_bytes(&bytes));
        Ok((bytes, sha256))
    }

    /// Parses canonical JSON, optionally verifies `X-Map-Sha256`, checks canonical round-trip
    /// bytes, and validates all map invariants.
    pub fn from_canonical_json(
        bytes: &[u8],
        expected_sha256: Option<&[u8; 32]>,
    ) -> Result<Self, ProtocolError> {
        if let Some(expected) = expected_sha256 {
            let actual = sha256_bytes(bytes);
            if actual != *expected {
                return Err(ProtocolError::InvalidMapJson {
                    reason: "X-Map-Sha256 header mismatch".to_owned(),
                });
            }
        }
        let parsed: Self =
            serde_json::from_slice(bytes).map_err(|err| ProtocolError::InvalidMapJson {
                reason: err.to_string(),
            })?;
        parsed.validate_invariants()?;
        let reencoded = parsed.to_canonical_json()?;
        if reencoded != bytes {
            return Err(ProtocolError::InvalidMapJson {
                reason: "map JSON is not in compact canonical form".to_owned(),
            });
        }
        assert!(reencoded == bytes);
        assert!(parsed.protocol == PROTOCOL_ID);
        Ok(parsed)
    }
}
