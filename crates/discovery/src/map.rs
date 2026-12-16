//! Canonical `/discovery/v1/map` document and epoch descriptors for Payment Discovery PIR.

use ironwood_pki_protocol::{
    DISCOVERY_EPOCH_BLOCKS, DISCOVERY_PROTOCOL_ID, FINALITY_DEPTH_BLOCKS, PROFILE_ID, SessionId,
    TableState, discovery_session_id, hex32, sha256_bytes, u32_to_usize,
};
use serde::{Deserialize, Serialize};

use crate::error::DiscoveryError;

/// Per-epoch descriptor advertised in `/discovery/v1/map`.
#[derive(Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
pub struct DiscoveryEpochDescriptor {
    pub epoch_id: u32,
    pub start_height: u32,
    pub end_height: u32,
    pub entries_count: u32,
    pub overflow_count: u32,
    pub state: TableState,
    #[serde(with = "hex32")]
    pub rows_sha256: [u8; 32],
    #[serde(with = "hex32")]
    pub public_sha256: [u8; 32],
    pub session_id: SessionId,
}

impl DiscoveryEpochDescriptor {
    /// Fallibly computes the canonical inclusive block range `(start_height, end_height)` for
    /// `epoch_id`, returning `IntegrityMismatch` if the range overflows `u32`.
    pub fn checked_epoch_height_bounds(
        activation_height: u32,
        epoch_id: u32,
    ) -> Result<(u32, u32), DiscoveryError> {
        const { assert!(DISCOVERY_EPOCH_BLOCKS > 0) };
        let offset = u64::from(epoch_id) * u64::from(DISCOVERY_EPOCH_BLOCKS);
        let start = u64::from(activation_height) + offset;
        let end = start + u64::from(DISCOVERY_EPOCH_BLOCKS) - 1;
        if start > u64::from(u32::MAX) || end > u64::from(u32::MAX) {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "epoch height bounds overflow",
            });
        }
        let start_u32 = start as u32;
        let end_u32 = end as u32;
        assert!(start_u32 <= end_u32);
        Ok((start_u32, end_u32))
    }

    /// Computes the canonical inclusive block range `(start_height, end_height)` for `epoch_id`.
    pub fn epoch_height_bounds(activation_height: u32, epoch_id: u32) -> (u32, u32) {
        let (start, end) = Self::checked_epoch_height_bounds(activation_height, epoch_id)
            .expect("internal epoch height bounds fit in u32");
        assert!(start <= end);
        assert!(end - start == DISCOVERY_EPOCH_BLOCKS - 1);
        (start, end)
    }

    /// Fallibly derives the lifecycle state of `epoch_id` at `anchor_height`.
    pub fn checked_epoch_state(
        activation_height: u32,
        epoch_id: u32,
        anchor_height: u32,
    ) -> Result<TableState, DiscoveryError> {
        let (start_height, end_height) =
            Self::checked_epoch_height_bounds(activation_height, epoch_id)?;
        assert!(start_height <= end_height);
        if anchor_height < start_height {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "anchor_height precedes epoch start_height",
            });
        }
        assert!(anchor_height >= start_height);
        if anchor_height < end_height {
            return Ok(TableState::Open);
        }
        let finality_boundary = u64::from(end_height) + u64::from(FINALITY_DEPTH_BLOCKS);
        if finality_boundary <= u64::from(anchor_height) {
            Ok(TableState::Final)
        } else {
            Ok(TableState::Closed)
        }
    }

    /// Derives the lifecycle state of `epoch_id` at `anchor_height`.
    pub fn epoch_state(activation_height: u32, epoch_id: u32, anchor_height: u32) -> TableState {
        let state = Self::checked_epoch_state(activation_height, epoch_id, anchor_height)
            .expect("internal epoch_state arguments valid");
        let (start_height, _) = Self::epoch_height_bounds(activation_height, epoch_id);
        assert!(anchor_height >= start_height);
        state
    }

    /// Constructs a descriptor and computes its canonical content-addressed `session_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        genesis_hash: &[u8; 32],
        activation_height: u32,
        epoch_id: u32,
        anchor_height: u32,
        entries_count: u32,
        overflow_count: u32,
        rows_sha256: [u8; 32],
        public_sha256: [u8; 32],
    ) -> Self {
        let (start_height, end_height) = Self::epoch_height_bounds(activation_height, epoch_id);
        let state = Self::epoch_state(activation_height, epoch_id, anchor_height);
        let session_id =
            discovery_session_id(genesis_hash, epoch_id, &rows_sha256, &public_sha256);
        assert!(start_height <= end_height);
        assert!(anchor_height >= start_height);
        Self {
            epoch_id,
            start_height,
            end_height,
            entries_count,
            overflow_count,
            state,
            rows_sha256,
            public_sha256,
            session_id,
        }
    }

    /// Validates this epoch descriptor against the enclosing map header.
    pub fn validate(
        &self,
        genesis_hash: &[u8; 32],
        activation_height: u32,
        anchor_height: u32,
        expected_epoch_id: u32,
    ) -> Result<(), DiscoveryError> {
        if self.epoch_id != expected_epoch_id {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "epoch_id sequence",
            });
        }
        let (start_height, end_height) =
            Self::checked_epoch_height_bounds(activation_height, self.epoch_id)?;
        if self.start_height != start_height || self.end_height != end_height {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "epoch height bounds",
            });
        }
        let expected_state =
            Self::checked_epoch_state(activation_height, self.epoch_id, anchor_height)?;
        if self.state != expected_state {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "epoch lifecycle state",
            });
        }
        let expected_session = discovery_session_id(
            genesis_hash,
            self.epoch_id,
            &self.rows_sha256,
            &self.public_sha256,
        );
        if self.session_id != expected_session {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "epoch session_id",
            });
        }
        assert!(self.start_height <= self.end_height);
        assert!(self.session_id == expected_session);
        Ok(())
    }
}

/// Canonical `/discovery/v1/map` JSON document published by a Discovery PIR host.
#[derive(Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
pub struct DiscoveryMapDocument {
    pub protocol: String,
    pub profile: String,
    #[serde(with = "hex32")]
    pub genesis_hash: [u8; 32],
    pub activation_height: u32,
    pub epoch_blocks: u32,
    pub anchor_height: u32,
    #[serde(with = "hex32")]
    pub anchor_hash: [u8; 32],
    pub total_entries_count: u32,
    pub total_overflow_count: u64,
    #[serde(with = "hex32")]
    pub running_hash: [u8; 32],
    pub epochs: Vec<DiscoveryEpochDescriptor>,
}

impl DiscoveryMapDocument {
    /// Serializes the map to canonical compact JSON and returns `(json, sha256)`.
    pub fn to_canonical_json_with_sha256(&self) -> Result<(String, [u8; 32]), DiscoveryError> {
        self.validate_invariants()?;
        let json = serde_json::to_string(self).map_err(|_| DiscoveryError::IntegrityMismatch {
            context: "failed to serialize discovery map",
        })?;
        let digest = sha256_bytes(json.as_bytes());
        assert!(!json.is_empty());
        assert!(digest == sha256_bytes(json.as_bytes()));
        Ok((json, digest))
    }

    /// Deserializes and validates a canonical `/discovery/v1/map` JSON document.
    pub fn from_canonical_json(json: &str) -> Result<Self, DiscoveryError> {
        if json.is_empty() {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "empty discovery map json",
            });
        }
        let doc: Self = serde_json::from_str(json).map_err(|_| {
            DiscoveryError::IntegrityMismatch {
                context: "invalid discovery map json",
            }
        })?;
        doc.validate_invariants()?;
        let canonical = serde_json::to_string(&doc).map_err(|_| {
            DiscoveryError::IntegrityMismatch {
                context: "failed to re-encode discovery map json",
            }
        })?;
        if canonical != json {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "non-canonical discovery map json",
            });
        }
        assert!(doc.protocol == DISCOVERY_PROTOCOL_ID);
        assert!(doc.epoch_blocks == DISCOVERY_EPOCH_BLOCKS);
        Ok(doc)
    }

    /// Validates all structural and cryptographic invariants of this map document.
    pub fn validate_invariants(&self) -> Result<(), DiscoveryError> {
        if self.protocol != DISCOVERY_PROTOCOL_ID {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "discovery protocol id",
            });
        }
        if self.profile != PROFILE_ID {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "discovery profile id",
            });
        }
        if self.epoch_blocks != DISCOVERY_EPOCH_BLOCKS {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "discovery epoch_blocks",
            });
        }
        let mut entries_sum: u64 = 0;
        let mut overflow_sum: u64 = 0;
        for (idx, desc) in self.epochs.iter().enumerate() {
            let expected_epoch_id = idx as u32;
            desc.validate(
                &self.genesis_hash,
                self.activation_height,
                self.anchor_height,
                expected_epoch_id,
            )?;
            entries_sum += u64::from(desc.entries_count);
            overflow_sum += u64::from(desc.overflow_count);
        }
        if entries_sum != u64::from(self.total_entries_count) {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "discovery total_entries_count sum",
            });
        }
        if overflow_sum != self.total_overflow_count {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "discovery total_overflow_count sum",
            });
        }
        assert!(entries_sum == u64::from(self.total_entries_count));
        assert!(overflow_sum == self.total_overflow_count);
        Ok(())
    }

    /// Returns the descriptor for `epoch_id`, if present.
    pub fn epoch(&self, epoch_id: u32) -> Option<&DiscoveryEpochDescriptor> {
        let index = u32_to_usize(epoch_id);
        let descriptor = self.epochs.get(index)?;
        assert!(descriptor.epoch_id == epoch_id);
        assert!(index < self.epochs.len());
        Some(descriptor)
    }
}
