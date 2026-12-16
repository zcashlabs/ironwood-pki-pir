//! Canonical `/discovery/v1/map` document and epoch descriptors for Payment Discovery PIR.

use ironwood_pki_protocol::{
    CONFIRMATION_DEPTH_BLOCKS, DISCOVERY_PROTOCOL_ID, DISCOVERY_SPAN_BLOCKS_MAX,
    DISCOVERY_SPAN_ENTRIES_HARD_MAX, DISCOVERY_SPAN_ENTRIES_TARGET, FINALITY_DEPTH_BLOCKS,
    PROFILE_ID, PUBLISH_INTERVAL_BLOCKS, SessionId, TableState, discovery_session_id, hex32,
    is_discovery_span_sealed, sha256_bytes, u32_to_usize,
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
    #[serde(with = "hex32")]
    pub overflow_sha256: [u8; 32],
    pub session_id: SessionId,
}

impl DiscoveryEpochDescriptor {
    /// Fallibly derives the lifecycle state of an adaptive Discovery PIR span covering
    /// `[start_height, end_height]` with `entries_count + overflow_count` valid actions at
    /// `anchor_height`.
    pub fn checked_span_state(
        start_height: u32,
        end_height: u32,
        entries_count: u32,
        overflow_count: u32,
        anchor_height: u32,
    ) -> Result<TableState, DiscoveryError> {
        const { assert!(DISCOVERY_SPAN_BLOCKS_MAX >= 1) };
        const { assert!(DISCOVERY_SPAN_ENTRIES_TARGET >= 1) };
        if start_height > end_height {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "span start_height exceeds end_height",
            });
        }
        if end_height > anchor_height {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "span end_height exceeds anchor_height",
            });
        }
        let blocks_count = u64::from(end_height) - u64::from(start_height) + 1;
        if blocks_count > u64::from(DISCOVERY_SPAN_BLOCKS_MAX) {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "span block count exceeds DISCOVERY_SPAN_BLOCKS_MAX",
            });
        }
        let Some(total_indexed) = entries_count.checked_add(overflow_count) else {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "span indexed count overflow",
            });
        };
        if total_indexed > DISCOVERY_SPAN_ENTRIES_HARD_MAX {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "span indexed count exceeds DISCOVERY_SPAN_ENTRIES_HARD_MAX",
            });
        }
        let sealed = is_discovery_span_sealed(start_height, end_height, total_indexed);
        if !sealed {
            if end_height < anchor_height {
                return Err(DiscoveryError::IntegrityMismatch {
                    context: "unsealed span ended before anchor_height",
                });
            }
            return Ok(TableState::Open);
        }
        let finality_boundary = u64::from(end_height) + u64::from(FINALITY_DEPTH_BLOCKS);
        if finality_boundary <= u64::from(anchor_height) {
            Ok(TableState::Final)
        } else {
            Ok(TableState::Closed)
        }
    }

    /// Derives the lifecycle state of a validated internal Discovery PIR span at `anchor_height`.
    pub fn span_state(
        start_height: u32,
        end_height: u32,
        entries_count: u32,
        overflow_count: u32,
        anchor_height: u32,
    ) -> TableState {
        let state = Self::checked_span_state(
            start_height,
            end_height,
            entries_count,
            overflow_count,
            anchor_height,
        )
        .expect("internal span_state arguments valid");
        assert!(start_height <= end_height);
        assert!(end_height <= anchor_height);
        state
    }

    /// Constructs a descriptor and computes its canonical content-addressed `session_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        genesis_hash: &[u8; 32],
        epoch_id: u32,
        start_height: u32,
        end_height: u32,
        anchor_height: u32,
        entries_count: u32,
        overflow_count: u32,
        rows_sha256: [u8; 32],
        public_sha256: [u8; 32],
        overflow_sha256: [u8; 32],
    ) -> Self {
        let state = Self::span_state(
            start_height,
            end_height,
            entries_count,
            overflow_count,
            anchor_height,
        );
        let session_id = discovery_session_id(
            genesis_hash,
            epoch_id,
            &rows_sha256,
            &public_sha256,
            &overflow_sha256,
        );
        assert!(start_height <= end_height);
        assert!(end_height <= anchor_height);
        Self {
            epoch_id,
            start_height,
            end_height,
            entries_count,
            overflow_count,
            state,
            rows_sha256,
            public_sha256,
            overflow_sha256,
            session_id,
        }
    }

    /// Validates this adaptive span descriptor against the enclosing map header and contiguity.
    pub fn validate(
        &self,
        genesis_hash: &[u8; 32],
        expected_epoch_id: u32,
        expected_start_height: u32,
        anchor_height: u32,
        is_last_epoch: bool,
    ) -> Result<(), DiscoveryError> {
        if self.epoch_id != expected_epoch_id {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "epoch_id sequence",
            });
        }
        if self.start_height != expected_start_height {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "span start_height contiguity",
            });
        }
        if self.overflow_count == 0 && self.overflow_sha256 != sha256_bytes(&[]) {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "non-empty overflow_sha256 for zero overflow_count",
            });
        }
        let expected_state = Self::checked_span_state(
            self.start_height,
            self.end_height,
            self.entries_count,
            self.overflow_count,
            anchor_height,
        )?;
        if self.state != expected_state {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "epoch lifecycle state",
            });
        }
        if !is_last_epoch && self.state == TableState::Open {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "non-final span must be sealed",
            });
        }
        if is_last_epoch && self.end_height != anchor_height {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "last span end_height must equal anchor_height",
            });
        }
        let expected_session = discovery_session_id(
            genesis_hash,
            self.epoch_id,
            &self.rows_sha256,
            &self.public_sha256,
            &self.overflow_sha256,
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
    pub span_blocks_max: u32,
    pub span_entries_target: u32,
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
        assert!(doc.span_blocks_max == DISCOVERY_SPAN_BLOCKS_MAX);
        Ok(doc)
    }

    /// Validates all structural, contiguity, and cryptographic invariants of this map document.
    pub fn validate_invariants(&self) -> Result<(), DiscoveryError> {
        self.validate_header_fields()?;
        if self.epochs.is_empty() {
            if self.anchor_height >= self.activation_height {
                return Err(DiscoveryError::IntegrityMismatch {
                    context: "missing discovery span at or after activation",
                });
            }
            if self.total_entries_count != 0 || self.total_overflow_count != 0 {
                return Err(DiscoveryError::IntegrityMismatch {
                    context: "non-zero counts with empty epochs",
                });
            }
            return Ok(());
        }
        if self.anchor_height < self.activation_height {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "epochs present before activation_height",
            });
        }
        let (entries_sum, overflow_sum) = self.validate_contiguous_spans()?;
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

    /// Validates static protocol, profile, and adaptive span threshold header fields.
    fn validate_header_fields(&self) -> Result<(), DiscoveryError> {
        const { assert!(DISCOVERY_SPAN_BLOCKS_MAX == 3_456) };
        const { assert!(DISCOVERY_SPAN_ENTRIES_TARGET == 10_000) };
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
        if self.span_blocks_max != DISCOVERY_SPAN_BLOCKS_MAX {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "discovery span_blocks_max",
            });
        }
        if self.span_entries_target != DISCOVERY_SPAN_ENTRIES_TARGET {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "discovery span_entries_target",
            });
        }
        Ok(())
    }

    /// Validates every span descriptor in contiguous `[activation_height..=anchor_height]` order.
    fn validate_contiguous_spans(&self) -> Result<(u64, u64), DiscoveryError> {
        assert!(!self.epochs.is_empty());
        assert!(self.anchor_height >= self.activation_height);
        let mut expected_start = self.activation_height;
        let mut entries_sum: u64 = 0;
        let mut overflow_sum: u64 = 0;
        for (idx, desc) in self.epochs.iter().enumerate() {
            let expected_epoch_id = idx as u32;
            let is_last = idx + 1 == self.epochs.len();
            desc.validate(
                &self.genesis_hash,
                expected_epoch_id,
                expected_start,
                self.anchor_height,
                is_last,
            )?;
            entries_sum += u64::from(desc.entries_count);
            overflow_sum += u64::from(desc.overflow_count);
            if !is_last {
                expected_start = desc.end_height.checked_add(1).ok_or(
                    DiscoveryError::IntegrityMismatch {
                        context: "span height overflow",
                    },
                )?;
            }
        }
        Ok((entries_sum, overflow_sum))
    }

    /// Returns the descriptor for `epoch_id`, if present.
    pub fn epoch(&self, epoch_id: u32) -> Option<&DiscoveryEpochDescriptor> {
        let index = u32_to_usize(epoch_id);
        let descriptor = self.epochs.get(index)?;
        assert!(descriptor.epoch_id == epoch_id);
        assert!(index < self.epochs.len());
        Some(descriptor)
    }

    /// Verifies that this map is fresh and authentic against an independently trusted chain view.
    ///
    /// Rejects stale maps lagging more than `CONFIRMATION_DEPTH_BLOCKS + PUBLISH_INTERVAL_BLOCKS`
    /// behind `trusted_tip_height`, future anchors above `trusted_tip_height`, or mismatched
    /// `genesis_hash` / `anchor_hash`.
    pub fn validate_freshness(
        &self,
        trusted_tip_height: u32,
        trusted_genesis_hash: &[u8; 32],
        trusted_anchor_hash: &[u8; 32],
    ) -> Result<(), DiscoveryError> {
        const { assert!(CONFIRMATION_DEPTH_BLOCKS + PUBLISH_INTERVAL_BLOCKS == 6) };
        if self.genesis_hash != *trusted_genesis_hash {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "discovery map genesis_hash mismatch",
            });
        }
        if self.anchor_hash != *trusted_anchor_hash {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "discovery map anchor_hash mismatch",
            });
        }
        let max_lag = CONFIRMATION_DEPTH_BLOCKS + PUBLISH_INTERVAL_BLOCKS;
        let min_fresh = trusted_tip_height.saturating_sub(max_lag);
        if self.anchor_height > trusted_tip_height || self.anchor_height < min_fresh {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "discovery map anchor_height outside freshness window",
            });
        }
        assert!(self.anchor_height <= trusted_tip_height);
        assert!(self.anchor_hash == *trusted_anchor_hash);
        Ok(())
    }

    /// Finds the adaptive span descriptor covering block `height`, if present in this map.
    pub fn epoch_for_height(&self, height: u32) -> Option<&DiscoveryEpochDescriptor> {
        if self.epochs.is_empty()
            || height < self.activation_height
            || height > self.anchor_height
        {
            return None;
        }
        let idx = self.epochs.partition_point(|desc| desc.end_height < height);
        let descriptor = self.epochs.get(idx)?;
        assert!(height >= descriptor.start_height && height <= descriptor.end_height);
        Some(descriptor)
    }
}
