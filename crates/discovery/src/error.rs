//! Explicit error types for NU9 Payment Discovery PIR, chain ingestion, and ML-KEM wallet ops.

use ironwood_pki_protocol::{ProtocolError, SessionId};
use thiserror::Error;

/// All operating errors returned by `ironwood-pki-discovery`.
#[derive(Debug, Error)]
pub enum DiscoveryError {
    /// Underlying protocol wire or row-encoding validation error.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    /// Block ingestion received a non-contiguous block height.
    #[error("non-contiguous block height: expected {expected_height}, got {actual_height}")]
    InvalidHeight {
        expected_height: u32,
        actual_height: u32,
    },

    /// One action exceeded `ACTION_OPAQUE_BYTES_MAX`.
    #[error("action opaque_bytes length {action_opaque_bytes} exceeds cap {limit_bytes}")]
    ActionOpaqueBytesExceeded {
        action_opaque_bytes: u64,
        limit_bytes: u32,
    },

    /// Total opaque bytes in a block exceeded `BLOCK_OPAQUE_BYTES_MAX`.
    #[error("block opaque_bytes total {block_opaque_bytes} exceeds cap {limit_bytes}")]
    BlockOpaqueBytesExceeded {
        block_opaque_bytes: u64,
        limit_bytes: u32,
    },

    /// Block actions were not supplied in canonical `(tx_index, action_index)` ascending order.
    #[error("non-canonical action coordinates in block {height}")]
    NonCanonicalActionOrder { height: u32 },

    /// Requested epoch exceeds static startup epoch capacity.
    #[error("epoch {epoch_id} exceeds configured capacity {epochs_capacity_max}")]
    EpochCapacityExceeded {
        epoch_id: u32,
        epochs_capacity_max: u32,
    },

    /// Entry log reached static startup capacity.
    #[error("entry count {entries_count} reached static capacity {entries_capacity_max}")]
    EntryCapacityExceeded {
        entries_count: u32,
        entries_capacity_max: u32,
    },

    /// Reorg common ancestor is invalid or ahead of the current tip.
    #[error("invalid reorg ancestor {common_ancestor_height} for tip {tip_height}")]
    InvalidReorgAncestor {
        common_ancestor_height: u32,
        tip_height: u32,
    },

    /// Reorg depth exceeded `FINALITY_DEPTH_BLOCKS`.
    #[error(
        "reorg depth {depth} from tip {tip_height} to {common_ancestor_height} exceeds finality"
    )]
    ReorgBeyondFinality {
        common_ancestor_height: u32,
        tip_height: u32,
        depth: u32,
    },

    /// Attempted to mutate a finalized epoch table.
    #[error("attempted mutation of finalized discovery epoch {epoch_id}")]
    FinalEpochMutation { epoch_id: u32 },

    /// Requested epoch does not exist in state or map.
    #[error("discovery epoch {epoch_id} not found")]
    EpochNotFound { epoch_id: u32 },

    /// Native P8 PIR engine error.
    #[error("PIR engine error: {0}")]
    PirEngine(String),

    /// Malformed query or reply binary framing.
    #[error("invalid query frame: {0}")]
    InvalidFrame(String),

    /// Query referenced an unknown or evicted session identifier (HTTP 409).
    #[error("stale routing for session {session_id}")]
    StaleRouting { session_id: SessionId },

    /// Discovery PIR host is not initialized or is currently catching up (HTTP 503).
    #[error("discovery service unavailable")]
    ServiceUnavailable,

    /// Discovery PIR host rejected query due to concurrency cap (HTTP 429).
    #[error("discovery query concurrency limit reached")]
    RateLimited,

    /// HTTP transport or unexpected status error.
    #[error("HTTP client error: {0}")]
    HttpClient(String),

    /// Chain source adapter failure (RPC error, missing block, malformed payload).
    #[error("chain source error: {0}")]
    ChainSource(String),

    /// Integrity check failed on map, setup, reply, or row contents.
    #[error("integrity mismatch: {context}")]
    IntegrityMismatch { context: &'static str },

    /// Real ML-KEM-768 keygen, encapsulation, or decapsulation error.
    #[error("ML-KEM-768 error: {0}")]
    MlKem(String),
}
