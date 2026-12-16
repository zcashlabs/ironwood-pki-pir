//! Operating error types for the ZIP-XXXX deterministic registry state machine.
//!
//! Expected operating conditions (oversized blocks, deep reorgs, operator capacity limits,
//! catch-up backpressure) return `StateError`. Programmer invariant violations panic via
//! explicit assertions.

use thiserror::Error;

/// Expected operating errors returned by `RegistryStateMachine` and its components.
#[derive(Clone, Eq, PartialEq, Debug, Error)]
pub enum StateError {
    /// Operator configuration violated a structural or capacity bound.
    #[error("invalid registry config: {reason}")]
    InvalidConfig { reason: &'static str },

    /// OS cryptographic RNG failed while generating the startup SipHash deduplication seed.
    #[error("failed to obtain random startup seed for deduplication index")]
    RandomSeedUnavailable,

    /// First ingested block started strictly after `activation_height`, skipping activation blocks.
    #[error(
        "first ingested block height {actual_height} exceeds activation_height {activation_height}"
    )]
    FirstBlockAboveActivation {
        activation_height: u32,
        actual_height: u32,
    },

    /// Ingested block height was not `previous_height + 1`.
    #[error("non-contiguous block height: expected {expected_height}, got {actual_height}")]
    NonContiguousBlockHeight {
        expected_height: u32,
        actual_height: u32,
    },

    /// Block actions were not supplied in strict canonical `(tx_index, action_index)` order.
    #[error(
        "non-canonical action order: ({prev_tx_index}, {prev_action_index}) must precede \
         ({curr_tx_index}, {curr_action_index})"
    )]
    NonCanonicalActionOrder {
        prev_tx_index: u32,
        prev_action_index: u32,
        curr_tx_index: u32,
        curr_action_index: u32,
    },

    /// A purported NU9 block violates ZIP 218 or the delivery field size bounds.
    #[error("invalid NU9 action count or delivery length")]
    InvalidDeliveryBounds,

    /// Sum of opaque-bytes payloads in one block exceeded `BLOCK_OPAQUE_BYTES_MAX`.
    #[error(
        "block opaque bytes {block_opaque_bytes} exceeds BLOCK_OPAQUE_BYTES_MAX ({limit_bytes})"
    )]
    BlockOpaqueBytesExceeded {
        block_opaque_bytes: u64,
        limit_bytes: u32,
    },

    /// Accepting this block would exceed the operator's startup `data_tables_capacity_max`.
    #[error(
        "registry capacity exceeded: need {required_entries_count}, max {capacity_entries_max}"
    )]
    CapacityExceeded {
        required_entries_count: u32,
        capacity_entries_max: u32,
    },

    /// Open-addressing deduplication lookup or insertion reached `DEDUP_PROBE_STEPS_MAX`.
    #[error("deduplication probe limit exceeded ({probe_steps_max} steps)")]
    DedupProbeLimitExceeded { probe_steps_max: u32 },

    /// Attempted to reorg before any canonical block has been ingested.
    #[error("cannot reorg before any block has been ingested")]
    NoBlocksIngested,

    /// Requested common ancestor height lies strictly above the current ingested height.
    #[error(
        "common ancestor height {common_ancestor_height} exceeds current height {current_height}"
    )]
    CommonAncestorAboveTip {
        common_ancestor_height: u32,
        current_height: u32,
    },

    /// Requested reorg depth strictly exceeds `FINALITY_DEPTH_BLOCKS` (1,000 blocks).
    #[error(
        "reorg depth {reorg_depth_blocks} exceeds FINALITY_DEPTH_BLOCKS ({finality_depth_blocks})"
    )]
    ReorgExceedsFinalityDepth {
        reorg_depth_blocks: u32,
        finality_depth_blocks: u32,
    },

    /// Requested reorg would cross the closing height of an already-finalized table (Invariant I5).
    #[error(
        "reorg to {common_ancestor_height} violates finality of table {finalized_table_index} \
         closed at {close_height}"
    )]
    ReorgViolatesFinality {
        common_ancestor_height: u32,
        finalized_table_index: u32,
        close_height: u32,
    },

    /// Common ancestor height was not present in the 1,001-slot finality ring buffer.
    #[error("common ancestor height {common_ancestor_height} is not present in finality ring")]
    CommonAncestorNotInRing { common_ancestor_height: u32 },

    /// Replay batch exceeded `REPLAY_BLOCKS_PER_TICK_MAX` (256 blocks per tick).
    #[error(
        "replay batch of {requested_blocks_count} blocks exceeds REPLAY_BLOCKS_PER_TICK_MAX \
         ({max_blocks_per_tick})"
    )]
    ReplayTickLimitExceeded {
        requested_blocks_count: u32,
        max_blocks_per_tick: u32,
    },

    /// State machine is catching up after startup or reorg; callers MUST serve `HTTP 503`.
    #[error(
        "publisher is catching up (current_height={current_height:?}, \
         target_height={target_height})"
    )]
    CatchingUp {
        current_height: Option<u32>,
        target_height: u32,
    },

    /// Current anchor height is not aligned to an unconditional 4-block publication tick.
    #[error(
        "current_height {current_height:?} is not at a publish tick for activation_height \
         {activation_height}"
    )]
    NotAtPublishTick {
        current_height: Option<u32>,
        activation_height: u32,
    },
}
