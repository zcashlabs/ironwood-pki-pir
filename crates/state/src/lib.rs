//! ZIP-XXXX / NU9 deterministic PKI registry state machine, finality ring buffer, startup-keyed
//! deduplication index, and static 2-slot 4-block tick publisher (`ironwood-pki-state`).

pub mod config;
pub mod dedup;
pub mod error;
pub mod machine;
pub mod publication;
pub mod ring;

#[cfg(test)]
mod tests;

pub use config::{
    BLOCK_VALID_KEYS_MAX, DATA_TABLES_CAPACITY_UPPER_BOUND, REORG_MUTABLE_TABLES_MAX,
    RegistryConfig, RegistryMetrics,
};
pub use dedup::DedupIndex;
pub use error::StateError;
pub use machine::{
    BlockAction, IngestBlockOutcome, RegistryStateMachine, ReorgOutcome, ReplayBlock,
    ReplayTickOutcome, StoredEntry,
};
pub use publication::{PublishedSnapshot, PublishedTableMeta};
pub use ring::{BlockState, FinalityRing};
