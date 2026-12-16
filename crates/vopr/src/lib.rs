//! ZIP-XXXX §8 deterministic single-threaded 64-bit-seed PIR-VOPR simulator, genesis-replay
//! oracles, TigerStyle Swarm Testing profiles, bounded delta-debugging counterexample shrinker,
//! and end-to-end PIR verification for both PKI PIR (`ZKR1`) and Payment Discovery PIR (`ZKD1`).

pub mod discovery_vopr;
pub mod e2e;
pub mod oracle;
pub mod prng;
pub mod shrink;
pub mod sim;
pub mod swarm;

#[cfg(test)]
mod tests;

pub use discovery_vopr::{
    DiscoveryGenesisOracle, DiscoveryVoprConfig, DiscoveryVoprSummary, OracleDiscoveryEpoch,
    OracleDiscoverySnapshot, run_discovery_e2e_roundtrip, run_discovery_vopr,
    run_discovery_vopr_recorded,
};
pub use e2e::{PkiE2eSummary, run_pki_e2e_mock_suite, run_pki_e2e_native_p8_roundtrip};
pub use oracle::{OracleSnapshot, PkiGenesisOracle};
pub use prng::{
    BlockGenProfile, SimAction, SimBlock, VoprPrng, deterministic_block_hash,
    generate_pki_sim_block,
};
pub use shrink::{
    DEFAULT_SHRINK_MAX_EVALS, DEFAULT_SHRINK_MAX_PASSES, FailureClass, ShrinkBudget, ShrinkOutcome,
    ShrinkableOp, SimTraceAction, delta_debug_shrink, format_trace_report,
    probe_discovery_non_mutation, probe_pki_non_mutation, replay_discovery_trace, replay_pki_trace,
    run_shrinker_self_test, shrink_sim_actions, shrink_trace,
};
pub use sim::{
    MANDATORY_REORG_DEPTHS, PkiVoprConfig, PkiVoprSummary, run_pki_vopr, run_pki_vopr_recorded,
};
pub use swarm::{
    ALL_MALFORMED_PROBES, ALL_SWARM_PROFILES, MalformedProbeKind, SwarmProfile, SwarmWeights,
    find_colliding_discovery_tags, next_boundary_invalid_modulus_zkr1,
    next_boundary_malformed_discovery, next_boundary_malformed_length_zkr1,
};
