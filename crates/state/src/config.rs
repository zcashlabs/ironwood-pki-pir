//! Startup configuration, state-machine bounds, and operational metrics for `ironwood-pki-state`.

use ironwood_pki_protocol::{
    ACTION_OPAQUE_BYTES_MAX, BLOCK_OPAQUE_BYTES_MAX, BLOCK_STATE_RING_SLOTS_COUNT,
    DATA_TABLE_ENTRIES_COUNT_MAX, DEDUP_PROBE_STEPS_MAX, FINALITY_DEPTH_BLOCKS,
    MUTABLE_TABLES_DIFF_MAX, PUBLICATIONS_RETAINED_COUNT, REGISTRATION_ACTION_BYTES,
    REPLAY_BLOCKS_PER_TICK_MAX, ZIP218_BLOCK_ACTIONS_MAX, const_assert, div_exact_u32,
};

use crate::error::StateError;

/// Maximum valid ML-KEM-768 registration actions that fit inside `BLOCK_OPAQUE_BYTES_MAX` (32 KiB).
///
/// `27 * 1,188 = 32,076 B <= 32,768 B`, while `28 * 1,188 = 33,264 B > 32,768 B`.
pub const BLOCK_VALID_KEYS_MAX: u32 = 27;

/// Maximum unfinalized tables a worst-case 1,000-block max-saturation reorg can touch.
///
/// NU9 permits 330 keys per block. A reorg can touch a partial table plus 14 more.
/// Normal 4-block ticks modify at most `MUTABLE_TABLES_DIFF_MAX = 2` tables.
pub const REORG_MUTABLE_TABLES_MAX: u32 = 15;

/// Maximum `data_tables_capacity_max` whose 2x power-of-two dedup slot count fits in `u32`
/// (`43,690 * 24,576 = 1,073,725,440` keys -> `2^31` dedup slots).
pub const DATA_TABLES_CAPACITY_UPPER_BOUND: u32 = 43_690;

const_assert!(REGISTRATION_ACTION_BYTES <= ACTION_OPAQUE_BYTES_MAX);
const_assert!(BLOCK_VALID_KEYS_MAX * REGISTRATION_ACTION_BYTES <= BLOCK_OPAQUE_BYTES_MAX);
const_assert!((BLOCK_VALID_KEYS_MAX + 1) * REGISTRATION_ACTION_BYTES > BLOCK_OPAQUE_BYTES_MAX);
const_assert!(REORG_MUTABLE_TABLES_MAX >= MUTABLE_TABLES_DIFF_MAX);
const_assert!(
    (FINALITY_DEPTH_BLOCKS * ZIP218_BLOCK_ACTIONS_MAX)
        < (REORG_MUTABLE_TABLES_MAX - 1) * DATA_TABLE_ENTRIES_COUNT_MAX
);
const_assert!(BLOCK_STATE_RING_SLOTS_COUNT == FINALITY_DEPTH_BLOCKS + 1);
const_assert!(PUBLICATIONS_RETAINED_COUNT == 2);
const_assert!(DEDUP_PROBE_STEPS_MAX == 64);
const_assert!(REPLAY_BLOCKS_PER_TICK_MAX == 256);
const_assert!(
    (DATA_TABLES_CAPACITY_UPPER_BOUND as u64) * (DATA_TABLE_ENTRIES_COUNT_MAX as u64) * 2
        <= (1u64 << 31)
);

/// Operator-supplied startup configuration for `RegistryStateMachine` (ZIP-XXXX §4.3).
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct RegistryConfig {
    /// Network label published in `/registry/v1/map` (e.g., `"mainnet"`, `"testnet"`, `"regtest"`).
    pub network: String,
    /// 32-byte genesis hash in protocol byte order used for network-separated key digests.
    pub genesis_hash: [u8; 32],
    /// Consensus activation height of `ZKR1` actions and 4-block tick alignment origin.
    pub activation_height: u32,
    /// Static startup capacity in 32 MiB PIR data tables (`1..=DATA_TABLES_CAPACITY_UPPER_BOUND`).
    pub data_tables_capacity_max: u32,
    /// Optional explicit SipHash-2-4 seed `(k0, k1)` for deterministic simulation (VOPR).
    /// When `None`, `RegistryStateMachine::new` draws 128 bits of entropy from `getrandom`.
    pub dedup_seed: Option<(u64, u64)>,
}

impl RegistryConfig {
    /// Creates a startup configuration using an OS-random per-process deduplication seed.
    pub fn new(
        network: impl Into<String>,
        genesis_hash: [u8; 32],
        activation_height: u32,
        data_tables_capacity_max: u32,
    ) -> Self {
        let network_str = network.into();
        const { assert!(DATA_TABLES_CAPACITY_UPPER_BOUND >= 1) };
        const { assert!(DATA_TABLE_ENTRIES_COUNT_MAX == 24_576) };
        Self {
            network: network_str,
            genesis_hash,
            activation_height,
            data_tables_capacity_max,
            dedup_seed: None,
        }
    }

    /// Sets an explicit 128-bit SipHash seed for deterministic simulation and testing.
    pub fn with_dedup_seed(mut self, seed: (u64, u64)) -> Self {
        assert!(self.dedup_seed.is_none());
        self.dedup_seed = Some(seed);
        assert!(self.dedup_seed == Some(seed));
        self
    }

    /// Validates configuration bounds and returns the static `entries_capacity_max`.
    pub fn validate(&self) -> Result<u32, StateError> {
        if self.network.is_empty() {
            return Err(StateError::InvalidConfig {
                reason: "network identifier must not be empty",
            });
        }
        if self.data_tables_capacity_max == 0 {
            return Err(StateError::InvalidConfig {
                reason: "data_tables_capacity_max must be at least 1",
            });
        }
        if self.data_tables_capacity_max > DATA_TABLES_CAPACITY_UPPER_BOUND {
            return Err(StateError::InvalidConfig {
                reason: "data_tables_capacity_max exceeds u32 dedup capacity upper bound",
            });
        }

        let entries_capacity_max = self
            .data_tables_capacity_max
            .checked_mul(DATA_TABLE_ENTRIES_COUNT_MAX)
            .expect("validated data_tables_capacity_max * 24_576 cannot overflow u32");
        assert!(entries_capacity_max >= DATA_TABLE_ENTRIES_COUNT_MAX);
        assert!(
            div_exact_u32(entries_capacity_max, DATA_TABLE_ENTRIES_COUNT_MAX)
                == self.data_tables_capacity_max
        );
        Ok(entries_capacity_max)
    }
}

/// Monotonic operational counters maintained by `RegistryStateMachine`.
#[derive(Copy, Clone, Eq, PartialEq, Default, Debug)]
pub struct RegistryMetrics {
    /// Total canonical blocks ingested (including replayed blocks after reorgs).
    pub blocks_ingested_count: u64,
    /// Total action payloads ignored (non-`ZKR1` magic such as `ZKD1`, or pre-activation height).
    pub actions_ignored_count: u64,
    /// Total `ZKR1` actions skipped due to invalid byte length (`!= 1,188 B`).
    pub actions_malformed_length_count: u64,
    /// Total `ZKR1` actions skipped due to failing FIPS 203 §7.2 modulus validation.
    pub actions_invalid_fips203_count: u64,
    /// Total valid keys ignored because their `KeyDigest` was already registered.
    pub entries_duplicate_count: u64,
    /// Total valid unique keys accepted across all ingested blocks.
    pub entries_accepted_count: u64,
    /// Total truncate-and-replay reorgs executed (`common_ancestor_height < prev_tip`).
    pub reorgs_count: u64,
    /// Total registered entries evicted by reorg truncations.
    pub entries_evicted_by_reorg_count: u64,
    /// Total unconditional 4-block publication ticks emitted.
    pub ticks_published_count: u64,
    /// Total 32 MiB data table row buffers rebuilt across all publication ticks.
    pub tables_rebuilt_count: u64,
}
