//! TigerStyle Swarm Testing profiles, per-seed adversarial workload biasing, and boundary
//! generators for deterministic PKI (`ZKR1`) and Payment Discovery (`1,120 B`) PIR-VOPR.
//!
//! Each 64-bit seed selects (or is explicitly configured with) an extreme `SwarmProfile` and
//! randomized per-seed `SwarmWeights` so successive seeds stress sharply distinct failure corners
//! instead of averaging out to uniform random noise.

use std::collections::BTreeMap;

use ironwood_pki_protocol::{
    ACTION_OPAQUE_BYTES_MAX, DATA_TABLE_ENTRIES_COUNT_MAX, DISCOVERY_ACTION_BYTES,
    DISCOVERY_SPAN_BLOCKS_MAX, DISCOVERY_SPAN_ENTRIES_TARGET, DiscoveryTag, FINALITY_DEPTH_BLOCKS,
    KEY_BYTES, ML_KEM_768_COEFFS_COUNT, ML_KEM_MODULUS_Q, REGISTRATION_ACTION_BYTES,
    REGISTRATION_MAGIC, TABLE_ROWS_COUNT, const_assert, discovery_row_index, div_floor_u32,
    is_valid_fips203_ek_bytes, u32_to_usize, usize_to_u32,
};

use crate::prng::VoprPrng;

const_assert!(DATA_TABLE_ENTRIES_COUNT_MAX == 24_576);
const_assert!(DISCOVERY_SPAN_ENTRIES_TARGET == 10_000);
const_assert!(DISCOVERY_SPAN_BLOCKS_MAX == 3_456);
const_assert!(FINALITY_DEPTH_BLOCKS == 1_000);
const_assert!(ML_KEM_MODULUS_Q == 3_329);
const_assert!(DISCOVERY_ACTION_BYTES == 1_120);
const_assert!(REGISTRATION_ACTION_BYTES == 1_188);

const SWARM_PROFILE_DOMAIN: u64 = 0x5357_4152_4d5f_5052;
const SWARM_WEIGHTS_DOMAIN: u64 = 0x5357_4152_4d5f_5754;
const COLLISION_BIRTHDAY_SAMPLES: u32 = 2_048;
const COLLISION_TOPUP_MAX_ITERS: u32 = 16_384;

/// Swarm Testing workload profiles exploring extreme adversarial protocol corners per 64-bit seed.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum SwarmProfile {
    /// Balanced randomized workload mixing moderate reorgs, duplicates, collisions, and faults.
    Balanced,
    /// Relentless back-to-back shallow, medium, and deep reorgs across forks and crashes.
    ReorgStorm,
    /// Competing-fork duplicate promotion: same `ek` registered at different heights across forks,
    /// verifying exact canonical `rank` and `reg_height` after rollback + replay.
    DuplicatePromotion,
    /// Adversarial Discovery PIR row-bucket collision floods forcing heavy overflow + rollback +
    /// replay (and heavy cross-protocol `ZKD1` noise for PKI).
    DiscoveryOverflowCollision,
    /// Adversarial boundary cliffs around `DATA_TABLE_ENTRIES_COUNT_MAX`,
    /// `DISCOVERY_SPAN_ENTRIES_TARGET`, `DISCOVERY_SPAN_BLOCKS_MAX`, and `FINALITY_DEPTH_BLOCKS`.
    BoundaryCliff,
    /// Intense malformed input bursts (bad FIPS-203 modulus `>= 3,329`, truncated `ZKR1`,
    /// wrong-length payloads, overdeep reorgs, bad heights/orders) asserting strict non-mutation.
    MalformedFlood,
}

/// All swarm profiles in canonical deterministic order.
pub const ALL_SWARM_PROFILES: [SwarmProfile; 6] = [
    SwarmProfile::Balanced,
    SwarmProfile::ReorgStorm,
    SwarmProfile::DuplicatePromotion,
    SwarmProfile::DiscoveryOverflowCollision,
    SwarmProfile::BoundaryCliff,
    SwarmProfile::MalformedFlood,
];

impl SwarmProfile {
    /// Deterministically selects one `SwarmProfile` from a 64-bit seed.
    pub fn from_seed(seed: u64) -> Self {
        let mut prng = VoprPrng::new(seed ^ SWARM_PROFILE_DOMAIN);
        let idx = prng.next_u32_below(usize_to_u32(ALL_SWARM_PROFILES.len()).expect("len fits"));
        let selected = ALL_SWARM_PROFILES[u32_to_usize(idx)];
        assert!(ALL_SWARM_PROFILES.contains(&selected));
        selected
    }

    /// Returns the canonical lowercase CLI/log name for this profile.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::ReorgStorm => "reorg-storm",
            Self::DuplicatePromotion => "duplicate-promotion",
            Self::DiscoveryOverflowCollision => "discovery-overflow-collision",
            Self::BoundaryCliff => "boundary-cliff",
            Self::MalformedFlood => "malformed-flood",
        }
    }

    /// Parses a profile name from CLI input (case-insensitive, hyphen or underscore).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let normalized: String = raw
            .trim()
            .chars()
            .map(|c| {
                if c == '_' {
                    '-'
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect();
        match normalized.as_str() {
            "balanced" => Ok(Self::Balanced),
            "reorg-storm" | "reorgstorm" => Ok(Self::ReorgStorm),
            "duplicate-promotion" | "duplicatepromotion" => Ok(Self::DuplicatePromotion),
            "discovery-overflow-collision"
            | "discoveryoverflowcollision"
            | "overflow-collision" => Ok(Self::DiscoveryOverflowCollision),
            "boundary-cliff" | "boundarycliff" => Ok(Self::BoundaryCliff),
            "malformed-flood" | "malformedflood" => Ok(Self::MalformedFlood),
            _ => Err(format!(
                "unknown swarm profile '{raw}' (expected: balanced, reorg-storm, \
                 duplicate-promotion, discovery-overflow-collision, boundary-cliff, \
                 malformed-flood)"
            )),
        }
    }
}

/// Per-seed randomized extreme knob weights derived from `(seed, profile)`.
///
/// Within each `SwarmProfile`, individual 64-bit seeds randomize intensities (bounded within
/// profile-appropriate extremes) so multi-seed sweeps explore wide parameter subspaces.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SwarmWeights {
    pub profile: SwarmProfile,
    pub reorg_chance_num: u32,
    pub reorg_chance_den: u32,
    pub prefer_deep_reorgs: bool,
    pub duplicate_pool_size: u32,
    pub duplicate_promotion_pct: u32,
    pub collision_tags_count: u32,
    pub overflow_burst_actions: u32,
    pub malformed_burst_len: u32,
    pub reject_probe_chance_num: u32,
    pub reject_probe_chance_den: u32,
    pub crash_chance_num: u32,
    pub crash_chance_den: u32,
    pub bias_boundary_cliffs: bool,
}

impl SwarmWeights {
    /// Derives deterministic per-seed extreme weights for `(seed, profile)`.
    pub fn for_seed(seed: u64, profile: SwarmProfile) -> Self {
        let mut prng = VoprPrng::new(
            seed ^ SWARM_WEIGHTS_DOMAIN ^ (profile as u64).wrapping_mul(0x9e37_79b9),
        );
        let weights = match profile {
            SwarmProfile::Balanced => Self::balanced(&mut prng),
            SwarmProfile::ReorgStorm => Self::reorg_storm(&mut prng),
            SwarmProfile::DuplicatePromotion => Self::duplicate_promotion(&mut prng),
            SwarmProfile::DiscoveryOverflowCollision => {
                Self::discovery_overflow_collision(&mut prng)
            }
            SwarmProfile::BoundaryCliff => Self::boundary_cliff(&mut prng),
            SwarmProfile::MalformedFlood => Self::malformed_flood(&mut prng),
        };
        assert!(weights.profile == profile);
        assert!(weights.reorg_chance_num <= weights.reorg_chance_den);
        assert!(weights.reject_probe_chance_num <= weights.reject_probe_chance_den);
        assert!(weights.crash_chance_num <= weights.crash_chance_den);
        assert!(weights.duplicate_promotion_pct <= 100);
        weights
    }

    fn balanced(prng: &mut VoprPrng) -> Self {
        let den = prng.next_u32_range(10, 16);
        assert!(den >= 10);
        let out = Self {
            profile: SwarmProfile::Balanced,
            reorg_chance_num: 1,
            reorg_chance_den: den,
            prefer_deep_reorgs: prng.chance(1, 2),
            duplicate_pool_size: prng.next_u32_range(8, 24),
            duplicate_promotion_pct: prng.next_u32_range(15, 35),
            collision_tags_count: prng.next_u32_range(2, 4),
            overflow_burst_actions: prng.next_u32_range(12, 24),
            malformed_burst_len: prng.next_u32_range(2, 5),
            reject_probe_chance_num: 1,
            reject_probe_chance_den: prng.next_u32_range(12, 20),
            crash_chance_num: 1,
            crash_chance_den: prng.next_u32_range(18, 28),
            bias_boundary_cliffs: false,
        };
        assert!(out.duplicate_pool_size >= 8);
        out
    }

    fn reorg_storm(prng: &mut VoprPrng) -> Self {
        let num = prng.next_u32_range(1, 2);
        let den = prng.next_u32_range(3, 5);
        assert!(num <= den);
        let out = Self {
            profile: SwarmProfile::ReorgStorm,
            reorg_chance_num: num,
            reorg_chance_den: den,
            prefer_deep_reorgs: true,
            duplicate_pool_size: prng.next_u32_range(6, 16),
            duplicate_promotion_pct: prng.next_u32_range(35, 65),
            collision_tags_count: prng.next_u32_range(2, 5),
            overflow_burst_actions: prng.next_u32_range(16, 40),
            malformed_burst_len: prng.next_u32_range(1, 4),
            reject_probe_chance_num: 1,
            reject_probe_chance_den: prng.next_u32_range(8, 14),
            crash_chance_num: 1,
            crash_chance_den: prng.next_u32_range(8, 16),
            bias_boundary_cliffs: true,
        };
        assert!(out.prefer_deep_reorgs);
        out
    }

    fn duplicate_promotion(prng: &mut VoprPrng) -> Self {
        let pool = prng.next_u32_range(3, 8);
        assert!(pool >= 3);
        let out = Self {
            profile: SwarmProfile::DuplicatePromotion,
            reorg_chance_num: 1,
            reorg_chance_den: prng.next_u32_range(4, 7),
            prefer_deep_reorgs: prng.chance(1, 3),
            duplicate_pool_size: pool,
            duplicate_promotion_pct: prng.next_u32_range(75, 95),
            collision_tags_count: prng.next_u32_range(2, 4),
            overflow_burst_actions: prng.next_u32_range(10, 20),
            malformed_burst_len: prng.next_u32_range(1, 3),
            reject_probe_chance_num: 1,
            reject_probe_chance_den: prng.next_u32_range(12, 20),
            crash_chance_num: 1,
            crash_chance_den: prng.next_u32_range(12, 22),
            bias_boundary_cliffs: false,
        };
        assert!(out.duplicate_promotion_pct >= 75);
        out
    }

    fn discovery_overflow_collision(prng: &mut VoprPrng) -> Self {
        let burst = prng.next_u32_range(32, 96);
        assert!(burst >= 32);
        let out = Self {
            profile: SwarmProfile::DiscoveryOverflowCollision,
            reorg_chance_num: 1,
            reorg_chance_den: prng.next_u32_range(6, 10),
            prefer_deep_reorgs: prng.chance(1, 2),
            duplicate_pool_size: prng.next_u32_range(8, 16),
            duplicate_promotion_pct: prng.next_u32_range(20, 40),
            collision_tags_count: prng.next_u32_range(4, 8),
            overflow_burst_actions: burst,
            malformed_burst_len: prng.next_u32_range(2, 5),
            reject_probe_chance_num: 1,
            reject_probe_chance_den: prng.next_u32_range(10, 18),
            crash_chance_num: 1,
            crash_chance_den: prng.next_u32_range(14, 24),
            bias_boundary_cliffs: true,
        };
        assert!(out.collision_tags_count >= 4);
        out
    }

    fn boundary_cliff(prng: &mut VoprPrng) -> Self {
        let out = Self {
            profile: SwarmProfile::BoundaryCliff,
            reorg_chance_num: 1,
            reorg_chance_den: prng.next_u32_range(6, 10),
            prefer_deep_reorgs: true,
            duplicate_pool_size: prng.next_u32_range(6, 12),
            duplicate_promotion_pct: prng.next_u32_range(30, 50),
            collision_tags_count: prng.next_u32_range(3, 6),
            overflow_burst_actions: prng.next_u32_range(24, 64),
            malformed_burst_len: prng.next_u32_range(2, 4),
            reject_probe_chance_num: 1,
            reject_probe_chance_den: prng.next_u32_range(6, 12),
            crash_chance_num: 1,
            crash_chance_den: prng.next_u32_range(12, 20),
            bias_boundary_cliffs: true,
        };
        assert!(out.bias_boundary_cliffs);
        assert!(out.prefer_deep_reorgs);
        out
    }

    fn malformed_flood(prng: &mut VoprPrng) -> Self {
        let burst = prng.next_u32_range(10, 22);
        assert!(burst >= 10);
        let out = Self {
            profile: SwarmProfile::MalformedFlood,
            reorg_chance_num: 1,
            reorg_chance_den: prng.next_u32_range(8, 14),
            prefer_deep_reorgs: prng.chance(1, 2),
            duplicate_pool_size: prng.next_u32_range(6, 14),
            duplicate_promotion_pct: prng.next_u32_range(20, 40),
            collision_tags_count: prng.next_u32_range(2, 4),
            overflow_burst_actions: prng.next_u32_range(12, 24),
            malformed_burst_len: burst,
            reject_probe_chance_num: 1,
            reject_probe_chance_den: prng.next_u32_range(2, 4),
            crash_chance_num: 1,
            crash_chance_den: prng.next_u32_range(14, 24),
            bias_boundary_cliffs: true,
        };
        assert!(out.reject_probe_chance_den <= 4);
        out
    }
}

/// Explicit adversarial malformed/invalid probe kinds used to assert strict state non-mutation.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum MalformedProbeKind {
    /// Non-contiguous block height (`tip + 2` or `tip`).
    NonContiguousBlockHeight,
    /// Out-of-order `(tx_index, action_index)` coordinates.
    NonCanonicalActionOrder,
    /// Total opaque bytes exceeding block limit.
    OversizedBlockOpaqueBytes,
    /// Single action payload exceeding `ACTION_OPAQUE_BYTES_MAX` (`2,048 B`).
    OversizedSingleAction,
    /// Action count exceeding `ZIP218_BLOCK_ACTIONS_MAX` (`330`).
    TooManyBlockActions,
    /// Reorg depth strictly exceeding `FINALITY_DEPTH_BLOCKS` (`1,001`).
    ReorgBeyondFinality,
    /// Reorg common ancestor strictly above current tip height.
    ReorgCommonAncestorAboveTip,
}

/// All malformed non-mutation probe kinds in deterministic order.
pub const ALL_MALFORMED_PROBES: [MalformedProbeKind; 7] = [
    MalformedProbeKind::NonContiguousBlockHeight,
    MalformedProbeKind::NonCanonicalActionOrder,
    MalformedProbeKind::OversizedBlockOpaqueBytes,
    MalformedProbeKind::OversizedSingleAction,
    MalformedProbeKind::TooManyBlockActions,
    MalformedProbeKind::ReorgBeyondFinality,
    MalformedProbeKind::ReorgCommonAncestorAboveTip,
];

/// Deterministically finds up to `desired_count` distinct `DiscoveryTag`s that all collide onto
/// the exact same PIR row bucket (`discovery_row_index(genesis_hash, epoch_id, tag)`) within a
/// strictly bounded search budget.
///
/// Returns `(target_row_index, colliding_tags)` where `colliding_tags.len() >= 1` and every tag
/// maps to `target_row_index`.
pub fn find_colliding_discovery_tags(
    prng: &mut VoprPrng,
    genesis_hash: &[u8; 32],
    epoch_id: u32,
    desired_count: u32,
) -> (u32, Vec<DiscoveryTag>) {
    assert!(desired_count >= 1);
    assert!(genesis_hash.len() == 32);

    // Phase 1: Birthday sampling to pick a naturally dense target row quickly.
    let mut buckets: BTreeMap<u32, Vec<DiscoveryTag>> = BTreeMap::new();
    let mut best_row: u32 = 0;
    let mut best_len: usize = 0;
    for _ in 0..COLLISION_BIRTHDAY_SAMPLES {
        let tag = prng.next_discovery_tag();
        let row = discovery_row_index(genesis_hash, epoch_id, tag);
        assert!(row < TABLE_ROWS_COUNT);
        let entry = buckets.entry(row).or_default();
        if !entry.contains(&tag) {
            entry.push(tag);
            if entry.len() > best_len {
                best_len = entry.len();
                best_row = row;
            }
        }
    }

    let mut colliding = buckets.remove(&best_row).unwrap_or_default();
    assert!(!colliding.is_empty());

    // Phase 2: Bounded top-up search targeting `best_row` until `desired_count` unique tags found.
    let target_len = u32_to_usize(desired_count);
    let mut iters: u32 = 0;
    while colliding.len() < target_len && iters < COLLISION_TOPUP_MAX_ITERS {
        let tag = prng.next_discovery_tag();
        if discovery_row_index(genesis_hash, epoch_id, tag) == best_row && !colliding.contains(&tag)
        {
            colliding.push(tag);
        }
        iters += 1;
    }

    assert!(!colliding.is_empty());
    assert!(
        colliding
            .iter()
            .all(|&tag| discovery_row_index(genesis_hash, epoch_id, tag) == best_row)
    );
    (best_row, colliding)
}

/// Generates a boundary-biased `ZKR1` payload whose ML-KEM-768 `ek` has a coefficient right on
/// or above the FIPS 203 prime modulus cliff (`3_329`, `3_330`, `4_095`) at boundary indices.
pub fn next_boundary_invalid_modulus_zkr1(prng: &mut VoprPrng) -> Vec<u8> {
    const BOUNDARY_COEFF_VALUES: [u16; 4] = [
        ML_KEM_MODULUS_Q,
        ML_KEM_MODULUS_Q + 1,
        4_094,
        4_095,
    ];
    const BOUNDARY_COEFF_INDICES: [u32; 8] = [0, 1, 255, 256, 511, 512, 766, 767];

    let mut raw = *prng.next_valid_ek().as_bytes();
    let coeff_idx = if prng.chance(3, 4) {
        BOUNDARY_COEFF_INDICES[u32_to_usize(prng.next_u32_below(8))]
    } else {
        prng.next_u32_below(ML_KEM_768_COEFFS_COUNT)
    };
    let bad_val = if prng.chance(3, 4) {
        BOUNDARY_COEFF_VALUES[u32_to_usize(prng.next_u32_below(4))]
    } else {
        ML_KEM_MODULUS_Q + (prng.next_u32_below(u32::from(4_096 - ML_KEM_MODULUS_Q)) as u16)
    };
    assert!(bad_val >= ML_KEM_MODULUS_Q);
    assert!(bad_val < 4_096);

    set_ek_coeff(&mut raw, coeff_idx, bad_val);
    assert!(!is_valid_fips203_ek_bytes(&raw));

    let mut out = Vec::with_capacity(u32_to_usize(REGISTRATION_ACTION_BYTES));
    out.extend_from_slice(&REGISTRATION_MAGIC);
    out.extend_from_slice(&raw);
    assert!(out.len() == u32_to_usize(REGISTRATION_ACTION_BYTES));
    out
}

/// Generates a boundary-biased truncated or overlong `ZKR1` payload
/// (`0, 1, 3, 4, 5, 1187, 1189, 2048`).
pub fn next_boundary_malformed_length_zkr1(prng: &mut VoprPrng) -> Vec<u8> {
    const BOUNDARY_LENGTHS: [u32; 8] = [
        0,
        1,
        3,
        4,
        5,
        REGISTRATION_ACTION_BYTES - 1,
        REGISTRATION_ACTION_BYTES + 1,
        ACTION_OPAQUE_BYTES_MAX,
    ];
    let len = BOUNDARY_LENGTHS[u32_to_usize(prng.next_u32_below(8))];
    assert!(len != REGISTRATION_ACTION_BYTES);
    assert!(len <= ACTION_OPAQUE_BYTES_MAX);

    let mut out = vec![0u8; u32_to_usize(len)];
    prng.fill_bytes(&mut out);
    if out.len() >= 4 {
        out[..4].copy_from_slice(&REGISTRATION_MAGIC);
    }
    assert!(out.len() == u32_to_usize(len));
    out
}

/// Generates a boundary-biased wrong-length or all-zero discovery action payload.
pub fn next_boundary_malformed_discovery(prng: &mut VoprPrng) -> Vec<u8> {
    if prng.chance(1, 5) {
        // Exact 1,120-byte all-zero entry (valid length, ignored because `entry.is_all_zero()`).
        let out = vec![0u8; u32_to_usize(DISCOVERY_ACTION_BYTES)];
        assert!(out.len() == u32_to_usize(DISCOVERY_ACTION_BYTES));
        return out;
    }
    const BOUNDARY_LENGTHS: [u32; 8] = [
        0,
        1,
        15,
        16,
        DISCOVERY_ACTION_BYTES - 1,
        DISCOVERY_ACTION_BYTES + 1,
        REGISTRATION_ACTION_BYTES,
        ACTION_OPAQUE_BYTES_MAX,
    ];
    let len = BOUNDARY_LENGTHS[u32_to_usize(prng.next_u32_below(8))];
    assert!(len != DISCOVERY_ACTION_BYTES);
    assert!(len <= ACTION_OPAQUE_BYTES_MAX);

    let mut out = vec![0u8; u32_to_usize(len)];
    prng.fill_bytes(&mut out);
    assert!(out.len() == u32_to_usize(len));
    out
}

fn set_ek_coeff(raw: &mut [u8; KEY_BYTES as usize], coeff_index: u32, value: u16) {
    assert!(coeff_index < ML_KEM_768_COEFFS_COUNT);
    assert!(value < 4_096);
    let pair_index = div_floor_u32(coeff_index, 2);
    let offset = u32_to_usize(pair_index * 3);
    if coeff_index.is_multiple_of(2) {
        raw[offset] = (value & 0xff) as u8;
        raw[offset + 1] = (raw[offset + 1] & 0xf0) | ((value >> 8) as u8 & 0x0f);
    } else {
        raw[offset + 1] = (raw[offset + 1] & 0x0f) | (((value & 0x0f) as u8) << 4);
        raw[offset + 2] = (value >> 4) as u8;
    }
}
