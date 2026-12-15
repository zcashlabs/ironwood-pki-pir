//! Startup-keyed open-addressing deduplication index (`KeyDigest -> rank_index: u32`).
//!
//! Uses a per-process random 128-bit SipHash-2-4 seed (or explicit VOPR seed) to prevent
//! offline `ek`-grinding hash-table DoS attacks, enforces the bounded `DEDUP_PROBE_STEPS_MAX = 64`
//! probe limit, allocates once at startup, and uses Knuth Algorithm R backward-shift deletion so
//! reorg evictions never accumulate tombstones or degrade probe distances.

use std::hash::Hasher;

use ironwood_pki_protocol::{DEDUP_PROBE_STEPS_MAX, KeyDigest, const_assert, u32_to_usize};
use siphasher::sip::SipHasher24;

use crate::error::StateError;

/// Minimum slot count for small test configurations (always power of two, `>= 2 * 64`).
const DEDUP_SLOTS_COUNT_MIN: u32 = 128;

const_assert!(DEDUP_SLOTS_COUNT_MIN.is_power_of_two());
const_assert!(DEDUP_SLOTS_COUNT_MIN >= DEDUP_PROBE_STEPS_MAX * 2);

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct DedupSlot {
    digest: KeyDigest,
    rank_index: u32,
    occupied: bool,
}

impl DedupSlot {
    #[inline]
    fn empty() -> Self {
        Self {
            digest: KeyDigest::from_bytes([0u8; 32]),
            rank_index: 0,
            occupied: false,
        }
    }
}

/// Statically allocated, startup-keyed open-addressing map from `KeyDigest` to `rank_index`.
pub struct DedupIndex {
    seed_k0: u64,
    seed_k1: u64,
    slots: Box<[DedupSlot]>,
    mask: u32,
    entries_capacity_max: u32,
    len: u32,
}

impl DedupIndex {
    /// Allocates the deduplication table once at startup with load factor `<= 50%`.
    ///
    /// When `seed` is `None`, generates a fresh 128-bit SipHash key from the OS CSPRNG.
    pub fn new(entries_capacity_max: u32, seed: Option<(u64, u64)>) -> Result<Self, StateError> {
        if entries_capacity_max == 0 {
            return Err(StateError::InvalidConfig {
                reason: "dedup index entries_capacity_max must be at least 1",
            });
        }
        let (seed_k0, seed_k1) = match seed {
            Some(explicit_seed) => explicit_seed,
            None => generate_random_seed()?,
        };
        let slots_count = compute_slots_count(entries_capacity_max)?;
        assert!(slots_count.is_power_of_two());
        assert!(u64::from(slots_count) >= u64::from(entries_capacity_max) * 2);

        let slots = vec![DedupSlot::empty(); u32_to_usize(slots_count)].into_boxed_slice();
        assert!(slots.len() == u32_to_usize(slots_count));
        Ok(Self {
            seed_k0,
            seed_k1,
            slots,
            mask: slots_count - 1,
            entries_capacity_max,
            len: 0,
        })
    }

    /// Returns the number of live digests stored in the deduplication index.
    #[inline]
    pub fn len(&self) -> u32 {
        assert!(self.len <= self.entries_capacity_max);
        assert!(u32_to_usize(self.len) < self.slots.len());
        self.len
    }

    /// Returns `true` iff no digests are currently registered.
    #[inline]
    pub fn is_empty(&self) -> bool {
        assert!(self.len <= self.entries_capacity_max);
        assert!((self.len == 0) == (self.len < 1));
        self.len == 0
    }

    /// Returns the fixed power-of-two slot capacity allocated at startup.
    #[inline]
    pub fn slots_count(&self) -> u32 {
        let count = self.mask + 1;
        assert!(count.is_power_of_two());
        assert!(u32_to_usize(count) == self.slots.len());
        count
    }

    /// Returns the 128-bit SipHash key `(k0, k1)` active for this process instance.
    #[inline]
    pub fn seed(&self) -> (u64, u64) {
        assert!(self.slots_count().is_power_of_two());
        assert!(self.len <= self.entries_capacity_max);
        (self.seed_k0, self.seed_k1)
    }

    /// Looks up `digest` within the bounded `DEDUP_PROBE_STEPS_MAX = 64` probe window.
    pub fn get(&self, digest: &KeyDigest) -> Option<u32> {
        let home = self.home_slot(digest);
        assert!(home <= self.mask);

        for step in 0..DEDUP_PROBE_STEPS_MAX {
            let slot_idx = home.wrapping_add(step) & self.mask;
            let slot = &self.slots[u32_to_usize(slot_idx)];
            if !slot.occupied {
                return None;
            }
            if slot.digest == *digest {
                assert!(slot.rank_index < self.entries_capacity_max);
                return Some(slot.rank_index);
            }
        }
        None
    }

    /// Returns `true` iff `digest` is currently present in the deduplication index.
    #[inline]
    pub fn contains(&self, digest: &KeyDigest) -> bool {
        let found = self.get(digest);
        if let Some(rank_index) = found {
            assert!(rank_index < self.entries_capacity_max);
        }
        assert!(self.len <= self.entries_capacity_max);
        found.is_some()
    }

    /// Inserts `(digest -> rank_index)` if absent.
    ///
    /// Returns `Ok(true)` if newly inserted, `Ok(false)` if `digest` was already present
    /// (preserving the first canonical `rank_index`), or `Err(DedupProbeLimitExceeded)` if all
    /// `DEDUP_PROBE_STEPS_MAX` probe slots are occupied by distinct digests.
    pub fn insert(&mut self, digest: KeyDigest, rank_index: u32) -> Result<bool, StateError> {
        assert!(rank_index < self.entries_capacity_max);
        assert!(self.len <= self.entries_capacity_max);

        let home = self.home_slot(&digest);
        for step in 0..DEDUP_PROBE_STEPS_MAX {
            let slot_idx = home.wrapping_add(step) & self.mask;
            let slot = &mut self.slots[u32_to_usize(slot_idx)];
            if !slot.occupied {
                assert!(self.len < self.entries_capacity_max);
                *slot = DedupSlot {
                    digest,
                    rank_index,
                    occupied: true,
                };
                self.len += 1;
                assert!(self.get(&digest) == Some(rank_index));
                return Ok(true);
            }
            if slot.digest == digest {
                return Ok(false);
            }
        }
        Err(StateError::DedupProbeLimitExceeded {
            probe_steps_max: DEDUP_PROBE_STEPS_MAX,
        })
    }

    /// Evicts `digest` during reorg truncation using Knuth Algorithm R backward-shift deletion.
    ///
    /// Asserts that `digest` was present with `expected_rank_index` (paired Invariant I1) and
    /// that lookup returns `None` afterwards without leaving tombstones.
    pub fn remove(&mut self, digest: &KeyDigest, expected_rank_index: u32) {
        assert!(self.len > 0);
        assert!(expected_rank_index < self.entries_capacity_max);

        let home = self.home_slot(digest);
        let mut found_slot_idx: Option<u32> = None;
        for step in 0..DEDUP_PROBE_STEPS_MAX {
            let slot_idx = home.wrapping_add(step) & self.mask;
            let slot = &self.slots[u32_to_usize(slot_idx)];
            assert!(slot.occupied, "evicted digest must exist in dedup index");
            if slot.digest == *digest {
                assert!(slot.rank_index == expected_rank_index);
                found_slot_idx = Some(slot_idx);
                break;
            }
        }

        let target_idx = found_slot_idx.expect("evicted digest must be found within probe bound");
        self.backward_shift_delete(target_idx);
        self.len -= 1;

        assert!(self.get(digest).is_none());
        assert!(self.len < self.entries_capacity_max);
    }

    fn backward_shift_delete(&mut self, start_hole: u32) {
        assert!(start_hole <= self.mask);
        assert!(self.slots[u32_to_usize(start_hole)].occupied);

        let total_slots = self.slots_count();
        let mut hole_idx = start_hole;
        let mut curr_idx = hole_idx.wrapping_add(1) & self.mask;

        for _step in 0..total_slots {
            let curr_slot = self.slots[u32_to_usize(curr_idx)];
            if !curr_slot.occupied {
                self.slots[u32_to_usize(hole_idx)] = DedupSlot::empty();
                assert!(!self.slots[u32_to_usize(hole_idx)].occupied);
                return;
            }

            let home = self.home_slot(&curr_slot.digest);
            let dist_to_hole = hole_idx.wrapping_sub(home) & self.mask;
            let dist_to_curr = curr_idx.wrapping_sub(home) & self.mask;
            if dist_to_hole < dist_to_curr {
                assert!(dist_to_hole < DEDUP_PROBE_STEPS_MAX);
                self.slots[u32_to_usize(hole_idx)] = curr_slot;
                hole_idx = curr_idx;
            }
            curr_idx = curr_idx.wrapping_add(1) & self.mask;
        }
        unreachable!("load factor <= 50% guarantees an empty slot terminates backward shift");
    }

    #[inline]
    fn home_slot(&self, digest: &KeyDigest) -> u32 {
        let mut hasher = SipHasher24::new_with_keys(self.seed_k0, self.seed_k1);
        hasher.write(digest.as_bytes());
        let hash = hasher.finish();
        let slot = (hash as u32) & self.mask;
        assert!(slot <= self.mask);
        assert!(u32_to_usize(slot) < self.slots.len());
        slot
    }
}

fn generate_random_seed() -> Result<(u64, u64), StateError> {
    let mut seed_bytes = [0u8; 16];
    getrandom::getrandom(&mut seed_bytes).map_err(|_| StateError::RandomSeedUnavailable)?;
    let k0 = u64::from_le_bytes(
        seed_bytes[0..8]
            .try_into()
            .expect("first 8 bytes of 16-byte seed"),
    );
    let k1 = u64::from_le_bytes(
        seed_bytes[8..16]
            .try_into()
            .expect("second 8 bytes of 16-byte seed"),
    );
    assert!(seed_bytes.len() == 16);
    assert!(k0.to_le_bytes() == seed_bytes[0..8]);
    Ok((k0, k1))
}

fn compute_slots_count(entries_capacity_max: u32) -> Result<u32, StateError> {
    assert!(entries_capacity_max >= 1);
    let doubled_u64 = u64::from(entries_capacity_max) * 2;
    let min_slots_u64 = doubled_u64.max(u64::from(DEDUP_SLOTS_COUNT_MIN));
    let slots_u64 = min_slots_u64
        .checked_next_power_of_two()
        .ok_or(StateError::InvalidConfig {
            reason: "dedup slots_count overflowed u64",
        })?;
    let slots_u32 = u32::try_from(slots_u64).map_err(|_| StateError::InvalidConfig {
        reason: "dedup slots_count overflowed u32",
    })?;
    assert!(slots_u32.is_power_of_two());
    assert!(u64::from(slots_u32) >= doubled_u64);
    Ok(slots_u32)
}
