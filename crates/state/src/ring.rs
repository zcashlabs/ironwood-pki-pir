//! Fixed `1,001`-slot finality ring buffer for truncate-and-replay reorg recovery (ZIP-XXXX §4.2).
//!
//! Indexed by `height % BLOCK_STATE_RING_SLOTS_COUNT` (`FINALITY_DEPTH_BLOCKS + 1 = 1,001`) so a
//! maximum-depth 1,000-block reorg preserves the common ancestor `h_common` slot inclusively.

use ironwood_pki_protocol::{
    BLOCK_STATE_RING_SLOTS_COUNT, FINALITY_DEPTH_BLOCKS, const_assert, u32_to_usize,
};

const_assert!(BLOCK_STATE_RING_SLOTS_COUNT == FINALITY_DEPTH_BLOCKS + 1);
const_assert!(BLOCK_STATE_RING_SLOTS_COUNT == 1_001);

/// Snapshot of canonical registry state at the end of block `height`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct BlockState {
    pub height: u32,
    pub block_hash: [u8; 32],
    pub total_entries_count: u32,
    pub running_hash: [u8; 32],
}

/// Fixed-capacity `1,001`-slot ring buffer allocated once at startup.
pub struct FinalityRing {
    slots: Box<[Option<BlockState>]>,
}

impl FinalityRing {
    /// Allocates the fixed `1,001`-slot finality ring buffer once at startup.
    pub fn new() -> Self {
        let slots = vec![None; u32_to_usize(BLOCK_STATE_RING_SLOTS_COUNT)].into_boxed_slice();
        assert!(slots.len() == u32_to_usize(BLOCK_STATE_RING_SLOTS_COUNT));
        assert!(slots.iter().all(Option::is_none));
        Self { slots }
    }

    /// Computes the deterministic ring slot index `height % BLOCK_STATE_RING_SLOTS_COUNT`.
    #[inline]
    pub fn slot_index(height: u32) -> u32 {
        const { assert!(BLOCK_STATE_RING_SLOTS_COUNT == FINALITY_DEPTH_BLOCKS + 1) };
        let index = height % BLOCK_STATE_RING_SLOTS_COUNT;
        assert!(index < BLOCK_STATE_RING_SLOTS_COUNT);
        index
    }

    /// Records `state` at `state.height % BLOCK_STATE_RING_SLOTS_COUNT`.
    pub fn record(&mut self, state: BlockState) {
        let index = Self::slot_index(state.height);
        assert!(u32_to_usize(index) < self.slots.len());
        self.slots[u32_to_usize(index)] = Some(state);
        assert!(self.get(state.height) == Some(state));
    }

    /// Returns the recorded `BlockState` for `height` iff the ring slot matches `height` exactly.
    pub fn get(&self, height: u32) -> Option<BlockState> {
        let index = Self::slot_index(height);
        assert!(u32_to_usize(index) < self.slots.len());
        let found = self.slots[u32_to_usize(index)].filter(|state| state.height == height);
        if let Some(state) = found {
            assert!(state.height == height);
        }
        found
    }

    /// Invalidates all ring slots strictly above `common_ancestor_height` up to
    /// `previous_tip_height`, preserving `common_ancestor_height` inclusively.
    pub fn invalidate_above(
        &mut self,
        common_ancestor_height: u32,
        previous_tip_height: u32,
    ) -> u32 {
        assert!(common_ancestor_height <= previous_tip_height);
        let depth = previous_tip_height - common_ancestor_height;
        assert!(depth <= FINALITY_DEPTH_BLOCKS);
        assert!(self.get(common_ancestor_height).is_some());

        let mut invalidated_count: u32 = 0;
        let mut height = common_ancestor_height;
        while height < previous_tip_height {
            height += 1;
            let index = Self::slot_index(height);
            if let Some(existing) = self.slots[u32_to_usize(index)] {
                assert!(existing.height == height);
                self.slots[u32_to_usize(index)] = None;
                invalidated_count += 1;
            }
        }

        // Preserve common_ancestor_height inclusively and confirm displaced heights are gone.
        assert!(self.get(common_ancestor_height).is_some());
        if common_ancestor_height < previous_tip_height {
            assert!(self.get(common_ancestor_height + 1).is_none());
            assert!(self.get(previous_tip_height).is_none());
        }
        invalidated_count
    }
}

impl Default for FinalityRing {
    fn default() -> Self {
        Self::new()
    }
}
