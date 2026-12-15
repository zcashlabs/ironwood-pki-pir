//! Static 2-slot publication ring (`[active, previous]`) and pre-allocated 32 MiB table pool.
//!
//! All 32 MiB raw table row buffers and per-slot descriptor vectors are allocated once at startup.
//! Unchanged tables share their immutable buffer slot across `[active, previous]` via bounded
//! reference counts (`0..=2`); dirty tables write into exclusive free staging slots.

use ironwood_pki_protocol::{
    DATA_TABLE_ENTRIES_COUNT_MAX, PUBLICATIONS_RETAINED_COUNT, TABLE_BYTES, TableState,
    const_assert, u32_to_usize,
};

const_assert!(PUBLICATIONS_RETAINED_COUNT == 2);
const_assert!(TABLE_BYTES == 33_554_432);

/// Deterministic metadata for one published 32 MiB PIR data table in a `PublishedSnapshot`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PublishedTableMeta {
    pub table_index: u32,
    pub entries_count: u32,
    pub state: TableState,
    pub close_height: Option<u32>,
    pub rows_sha256: [u8; 32],
    pub rebuilt_on_tick: bool,
    pub(crate) buffer_slot: u32,
}

impl PublishedTableMeta {
    /// Returns the static pool buffer slot index holding this table's 32 MiB raw row bytes.
    #[inline]
    pub fn buffer_slot(&self) -> u32 {
        assert!(self.entries_count >= 1);
        assert!(self.entries_count <= DATA_TABLE_ENTRIES_COUNT_MAX);
        self.buffer_slot
    }
}

/// Deterministic snapshot emitted unconditionally at every 4-block publication tick (ZIP-XXXX §4).
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct PublishedSnapshot {
    pub network: String,
    pub genesis_hash: [u8; 32],
    pub activation_height: u32,
    pub anchor_height: u32,
    pub anchor_hash: [u8; 32],
    pub total_entries_count: u32,
    pub running_hash: [u8; 32],
    pub dirty_tables_count: u32,
    pub(crate) tables: Vec<PublishedTableMeta>,
}

impl PublishedSnapshot {
    pub(crate) fn empty_preallocated(
        network: &str,
        genesis_hash: [u8; 32],
        activation_height: u32,
        data_tables_capacity_max: u32,
    ) -> Self {
        assert!(!network.is_empty());
        assert!(data_tables_capacity_max >= 1);
        let tables = Vec::with_capacity(u32_to_usize(data_tables_capacity_max));
        assert!(tables.capacity() == u32_to_usize(data_tables_capacity_max));
        Self {
            network: network.to_owned(),
            genesis_hash,
            activation_height,
            anchor_height: 0,
            anchor_hash: [0u8; 32],
            total_entries_count: 0,
            running_hash: [0u8; 32],
            dirty_tables_count: 0,
            tables,
        }
    }

    /// Returns all published table descriptors ordered strictly by contiguous `table_index`.
    #[inline]
    pub fn tables(&self) -> &[PublishedTableMeta] {
        assert!(self.tables.len() <= self.tables.capacity());
        assert!(self.dirty_tables_count as usize <= self.tables.len());
        &self.tables
    }

    /// Returns the published table metadata for `table_index`, if present.
    pub fn table(&self, table_index: u32) -> Option<&PublishedTableMeta> {
        let idx = u32_to_usize(table_index);
        assert!(self.tables.len() <= self.tables.capacity());
        if idx < self.tables.len() {
            let meta = &self.tables[idx];
            assert!(meta.table_index == table_index);
            Some(meta)
        } else {
            None
        }
    }
}

struct TableBufferSlot {
    bytes: Box<[u8]>,
    refcount: u32,
}

/// Static startup-allocated pool of 32 MiB (`TABLE_BYTES`) PIR data table row buffers.
pub(crate) struct TableBufferPool {
    slots: Box<[TableBufferSlot]>,
}

impl TableBufferPool {
    /// Allocates `pool_slots_count` contiguous 32 MiB buffers once at process startup.
    pub(crate) fn new(pool_slots_count: u32) -> Self {
        assert!(pool_slots_count >= 1);
        let mut slots = Vec::with_capacity(u32_to_usize(pool_slots_count));
        for _ in 0..pool_slots_count {
            let bytes = vec![0u8; u32_to_usize(TABLE_BYTES)].into_boxed_slice();
            assert!(bytes.len() == u32_to_usize(TABLE_BYTES));
            slots.push(TableBufferSlot { bytes, refcount: 0 });
        }
        let boxed = slots.into_boxed_slice();
        assert!(boxed.len() == u32_to_usize(pool_slots_count));
        Self { slots: boxed }
    }

    /// Returns the total number of pre-allocated 32 MiB buffer slots in this pool.
    #[inline]
    pub(crate) fn slots_count(&self) -> u32 {
        let count = self.slots.len() as u32;
        assert!(count >= 1);
        assert!(u32_to_usize(count) == self.slots.len());
        count
    }

    /// Acquires an unreferenced buffer slot (`refcount: 0 -> 1`) for exclusive writing.
    pub(crate) fn acquire_free(&mut self) -> u32 {
        let count = self.slots_count();
        for slot_index in 0..count {
            let slot = &mut self.slots[u32_to_usize(slot_index)];
            if slot.refcount == 0 {
                slot.refcount = 1;
                assert!(slot.bytes.len() == u32_to_usize(TABLE_BYTES));
                assert!(slot.refcount == 1);
                return slot_index;
            }
        }
        panic!("static TableBufferPool exhausted; pool sizing invariant violated");
    }

    /// Increments the reference count of an immutable shared buffer slot (`1 -> 2`).
    pub(crate) fn retain(&mut self, slot_index: u32) {
        assert!(u32_to_usize(slot_index) < self.slots.len());
        let slot = &mut self.slots[u32_to_usize(slot_index)];
        assert!(slot.refcount >= 1);
        assert!(slot.refcount < PUBLICATIONS_RETAINED_COUNT);
        slot.refcount += 1;
    }

    /// Decrements the reference count of a retired buffer slot (`2 -> 1` or `1 -> 0`).
    pub(crate) fn release(&mut self, slot_index: u32) {
        assert!(u32_to_usize(slot_index) < self.slots.len());
        let slot = &mut self.slots[u32_to_usize(slot_index)];
        assert!(slot.refcount >= 1);
        assert!(slot.refcount <= PUBLICATIONS_RETAINED_COUNT);
        slot.refcount -= 1;
    }

    /// Returns the immutable 32 MiB raw table bytes for a live referenced slot.
    pub(crate) fn bytes(&self, slot_index: u32) -> &[u8] {
        assert!(u32_to_usize(slot_index) < self.slots.len());
        let slot = &self.slots[u32_to_usize(slot_index)];
        assert!(slot.refcount >= 1);
        assert!(slot.bytes.len() == u32_to_usize(TABLE_BYTES));
        &slot.bytes
    }

    /// Returns exclusive mutable access to a freshly acquired (`refcount == 1`) 32 MiB buffer.
    pub(crate) fn bytes_mut(&mut self, slot_index: u32) -> &mut [u8] {
        assert!(u32_to_usize(slot_index) < self.slots.len());
        let slot = &mut self.slots[u32_to_usize(slot_index)];
        assert!(slot.refcount == 1, "cannot mutate a shared published buffer");
        assert!(slot.bytes.len() == u32_to_usize(TABLE_BYTES));
        &mut slot.bytes
    }

    /// Copies a full 32 MiB buffer from `source_slot` (live) into `target_slot` (exclusive).
    pub(crate) fn copy_slot(&mut self, source_slot: u32, target_slot: u32) {
        assert!(source_slot != target_slot);
        let src_idx = u32_to_usize(source_slot);
        let dst_idx = u32_to_usize(target_slot);
        assert!(src_idx < self.slots.len());
        assert!(dst_idx < self.slots.len());

        let (src, dst) = if src_idx < dst_idx {
            let (left, right) = self.slots.split_at_mut(dst_idx);
            (&left[src_idx], &mut right[0])
        } else {
            let (left, right) = self.slots.split_at_mut(src_idx);
            (&right[0], &mut left[dst_idx])
        };

        assert!(src.refcount >= 1);
        assert!(dst.refcount == 1);
        dst.bytes.copy_from_slice(&src.bytes);
    }
}

/// Static 2-slot publication ring (`[active, previous]`) with zero steady-state allocations.
pub(crate) struct PublicationRing {
    slots: [PublishedSnapshot; PUBLICATIONS_RETAINED_COUNT as usize],
    occupied: [bool; PUBLICATIONS_RETAINED_COUNT as usize],
    active_slot_index: Option<u32>,
}

impl PublicationRing {
    /// Pre-allocates both publication ring slots at startup.
    pub(crate) fn new(
        network: &str,
        genesis_hash: [u8; 32],
        activation_height: u32,
        data_tables_capacity_max: u32,
    ) -> Self {
        assert!(!network.is_empty());
        assert!(data_tables_capacity_max >= 1);
        let slot0 = PublishedSnapshot::empty_preallocated(
            network,
            genesis_hash,
            activation_height,
            data_tables_capacity_max,
        );
        let slot1 = PublishedSnapshot::empty_preallocated(
            network,
            genesis_hash,
            activation_height,
            data_tables_capacity_max,
        );
        Self {
            slots: [slot0, slot1],
            occupied: [false, false],
            active_slot_index: None,
        }
    }

    /// Returns the active (most recently published) snapshot, if any tick has been published.
    pub(crate) fn active(&self) -> Option<&PublishedSnapshot> {
        let active_idx = self.active_slot_index?;
        assert!(active_idx < PUBLICATIONS_RETAINED_COUNT);
        assert!(self.occupied[u32_to_usize(active_idx)]);
        Some(&self.slots[u32_to_usize(active_idx)])
    }

    /// Returns the previous snapshot retained across the last 4-block tick boundary, if any.
    pub(crate) fn previous(&self) -> Option<&PublishedSnapshot> {
        let active_idx = self.active_slot_index?;
        assert!(active_idx < PUBLICATIONS_RETAINED_COUNT);
        let prev_idx = 1 - active_idx;
        if self.occupied[u32_to_usize(prev_idx)] {
            assert!(prev_idx != active_idx);
            Some(&self.slots[u32_to_usize(prev_idx)])
        } else {
            None
        }
    }

    /// Returns the inactive ring slot index (`0` or `1`) to receive the next publication.
    pub(crate) fn next_write_slot_index(&self) -> u32 {
        let next = match self.active_slot_index {
            None => 0,
            Some(active_idx) => {
                assert!(active_idx < PUBLICATIONS_RETAINED_COUNT);
                1 - active_idx
            }
        };
        assert!(next < PUBLICATIONS_RETAINED_COUNT);
        next
    }

    /// Releases all buffer slots owned by `slot_index` and clears its descriptor list in place.
    pub(crate) fn retire_slot(&mut self, slot_index: u32, pool: &mut TableBufferPool) {
        assert!(slot_index < PUBLICATIONS_RETAINED_COUNT);
        assert!(self.active_slot_index != Some(slot_index));

        let idx = u32_to_usize(slot_index);
        if self.occupied[idx] {
            for table in &self.slots[idx].tables {
                pool.release(table.buffer_slot);
            }
            self.slots[idx].tables.clear();
            self.occupied[idx] = false;
        }
        assert!(!self.occupied[idx]);
        assert!(self.slots[idx].tables.is_empty());
    }

    /// Returns mutable access to the retired target slot prior to committing a new tick.
    pub(crate) fn slot_mut(&mut self, slot_index: u32) -> &mut PublishedSnapshot {
        assert!(slot_index < PUBLICATIONS_RETAINED_COUNT);
        assert!(!self.occupied[u32_to_usize(slot_index)]);
        &mut self.slots[u32_to_usize(slot_index)]
    }

    /// Marks `slot_index` occupied and promotes it to `active` (demoting prior `active` to
    /// `previous`).
    pub(crate) fn commit_slot(&mut self, slot_index: u32) {
        assert!(slot_index < PUBLICATIONS_RETAINED_COUNT);
        assert!(!self.occupied[u32_to_usize(slot_index)]);
        self.occupied[u32_to_usize(slot_index)] = true;
        self.active_slot_index = Some(slot_index);
        assert!(self.active().is_some());
    }
}
