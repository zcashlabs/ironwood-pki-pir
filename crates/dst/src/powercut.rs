//! TigerStyle deterministic powercut and crash-consistency DST harness (`FaultStore`).
//!
//! Zero wall-clock, zero OS I/O, single-threaded, 64-bit-seed reproducible.
//! Models buffered (page cache) vs synced (durable platter) 512-byte sectors and directory entries
//! with injectable torn/partial writes, `ENOSPC`, sync failures, read failures, unflushed-drop
//! crashes, and reordered-sector durability crashes.
//!
//! Wraps both PKI [`RegistryStateMachine`] and [`DiscoveryStateMachine`] in a checksummed WAL +
//! immutable generation artifact store + atomic dual-slot manifest flip, verifying after every
//! crash + restart + catch-up:
//! 1. Rebooted durable state matches a cold genesis replay byte-for-byte (`map`, `rows_sha256`,
//!    `overflow_sha256`, `running_hash`).
//! 2. Readers never observe a torn `(map, table, overflow)` tuple — always either a fully
//!    consistent published generation or an explicit unavailable/retryable error.

use std::collections::{BTreeMap, BTreeSet};

use ironwood_pki_discovery::{
    DiscoveryConfig, DiscoveryEpochDescriptor, DiscoveryMapDocument, DiscoveryPirEngine,
    DiscoveryStateMachine,
};
use ironwood_pki_pir::{MockPirBackend, PirBackend};
use ironwood_pki_protocol::{
    DISCOVERY_PROTOCOL_ID, DISCOVERY_SPAN_BLOCKS_MAX, DISCOVERY_SPAN_ENTRIES_TARGET, MapDocument,
    MapDocumentParams, PROFILE_ID, ROW_BYTES, TABLE_BYTES, TABLE_ROWS_COUNT, TableDescriptor,
    const_assert, is_publish_tick, sha256_bytes, u32_to_usize, usize_to_u32,
    verify_discovery_table_zero_padding, verify_table_zero_padding,
};
use ironwood_pki_state::{RegistryConfig, RegistryStateMachine};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::prng::{DstPrng, SimAction, SimBlock};

/// Simulated disk sector size in bytes (matches real 512 B block devices and Ziggura powercut).
pub const SECTOR_BYTES: usize = 512;

const WAL_PATH: &str = "wal.log";
const WAL_MAGIC: [u8; 4] = *b"IWAL";
const WAL_KIND_BLOCK: u8 = 1;
const WAL_KIND_REORG: u8 = 2;
const WAL_CHECKSUM_DOMAIN: &[u8] = b"ironwood-dst/wal/v1\0";

const SPARSE_TABLE_MAGIC: [u8; 4] = *b"ITBL";
const SPARSE_TABLE_CHECKSUM_DOMAIN: &[u8] = b"ironwood-dst/sparse-table/v1\0";

const MANIFEST_MAGIC: [u8; 4] = *b"IMAN";
const MANIFEST_VERSION: u32 = 1;
const MANIFEST_CHECKSUM_DOMAIN: &[u8] = b"ironwood-dst/manifest/v1\0";
const MANIFEST_SLOTS: [&str; 2] = ["manifest_slot_0.bin", "manifest_slot_1.bin"];

const_assert!(SECTOR_BYTES == 512);
const_assert!(ROW_BYTES == 8_192);
const_assert!(TABLE_ROWS_COUNT == 4_096);
const_assert!(TABLE_BYTES == 33_554_432);

/// Storage layer errors surfaced by [`Storage`] and injected by [`FaultStore`].
#[derive(Clone, Eq, PartialEq, Debug, Error)]
pub enum StorageError {
    #[error("storage file not found: {0}")]
    NotFound(String),
    #[error("torn/partial write on {path}: attempted {attempted} B, wrote {written} B")]
    TornWrite {
        path: String,
        attempted: usize,
        written: usize,
    },
    #[error("no space left on device (ENOSPC) writing {path} (limit {limit_bytes} B)")]
    NoSpace { path: String, limit_bytes: usize },
    #[error("fsync failed on {path}")]
    SyncFailed { path: String },
    #[error("read I/O failure on {path}")]
    ReadFailed { path: String },
    #[error("invalid storage offset {offset} for {path}")]
    InvalidOffset { path: String, offset: u64 },
}

/// Deterministic zero-OS-I/O storage abstraction modeling buffered writes, atomic renames, and
/// explicit file/directory sync barriers.
pub trait Storage {
    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<usize, StorageError>;
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), StorageError>;
    fn append_file(&mut self, path: &str, data: &[u8]) -> Result<u64, StorageError>;
    fn read_file(&self, path: &str) -> Result<Vec<u8>, StorageError>;
    fn file_len(&self, path: &str) -> Result<u64, StorageError>;
    fn truncate_file(&mut self, path: &str, len: u64) -> Result<(), StorageError>;
    fn remove_file(&mut self, path: &str) -> Result<(), StorageError>;
    fn rename_atomic(&mut self, from: &str, to: &str) -> Result<(), StorageError>;
    fn sync_file(&mut self, path: &str) -> Result<(), StorageError>;
    fn sync_dir(&mut self) -> Result<(), StorageError>;
    fn list_paths(&self) -> Vec<String>;
}

/// Fault kind armed inside [`FaultStore`] for a deterministic boundary trigger.
#[derive(Clone, Eq, PartialEq, Debug)]
pub enum InjectedFaultKind {
    TornWrite { partial_fraction_pct: u8 },
    Enospc,
    SyncFail { persist_partial_sectors: bool },
    ReadFail,
}

/// One armed deterministic fault rule matching a path prefix after a countdown of matching ops.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct FaultTrigger {
    pub path_prefix: String,
    pub countdown: u32,
    pub kind: InjectedFaultKind,
}

/// Counters recording every fault and crash mode exercised by [`FaultStore`].
#[derive(Copy, Clone, Eq, PartialEq, Default, Debug)]
pub struct FaultStoreStats {
    pub write_ops: u64,
    pub read_ops: u64,
    pub sync_ops: u64,
    pub dir_sync_ops: u64,
    pub torn_writes_injected: u64,
    pub enospc_faults_injected: u64,
    pub sync_faults_injected: u64,
    pub read_faults_injected: u64,
    pub drop_unflushed_crashes: u64,
    pub reordered_crashes: u64,
}

/// Deterministic in-memory file/sector storage modeling buffered page-cache state (`staged`) vs
/// platter state (`durable`) with 512-byte sector granularity and full fault injection.
pub struct FaultStore {
    staged: BTreeMap<String, Vec<u8>>,
    durable: BTreeMap<String, Vec<u8>>,
    dirty_files: BTreeSet<String>,
    dir_dirty: bool,
    capacity_bytes_max: Option<usize>,
    write_trigger: Option<FaultTrigger>,
    sync_trigger: Option<FaultTrigger>,
    dir_sync_trigger: Option<FaultTrigger>,
    read_trigger: Option<FaultTrigger>,
    stats: FaultStoreStats,
}

impl FaultStore {
    /// Creates an empty in-memory `FaultStore`.
    pub fn new() -> Self {
        let store = Self {
            staged: BTreeMap::new(),
            durable: BTreeMap::new(),
            dirty_files: BTreeSet::new(),
            dir_dirty: false,
            capacity_bytes_max: None,
            write_trigger: None,
            sync_trigger: None,
            dir_sync_trigger: None,
            read_trigger: None,
            stats: FaultStoreStats::default(),
        };
        assert!(store.staged.is_empty());
        assert!(store.durable.is_empty());
        store
    }

    /// Sets an optional hard disk capacity ceiling in bytes to exercise real `ENOSPC` enforcement.
    pub fn set_capacity_bytes(&mut self, max_bytes: Option<usize>) {
        self.capacity_bytes_max = max_bytes;
        assert!(self.capacity_bytes_max == max_bytes);
        assert!(self.dirty_files.len() <= self.staged.len());
    }

    /// Arms a one-shot write fault (`TornWrite` or `Enospc`) on paths matching `path_prefix`.
    pub fn arm_write_fault(&mut self, trigger: FaultTrigger) {
        assert!(matches!(
            trigger.kind,
            InjectedFaultKind::TornWrite { .. } | InjectedFaultKind::Enospc
        ));
        self.write_trigger = Some(trigger);
        assert!(self.write_trigger.is_some());
    }

    /// Arms a one-shot `sync_file` failure on paths matching `path_prefix`.
    pub fn arm_sync_fault(&mut self, trigger: FaultTrigger) {
        assert!(matches!(trigger.kind, InjectedFaultKind::SyncFail { .. }));
        self.sync_trigger = Some(trigger);
        assert!(self.sync_trigger.is_some());
    }

    /// Arms a one-shot `sync_dir` failure.
    pub fn arm_dir_sync_fault(&mut self, countdown: u32) {
        self.dir_sync_trigger = Some(FaultTrigger {
            path_prefix: String::new(),
            countdown,
            kind: InjectedFaultKind::SyncFail {
                persist_partial_sectors: false,
            },
        });
        assert!(self.dir_sync_trigger.is_some());
        assert!(self.dirty_files.len() <= self.staged.len());
    }

    /// Arms a one-shot `read_file` failure on paths matching `path_prefix`.
    pub fn arm_read_fault(&mut self, path_prefix: impl Into<String>, countdown: u32) {
        let prefix = path_prefix.into();
        self.read_trigger = Some(FaultTrigger {
            path_prefix: prefix,
            countdown,
            kind: InjectedFaultKind::ReadFail,
        });
        assert!(self.read_trigger.is_some());
        assert!(self.dirty_files.len() <= self.staged.len());
    }

    /// Clears all armed fault triggers and capacity limits (used for recovery/catch-up phases).
    pub fn clear_faults(&mut self) {
        self.write_trigger = None;
        self.sync_trigger = None;
        self.dir_sync_trigger = None;
        self.read_trigger = None;
        self.capacity_bytes_max = None;
        assert!(self.write_trigger.is_none());
        assert!(self.read_trigger.is_none());
    }

    /// Returns monotonic fault and operation statistics.
    #[inline]
    pub fn stats(&self) -> FaultStoreStats {
        assert!(self.dirty_files.len() <= self.staged.len());
        let total_syncs = self.stats.sync_ops + self.stats.dir_sync_ops;
        assert!(total_syncs >= self.stats.sync_faults_injected);
        self.stats
    }

    /// Computes total staged bytes across all files.
    fn total_staged_bytes(&self) -> usize {
        assert!(self.dirty_files.len() <= self.staged.len());
        let total: usize = self.staged.values().map(Vec::len).sum();
        if self.staged.is_empty() {
            assert!(total == 0);
        }
        total
    }

    /// Simulates sudden power loss dropping every unflushed write, truncate, and directory op.
    pub fn crash_drop_unflushed(&mut self) {
        self.staged = self.durable.clone();
        self.dirty_files.clear();
        self.dir_dirty = false;
        self.stats.drop_unflushed_crashes += 1;
        assert!(self.dirty_files.is_empty());
        assert!(self.staged == self.durable);
    }

    /// Simulates an adversarial powercut where the disk write cache flushed a PRNG-selected
    /// subset of dirty 512-byte sectors out of order before power loss.
    pub fn crash_reordered(&mut self, prng: &mut DstPrng) {
        let mut next_durable = self.durable.clone();
        for (path, staged_bytes) in &self.staged {
            let durable_opt = self.durable.get(path);
            let is_dirty =
                self.dirty_files.contains(path) || durable_opt.is_none_or(|d| d != staged_bytes);
            if !is_dirty {
                continue;
            }
            match durable_opt {
                None => {
                    if let Some(platter) = reorder_new_file(staged_bytes, prng) {
                        next_durable.insert(path.clone(), platter);
                    }
                }
                Some(durable_bytes) => {
                    let platter = reorder_existing_file(durable_bytes, staged_bytes, prng);
                    next_durable.insert(path.clone(), platter);
                }
            }
        }
        let durable_paths: Vec<String> = self.durable.keys().cloned().collect();
        for path in durable_paths {
            if !self.staged.contains_key(&path) && prng.chance(1, 2) {
                next_durable.remove(&path);
            }
        }
        self.durable = next_durable;
        self.staged = self.durable.clone();
        self.dirty_files.clear();
        self.dir_dirty = false;
        self.stats.reordered_crashes += 1;
        assert!(self.dirty_files.is_empty());
        assert!(self.staged == self.durable);
    }

    fn take_matching_trigger(
        slot: &mut Option<FaultTrigger>,
        path: &str,
    ) -> Option<InjectedFaultKind> {
        let matches = slot
            .as_ref()
            .is_some_and(|t| path.starts_with(&t.path_prefix));
        if !matches {
            return None;
        }
        let trigger = slot.as_mut().expect("checked");
        if trigger.countdown > 0 {
            trigger.countdown -= 1;
            return None;
        }
        let taken = slot.take().map(|t| t.kind);
        assert!(slot.is_none());
        assert!(taken.is_some());
        taken
    }

    /// Mutable read helper used by tests/readers to exercise injected `ReadFailed` faults.
    pub fn read_file_faultable(&mut self, path: &str) -> Result<Vec<u8>, StorageError> {
        assert!(!path.is_empty());
        self.stats.read_ops += 1;
        if Self::take_matching_trigger(&mut self.read_trigger, path).is_some() {
            self.stats.read_faults_injected += 1;
            return Err(StorageError::ReadFailed {
                path: path.to_owned(),
            });
        }
        assert!(self.stats.read_ops >= 1);
        self.staged
            .get(path)
            .cloned()
            .ok_or_else(|| StorageError::NotFound(path.to_owned()))
    }

    fn check_capacity_limit(&mut self, path: &str, end: usize) -> Result<(), StorageError> {
        assert!(!path.is_empty());
        if let Some(limit) = self.capacity_bytes_max {
            let existing_len = self.staged.get(path).map_or(0, Vec::len);
            let growth = end.saturating_sub(existing_len);
            if self.total_staged_bytes().saturating_add(growth) > limit {
                self.stats.enospc_faults_injected += 1;
                return Err(StorageError::NoSpace {
                    path: path.to_owned(),
                    limit_bytes: limit,
                });
            }
        }
        assert!(self.dirty_files.len() <= self.staged.len());
        Ok(())
    }

    fn apply_torn_write(
        &mut self,
        path: &str,
        offset_usize: usize,
        data: &[u8],
        partial_fraction_pct: u8,
    ) -> StorageError {
        assert!(!path.is_empty());
        self.stats.torn_writes_injected += 1;
        let written = if data.is_empty() {
            0
        } else {
            let pct = usize::from(partial_fraction_pct.clamp(1, 99));
            ((data.len() * pct) / 100)
                .max(1)
                .min(data.len().saturating_sub(1).max(1))
        };
        if written > 0 {
            let is_new = !self.staged.contains_key(path);
            let entry = self.staged.entry(path.to_owned()).or_default();
            let partial_end = offset_usize + written;
            if entry.len() < partial_end {
                entry.resize(partial_end, 0u8);
            }
            entry[offset_usize..partial_end].copy_from_slice(&data[..written]);
            entry[partial_end - 1] ^= 0x5a;
            self.dirty_files.insert(path.to_owned());
            if is_new {
                self.dir_dirty = true;
            }
        }
        assert!(written <= data.len());
        StorageError::TornWrite {
            path: path.to_owned(),
            attempted: data.len(),
            written,
        }
    }
}

fn reorder_new_file(staged_bytes: &[u8], prng: &mut DstPrng) -> Option<Vec<u8>> {
    if !prng.chance(1, 2) {
        return None;
    }
    let partial_len = if staged_bytes.is_empty() {
        0
    } else {
        prng.next_usize_below(staged_bytes.len()) + 1
    };
    let mut platter = vec![0u8; partial_len];
    let sectors = partial_len.div_ceil(SECTOR_BYTES);
    for sector_idx in 0..sectors {
        if prng.chance(1, 2) {
            let start = sector_idx * SECTOR_BYTES;
            let end = (start + SECTOR_BYTES).min(partial_len);
            platter[start..end].copy_from_slice(&staged_bytes[start..end]);
        }
    }
    assert!(platter.len() == partial_len);
    assert!(platter.len() <= staged_bytes.len());
    Some(platter)
}

fn reorder_existing_file(
    durable_bytes: &[u8],
    staged_bytes: &[u8],
    prng: &mut DstPrng,
) -> Vec<u8> {
    let mut platter = durable_bytes.to_vec();
    let target_len = if staged_bytes.len() > durable_bytes.len() {
        if prng.chance(2, 3) {
            let extra = staged_bytes.len() - durable_bytes.len();
            durable_bytes.len() + prng.next_usize_below(extra) + 1
        } else {
            durable_bytes.len()
        }
    } else if staged_bytes.len() < durable_bytes.len() && prng.chance(1, 2) {
        staged_bytes.len()
    } else {
        durable_bytes.len()
    };
    platter.resize(target_len, 0u8);
    let overlap_len = target_len.min(staged_bytes.len());
    let sectors = overlap_len.div_ceil(SECTOR_BYTES);
    for sector_idx in 0..sectors {
        let start = sector_idx * SECTOR_BYTES;
        let end = (start + SECTOR_BYTES).min(overlap_len);
        let durable_slice = durable_bytes.get(start..end).unwrap_or(&[]);
        if durable_slice != &staged_bytes[start..end] && prng.chance(1, 2) {
            let write_end = if end - start > 8 && prng.chance(1, 4) {
                start + prng.next_usize_below(end - start) + 1
            } else {
                end
            };
            platter[start..write_end].copy_from_slice(&staged_bytes[start..write_end]);
        }
    }
    assert!(platter.len() == target_len);
    assert!(overlap_len <= platter.len());
    platter
}

impl Default for FaultStore {
    fn default() -> Self {
        let store = Self::new();
        assert!(store.staged.is_empty());
        assert!(store.durable.is_empty());
        store
    }
}

impl Storage for FaultStore {
    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<usize, StorageError> {
        assert!(!path.is_empty());
        self.stats.write_ops += 1;
        let offset_usize = usize::try_from(offset).map_err(|_| StorageError::InvalidOffset {
            path: path.to_owned(),
            offset,
        })?;
        let end = offset_usize
            .checked_add(data.len())
            .ok_or_else(|| StorageError::InvalidOffset {
                path: path.to_owned(),
                offset,
            })?;
        self.check_capacity_limit(path, end)?;

        if let Some(kind) = Self::take_matching_trigger(&mut self.write_trigger, path) {
            return match kind {
                InjectedFaultKind::Enospc => {
                    self.stats.enospc_faults_injected += 1;
                    let limit = self.capacity_bytes_max.unwrap_or(self.total_staged_bytes());
                    Err(StorageError::NoSpace {
                        path: path.to_owned(),
                        limit_bytes: limit,
                    })
                }
                InjectedFaultKind::TornWrite {
                    partial_fraction_pct,
                } => Err(self.apply_torn_write(path, offset_usize, data, partial_fraction_pct)),
                InjectedFaultKind::SyncFail { .. } | InjectedFaultKind::ReadFail => {
                    unreachable!("non-write fault cannot be armed on write_trigger");
                }
            };
        }

        let is_new = !self.staged.contains_key(path);
        let entry = self.staged.entry(path.to_owned()).or_default();
        if entry.len() < end {
            entry.resize(end, 0u8);
        }
        entry[offset_usize..end].copy_from_slice(data);
        self.dirty_files.insert(path.to_owned());
        if is_new {
            self.dir_dirty = true;
        }
        assert!(self.staged[path].len() >= end);
        Ok(data.len())
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), StorageError> {
        assert!(!path.is_empty());
        let is_new = !self.staged.contains_key(path);
        self.staged.insert(path.to_owned(), Vec::new());
        if is_new {
            self.dir_dirty = true;
        }
        self.dirty_files.insert(path.to_owned());
        if !data.is_empty() {
            let written = self.write_at(path, 0, data)?;
            assert!(written == data.len());
        }
        Ok(())
    }

    fn append_file(&mut self, path: &str, data: &[u8]) -> Result<u64, StorageError> {
        assert!(!path.is_empty());
        let start_offset = self.staged.get(path).map_or(0, Vec::len) as u64;
        let written = self.write_at(path, start_offset, data)?;
        assert!(written == data.len());
        Ok(start_offset + (written as u64))
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>, StorageError> {
        assert!(!path.is_empty());
        assert!(self.dirty_files.len() <= self.staged.len());
        self.staged
            .get(path)
            .cloned()
            .ok_or_else(|| StorageError::NotFound(path.to_owned()))
    }

    fn file_len(&self, path: &str) -> Result<u64, StorageError> {
        assert!(!path.is_empty());
        assert!(self.dirty_files.len() <= self.staged.len());
        self.staged
            .get(path)
            .map(|v| v.len() as u64)
            .ok_or_else(|| StorageError::NotFound(path.to_owned()))
    }

    fn truncate_file(&mut self, path: &str, len: u64) -> Result<(), StorageError> {
        assert!(!path.is_empty());
        let target = usize::try_from(len).map_err(|_| StorageError::InvalidOffset {
            path: path.to_owned(),
            offset: len,
        })?;
        let entry = self
            .staged
            .get_mut(path)
            .ok_or_else(|| StorageError::NotFound(path.to_owned()))?;
        entry.resize(target, 0u8);
        assert!(entry.len() == target);
        self.dirty_files.insert(path.to_owned());
        Ok(())
    }

    fn remove_file(&mut self, path: &str) -> Result<(), StorageError> {
        assert!(!path.is_empty());
        if self.staged.remove(path).is_none() {
            return Err(StorageError::NotFound(path.to_owned()));
        }
        self.dirty_files.remove(path);
        self.dir_dirty = true;
        assert!(!self.staged.contains_key(path));
        Ok(())
    }

    fn rename_atomic(&mut self, from: &str, to: &str) -> Result<(), StorageError> {
        assert!(!from.is_empty());
        assert!(!to.is_empty());
        let data = self
            .staged
            .remove(from)
            .ok_or_else(|| StorageError::NotFound(from.to_owned()))?;
        self.dirty_files.remove(from);
        self.staged.insert(to.to_owned(), data);
        self.dirty_files.insert(to.to_owned());
        self.dir_dirty = true;
        assert!(self.staged.contains_key(to));
        Ok(())
    }

    fn sync_file(&mut self, path: &str) -> Result<(), StorageError> {
        assert!(!path.is_empty());
        self.stats.sync_ops += 1;
        if let Some(kind) = Self::take_matching_trigger(&mut self.sync_trigger, path) {
            self.stats.sync_faults_injected += 1;
            if let InjectedFaultKind::SyncFail {
                persist_partial_sectors: true,
            } = kind
                && let Some(staged_bytes) = self.staged.get(path)
            {
                let prev_len = self.durable.get(path).map_or(0, Vec::len);
                let partial_end = if staged_bytes.len() > prev_len {
                    let delta = staged_bytes.len() - prev_len;
                    prev_len + (delta / 2).max(1).min(delta)
                } else {
                    (staged_bytes.len() / 2).max(1).min(staged_bytes.len())
                };
                self.durable
                    .insert(path.to_owned(), staged_bytes[..partial_end].to_vec());
            }
            return Err(StorageError::SyncFailed {
                path: path.to_owned(),
            });
        }
        let bytes = self
            .staged
            .get(path)
            .ok_or_else(|| StorageError::NotFound(path.to_owned()))?
            .clone();
        self.durable.insert(path.to_owned(), bytes);
        self.dirty_files.remove(path);
        assert!(self.durable.contains_key(path));
        Ok(())
    }

    fn sync_dir(&mut self) -> Result<(), StorageError> {
        self.stats.dir_sync_ops += 1;
        if Self::take_matching_trigger(&mut self.dir_sync_trigger, "").is_some() {
            self.stats.sync_faults_injected += 1;
            return Err(StorageError::SyncFailed {
                path: "<dir>".to_owned(),
            });
        }
        let durable_keys: Vec<String> = self.durable.keys().cloned().collect();
        for key in durable_keys {
            if !self.staged.contains_key(&key) {
                self.durable.remove(&key);
            }
        }
        self.dir_dirty = false;
        assert!(!self.dir_dirty);
        assert!(self.stats.dir_sync_ops >= 1);
        Ok(())
    }

    fn list_paths(&self) -> Vec<String> {
        let out: Vec<String> = self.staged.keys().cloned().collect();
        assert!(out.len() == self.staged.len());
        assert!(self.dirty_files.len() <= self.staged.len());
        out
    }
}

/// Canonical checksummed dual-slot manifest committing a consistent `(map, table, overflow)`
/// publication generation atomically.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct DurableManifest {
    pub generation: u64,
    pub anchor_height: u32,
    pub anchor_hash: [u8; 32],
    pub pki_running_hash: [u8; 32],
    pub disc_running_hash: [u8; 32],
    pub pki_map_sha256: [u8; 32],
    pub disc_map_sha256: [u8; 32],
    pub wal_committed_len: u64,
}

impl DurableManifest {
    fn encode(&self) -> Vec<u8> {
        assert!(self.generation >= 1);
        let mut body = Vec::with_capacity(4 + 4 + 8 + 4 + 32 * 5 + 8 + 32);
        body.extend_from_slice(&MANIFEST_MAGIC);
        body.extend_from_slice(&MANIFEST_VERSION.to_le_bytes());
        body.extend_from_slice(&self.generation.to_le_bytes());
        body.extend_from_slice(&self.anchor_height.to_le_bytes());
        body.extend_from_slice(&self.anchor_hash);
        body.extend_from_slice(&self.pki_running_hash);
        body.extend_from_slice(&self.disc_running_hash);
        body.extend_from_slice(&self.pki_map_sha256);
        body.extend_from_slice(&self.disc_map_sha256);
        body.extend_from_slice(&self.wal_committed_len.to_le_bytes());
        let checksum = manifest_checksum(&body);
        body.extend_from_slice(&checksum);
        assert!(body.len() == 220);
        body
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let expected_len = 220;
        if bytes.len() != expected_len {
            return None;
        }
        let body = &bytes[..expected_len - 32];
        let stored_sum = &bytes[expected_len - 32..];
        if manifest_checksum(body) != stored_sum || body[0..4] != MANIFEST_MAGIC {
            return None;
        }
        let version = u32::from_le_bytes(body[4..8].try_into().ok()?);
        if version != MANIFEST_VERSION {
            return None;
        }
        let generation = u64::from_le_bytes(body[8..16].try_into().ok()?);
        let anchor_height = u32::from_le_bytes(body[16..20].try_into().ok()?);
        let out = Self {
            generation,
            anchor_height,
            anchor_hash: body[20..52].try_into().ok()?,
            pki_running_hash: body[52..84].try_into().ok()?,
            disc_running_hash: body[84..116].try_into().ok()?,
            pki_map_sha256: body[116..148].try_into().ok()?,
            disc_map_sha256: body[148..180].try_into().ok()?,
            wal_committed_len: u64::from_le_bytes(body[180..188].try_into().ok()?),
        };
        assert!(out.generation == generation);
        assert!(out.anchor_height == anchor_height);
        Some(out)
    }
}

fn manifest_checksum(body: &[u8]) -> [u8; 32] {
    assert!(MANIFEST_CHECKSUM_DOMAIN.ends_with(b"\0"));
    let mut hasher = Sha256::new();
    hasher.update(MANIFEST_CHECKSUM_DOMAIN);
    hasher.update(body);
    let out: [u8; 32] = hasher.finalize().into();
    assert!(out.len() == 32);
    out
}

/// Canonical sparse-row encoding of a 32 MiB PIR table (omitting all-zero rows while preserving
/// exact 8,192 B row contents, `rows_sha256`, and integrity checksum).
fn encode_sparse_table(
    rows_32m: &[u8],
    rows_sha256: [u8; 32],
    row_counts: Option<&[u8; 4_096]>,
) -> Vec<u8> {
    assert!(rows_32m.len() == u32_to_usize(TABLE_BYTES));
    let row_len = u32_to_usize(ROW_BYTES);
    let mut non_zero_rows: Vec<u32> = Vec::new();
    for row_idx in 0..TABLE_ROWS_COUNT {
        let start = u32_to_usize(row_idx) * row_len;
        if rows_32m[start..start + row_len].iter().any(|&b| b != 0) {
            non_zero_rows.push(row_idx);
        }
    }
    let mut body = Vec::with_capacity(64 + non_zero_rows.len() * (4 + row_len) + 4_096);
    body.extend_from_slice(&SPARSE_TABLE_MAGIC);
    body.extend_from_slice(&rows_sha256);
    body.push(u8::from(row_counts.is_some()));
    if let Some(counts) = row_counts {
        body.extend_from_slice(counts);
    }
    let count_u32 = usize_to_u32(non_zero_rows.len()).expect("row count fits u32");
    body.extend_from_slice(&count_u32.to_le_bytes());
    for row_idx in non_zero_rows {
        body.extend_from_slice(&row_idx.to_le_bytes());
        let start = u32_to_usize(row_idx) * row_len;
        body.extend_from_slice(&rows_32m[start..start + row_len]);
    }
    let checksum = sparse_table_checksum(&body);
    body.extend_from_slice(&checksum);
    assert!(body.len() >= 4 + 32 + 1 + 4 + 32);
    body
}

/// Decodes a canonical sparse-row table image into `scratch_32m`, verifies its checksum, and
/// recomputes the full 32 MiB `SHA-256`.
fn decode_sparse_table_into(
    bytes: &[u8],
    scratch_32m: &mut [u8],
) -> Result<([u8; 32], Option<[u8; TABLE_ROWS_COUNT as usize]>), ReaderError> {
    assert!(scratch_32m.len() == u32_to_usize(TABLE_BYTES));
    if bytes.len() < 4 + 32 + 1 + 4 + 32 {
        return Err(ReaderError::TornArtifact("sparse table truncated"));
    }
    let body = &bytes[..bytes.len() - 32];
    if sparse_table_checksum(body) != bytes[bytes.len() - 32..]
        || body[0..4] != SPARSE_TABLE_MAGIC
    {
        return Err(ReaderError::TornArtifact("sparse table checksum/magic"));
    }
    let declared_rows_sha: [u8; 32] = body[4..36].try_into().expect("32-byte sha");
    let (cursor, row_counts) = parse_sparse_row_counts(body)?;
    if cursor + 4 > body.len() {
        return Err(ReaderError::TornArtifact("sparse table missing row count"));
    }
    let non_zero_count = u32::from_le_bytes(body[cursor..cursor + 4].try_into().expect("u32"));
    let row_len = u32_to_usize(ROW_BYTES);
    let mut pos = cursor + 4;
    if pos + u32_to_usize(non_zero_count) * (4 + row_len) != body.len() {
        return Err(ReaderError::TornArtifact("sparse table length mismatch"));
    }
    scratch_32m.fill(0u8);
    let mut prev_row: Option<u32> = None;
    for _ in 0..non_zero_count {
        let row_idx = u32::from_le_bytes(body[pos..pos + 4].try_into().expect("u32"));
        pos += 4;
        if row_idx >= TABLE_ROWS_COUNT || prev_row.is_some_and(|p| row_idx <= p) {
            return Err(ReaderError::TornArtifact("sparse table row order invalid"));
        }
        prev_row = Some(row_idx);
        let start = u32_to_usize(row_idx) * row_len;
        scratch_32m[start..start + row_len].copy_from_slice(&body[pos..pos + row_len]);
        pos += row_len;
    }
    let computed_sha = sha256_bytes(scratch_32m);
    if computed_sha != declared_rows_sha {
        return Err(ReaderError::TornArtifact("reconstructed 32 MiB sha mismatch"));
    }
    assert!(pos == body.len());
    Ok((computed_sha, row_counts))
}

fn parse_sparse_row_counts(
    body: &[u8],
) -> Result<(usize, Option<[u8; TABLE_ROWS_COUNT as usize]>), ReaderError> {
    assert!(body.len() >= 37);
    match body[36] {
        0 => Ok((37, None)),
        1 => {
            let end = 37 + u32_to_usize(TABLE_ROWS_COUNT);
            if end + 4 > body.len() {
                return Err(ReaderError::TornArtifact("sparse table missing row_counts"));
            }
            let arr: [u8; TABLE_ROWS_COUNT as usize] = body[37..end].try_into().expect("counts");
            assert!(arr.len() == u32_to_usize(TABLE_ROWS_COUNT));
            Ok((end, Some(arr)))
        }
        _ => Err(ReaderError::TornArtifact("invalid has_counts flag")),
    }
}

fn sparse_table_checksum(body: &[u8]) -> [u8; 32] {
    assert!(SPARSE_TABLE_CHECKSUM_DOMAIN.ends_with(b"\0"));
    let mut hasher = Sha256::new();
    hasher.update(SPARSE_TABLE_CHECKSUM_DOMAIN);
    hasher.update(body);
    let out: [u8; 32] = hasher.finalize().into();
    assert!(out.len() == 32);
    out
}

/// Canonical WAL record persisted before state mutation.
#[derive(Clone, Eq, PartialEq, Debug)]
enum WalRecord {
    Block(SimBlock),
    Reorg { common_ancestor_height: u32 },
}

fn encode_wal_record(seq: u64, record: &WalRecord) -> Vec<u8> {
    let mut payload = Vec::new();
    let kind = match record {
        WalRecord::Block(block) => {
            payload.extend_from_slice(&block.height.to_le_bytes());
            payload.extend_from_slice(&block.block_hash);
            let count = usize_to_u32(block.actions.len()).expect("actions count fits u32");
            payload.extend_from_slice(&count.to_le_bytes());
            for action in &block.actions {
                payload.extend_from_slice(&action.tx_index.to_le_bytes());
                payload.extend_from_slice(&action.action_index.to_le_bytes());
                let len = usize_to_u32(action.opaque_bytes.len()).expect("opaque len fits u32");
                payload.extend_from_slice(&len.to_le_bytes());
                payload.extend_from_slice(&action.opaque_bytes);
            }
            WAL_KIND_BLOCK
        }
        WalRecord::Reorg {
            common_ancestor_height,
        } => {
            payload.extend_from_slice(&common_ancestor_height.to_le_bytes());
            WAL_KIND_REORG
        }
    };
    let payload_len = usize_to_u32(payload.len()).expect("wal payload fits u32");
    let mut frame = Vec::with_capacity(17 + payload.len() + 32);
    frame.extend_from_slice(&WAL_MAGIC);
    frame.push(kind);
    frame.extend_from_slice(&seq.to_le_bytes());
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&payload);
    let checksum = wal_record_checksum(&frame);
    frame.extend_from_slice(&checksum);
    assert!(frame.len() == 17 + payload.len() + 32);
    assert!(frame[0..4] == WAL_MAGIC);
    frame
}

fn wal_record_checksum(header_and_payload: &[u8]) -> [u8; 32] {
    assert!(WAL_CHECKSUM_DOMAIN.ends_with(b"\0"));
    let mut hasher = Sha256::new();
    hasher.update(WAL_CHECKSUM_DOMAIN);
    hasher.update(header_and_payload);
    let out: [u8; 32] = hasher.finalize().into();
    assert!(out.len() == 32);
    out
}

/// Scans `wal_bytes` from offset 0, returning all valid contiguous checksummed records and the
/// exact byte offset of the last valid record.
fn scan_wal_records(wal_bytes: &[u8]) -> (Vec<WalRecord>, usize) {
    let mut records = Vec::new();
    let mut cursor: usize = 0;
    let mut expected_seq: u64 = 0;
    const HEADER_LEN: usize = 17;

    while cursor + HEADER_LEN + 32 <= wal_bytes.len() {
        let header = &wal_bytes[cursor..cursor + HEADER_LEN];
        if header[0..4] != WAL_MAGIC {
            break;
        }
        let seq = u64::from_le_bytes(header[5..13].try_into().expect("seq"));
        if seq != expected_seq {
            break;
        }
        let payload_len = u32::from_le_bytes(header[13..17].try_into().expect("len"));
        let Some(payload_end) = (cursor + HEADER_LEN).checked_add(u32_to_usize(payload_len)) else {
            break;
        };
        let Some(frame_end) = payload_end.checked_add(32) else {
            break;
        };
        if frame_end > wal_bytes.len()
            || wal_record_checksum(&wal_bytes[cursor..payload_end])
                != wal_bytes[payload_end..frame_end]
        {
            break;
        }
        let payload_slice = &wal_bytes[cursor + HEADER_LEN..payload_end];
        let Some(parsed) = decode_wal_payload(header[4], payload_slice) else {
            break;
        };
        records.push(parsed);
        cursor = frame_end;
        expected_seq += 1;
    }
    assert!(cursor <= wal_bytes.len());
    assert!(records.len() as u64 == expected_seq);
    (records, cursor)
}

fn decode_wal_payload(kind: u8, payload: &[u8]) -> Option<WalRecord> {
    match kind {
        WAL_KIND_BLOCK => {
            if payload.len() < 40 {
                return None;
            }
            let height = u32::from_le_bytes(payload[0..4].try_into().ok()?);
            let block_hash: [u8; 32] = payload[4..36].try_into().ok()?;
            let actions_count = u32::from_le_bytes(payload[36..40].try_into().ok()?);
            let mut cursor = 40usize;
            let mut actions = Vec::with_capacity(u32_to_usize(actions_count));
            for _ in 0..actions_count {
                if cursor + 12 > payload.len() {
                    return None;
                }
                let tx_index = u32::from_le_bytes(payload[cursor..cursor + 4].try_into().ok()?);
                let action_index =
                    u32::from_le_bytes(payload[cursor + 4..cursor + 8].try_into().ok()?);
                let len = u32::from_le_bytes(payload[cursor + 8..cursor + 12].try_into().ok()?);
                cursor += 12;
                let end = cursor.checked_add(u32_to_usize(len))?;
                if end > payload.len() {
                    return None;
                }
                actions.push(SimAction {
                    tx_index,
                    action_index,
                    opaque_bytes: payload[cursor..end].to_vec(),
                });
                cursor = end;
            }
            if cursor != payload.len() {
                return None;
            }
            assert!(actions.len() == u32_to_usize(actions_count));
            Some(WalRecord::Block(SimBlock {
                height,
                block_hash,
                actions,
            }))
        }
        WAL_KIND_REORG => {
            if payload.len() != 4 {
                return None;
            }
            let common_ancestor_height = u32::from_le_bytes(payload[0..4].try_into().ok()?);
            assert!(payload.len() == 4);
            Some(WalRecord::Reorg {
                common_ancestor_height,
            })
        }
        _ => None,
    }
}

/// Errors returned by durable readers — explicitly separating unavailable/retryable errors from
/// torn-artifact corruption (which MUST NEVER occur).
#[derive(Clone, Eq, PartialEq, Debug, Error)]
pub enum ReaderError {
    #[error("no consistent publication available yet (HTTP 503 retry)")]
    Unavailable,
    #[error("transient storage read I/O failure (retry): {0}")]
    RetryableIo(String),
    #[error("TORN ARTIFACT CORRUPTION DETECTED: {0}")]
    TornArtifact(&'static str),
}

/// Fully verified snapshot observed by a reader from durable storage.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct VerifiedPublishedGeneration {
    pub manifest: DurableManifest,
    pub pki_map: MapDocument,
    pub pki_map_json: Vec<u8>,
    pub pki_table_hashes: Vec<[u8; 32]>,
    pub disc_map: DiscoveryMapDocument,
    pub disc_map_json: Vec<u8>,
    pub disc_epoch_hashes: Vec<([u8; 32], [u8; 32])>,
    pub disc_overflow_blobs: Vec<Vec<u8>>,
}

/// Reads and verifies the latest published generation directly from `FaultStore`, ensuring that
/// readers NEVER observe a torn `(map, table, overflow)` tuple.
pub fn read_consistent_generation(
    store: &mut FaultStore,
    scratch_32m: &mut [u8],
) -> Result<VerifiedPublishedGeneration, ReaderError> {
    assert!(scratch_32m.len() == u32_to_usize(TABLE_BYTES));
    let manifest = select_latest_manifest(store)?;
    let gen_dir = format!("gen/{:08}", manifest.generation);
    let (pki_map, pki_map_json, pki_table_hashes) =
        verify_pki_generation(store, &manifest, &gen_dir, scratch_32m)?;
    let (disc_map, disc_map_json, disc_epoch_hashes, disc_overflow_blobs) =
        verify_disc_generation(store, &manifest, &gen_dir, scratch_32m)?;
    assert!(pki_map.anchor_height == disc_map.anchor_height);
    Ok(VerifiedPublishedGeneration {
        manifest,
        pki_map,
        pki_map_json,
        pki_table_hashes,
        disc_map,
        disc_map_json,
        disc_epoch_hashes,
        disc_overflow_blobs,
    })
}

fn select_latest_manifest(store: &mut FaultStore) -> Result<DurableManifest, ReaderError> {
    let mut best: Option<DurableManifest> = None;
    for slot_path in MANIFEST_SLOTS {
        match store.read_file_faultable(slot_path) {
            Ok(bytes) => {
                if let Some(manifest) = DurableManifest::decode(&bytes)
                    && best.as_ref().is_none_or(|b| manifest.generation > b.generation)
                {
                    best = Some(manifest);
                }
            }
            Err(StorageError::NotFound(_)) => {}
            Err(StorageError::ReadFailed { path }) => return Err(ReaderError::RetryableIo(path)),
            Err(other) => return Err(ReaderError::RetryableIo(other.to_string())),
        }
    }
    let chosen = best.ok_or(ReaderError::Unavailable)?;
    assert!(chosen.generation >= 1);
    assert!(MANIFEST_SLOTS.len() == 2);
    Ok(chosen)
}

type VerifiedPkiGen = (MapDocument, Vec<u8>, Vec<[u8; 32]>);

fn verify_pki_generation(
    store: &mut FaultStore,
    manifest: &DurableManifest,
    gen_dir: &str,
    scratch_32m: &mut [u8],
) -> Result<VerifiedPkiGen, ReaderError> {
    assert!(scratch_32m.len() == u32_to_usize(TABLE_BYTES));
    let pki_map_json = read_required_artifact(store, &format!("{gen_dir}/pki_map.json"))?;
    if sha256_bytes(&pki_map_json) != manifest.pki_map_sha256 {
        return Err(ReaderError::TornArtifact("pki_map.json sha256 mismatch"));
    }
    let pki_map = MapDocument::from_canonical_json(&pki_map_json, Some(&manifest.pki_map_sha256))
        .map_err(|_| ReaderError::TornArtifact("pki_map.json canonical parse failed"))?;
    if pki_map.anchor_height != manifest.anchor_height
        || pki_map.anchor_hash != manifest.anchor_hash
        || pki_map.running_hash != manifest.pki_running_hash
    {
        return Err(ReaderError::TornArtifact("pki_map disagrees with manifest"));
    }
    let mut pki_table_hashes = Vec::with_capacity(pki_map.tables.len());
    for desc in &pki_map.tables {
        let raw = read_required_artifact(
            store,
            &format!("{gen_dir}/pki_table_{}.bin", desc.table_index),
        )?;
        let (rows_sha, _) = decode_sparse_table_into(&raw, scratch_32m)?;
        verify_table_zero_padding(scratch_32m, desc.entries_count)
            .map_err(|_| ReaderError::TornArtifact("pki table zero padding violated"))?;
        if rows_sha != desc.rows_sha256 {
            return Err(ReaderError::TornArtifact("pki rows_sha256 mismatch"));
        }
        pki_table_hashes.push(rows_sha);
    }
    assert!(pki_table_hashes.len() == pki_map.tables.len());
    Ok((pki_map, pki_map_json, pki_table_hashes))
}

#[allow(clippy::type_complexity)]
fn verify_disc_generation(
    store: &mut FaultStore,
    manifest: &DurableManifest,
    gen_dir: &str,
    scratch_32m: &mut [u8],
) -> Result<(DiscoveryMapDocument, Vec<u8>, Vec<([u8; 32], [u8; 32])>, Vec<Vec<u8>>), ReaderError> {
    assert!(scratch_32m.len() == u32_to_usize(TABLE_BYTES));
    let disc_map_json = read_required_artifact(store, &format!("{gen_dir}/disc_map.json"))?;
    if sha256_bytes(&disc_map_json) != manifest.disc_map_sha256 {
        return Err(ReaderError::TornArtifact("disc_map.json sha256 mismatch"));
    }
    let disc_str = std::str::from_utf8(&disc_map_json)
        .map_err(|_| ReaderError::TornArtifact("disc_map.json non-utf8"))?;
    let disc_map = DiscoveryMapDocument::from_canonical_json(disc_str)
        .map_err(|_| ReaderError::TornArtifact("disc_map.json parse failed"))?;
    if disc_map.anchor_height != manifest.anchor_height
        || disc_map.anchor_hash != manifest.anchor_hash
        || disc_map.running_hash != manifest.disc_running_hash
    {
        return Err(ReaderError::TornArtifact("disc_map disagrees with manifest"));
    }
    let mut epoch_hashes = Vec::with_capacity(disc_map.epochs.len());
    let mut overflow_blobs = Vec::with_capacity(disc_map.epochs.len());
    for desc in &disc_map.epochs {
        let raw_table = read_required_artifact(
            store,
            &format!("{gen_dir}/disc_table_{}.bin", desc.epoch_id),
        )?;
        let (rows_sha, counts_opt) = decode_sparse_table_into(&raw_table, scratch_32m)?;
        let counts = counts_opt.ok_or(ReaderError::TornArtifact("disc missing row_counts"))?;
        verify_discovery_table_zero_padding(scratch_32m, &counts)
            .map_err(|_| ReaderError::TornArtifact("disc table zero padding violated"))?;
        if rows_sha != desc.rows_sha256 {
            return Err(ReaderError::TornArtifact("disc rows_sha256 mismatch"));
        }
        let overflow_bytes = read_required_artifact(
            store,
            &format!("{gen_dir}/disc_overflow_{}.bin", desc.epoch_id),
        )?;
        let overflow_sha = sha256_bytes(&overflow_bytes);
        if overflow_sha != desc.overflow_sha256 {
            return Err(ReaderError::TornArtifact("disc overflow_sha256 mismatch"));
        }
        epoch_hashes.push((rows_sha, overflow_sha));
        overflow_blobs.push(overflow_bytes);
    }
    assert!(epoch_hashes.len() == disc_map.epochs.len());
    Ok((disc_map, disc_map_json, epoch_hashes, overflow_blobs))
}

fn read_required_artifact(store: &mut FaultStore, path: &str) -> Result<Vec<u8>, ReaderError> {
    assert!(!path.is_empty());
    let res = match store.read_file_faultable(path) {
        Ok(bytes) => Ok(bytes),
        Err(StorageError::ReadFailed { path }) => Err(ReaderError::RetryableIo(path)),
        Err(StorageError::NotFound(_)) => {
            Err(ReaderError::TornArtifact("manifest references missing file"))
        }
        Err(other) => Err(ReaderError::RetryableIo(other.to_string())),
    };
    assert!(store.stats().read_ops >= 1);
    res
}

struct PreparedPkiGen {
    anchor_height: u32,
    anchor_hash: [u8; 32],
    running_hash: [u8; 32],
    map_json: Vec<u8>,
    map_sha256: [u8; 32],
    table_files: Vec<(String, Vec<u8>)>,
}

struct PreparedDiscGen {
    running_hash: [u8; 32],
    map_json: Vec<u8>,
    map_sha256: [u8; 32],
    table_files: Vec<(String, Vec<u8>)>,
    overflow_files: Vec<(String, Vec<u8>)>,
}

/// Durable journal + atomic snapshot wrapper around BOTH `RegistryStateMachine` and
/// `DiscoveryStateMachine`.
pub struct DurablePublisher {
    genesis_hash: [u8; 32],
    activation_height: u32,
    dedup_seed: (u64, u64),
    pki: RegistryStateMachine,
    discovery: DiscoveryStateMachine,
    pki_backend: MockPirBackend,
    disc_engine: DiscoveryPirEngine,
    wal_seq: u64,
    wal_len: u64,
    next_generation: u64,
    poisoned: bool,
}

impl DurablePublisher {
    /// Opens or recovers a `DurablePublisher` from `store`, truncating any torn WAL tail and
    /// replaying all committed WAL records cleanly.
    pub fn open<S: Storage>(
        store: &mut S,
        genesis_hash: [u8; 32],
        activation_height: u32,
        dedup_seed: (u64, u64),
    ) -> Result<Self, StorageError> {
        let reg_cfg = RegistryConfig::new("regtest", genesis_hash, activation_height, 2)
            .with_dedup_seed(dedup_seed);
        let mut pki = RegistryStateMachine::new(reg_cfg).expect("valid registry config");
        let mut discovery =
            DiscoveryStateMachine::new(DiscoveryConfig::new(genesis_hash, activation_height, 4));

        let (records, valid_len) = load_and_truncate_wal(store)?;
        replay_wal_records(&records, &mut pki, &mut discovery);
        let max_gen = max_committed_generation(store);

        assert!(pki.current_height() == discovery.last_height());
        assert!(max_gen < u64::MAX);
        Ok(Self {
            genesis_hash,
            activation_height,
            dedup_seed,
            pki,
            discovery,
            pki_backend: MockPirBackend::new(genesis_hash),
            disc_engine: DiscoveryPirEngine::mock(genesis_hash),
            wal_seq: records.len() as u64,
            wal_len: valid_len as u64,
            next_generation: max_gen + 1,
            poisoned: false,
        })
    }

    pub fn current_height(&self) -> Option<u32> {
        let p = self.pki.current_height();
        let d = self.discovery.last_height();
        assert!(p == d, "PKI and Discovery heights must stay in lockstep");
        assert!(self.next_generation >= 1);
        p
    }

    pub fn current_block_hash(&self) -> Option<[u8; 32]> {
        let p = self.pki.current_block_hash()?;
        assert!(p == self.discovery.last_block_hash());
        assert!(p.len() == 32);
        Some(p)
    }

    pub fn is_poisoned(&self) -> bool {
        assert!(self.next_generation >= 1);
        assert!(self.genesis_hash.len() == 32);
        self.poisoned
    }

    pub fn dedup_seed(&self) -> (u64, u64) {
        assert!(self.next_generation >= 1);
        assert!(self.genesis_hash.len() == 32);
        self.dedup_seed
    }

    /// Durably appends `block` to the WAL (`write + sync`) before mutating in-memory state.
    pub fn ingest_block<S: Storage>(
        &mut self,
        store: &mut S,
        block: &SimBlock,
    ) -> Result<(), StorageError> {
        assert!(!self.poisoned, "poisoned publisher must reboot");
        let encoded = encode_wal_record(self.wal_seq, &WalRecord::Block(block.clone()));
        let write_res = store
            .append_file(WAL_PATH, &encoded)
            .and_then(|new_len| store.sync_file(WAL_PATH).map(|()| new_len));
        let new_len = match write_res {
            Ok(len) => len,
            Err(err) => {
                self.poisoned = true;
                return Err(err);
            }
        };
        let st_actions = block.as_state_actions();
        self.pki
            .ingest_block(block.height, block.block_hash, &st_actions)
            .expect("canonical block ingest into PKI");
        let disc_actions = block.as_discovery_actions();
        self.discovery
            .ingest_block(block.height, block.block_hash, &disc_actions)
            .expect("canonical block ingest into Discovery");
        if !self.pki.is_catching_up() {
            self.discovery.finish_catchup();
        }
        self.wal_seq += 1;
        self.wal_len = new_len;
        assert!(self.pki.current_height() == Some(block.height));
        Ok(())
    }

    /// Durably appends a `ReorgTo` record to the WAL (`write + sync`) before rolling back state.
    pub fn reorg_to<S: Storage>(
        &mut self,
        store: &mut S,
        common_ancestor_height: u32,
    ) -> Result<(), StorageError> {
        assert!(!self.poisoned, "poisoned publisher must reboot");
        let encoded = encode_wal_record(
            self.wal_seq,
            &WalRecord::Reorg {
                common_ancestor_height,
            },
        );
        let write_res = store
            .append_file(WAL_PATH, &encoded)
            .and_then(|new_len| store.sync_file(WAL_PATH).map(|()| new_len));
        let new_len = match write_res {
            Ok(len) => len,
            Err(err) => {
                self.poisoned = true;
                return Err(err);
            }
        };
        self.pki.reorg_to(common_ancestor_height).expect("reorg PKI");
        self.discovery
            .reorg_to(common_ancestor_height)
            .expect("reorg Discovery");
        self.wal_seq += 1;
        self.wal_len = new_len;
        assert!(self.pki.current_height() == Some(common_ancestor_height));
        Ok(())
    }

    /// Atomically publishes a new `(map, table, overflow)` generation for both PKI and Discovery.
    pub fn publish_generation<S: Storage>(
        &mut self,
        store: &mut S,
        scratch_32m: &mut [u8],
    ) -> Result<DurableManifest, StorageError> {
        assert!(!self.poisoned);
        assert!(scratch_32m.len() == u32_to_usize(TABLE_BYTES));
        assert!(self.pki.can_publish_tick());
        if !self.pki.is_catching_up() {
            self.discovery.finish_catchup();
        }

        let gen_id = self.next_generation;
        let gen_dir = format!("gen/{gen_id:08}");
        let pki_gen = self.build_pki_gen_artifacts(&gen_dir);
        let disc_gen = self.build_disc_gen_artifacts(&gen_dir, pki_gen.anchor_height, scratch_32m);

        if let Err(err) = persist_generation_files(store, &gen_dir, &pki_gen, &disc_gen) {
            self.poisoned = true;
            return Err(err);
        }

        let manifest = DurableManifest {
            generation: gen_id,
            anchor_height: pki_gen.anchor_height,
            anchor_hash: pki_gen.anchor_hash,
            pki_running_hash: pki_gen.running_hash,
            disc_running_hash: disc_gen.running_hash,
            pki_map_sha256: pki_gen.map_sha256,
            disc_map_sha256: disc_gen.map_sha256,
            wal_committed_len: self.wal_len,
        };
        if let Err(err) = commit_manifest_slot(store, &manifest) {
            self.poisoned = true;
            return Err(err);
        }
        self.next_generation = gen_id + 1;
        Ok(manifest)
    }

    fn build_pki_gen_artifacts(&mut self, gen_dir: &str) -> PreparedPkiGen {
        let snap = self.pki.publish_tick().expect("pki publish tick").clone();
        let mut descs = Vec::with_capacity(snap.tables().len());
        let mut table_files = Vec::with_capacity(snap.tables().len());
        for meta in snap.tables() {
            let rows = self.pki.table_rows_bytes(meta);
            let prepared = self
                .pki_backend
                .prepare_table(rows, meta.entries_count)
                .expect("prepare mock PKI table");
            assert!(prepared.rows_sha256 == meta.rows_sha256);
            descs.push(TableDescriptor::new(
                &self.genesis_hash,
                meta.table_index,
                meta.entries_count,
                meta.state,
                meta.rows_sha256,
                prepared.public_sha256,
            ));
            let sparse = encode_sparse_table(rows, meta.rows_sha256, None);
            table_files.push((format!("{gen_dir}/pki_table_{}.bin", meta.table_index), sparse));
        }
        let pki_map = MapDocument::new(MapDocumentParams {
            network: snap.network.clone(),
            genesis_hash: snap.genesis_hash,
            activation_height: snap.activation_height,
            anchor_height: snap.anchor_height,
            anchor_hash: snap.anchor_hash,
            total_entries_count: snap.total_entries_count,
            running_hash: snap.running_hash,
            tables: descs,
        })
        .expect("valid PKI MapDocument");
        let (map_json, map_sha256) = pki_map
            .to_canonical_json_with_sha256()
            .expect("canonical PKI map json");
        assert!(table_files.len() == snap.tables().len());
        PreparedPkiGen {
            anchor_height: snap.anchor_height,
            anchor_hash: snap.anchor_hash,
            running_hash: snap.running_hash,
            map_json,
            map_sha256,
            table_files,
        }
    }

    fn build_disc_gen_artifacts(
        &self,
        gen_dir: &str,
        anchor_height: u32,
        scratch_32m: &mut [u8],
    ) -> PreparedDiscGen {
        assert!(scratch_32m.len() == u32_to_usize(TABLE_BYTES));
        let active_epochs = self.discovery.active_epochs_count();
        let mut descs = Vec::with_capacity(u32_to_usize(active_epochs));
        let mut table_files = Vec::with_capacity(u32_to_usize(active_epochs));
        let mut overflow_files = Vec::with_capacity(u32_to_usize(active_epochs));
        for epoch_id in 0..active_epochs {
            let built = self
                .discovery
                .build_epoch_table_into(epoch_id, scratch_32m)
                .expect("build discovery epoch table");
            let (overflow_bytes, overflow_sha) = self
                .discovery
                .build_epoch_overflow(epoch_id)
                .expect("build discovery overflow");
            let runtime = self
                .disc_engine
                .prepare_table(scratch_32m, &built.row_counts)
                .expect("prepare mock discovery runtime");
            descs.push(DiscoveryEpochDescriptor::new(
                &self.genesis_hash,
                epoch_id,
                built.start_height,
                built.end_height,
                anchor_height,
                built.entries_count,
                built.overflow_count,
                built.rows_sha256,
                runtime.public_sha256(),
                overflow_sha,
            ));
            let sparse =
                encode_sparse_table(scratch_32m, built.rows_sha256, Some(&built.row_counts));
            table_files.push((format!("{gen_dir}/disc_table_{epoch_id}.bin"), sparse));
            overflow_files.push((
                format!("{gen_dir}/disc_overflow_{epoch_id}.bin"),
                overflow_bytes,
            ));
        }
        let disc_map = DiscoveryMapDocument {
            protocol: DISCOVERY_PROTOCOL_ID.to_owned(),
            profile: PROFILE_ID.to_owned(),
            genesis_hash: self.genesis_hash,
            activation_height: self.activation_height,
            span_blocks_max: DISCOVERY_SPAN_BLOCKS_MAX,
            span_entries_target: DISCOVERY_SPAN_ENTRIES_TARGET,
            anchor_height,
            anchor_hash: self.discovery.last_block_hash(),
            total_entries_count: self.discovery.total_entries_count(),
            total_overflow_count: self.discovery.total_overflow_count(),
            running_hash: self.discovery.running_hash(),
            epochs: descs,
        };
        let (map_str, map_sha256) = disc_map
            .to_canonical_json_with_sha256()
            .expect("canonical Discovery map json");
        assert!(table_files.len() == u32_to_usize(active_epochs));
        PreparedDiscGen {
            running_hash: self.discovery.running_hash(),
            map_json: map_str.into_bytes(),
            map_sha256,
            table_files,
            overflow_files,
        }
    }

    /// Catches up this recovered publisher against `canonical_chain`, handling fork divergence.
    pub fn catch_up_to_chain<S: Storage>(
        &mut self,
        store: &mut S,
        canonical_chain: &[SimBlock],
        scratch_32m: &mut [u8],
    ) -> Result<Option<DurableManifest>, StorageError> {
        assert!(!self.poisoned);
        assert!(!canonical_chain.is_empty());
        let first_h = canonical_chain[0].height;
        assert!(first_h == self.activation_height);

        if let Some(local_tip) = self.current_height() {
            let max_check = local_tip.min(canonical_chain.last().expect("non-empty").height);
            let mut common_ancestor: Option<u32> = None;
            for h in (first_h..=max_check).rev() {
                let canon_hash = canonical_chain[u32_to_usize(h - first_h)].block_hash;
                if self.pki.block_state(h).map(|bs| bs.block_hash) == Some(canon_hash) {
                    common_ancestor = Some(h);
                    break;
                }
            }
            let target_ancestor = common_ancestor.expect("activation height must match");
            if local_tip > target_ancestor {
                self.reorg_to(store, target_ancestor)?;
            }
        }

        let start_next = self.current_height().map_or(first_h, |h| h + 1);
        let tip_h = canonical_chain.last().expect("non-empty").height;
        for h in start_next..=tip_h {
            let block = &canonical_chain[u32_to_usize(h - first_h)];
            self.ingest_block(store, block)?;
        }

        if self.pki.can_publish_tick() {
            let manifest = self.publish_generation(store, scratch_32m)?;
            Ok(Some(manifest))
        } else {
            Ok(None)
        }
    }
}

fn load_and_truncate_wal<S: Storage>(
    store: &mut S,
) -> Result<(Vec<WalRecord>, usize), StorageError> {
    match store.read_file(WAL_PATH) {
        Ok(bytes) => {
            let (recs, valid) = scan_wal_records(&bytes);
            if valid < bytes.len() {
                store.truncate_file(WAL_PATH, valid as u64)?;
                store.sync_file(WAL_PATH)?;
            }
            assert!(valid <= bytes.len());
            assert!(recs.len() <= bytes.len());
            Ok((recs, valid))
        }
        Err(StorageError::NotFound(_)) => Ok((Vec::new(), 0)),
        Err(err) => Err(err),
    }
}

fn replay_wal_records(
    records: &[WalRecord],
    pki: &mut RegistryStateMachine,
    discovery: &mut DiscoveryStateMachine,
) {
    for rec in records {
        match rec {
            WalRecord::Block(block) => {
                let st_actions = block.as_state_actions();
                pki.ingest_block(block.height, block.block_hash, &st_actions)
                    .expect("committed WAL block replays cleanly into PKI");
                let disc_actions = block.as_discovery_actions();
                discovery
                    .ingest_block(block.height, block.block_hash, &disc_actions)
                    .expect("committed WAL block replays cleanly into Discovery");
            }
            WalRecord::Reorg {
                common_ancestor_height,
            } => {
                pki.reorg_to(*common_ancestor_height)
                    .expect("committed WAL reorg replays cleanly into PKI");
                discovery
                    .reorg_to(*common_ancestor_height)
                    .expect("committed WAL reorg replays cleanly into Discovery");
            }
        }
    }
    if !pki.is_catching_up() {
        discovery.finish_catchup();
    }
    assert!(pki.current_height() == discovery.last_height());
    assert!(pki.total_entries_count() <= pki.entries_capacity_max());
}

fn max_committed_generation<S: Storage>(store: &S) -> u64 {
    let mut max_gen: u64 = 0;
    for slot_path in MANIFEST_SLOTS {
        if let Ok(bytes) = store.read_file(slot_path)
            && let Some(m) = DurableManifest::decode(&bytes)
        {
            max_gen = max_gen.max(m.generation);
        }
    }
    assert!(MANIFEST_SLOTS.len() == 2);
    assert!(max_gen < u64::MAX);
    max_gen
}

fn persist_generation_files<S: Storage>(
    store: &mut S,
    gen_dir: &str,
    pki: &PreparedPkiGen,
    disc: &PreparedDiscGen,
) -> Result<(), StorageError> {
    assert!(!gen_dir.is_empty());
    for (path, bytes) in &pki.table_files {
        store.write_file(path, bytes)?;
        store.sync_file(path)?;
    }
    for (path, bytes) in &disc.table_files {
        store.write_file(path, bytes)?;
        store.sync_file(path)?;
    }
    for (path, bytes) in &disc.overflow_files {
        store.write_file(path, bytes)?;
        store.sync_file(path)?;
    }
    let pki_map_path = format!("{gen_dir}/pki_map.json");
    store.write_file(&pki_map_path, &pki.map_json)?;
    store.sync_file(&pki_map_path)?;

    let disc_map_path = format!("{gen_dir}/disc_map.json");
    store.write_file(&disc_map_path, &disc.map_json)?;
    store.sync_file(&disc_map_path)?;

    store.sync_dir()?;
    assert!(!pki.map_json.is_empty());
    Ok(())
}

fn commit_manifest_slot<S: Storage>(
    store: &mut S,
    manifest: &DurableManifest,
) -> Result<(), StorageError> {
    assert!(manifest.generation >= 1);
    let slot_path = MANIFEST_SLOTS[(manifest.generation as usize) % 2];
    let bytes = manifest.encode();
    store.write_file(slot_path, &bytes)?;
    store.sync_file(slot_path)?;
    store.sync_dir()?;
    assert!(bytes.len() == 220);
    Ok(())
}

/// Cold genesis-replay reference snapshot recomputed from scratch with zero prior state.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct ColdGenesisReference {
    pub anchor_height: u32,
    pub anchor_hash: [u8; 32],
    pub pki_running_hash: [u8; 32],
    pub pki_map_json: Vec<u8>,
    pub pki_table_hashes: Vec<[u8; 32]>,
    pub disc_running_hash: [u8; 32],
    pub disc_map_json: Vec<u8>,
    pub disc_epoch_hashes: Vec<([u8; 32], [u8; 32])>,
    pub disc_overflow_blobs: Vec<Vec<u8>>,
}

/// Replays `canonical_chain` from genesis into brand-new `RegistryStateMachine` and
/// `DiscoveryStateMachine` instances and materializes the canonical maps and digests.
pub fn cold_genesis_replay(
    genesis_hash: [u8; 32],
    activation_height: u32,
    canonical_chain: &[SimBlock],
    scratch_32m: &mut [u8],
) -> ColdGenesisReference {
    assert!(!canonical_chain.is_empty());
    assert!(scratch_32m.len() == u32_to_usize(TABLE_BYTES));
    let reg_cfg = RegistryConfig::new("regtest", genesis_hash, activation_height, 2)
        .with_dedup_seed((0x1111_2222_3333_4444, 0x5555_6666_7777_8888));
    let mut pki = RegistryStateMachine::new(reg_cfg).expect("valid config");
    let mut discovery =
        DiscoveryStateMachine::new(DiscoveryConfig::new(genesis_hash, activation_height, 4));
    for block in canonical_chain {
        let st_actions = block.as_state_actions();
        pki.ingest_block(block.height, block.block_hash, &st_actions)
            .expect("cold pki ingest");
        let disc_actions = block.as_discovery_actions();
        discovery
            .ingest_block(block.height, block.block_hash, &disc_actions)
            .expect("cold discovery ingest");
    }
    let (anchor_height, anchor_hash, pki_running_hash, pki_map_json, pki_table_hashes) =
        cold_build_pki_ref(&mut pki, genesis_hash, activation_height);
    let (disc_running_hash, disc_map_json, disc_epoch_hashes, disc_overflow_blobs) =
        cold_build_disc_ref(
            &discovery,
            genesis_hash,
            activation_height,
            anchor_height,
            scratch_32m,
        );
    ColdGenesisReference {
        anchor_height,
        anchor_hash,
        pki_running_hash,
        pki_map_json,
        pki_table_hashes,
        disc_running_hash,
        disc_map_json,
        disc_epoch_hashes,
        disc_overflow_blobs,
    }
}

#[allow(clippy::type_complexity)]
fn cold_build_pki_ref(
    pki: &mut RegistryStateMachine,
    genesis_hash: [u8; 32],
    activation_height: u32,
) -> (u32, [u8; 32], [u8; 32], Vec<u8>, Vec<[u8; 32]>) {
    let backend = MockPirBackend::new(genesis_hash);
    let snap = pki.publish_tick().expect("cold pki publish").clone();
    let mut descs = Vec::with_capacity(snap.tables().len());
    let mut hashes = Vec::with_capacity(snap.tables().len());
    for meta in snap.tables() {
        let rows = pki.table_rows_bytes(meta);
        let prepared = backend
            .prepare_table(rows, meta.entries_count)
            .expect("cold pki prepare");
        descs.push(TableDescriptor::new(
            &genesis_hash,
            meta.table_index,
            meta.entries_count,
            meta.state,
            meta.rows_sha256,
            prepared.public_sha256,
        ));
        hashes.push(meta.rows_sha256);
    }
    let map = MapDocument::new(MapDocumentParams {
        network: snap.network.clone(),
        genesis_hash,
        activation_height,
        anchor_height: snap.anchor_height,
        anchor_hash: snap.anchor_hash,
        total_entries_count: snap.total_entries_count,
        running_hash: snap.running_hash,
        tables: descs,
    })
    .expect("cold PKI map");
    let json = map.to_canonical_json().expect("cold PKI map json");
    assert!(hashes.len() == snap.tables().len());
    assert!(!json.is_empty());
    (snap.anchor_height, snap.anchor_hash, snap.running_hash, json, hashes)
}

#[allow(clippy::type_complexity)]
fn cold_build_disc_ref(
    discovery: &DiscoveryStateMachine,
    genesis_hash: [u8; 32],
    activation_height: u32,
    anchor_height: u32,
    scratch_32m: &mut [u8],
) -> ([u8; 32], Vec<u8>, Vec<([u8; 32], [u8; 32])>, Vec<Vec<u8>>) {
    assert!(scratch_32m.len() == u32_to_usize(TABLE_BYTES));
    let engine = DiscoveryPirEngine::mock(genesis_hash);
    let active_epochs = discovery.active_epochs_count();
    let mut descs = Vec::with_capacity(u32_to_usize(active_epochs));
    let mut hashes = Vec::with_capacity(u32_to_usize(active_epochs));
    let mut blobs = Vec::with_capacity(u32_to_usize(active_epochs));
    for epoch_id in 0..active_epochs {
        let built = discovery
            .build_epoch_table_into(epoch_id, scratch_32m)
            .expect("cold disc table");
        let (overflow_bytes, overflow_sha) = discovery
            .build_epoch_overflow(epoch_id)
            .expect("cold disc overflow");
        let runtime = engine
            .prepare_table(scratch_32m, &built.row_counts)
            .expect("cold disc prepare");
        descs.push(DiscoveryEpochDescriptor::new(
            &genesis_hash,
            epoch_id,
            built.start_height,
            built.end_height,
            anchor_height,
            built.entries_count,
            built.overflow_count,
            built.rows_sha256,
            runtime.public_sha256(),
            overflow_sha,
        ));
        hashes.push((built.rows_sha256, overflow_sha));
        blobs.push(overflow_bytes);
    }
    let map = DiscoveryMapDocument {
        protocol: DISCOVERY_PROTOCOL_ID.to_owned(),
        profile: PROFILE_ID.to_owned(),
        genesis_hash,
        activation_height,
        span_blocks_max: DISCOVERY_SPAN_BLOCKS_MAX,
        span_entries_target: DISCOVERY_SPAN_ENTRIES_TARGET,
        anchor_height,
        anchor_hash: discovery.last_block_hash(),
        total_entries_count: discovery.total_entries_count(),
        total_overflow_count: discovery.total_overflow_count(),
        running_hash: discovery.running_hash(),
        epochs: descs,
    };
    let (json_str, _) = map.to_canonical_json_with_sha256().expect("cold disc map");
    assert!(hashes.len() == u32_to_usize(active_epochs));
    (discovery.running_hash(), json_str.into_bytes(), hashes, blobs)
}

/// Asserts that a durable reader generation matches the cold genesis replay oracle byte-for-byte.
fn assert_matches_cold_replay(
    seed: u64,
    phase: &str,
    actual: &VerifiedPublishedGeneration,
    expected: &ColdGenesisReference,
) {
    assert_eq!(actual.manifest.anchor_height, expected.anchor_height, "seed={seed} {phase}");
    assert_eq!(actual.manifest.anchor_hash, expected.anchor_hash, "seed={seed} {phase}");
    assert_eq!(actual.manifest.pki_running_hash, expected.pki_running_hash, "seed={seed} {phase}");
    assert_eq!(actual.pki_map_json, expected.pki_map_json, "seed={seed} {phase}");
    assert_eq!(actual.pki_table_hashes, expected.pki_table_hashes, "seed={seed} {phase}");
    assert_eq!(
        actual.manifest.disc_running_hash, expected.disc_running_hash,
        "seed={seed} {phase}"
    );
    assert_eq!(actual.disc_map_json, expected.disc_map_json, "seed={seed} {phase}");
    assert_eq!(actual.disc_epoch_hashes, expected.disc_epoch_hashes, "seed={seed} {phase}");
    assert_eq!(actual.disc_overflow_blobs, expected.disc_overflow_blobs, "seed={seed} {phase}");
}

/// Probing helper ensuring readers NEVER observe `ReaderError::TornArtifact` at any moment.
fn assert_reader_never_torn(
    seed: u64,
    phase: &str,
    store: &mut FaultStore,
    scratch_32m: &mut [u8],
) -> Option<VerifiedPublishedGeneration> {
    assert!(!phase.is_empty());
    assert!(scratch_32m.len() == u32_to_usize(TABLE_BYTES));
    match read_consistent_generation(store, scratch_32m) {
        Ok(gen_view) => Some(gen_view),
        Err(ReaderError::Unavailable) | Err(ReaderError::RetryableIo(_)) => None,
        Err(ReaderError::TornArtifact(reason)) => {
            panic!("seed={seed} phase={phase}: reader observed torn artifact: {reason}");
        }
    }
}

/// Deterministic summary returned by [`run_powercut_dst`].
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct PowercutDstSummary {
    pub seed: u64,
    pub final_height: u32,
    pub reorgs_tested: u32,
    pub crashes_recovered: u32,
    pub reader_probes_passed: u32,
    pub read_faults_handled: u32,
    pub store_stats: FaultStoreStats,
    pub final_pki_running_hash: [u8; 32],
    pub final_disc_running_hash: [u8; 32],
    pub final_overflow_count: u64,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum CrashBoundary {
    MidBlockWalTorn,
    MidBlockWalSyncFail,
    MidBlockWalEnospc,
    MidReorgWalTorn,
    MidReorgWalSyncFail,
    MidPkiTableWrite,
    MidDiscOverflowWrite,
    BetweenArtifactsAndManifest,
    MidManifestWriteTorn,
    PostManifestPreDirSync,
}

const ALL_BOUNDARIES: [CrashBoundary; 10] = [
    CrashBoundary::MidBlockWalTorn,
    CrashBoundary::MidBlockWalSyncFail,
    CrashBoundary::MidBlockWalEnospc,
    CrashBoundary::MidReorgWalTorn,
    CrashBoundary::MidReorgWalSyncFail,
    CrashBoundary::MidPkiTableWrite,
    CrashBoundary::MidDiscOverflowWrite,
    CrashBoundary::BetweenArtifactsAndManifest,
    CrashBoundary::MidManifestWriteTorn,
    CrashBoundary::PostManifestPreDirSync,
];

struct PowercutHarness {
    seed: u64,
    prng: DstPrng,
    genesis_hash: [u8; 32],
    activation_height: u32,
    dedup_seed: (u64, u64),
    hot_overflow_tag: ironwood_pki_protocol::DiscoveryTag,
    store: FaultStore,
    scratch_32m: Vec<u8>,
    known_keys: Vec<ironwood_pki_protocol::EncapsulationKey>,
    canonical_chain: Vec<SimBlock>,
    fork_id: u32,
    publisher: DurablePublisher,
    reorgs_tested: u32,
    crashes_recovered: u32,
    reader_probes_passed: u32,
    read_faults_handled: u32,
}

impl PowercutHarness {
    fn new(seed: u64) -> Self {
        let mut prng = DstPrng::new(seed ^ 0x5057_5243_5554_0001);
        let genesis_hash = prng.next_bytes32();
        let activation_height: u32 = 100;
        let dedup_seed = (prng.next_u64(), prng.next_u64());
        let hot_overflow_tag = prng.next_discovery_tag();
        let mut store = FaultStore::new();
        let publisher = DurablePublisher::open(
            &mut store,
            genesis_hash,
            activation_height,
            dedup_seed,
        )
        .expect("initial open must succeed");
        assert!(!publisher.is_poisoned());
        assert!(publisher.current_height().is_none());
        Self {
            seed,
            prng,
            genesis_hash,
            activation_height,
            dedup_seed,
            hot_overflow_tag,
            store,
            scratch_32m: vec![0u8; u32_to_usize(TABLE_BYTES)],
            known_keys: Vec::new(),
            canonical_chain: Vec::new(),
            fork_id: 0,
            publisher,
            reorgs_tested: 0,
            crashes_recovered: 0,
            reader_probes_passed: 0,
            read_faults_handled: 0,
        }
    }

    fn seed_initial_generation(&mut self) {
        assert!(matches!(
            read_consistent_generation(&mut self.store, &mut self.scratch_32m),
            Err(ReaderError::Unavailable)
        ));
        self.reader_probes_passed += 1;
        let block0 = self.prng.generate_mixed_block(
            self.activation_height,
            self.fork_id,
            Some(self.hot_overflow_tag),
            &mut self.known_keys,
        );
        self.canonical_chain.push(block0.clone());
        self.publisher
            .ingest_block(&mut self.store, &block0)
            .expect("initial block ingest");
        let _ = self
            .publisher
            .publish_generation(&mut self.store, &mut self.scratch_32m)
            .expect("initial publish");
        let view1 = assert_reader_never_torn(
            self.seed,
            "initial_publish",
            &mut self.store,
            &mut self.scratch_32m,
        )
        .expect("initial generation must be readable");
        self.reader_probes_passed += 1;
        let cold1 = cold_genesis_replay(
            self.genesis_hash,
            self.activation_height,
            &self.canonical_chain,
            &mut self.scratch_32m,
        );
        assert_matches_cold_replay(self.seed, "initial_publish", &view1, &cold1);
        assert!(view1.disc_map.total_overflow_count >= 2);
    }

    fn run_boundary_step(&mut self, step_idx: usize, boundary: CrashBoundary) {
        let prev_tip = self.canonical_chain.last().expect("non-empty").height;
        let next_tick_target = prev_tip + 4;
        assert!(is_publish_tick(next_tick_target, self.activation_height));
        let mut tick_blocks = Vec::with_capacity(4);
        for offset in 1..=4u32 {
            let force_ov = (offset == 2 && step_idx.is_multiple_of(2))
                .then_some(self.hot_overflow_tag);
            tick_blocks.push(self.prng.generate_mixed_block(
                prev_tip + offset,
                self.fork_id,
                force_ov,
                &mut self.known_keys,
            ));
        }
        match boundary {
            CrashBoundary::MidBlockWalTorn
            | CrashBoundary::MidBlockWalSyncFail
            | CrashBoundary::MidBlockWalEnospc => {
                self.inject_wal_boundary_fault(boundary, &tick_blocks);
            }
            CrashBoundary::MidReorgWalTorn | CrashBoundary::MidReorgWalSyncFail => {
                self.inject_reorg_boundary_fault(boundary, &tick_blocks, next_tick_target);
            }
            CrashBoundary::MidPkiTableWrite
            | CrashBoundary::MidDiscOverflowWrite
            | CrashBoundary::BetweenArtifactsAndManifest
            | CrashBoundary::MidManifestWriteTorn
            | CrashBoundary::PostManifestPreDirSync => {
                self.inject_publish_boundary_fault(boundary, &tick_blocks);
            }
        }
        assert!(self.publisher.is_poisoned());
        self.crash_reboot_and_verify(boundary);
    }

    fn inject_wal_boundary_fault(&mut self, boundary: CrashBoundary, tick_blocks: &[SimBlock]) {
        assert!(tick_blocks.len() == 4);
        for blk in &tick_blocks[..2] {
            self.canonical_chain.push(blk.clone());
            self.publisher.ingest_block(&mut self.store, blk).expect("pre-crash");
        }
        let crash_blk = &tick_blocks[2];
        self.canonical_chain.push(crash_blk.clone());
        match boundary {
            CrashBoundary::MidBlockWalTorn => self.store.arm_write_fault(FaultTrigger {
                path_prefix: WAL_PATH.to_owned(),
                countdown: 0,
                kind: InjectedFaultKind::TornWrite {
                    partial_fraction_pct: 47,
                },
            }),
            CrashBoundary::MidBlockWalSyncFail => self.store.arm_sync_fault(FaultTrigger {
                path_prefix: WAL_PATH.to_owned(),
                countdown: 0,
                kind: InjectedFaultKind::SyncFail {
                    persist_partial_sectors: true,
                },
            }),
            CrashBoundary::MidBlockWalEnospc => self.store.arm_write_fault(FaultTrigger {
                path_prefix: WAL_PATH.to_owned(),
                countdown: 0,
                kind: InjectedFaultKind::Enospc,
            }),
            _ => unreachable!(),
        }
        let _ = self
            .publisher
            .ingest_block(&mut self.store, crash_blk)
            .expect_err("armed WAL fault must trigger");
        self.canonical_chain.push(tick_blocks[3].clone());
        assert!(self.publisher.is_poisoned());
    }

    fn inject_reorg_boundary_fault(
        &mut self,
        boundary: CrashBoundary,
        tick_blocks: &[SimBlock],
        next_tick_target: u32,
    ) {
        assert!(tick_blocks.len() == 4);
        for blk in tick_blocks {
            self.canonical_chain.push(blk.clone());
            self.publisher.ingest_block(&mut self.store, blk).expect("pre-reorg");
        }
        let reorg_depth = self.prng.next_u32_range(2, 3);
        let common_ancestor = next_tick_target - reorg_depth;
        let keep_len = u32_to_usize(common_ancestor - self.activation_height + 1);
        self.canonical_chain.truncate(keep_len);
        self.fork_id += 1;
        for h in (common_ancestor + 1)..=next_tick_target {
            let force_ov = (h == next_tick_target).then_some(self.hot_overflow_tag);
            let replacement =
                self.prng
                    .generate_mixed_block(h, self.fork_id, force_ov, &mut self.known_keys);
            self.canonical_chain.push(replacement);
        }
        self.reorgs_tested += 1;
        match boundary {
            CrashBoundary::MidReorgWalTorn => self.store.arm_write_fault(FaultTrigger {
                path_prefix: WAL_PATH.to_owned(),
                countdown: 0,
                kind: InjectedFaultKind::TornWrite {
                    partial_fraction_pct: 50,
                },
            }),
            CrashBoundary::MidReorgWalSyncFail => self.store.arm_sync_fault(FaultTrigger {
                path_prefix: WAL_PATH.to_owned(),
                countdown: 0,
                kind: InjectedFaultKind::SyncFail {
                    persist_partial_sectors: true,
                },
            }),
            _ => unreachable!(),
        }
        let _ = self
            .publisher
            .reorg_to(&mut self.store, common_ancestor)
            .expect_err("armed reorg fault must trigger");
        assert!(self.publisher.is_poisoned());
    }

    fn inject_publish_boundary_fault(&mut self, boundary: CrashBoundary, tick_blocks: &[SimBlock]) {
        assert!(tick_blocks.len() == 4);
        for blk in tick_blocks {
            self.canonical_chain.push(blk.clone());
            self.publisher.ingest_block(&mut self.store, blk).expect("pre-pub");
        }
        match boundary {
            CrashBoundary::MidPkiTableWrite => self.store.arm_write_fault(FaultTrigger {
                path_prefix: "gen/".to_owned(),
                countdown: 0,
                kind: InjectedFaultKind::TornWrite {
                    partial_fraction_pct: 33,
                },
            }),
            CrashBoundary::MidDiscOverflowWrite => {
                let prefix = format!("gen/{:08}/disc_overflow_", self.publisher.next_generation);
                self.store.arm_write_fault(FaultTrigger {
                    path_prefix: prefix,
                    countdown: 0,
                    kind: InjectedFaultKind::TornWrite {
                        partial_fraction_pct: 61,
                    },
                });
            }
            CrashBoundary::BetweenArtifactsAndManifest => self.store.arm_dir_sync_fault(0),
            CrashBoundary::MidManifestWriteTorn => self.store.arm_write_fault(FaultTrigger {
                path_prefix: "manifest_slot_".to_owned(),
                countdown: 0,
                kind: InjectedFaultKind::TornWrite {
                    partial_fraction_pct: 55,
                },
            }),
            CrashBoundary::PostManifestPreDirSync => self.store.arm_dir_sync_fault(1),
            _ => unreachable!(),
        }
        let _ = self
            .publisher
            .publish_generation(&mut self.store, &mut self.scratch_32m)
            .expect_err("armed publish boundary fault must trigger");
        assert!(self.publisher.is_poisoned());
    }

    fn crash_reboot_and_verify(&mut self, boundary: CrashBoundary) {
        self.store.clear_faults();
        if self.prng.chance(1, 2) {
            self.store.crash_reordered(&mut self.prng);
        } else {
            self.store.crash_drop_unflushed();
        }
        self.crashes_recovered += 1;

        let _ = assert_reader_never_torn(
            self.seed,
            "immediately_after_powercut",
            &mut self.store,
            &mut self.scratch_32m,
        );
        self.reader_probes_passed += 1;

        self.store.arm_read_fault("manifest_slot_", 0);
        let read_res = read_consistent_generation(&mut self.store, &mut self.scratch_32m);
        assert!(matches!(read_res, Err(ReaderError::RetryableIo(_))));
        self.read_faults_handled += 1;
        self.store.clear_faults();

        self.publisher = DurablePublisher::open(
            &mut self.store,
            self.genesis_hash,
            self.activation_height,
            self.dedup_seed,
        )
        .expect("reboot after crash must succeed");
        let _ = self
            .publisher
            .catch_up_to_chain(&mut self.store, &self.canonical_chain, &mut self.scratch_32m)
            .expect("catch-up after crash must succeed")
            .expect("aligned publish tick must emit generation");

        let live = assert_reader_never_torn(
            self.seed,
            "post_recovery_publish",
            &mut self.store,
            &mut self.scratch_32m,
        )
        .expect("recovered generation must be readable");
        self.reader_probes_passed += 1;
        let cold = cold_genesis_replay(
            self.genesis_hash,
            self.activation_height,
            &self.canonical_chain,
            &mut self.scratch_32m,
        );
        assert_matches_cold_replay(self.seed, &format!("boundary_{boundary:?}"), &live, &cold);
    }

    fn verify_capacity_enospc_recovery(&mut self) -> VerifiedPublishedGeneration {
        let cap_now = self.store.total_staged_bytes();
        self.store.set_capacity_bytes(Some(cap_now + 64));
        let extra_h = self.canonical_chain.last().expect("non-empty").height + 1;
        let blk = self
            .prng
            .generate_mixed_block(extra_h, self.fork_id, None, &mut self.known_keys);
        assert!(matches!(
            self.publisher.ingest_block(&mut self.store, &blk),
            Err(StorageError::NoSpace { .. })
        ));
        self.store.clear_faults();
        self.store.crash_drop_unflushed();
        self.crashes_recovered += 1;

        self.publisher = DurablePublisher::open(
            &mut self.store,
            self.genesis_hash,
            self.activation_height,
            self.dedup_seed,
        )
        .expect("reboot after capacity ENOSPC");
        let _ = self
            .publisher
            .catch_up_to_chain(&mut self.store, &self.canonical_chain, &mut self.scratch_32m)
            .expect("catch-up after ENOSPC");

        let final_view = assert_reader_never_torn(
            self.seed,
            "final_verification",
            &mut self.store,
            &mut self.scratch_32m,
        )
        .expect("final generation readable");
        self.reader_probes_passed += 1;
        let final_cold = cold_genesis_replay(
            self.genesis_hash,
            self.activation_height,
            &self.canonical_chain,
            &mut self.scratch_32m,
        );
        assert_matches_cold_replay(self.seed, "final_verification", &final_view, &final_cold);
        final_view
    }
}

/// Runs the full deterministic TigerStyle powercut & crash-consistency simulation for `seed`.
pub fn run_powercut_dst(seed: u64) -> PowercutDstSummary {
    let mut harness = PowercutHarness::new(seed);
    harness.seed_initial_generation();
    for (step_idx, &boundary) in ALL_BOUNDARIES.iter().enumerate() {
        harness.run_boundary_step(step_idx, boundary);
    }
    let final_view = harness.verify_capacity_enospc_recovery();
    let stats = harness.store.stats();
    assert!(stats.torn_writes_injected >= 5);
    assert!(stats.enospc_faults_injected >= 2);
    assert!(stats.sync_faults_injected >= 4);
    assert!(stats.read_faults_injected >= ALL_BOUNDARIES.len() as u64);
    assert!(
        stats.drop_unflushed_crashes + stats.reordered_crashes
            == u64::from(harness.crashes_recovered)
    );
    PowercutDstSummary {
        seed,
        final_height: final_view.manifest.anchor_height,
        reorgs_tested: harness.reorgs_tested,
        crashes_recovered: harness.crashes_recovered,
        reader_probes_passed: harness.reader_probes_passed,
        read_faults_handled: harness.read_faults_handled,
        store_stats: stats,
        final_pki_running_hash: final_view.manifest.pki_running_hash,
        final_disc_running_hash: final_view.manifest.disc_running_hash,
        final_overflow_count: final_view.disc_map.total_overflow_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn powercut_dst_deterministic_replay_identical_across_runs() {
        let a = run_powercut_dst(0xCAFE_BABE_0000_0001);
        let b = run_powercut_dst(0xCAFE_BABE_0000_0001);
        assert_eq!(a, b);
        assert!(a.reorgs_tested >= 2);
        assert!(a.crashes_recovered >= 11);
        assert!(a.final_overflow_count >= 2);
    }

    #[test]
    fn powercut_dst_multi_seed_crash_consistency() {
        let seeds: [u64; 6] = [
            0x0000_0000_0000_0001,
            0x1337_C0DE_DEAD_BEEF,
            0x4952_4F4E_574F_4F44,
            0x9E37_79B9_7F4A_7C15,
            0xA5A5_5A5A_F00D_BAAD,
            0xFFFF_FFFF_0000_0042,
        ];
        let mut saw_drop = false;
        let mut saw_reordered = false;
        for seed in seeds {
            let summary = run_powercut_dst(seed);
            assert!(summary.crashes_recovered >= 11);
            assert!(summary.reorgs_tested >= 2);
            assert!(summary.final_overflow_count >= 2);
            saw_drop |= summary.store_stats.drop_unflushed_crashes > 0;
            saw_reordered |= summary.store_stats.reordered_crashes > 0;
        }
        assert!(saw_drop);
        assert!(saw_reordered);
    }

    #[test]
    fn fault_store_sector_reordering_and_unflushed_drop_semantics() {
        let mut store = FaultStore::new();
        let payload_a = vec![0xAAu8; SECTOR_BYTES * 4];
        store.write_file("a.bin", &payload_a).unwrap();
        store.sync_file("a.bin").unwrap();
        store.sync_dir().unwrap();

        store
            .write_file("a.bin", &vec![0xBBu8; SECTOR_BYTES * 4])
            .unwrap();
        store
            .write_file("b.bin", &vec![0xCCu8; SECTOR_BYTES * 2])
            .unwrap();
        store.crash_drop_unflushed();
        assert_eq!(store.read_file("a.bin").unwrap(), payload_a);
        assert!(matches!(
            store.read_file("b.bin"),
            Err(StorageError::NotFound(_))
        ));

        let mut saw_partial = false;
        for attempt in 0..16u64 {
            let mut sub_prng = DstPrng::new(1_000 + attempt);
            store
                .write_file("a.bin", &vec![0xDDu8; SECTOR_BYTES * 8])
                .unwrap();
            store.crash_reordered(&mut sub_prng);
            let surviving = store.read_file("a.bin").unwrap();
            if surviving != payload_a && surviving != vec![0xDDu8; SECTOR_BYTES * 8] {
                saw_partial = true;
                break;
            }
            store.write_file("a.bin", &payload_a).unwrap();
            store.sync_file("a.bin").unwrap();
        }
        assert!(saw_partial, "reordered crash must produce partial sectors");
    }
}
