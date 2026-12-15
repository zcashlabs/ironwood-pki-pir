//! Direct-addressed PIR slot coordinates, `DataEntry` (`1,220 B`), and `8,192 B` row codec.

use crate::constants::{
    DATA_ENTRY_BYTES, DATA_ROW_ENTRIES_BYTES, DATA_ROW_ENTRIES_COUNT_MAX, DATA_ROW_PADDING_BYTES,
    DATA_TABLE_ENTRIES_COUNT_MAX, DIGEST_BYTES, KEY_BYTES, RANK_INDEX_BYTES, ROW_BYTES,
    TABLE_BYTES, TABLE_ROWS_COUNT,
};
use crate::error::ProtocolError;
use crate::math::{div_floor_u32, u32_to_usize};
use crate::types::{EncapsulationKey, KeyDigest, is_valid_fips203_ek_bytes};

/// Physical PIR coordinates directly derived from a canonical `rank_index` (ZIP-XXXX §5.2).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct SlotAddress {
    pub table_index: u32,
    pub row_index: u32,
    pub slot_index: u32,
}

impl SlotAddress {
    /// Computes `(table_index, row_index, slot_index)` directly from `rank_index` via `div_floor`.
    pub fn from_rank(rank_index: u32) -> Self {
        let table_index = div_floor_u32(rank_index, DATA_TABLE_ENTRIES_COUNT_MAX);
        let rank_in_table = rank_index % DATA_TABLE_ENTRIES_COUNT_MAX;
        let row_index = div_floor_u32(rank_in_table, DATA_ROW_ENTRIES_COUNT_MAX);
        let slot_index = rank_in_table % DATA_ROW_ENTRIES_COUNT_MAX;

        assert!(row_index < TABLE_ROWS_COUNT);
        assert!(slot_index < DATA_ROW_ENTRIES_COUNT_MAX);

        let address = Self {
            table_index,
            row_index,
            slot_index,
        };
        assert!(address.to_rank() == Some(rank_index));
        address
    }

    /// Reconstructs the canonical `rank_index`, returning `None` if bounds are invalid or overflow.
    pub fn to_rank(&self) -> Option<u32> {
        if self.row_index >= TABLE_ROWS_COUNT || self.slot_index >= DATA_ROW_ENTRIES_COUNT_MAX {
            return None;
        }
        let rank_u64 = u64::from(self.table_index) * u64::from(DATA_TABLE_ENTRIES_COUNT_MAX)
            + u64::from(self.row_index) * u64::from(DATA_ROW_ENTRIES_COUNT_MAX)
            + u64::from(self.slot_index);
        let rank_u32 = u32::try_from(rank_u64).ok()?;
        assert!(div_floor_u32(rank_u32, DATA_TABLE_ENTRIES_COUNT_MAX) == self.table_index);
        assert!(rank_u32 % DATA_ROW_ENTRIES_COUNT_MAX == self.slot_index);
        Some(rank_u32)
    }

    /// Reconstructs the canonical `rank_index`, returning `ProtocolError::InvalidSlotAddress` on
    /// out-of-range coordinates or `u32` overflow.
    pub fn to_rank_checked(&self) -> Result<u32, ProtocolError> {
        match self.to_rank() {
            Some(rank_index) => {
                assert!(self.row_index < TABLE_ROWS_COUNT);
                assert!(self.slot_index < DATA_ROW_ENTRIES_COUNT_MAX);
                Ok(rank_index)
            }
            None => Err(ProtocolError::InvalidSlotAddress {
                table_index: self.table_index,
                row_index: self.row_index,
                slot_index: self.slot_index,
            }),
        }
    }
}

/// Computes the exact number of occupied slots (`0..=6`) in `row_index` for a table with
/// `table_entries_count` entries.
pub fn row_occupied_slots_count(table_entries_count: u32, row_index: u32) -> u32 {
    assert!(table_entries_count <= DATA_TABLE_ENTRIES_COUNT_MAX);
    assert!(row_index < TABLE_ROWS_COUNT);

    let row_start_entry = row_index * DATA_ROW_ENTRIES_COUNT_MAX;
    let occupied = if table_entries_count <= row_start_entry {
        0
    } else {
        let remaining = table_entries_count - row_start_entry;
        remaining.min(DATA_ROW_ENTRIES_COUNT_MAX)
    };

    assert!(occupied <= DATA_ROW_ENTRIES_COUNT_MAX);
    if occupied > 0 {
        assert!(row_start_entry + occupied <= table_entries_count);
    }
    occupied
}

/// Self-verifying 1,220-byte PIR data entry: `digest(32) || ek(1184) || rank_index(u32 LE, 4)`.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct DataEntry {
    pub digest: KeyDigest,
    pub ek: EncapsulationKey,
    pub rank_index: u32,
}

impl DataEntry {
    /// Constructs a self-verifying `DataEntry` by computing its network-scoped `KeyDigest`.
    pub fn new(genesis_hash: &[u8; 32], ek: EncapsulationKey, rank_index: u32) -> Self {
        assert!(is_valid_fips203_ek_bytes(ek.as_bytes()));
        let digest = ek.digest(genesis_hash);
        assert!(digest == KeyDigest::compute(genesis_hash, &ek));
        Self {
            digest,
            ek,
            rank_index,
        }
    }

    /// Encodes this entry into a fixed 1,220-byte slot buffer.
    pub fn encode_into(&self, out: &mut [u8; DATA_ENTRY_BYTES as usize]) {
        let dig_end = u32_to_usize(DIGEST_BYTES);
        let key_end = u32_to_usize(DIGEST_BYTES + KEY_BYTES);
        let total = u32_to_usize(DATA_ENTRY_BYTES);
        assert!(key_end + u32_to_usize(RANK_INDEX_BYTES) == total);
        assert!(is_valid_fips203_ek_bytes(self.ek.as_bytes()));

        out[0..dig_end].copy_from_slice(self.digest.as_bytes());
        out[dig_end..key_end].copy_from_slice(self.ek.as_bytes());
        out[key_end..total].copy_from_slice(&self.rank_index.to_le_bytes());

        assert!(
            u32::from_le_bytes([out[key_end], out[key_end + 1], out[key_end + 2], out[key_end + 3]])
                == self.rank_index
        );
    }

    /// Encodes this entry into an owned 1,220-byte array.
    pub fn to_bytes(&self) -> [u8; DATA_ENTRY_BYTES as usize] {
        let mut out = [0u8; DATA_ENTRY_BYTES as usize];
        self.encode_into(&mut out);
        assert!(out[0..u32_to_usize(DIGEST_BYTES)] == *self.digest.as_bytes());
        assert!(out.len() == u32_to_usize(DATA_ENTRY_BYTES));
        out
    }

    /// Decodes a 1,220-byte slot and enforces invariants I2 (`rank_index`) and I4 (FIPS 203 +
    /// `KeyDigest` commitment).
    pub fn decode_verified(
        bytes: &[u8; DATA_ENTRY_BYTES as usize],
        genesis_hash: &[u8; 32],
        expected_rank_index: u32,
    ) -> Result<Self, ProtocolError> {
        let dig_end = u32_to_usize(DIGEST_BYTES);
        let key_end = u32_to_usize(DIGEST_BYTES + KEY_BYTES);
        let total = u32_to_usize(DATA_ENTRY_BYTES);
        assert!(bytes.len() == total);
        assert!(key_end + u32_to_usize(RANK_INDEX_BYTES) == total);

        let mut digest_bytes = [0u8; DIGEST_BYTES as usize];
        let mut ek_bytes = [0u8; KEY_BYTES as usize];
        let mut rank_le = [0u8; RANK_INDEX_BYTES as usize];
        digest_bytes.copy_from_slice(&bytes[0..dig_end]);
        ek_bytes.copy_from_slice(&bytes[dig_end..key_end]);
        rank_le.copy_from_slice(&bytes[key_end..total]);

        let actual_rank_index = u32::from_le_bytes(rank_le);
        if actual_rank_index != expected_rank_index {
            return Err(ProtocolError::RankIndexMismatch {
                expected_rank_index,
                actual_rank_index,
            });
        }

        let ek = EncapsulationKey::from_bytes(ek_bytes)?;
        let digest = KeyDigest::from_bytes(digest_bytes);
        let computed = ek.digest(genesis_hash);
        if computed != digest {
            return Err(ProtocolError::DigestMismatch {
                context: "DataEntry::decode_verified",
            });
        }

        Ok(Self {
            digest,
            ek,
            rank_index: actual_rank_index,
        })
    }
}

/// Writes one verified entry directly into `slot_index` of an 8,192-byte row buffer.
///
/// Enforces paired producer assertions I2 (`rank_index`) and I4 (FIPS 203 + digest match).
pub fn write_data_entry_slot(
    row_out: &mut [u8; ROW_BYTES as usize],
    table_index: u32,
    row_index: u32,
    slot_index: u32,
    digest: &KeyDigest,
    ek: &EncapsulationKey,
    genesis_hash: &[u8; 32],
) {
    assert!(row_index < TABLE_ROWS_COUNT);
    assert!(slot_index < DATA_ROW_ENTRIES_COUNT_MAX);
    assert!(is_valid_fips203_ek_bytes(ek.as_bytes()));
    assert!(ek.digest(genesis_hash) == *digest);

    let address = SlotAddress {
        table_index,
        row_index,
        slot_index,
    };
    let rank_index = address
        .to_rank()
        .expect("slot address rank_index must fit in u32");

    let start = u32_to_usize(slot_index * DATA_ENTRY_BYTES);
    let end = start + u32_to_usize(DATA_ENTRY_BYTES);
    assert!(end <= u32_to_usize(DATA_ROW_ENTRIES_BYTES));

    let slot_buf: &mut [u8; DATA_ENTRY_BYTES as usize] = (&mut row_out[start..end])
        .try_into()
        .expect("slot slice equals DATA_ENTRY_BYTES");
    let dig_end = u32_to_usize(DIGEST_BYTES);
    let key_end = u32_to_usize(DIGEST_BYTES + KEY_BYTES);
    slot_buf[0..dig_end].copy_from_slice(digest.as_bytes());
    slot_buf[dig_end..key_end].copy_from_slice(ek.as_bytes());
    slot_buf[key_end..u32_to_usize(DATA_ENTRY_BYTES)].copy_from_slice(&rank_index.to_le_bytes());
}

/// Encodes `0..=6` entries into a canonical 8,192-byte PIR row with strict `0x00` padding.
///
/// Enforces producer invariants I2 (`rank_index`), I3 (strict zero padding on unused slots and
/// trailing 872 bytes), and I4 (FIPS 203 + digest integrity).
pub fn encode_data_row(
    row_out: &mut [u8; ROW_BYTES as usize],
    table_index: u32,
    row_index: u32,
    entries: &[DataEntry],
    genesis_hash: &[u8; 32],
) {
    assert!(row_index < TABLE_ROWS_COUNT);
    assert!(entries.len() <= u32_to_usize(DATA_ROW_ENTRIES_COUNT_MAX));

    // Zero the entire row up front to make buffer bleeds impossible.
    row_out.fill(0u8);

    let occupied_slots_count = entries.len() as u32;
    for (slot_idx_usize, entry) in entries.iter().enumerate() {
        let slot_index = slot_idx_usize as u32;
        let expected_rank = SlotAddress {
            table_index,
            row_index,
            slot_index,
        }
        .to_rank()
        .expect("row slot address rank_index must fit in u32");

        assert!(entry.rank_index == expected_rank);
        assert!(entry.ek.digest(genesis_hash) == entry.digest);

        let start = u32_to_usize(slot_index * DATA_ENTRY_BYTES);
        let end = start + u32_to_usize(DATA_ENTRY_BYTES);
        let slot_buf: &mut [u8; DATA_ENTRY_BYTES as usize] = (&mut row_out[start..end])
            .try_into()
            .expect("slot slice equals DATA_ENTRY_BYTES");
        entry.encode_into(slot_buf);
    }

    // Negative-space postcondition assertion (Invariant I3).
    assert!(verify_row_zero_padding(row_out, occupied_slots_count).is_ok());
}

/// Verifies negative-space Invariant I3 on one 8,192-byte PIR row:
/// every unoccupied slot (`occupied_slots_count..6`) AND trailing padding bytes `7,320..8,192`
/// MUST be strictly `0x00`.
pub fn verify_row_zero_padding(
    row: &[u8; ROW_BYTES as usize],
    occupied_slots_count: u32,
) -> Result<(), ProtocolError> {
    const { assert!(DATA_ROW_ENTRIES_BYTES + DATA_ROW_PADDING_BYTES == ROW_BYTES) };
    assert!(occupied_slots_count <= DATA_ROW_ENTRIES_COUNT_MAX);

    let zero_start = occupied_slots_count * DATA_ENTRY_BYTES;
    assert!(zero_start <= DATA_ROW_ENTRIES_BYTES);

    for byte_offset in zero_start..ROW_BYTES {
        let byte_value = row[u32_to_usize(byte_offset)];
        if byte_value != 0u8 {
            return Err(ProtocolError::NonZeroPadding {
                byte_offset,
                byte_value,
            });
        }
    }
    Ok(())
}

/// Verifies negative-space Invariant I3 across an entire 32 MiB (`4,096 × 8,192 B`) PIR table.
///
/// Used on both producer (before computing `rows_sha256`) and consumer (on table load) paths.
pub fn verify_table_zero_padding(
    table_bytes: &[u8],
    table_entries_count: u32,
) -> Result<(), ProtocolError> {
    if table_bytes.len() != u32_to_usize(TABLE_BYTES) {
        return Err(ProtocolError::InvalidLength {
            context: "PIR data table",
            expected_bytes: TABLE_BYTES,
            actual_bytes: table_bytes.len() as u64,
        });
    }
    if table_entries_count > DATA_TABLE_ENTRIES_COUNT_MAX {
        return Err(ProtocolError::InvalidTableEntriesCount {
            entries_count: table_entries_count,
        });
    }

    let row_len = u32_to_usize(ROW_BYTES);
    assert!(table_bytes.len() == u32_to_usize(TABLE_ROWS_COUNT) * row_len);

    for row_index in 0..TABLE_ROWS_COUNT {
        let start = u32_to_usize(row_index) * row_len;
        let row: &[u8; ROW_BYTES as usize] = table_bytes[start..(start + row_len)]
            .try_into()
            .expect("row slice equals ROW_BYTES");
        let occupied = row_occupied_slots_count(table_entries_count, row_index);
        verify_row_zero_padding(row, occupied)?;
    }

    const {
        assert!(TABLE_ROWS_COUNT * DATA_ROW_ENTRIES_COUNT_MAX == DATA_TABLE_ENTRIES_COUNT_MAX)
    };
    Ok(())
}

/// Decodes and fully authenticates one queried entry from a decrypted 8,192-byte PIR row
/// (ZIP-XXXX §6.1 step 6).
///
/// Checks Invariants I2 (`rank_index`), I3 (strict `0x00` padding on unused slots and trailing
/// 872 bytes), and I4 (FIPS 203 modulus check + `SHA-256` digest match against `expected_digest`).
pub fn decode_row_entry(
    row: &[u8; ROW_BYTES as usize],
    genesis_hash: &[u8; 32],
    table_entries_count: u32,
    address: SlotAddress,
    expected_digest: &KeyDigest,
) -> Result<DataEntry, ProtocolError> {
    if table_entries_count > DATA_TABLE_ENTRIES_COUNT_MAX {
        return Err(ProtocolError::InvalidTableEntriesCount {
            entries_count: table_entries_count,
        });
    }
    let expected_rank_index = address.to_rank_checked()?;
    assert!(address.row_index < TABLE_ROWS_COUNT);
    assert!(address.slot_index < DATA_ROW_ENTRIES_COUNT_MAX);

    let occupied_slots_count = row_occupied_slots_count(table_entries_count, address.row_index);
    if address.slot_index >= occupied_slots_count {
        return Err(ProtocolError::SlotUnoccupied {
            slot_index: address.slot_index,
            occupied_slots_count,
        });
    }

    verify_row_zero_padding(row, occupied_slots_count)?;

    let start = u32_to_usize(address.slot_index * DATA_ENTRY_BYTES);
    let end = start + u32_to_usize(DATA_ENTRY_BYTES);
    let slot_bytes: &[u8; DATA_ENTRY_BYTES as usize] = row[start..end]
        .try_into()
        .expect("slot slice equals DATA_ENTRY_BYTES");

    let entry = DataEntry::decode_verified(slot_bytes, genesis_hash, expected_rank_index)?;
    if entry.digest != *expected_digest {
        return Err(ProtocolError::DigestMismatch {
            context: "decode_row_entry expected_digest",
        });
    }

    assert!(entry.rank_index == expected_rank_index);
    assert!(entry.digest == *expected_digest);
    Ok(entry)
}

/// Decoded contents of all occupied slots in one verified 8,192-byte PIR row.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct DecodedRow {
    occupied_slots_count: u32,
    entries: [Option<DataEntry>; DATA_ROW_ENTRIES_COUNT_MAX as usize],
}

impl DecodedRow {
    /// Returns the number of occupied entries decoded from the row (`0..=6`).
    #[inline]
    pub fn occupied_slots_count(&self) -> u32 {
        assert!(self.occupied_slots_count <= DATA_ROW_ENTRIES_COUNT_MAX);
        assert!(
            self.entries[u32_to_usize(self.occupied_slots_count)..]
                .iter()
                .all(Option::is_none)
        );
        self.occupied_slots_count
    }

    /// Returns the decoded `DataEntry` at `slot_index` if occupied.
    pub fn entry(&self, slot_index: u32) -> Option<&DataEntry> {
        assert!(self.occupied_slots_count <= DATA_ROW_ENTRIES_COUNT_MAX);
        if slot_index < self.occupied_slots_count {
            let entry = self.entries[u32_to_usize(slot_index)].as_ref();
            assert!(entry.is_some());
            entry
        } else {
            None
        }
    }
}

/// Decodes and verifies all occupied entries and zero padding in an 8,192-byte PIR row.
pub fn decode_data_row(
    row: &[u8; ROW_BYTES as usize],
    genesis_hash: &[u8; 32],
    table_index: u32,
    row_index: u32,
    occupied_slots_count: u32,
) -> Result<DecodedRow, ProtocolError> {
    if row_index >= TABLE_ROWS_COUNT {
        return Err(ProtocolError::InvalidSlotAddress {
            table_index,
            row_index,
            slot_index: 0,
        });
    }
    if occupied_slots_count > DATA_ROW_ENTRIES_COUNT_MAX {
        return Err(ProtocolError::InvalidSlotAddress {
            table_index,
            row_index,
            slot_index: occupied_slots_count,
        });
    }

    verify_row_zero_padding(row, occupied_slots_count)?;

    let mut entries: [Option<DataEntry>; DATA_ROW_ENTRIES_COUNT_MAX as usize] =
        std::array::from_fn(|_| None);

    for slot_index in 0..occupied_slots_count {
        let address = SlotAddress {
            table_index,
            row_index,
            slot_index,
        };
        let expected_rank_index = address.to_rank_checked()?;
        let start = u32_to_usize(slot_index * DATA_ENTRY_BYTES);
        let end = start + u32_to_usize(DATA_ENTRY_BYTES);
        let slot_bytes: &[u8; DATA_ENTRY_BYTES as usize] = row[start..end]
            .try_into()
            .expect("slot slice equals DATA_ENTRY_BYTES");
        let entry = DataEntry::decode_verified(slot_bytes, genesis_hash, expected_rank_index)?;
        entries[u32_to_usize(slot_index)] = Some(entry);
    }

    assert!(entries[u32_to_usize(occupied_slots_count)..].iter().all(Option::is_none));
    assert!(entries[..u32_to_usize(occupied_slots_count)].iter().all(Option::is_some));
    Ok(DecodedRow {
        occupied_slots_count,
        entries,
    })
}
