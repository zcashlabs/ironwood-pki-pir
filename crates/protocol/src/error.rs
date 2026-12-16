//! Operating error types for untrusted wire inputs, rows, and map documents.

use thiserror::Error;

/// Recoverable operating errors raised when validating untrusted protocol data.
///
/// Programmer invariant violations use assertions; untrusted chain, network, or disk data
/// always surfaces as a `ProtocolError`.
#[derive(Clone, Eq, PartialEq, Debug, Error)]
pub enum ProtocolError {
    /// Byte slice length did not match the expected fixed protocol size.
    #[error("invalid length for {context}: expected {expected_bytes} bytes, got {actual_bytes}")]
    InvalidLength {
        context: &'static str,
        expected_bytes: u32,
        actual_bytes: u64,
    },

    /// ML-KEM-768 encapsulation key failed the FIPS 203 §7.2 modulus check (`coeff >= 3,329`).
    #[error(
        "invalid ML-KEM-768 encapsulation key: coefficient {coeff_index} is {coeff_value} >= 3329"
    )]
    InvalidMlKemModulus { coeff_index: u32, coeff_value: u16 },

    /// Registration batch received zero keys or more than `BUNDLE_REGISTRATION_ACTIONS_MAX` keys.
    #[error("invalid registration bundle count: {actions_count} (must be 1..=8)")]
    InvalidBundleActionCount { actions_count: u64 },

    /// Canonical sorted registration bundle contained duplicate key digests.
    #[error("duplicate key digest at registration action index {duplicate_index}")]
    DuplicateRegistrationKey { duplicate_index: u32 },

    /// Canonical lowercase hexadecimal decoding failed.
    #[error("invalid canonical hex string for {context}")]
    InvalidHex { context: &'static str },

    /// Direct-addressed slot coordinates overflowed `u32` rank range or exceeded table bounds.
    #[error("invalid slot address: table={table_index}, row={row_index}, slot={slot_index}")]
    InvalidSlotAddress {
        table_index: u32,
        row_index: u32,
        slot_index: u32,
    },

    /// Requested slot index is unoccupied according to `table.entries_count`.
    #[error("slot {slot_index} is unoccupied (row has {occupied_slots_count} occupied slots)")]
    SlotUnoccupied {
        slot_index: u32,
        occupied_slots_count: u32,
    },

    /// Negative-space check failed: unused slot or trailing row padding contained a non-zero byte.
    #[error("non-zero padding byte 0x{byte_value:02x} at row byte offset {byte_offset}")]
    NonZeroPadding { byte_offset: u32, byte_value: u8 },

    /// Table row check failed: table byte buffer or entry count violated geometry invariants.
    #[error("invalid table entries count {entries_count} (max 24576)")]
    InvalidTableEntriesCount { entries_count: u32 },

    /// Discovery row count exceeded `DISCOVERY_ROW_ENTRIES_COUNT_MAX` (`7`).
    #[error("invalid discovery row entries count {entries_count} (max 7)")]
    InvalidDiscoveryRowCount { entries_count: u32 },

    /// Entry `rank_index` did not match its direct-addressed `(table, row, slot)` position (I2).
    #[error("rank index mismatch: expected {expected_rank_index}, found {actual_rank_index}")]
    RankIndexMismatch {
        expected_rank_index: u32,
        actual_rank_index: u32,
    },

    /// Entry digest did not match `SHA-256(domain || genesis_hash || ek)` or expected digest (I4).
    #[error("key digest mismatch during {context}")]
    DigestMismatch { context: &'static str },

    /// Canonical map JSON failed deserialization or `X-Map-Sha256` verification.
    #[error("invalid map document JSON: {reason}")]
    InvalidMapJson { reason: String },

    /// Map document violated a structural or protocol invariant (I1–I6).
    #[error("invalid map invariant: {reason}")]
    InvalidMapInvariant { reason: &'static str },

    /// Map document failed genesis hash, anchor hash, or 4-block tick freshness validation.
    #[error("stale or mismatched map document: {reason}")]
    MapFreshnessError { reason: &'static str },

    /// NU9 Ironwood delivery length violated `1 <= delivery_len <= MAX_DELIVERY_LEN`.
    #[error("invalid NU9 delivery length {delivery_len} (must be 1..=2048)")]
    InvalidDeliveryLength { delivery_len: u32 },

    /// NU9 Ironwood delivery bundle contained zero actions or mismatched entry lengths.
    #[error("invalid NU9 delivery bundle: {reason}")]
    InvalidDeliveryBundle { reason: &'static str },
}
