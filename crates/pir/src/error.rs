//! Explicit error types for ZIP-XXXX PIR table preparation, HTTP query serving, and wallet client.

use ironwood_pki_protocol::ProtocolError;
use thiserror::Error;

/// Operating errors returned by `ironwood-pki-pir` table, server, and client components.
///
/// Programming bugs and internal invariant violations panic via `assert!`; every expected
/// runtime, network, untrusted-input, or backpressure failure is represented explicitly here.
#[derive(Clone, Eq, PartialEq, Debug, Error)]
pub enum PirError {
    /// Underlying ZIP-XXXX protocol validation failure (padding, FIPS 203, digest, map, etc.).
    #[error("protocol validation failed: {0}")]
    Protocol(#[from] ProtocolError),

    /// Raw PIR data table byte slice length did not equal `TABLE_BYTES` (32 MiB).
    #[error("invalid PIR table length: expected {expected_bytes} B, got {actual_bytes} B")]
    InvalidRowsLength {
        expected_bytes: u32,
        actual_bytes: u64,
    },

    /// Public setup bytes length did not equal `P8_PUBLIC_SETUP_BYTES` (`45,056 B`).
    #[error("invalid public setup length: expected {expected_bytes} B, got {actual_bytes} B")]
    InvalidPublicSetupLength {
        expected_bytes: u32,
        actual_bytes: u64,
    },

    /// Query request or reply frame failed magic, header, or exact-length checks.
    #[error("invalid PIR query frame: {reason}")]
    InvalidQueryFrame { reason: &'static str },

    /// Query HTTP body exceeded the static framing limit (`P8_QUERY_REQUEST_BYTES`).
    #[error("query payload too large: max {max_bytes} B, got {actual_bytes} B")]
    PayloadTooLarge { max_bytes: u32, actual_bytes: u64 },

    /// Underlying PIR cryptographic engine error (table prep, query parse, evaluate, or decrypt).
    #[error("PIR engine error: {reason}")]
    Engine { reason: String },

    /// Publication attempted to mutate a `"final"` table's `rows_sha256`, `public_sha256`,
    /// `session_id`, `entries_count`, or revert its state (Invariant I5 violation).
    #[error("attempted mutation of finalized table {table_index} (Invariant I5)")]
    FinalTableMutation { table_index: u32 },

    /// Publication required more tables than the host's startup `data_tables_capacity_max`.
    #[error(
        "table count {required_tables_count} exceeds host capacity {capacity_tables_max}"
    )]
    CapacityExceeded {
        capacity_tables_max: u32,
        required_tables_count: u32,
    },

    /// Invalid host configuration provided at startup.
    #[error("invalid query host configuration: {reason}")]
    InvalidConfig { reason: &'static str },

    /// Table raw rows digest did not match the expected `rows_sha256`.
    #[error("table rows_sha256 mismatch for table {table_index}")]
    RowsDigestMismatch { table_index: u32 },

    /// Public setup bytes did not match the map's `public_sha256`.
    #[error("public setup SHA-256 mismatch for session")]
    PublicSetupDigestMismatch,

    /// Requested session is not served by the host's 2-slot publication ring (`HTTP 409`).
    #[error("stale routing: session not served by active or previous publication")]
    StaleRouting { map_sha256: Option<[u8; 32]> },

    /// Query host is catching up or has not yet loaded a valid publication (`HTTP 503`).
    #[error("query host temporarily unavailable (catching up or not ready)")]
    ServiceUnavailable,

    /// Query host concurrency semaphore (`QUERY_CONCURRENCY_MAX = 16`) is saturated (`HTTP 429`).
    #[error("query host overloaded (concurrency limit reached)")]
    TooManyRequests,

    /// Queried `rank_index` is not yet confirmed in the map's `total_entries_count`.
    #[error(
        "rank_index {rank_index} not yet confirmed (total_entries_count={total_entries_count})"
    )]
    RankNotConfirmed {
        rank_index: u32,
        total_entries_count: u32,
    },

    /// Computed `table_index` was not found in the validated map document.
    #[error("table_index {table_index} missing from map")]
    TableNotFound { table_index: u32 },

    /// Unexpected HTTP response status from query host.
    #[error("unexpected HTTP status {status}: {message}")]
    HttpStatus { status: u16, message: String },

    /// Network, I/O, or OS entropy transport error.
    #[error("transport failure: {reason}")]
    Transport { reason: String },
}
