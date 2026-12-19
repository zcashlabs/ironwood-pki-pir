//! ZIP-XXXX & NU9 wire protocol, compile-time bounds, per-action `ZKR1` registration codec,
//! `ZKD1` payment discovery codec, direct-addressed `8,192 B` PIR row codecs, and canonical
//! `/registry/v1/map` types for Ironwood ML-KEM PKI PIR.

/// Compile-time assertion enforcing protocol constants, wire sizes, and geometry invariants.
#[macro_export]
macro_rules! const_assert {
    ($cond:expr $(,)?) => {
        const _: () = assert!($cond);
    };
}

pub mod action;
pub mod constants;
pub mod delivery;
pub mod discovery;
pub mod error;
pub mod hex32;
pub mod map;
pub mod math;
pub mod table;
pub mod types;

#[cfg(test)]
mod tests;

pub use action::{
    EncapsulationKeyRef, RegistrationActionOutcome, RegistrationMalformedReason,
    encode_registration_action, encode_registration_action_into, parse_registration_action,
    sorted_distinct_registration_order,
};
pub use constants::{
    ACTION_OPAQUE_BYTES_MAX, BLOCK_OPAQUE_BYTES_MAX, BLOCK_STATE_RING_SLOTS_COUNT,
    BUNDLE_REGISTRATION_ACTIONS_MAX, CHANNEL_TAG_DOMAIN, CONFIRMATION_DEPTH_BLOCKS,
    DATA_ENTRY_BYTES, DATA_ROW_ENTRIES_BYTES, DATA_ROW_ENTRIES_COUNT_MAX, DATA_ROW_PADDING_BYTES,
    DATA_TABLE_ENTRIES_COUNT_MAX, DEDUP_PROBE_STEPS_MAX, DELIVERY_DIGEST_PERSONALIZATION,
    DELIVERY_ENTRY_HASH_PERSONALIZATION,
    DIGEST_BYTES, DISCOVERY_ACTION_BYTES, DISCOVERY_COORD_BYTES, DISCOVERY_ENTRY_BYTES,
    DISCOVERY_HINT_BYTES, DISCOVERY_METADATA_BYTES, DISCOVERY_OVERFLOW_BYTES_MAX,
    DISCOVERY_PROTOCOL_ID, DISCOVERY_ROW_DOMAIN, DISCOVERY_ROW_ENTRIES_BYTES,
    DISCOVERY_ROW_ENTRIES_COUNT_MAX, DISCOVERY_ROW_PADDING_BYTES, DISCOVERY_SESSION_ID_DOMAIN,
    DISCOVERY_SPAN_BLOCKS_MAX, DISCOVERY_SPAN_ENTRIES_HARD_MAX, DISCOVERY_SPAN_ENTRIES_TARGET,
    DISCOVERY_TAG_BYTES, DIVERSIFIER_BYTES, FINALITY_DEPTH_BLOCKS, FIRST_CONTACT_TAG_DOMAIN,
    IRONWOOD_BUNDLE_TYPE, IRONWOOD_DELIVERY_VARIANT_REGTEST, KEM_CIPHERTEXT_BYTES,
    KEM_KEY_DERIVATION_PERSONALIZATION, KEM_ROOT_DERIVATION_PERSONALIZATION,
    KEM_SHARED_SECRET_BYTES, KEY_BYTES, KEY_DIGEST_DOMAIN, MAX_DELIVERY_LEN,
    MAX_OPAQUE_PAYLOAD_LEN, ML_KEM_768_COEFFS_COUNT, ML_KEM_768_POLY_BYTES,
    ML_KEM_768_POLYS_COUNT, ML_KEM_768_SEED_BYTES, ML_KEM_1024_KEY_BYTES, ML_KEM_MODULUS_Q,
    ML_KEM_POLY_COEFFS_COUNT, MUTABLE_TABLES_DIFF_MAX, NU9_BRANCH_ID_REGTEST,
    P8_PUBLIC_SETUP_BYTES, P8_QUERY_REPLY_BYTES, P8_QUERY_REQUEST_BYTES, PK_D_BYTES, PROFILE_ID,
    PROTOCOL_ID, PUBLICATIONS_RETAINED_COUNT, PUBLISH_INTERVAL_BLOCKS, QUERY_CONCURRENCY_MAX,
    RANK_INDEX_BYTES, RECEIVER_BYTES, REGISTRATION_ACTION_BYTES, REGISTRATION_HEADER_BYTES,
    REGISTRATION_MAGIC, REPLAY_BLOCKS_PER_TICK_MAX, ROW_BYTES, RUNNING_HASH_DOMAIN,
    SESSION_ID_DOMAIN, SHORT_RECEIVER_BYTES, TABLE_BYTES, TABLE_ROWS_COUNT,
    ZIP218_BLOCK_ACTIONS_MAX, ZIP218_BLOCK_DELIVERY_BYTES_MAX, ZIP317_DELIVERY_CHUNK_BYTES,
    ZIP317_MARGINAL_FEE_ZAT, ZIP317_OPAQUE_PAYLOAD_CHUNK_BYTES,
};
pub use delivery::{
    delivery_entry_hash, encode_delivery_compact_size, ironwood_delivery_digest,
    ironwood_delivery_digest_from_entries, verify_delivery_entry_against_digest,
    zip317_delivery_logical_actions, zip317_opaque_payload_logical_actions,
    zip317_registration_bundle_fee_zat,
};
pub use discovery::{
    DecodedDiscoveryRow, DiscoveryActionOutcome, DiscoveryEntry, DiscoveryPayloadRef, DiscoveryTag,
    KemDerivationScope, channel_tag, decode_discovery_overflow, decode_discovery_row,
    derive_account_kem_root, derive_diversified_kem_seed, discovery_row_index,
    discovery_session_id, encode_discovery_action, encode_discovery_action_into,
    encode_discovery_overflow, encode_discovery_row, encode_opaque_payload_with_filler,
    first_contact_tag, is_discovery_span_sealed, parse_discovery_action,
    verify_discovery_row_zero_padding, verify_discovery_table_zero_padding,
};
pub use error::ProtocolError;
pub use map::{
    MapDocument, MapDocumentParams, TableDescriptor, TableState, is_publish_tick,
    latest_publish_anchor,
};
pub use math::{
    div_ceil_u32, div_exact_u32, div_floor_u32, u32_to_usize, usize_to_u32,
};
pub use table::{
    DataEntry, DecodedRow, SlotAddress, decode_data_row, decode_row_entry, encode_data_row,
    row_occupied_slots_count, verify_row_zero_padding, verify_table_zero_padding,
    write_data_entry_slot,
};
pub use types::{
    EncapsulationKey, KeyDigest, SessionId, ShortReceiver, is_valid_fips203_ek_bytes,
    running_hash_initial, running_hash_update, sha256_bytes, validate_fips203_ek_bytes,
};
