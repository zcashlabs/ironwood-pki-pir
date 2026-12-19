//! Protocol constants, domain separators, and mandatory compile-time bounds for
//! Ironwood ML-KEM PKI PIR and Payment Discovery PIR aligned with NU9
//! *Opaque Action Payloads for Ironwood* (`vOpaquePayloads`, `opaquePayloadLen`).

// --- Cryptographic & wire sizes (bytes) ---

/// FIPS 203 ML-KEM-768 encapsulation key length in bytes (`384 * 3 + 32`).
pub const KEY_BYTES: u32 = 1_184;
/// FIPS 203 ML-KEM-1024 encapsulation key length in bytes (`384 * 4 + 32`, for future-proofing).
pub const ML_KEM_1024_KEY_BYTES: u32 = 1_568;
/// FIPS 203 ML-KEM-768 ciphertext length in bytes.
pub const KEM_CIPHERTEXT_BYTES: u32 = 1_088;
/// FIPS 203 ML-KEM shared secret length in bytes.
pub const KEM_SHARED_SECRET_BYTES: u32 = 32;
/// Ironwood receiver diversifier `d` length in bytes.
pub const DIVERSIFIER_BYTES: u32 = 11;
/// Ironwood diversified transmission key `pk_d` length in bytes.
pub const PK_D_BYTES: u32 = 32;
/// Canonical Ironwood receiver length in bytes (`d(11) || pk_d(32)`).
pub const RECEIVER_BYTES: u32 = 43;
/// SHA-256 key digest length in bytes.
pub const DIGEST_BYTES: u32 = 32;
/// Canonical rank index wire width in bytes (`u32` little-endian, supporting 4.29B keys).
pub const RANK_INDEX_BYTES: u32 = 4;
/// Short PQ receiver length in bytes (`receiver(43) || digest(32) || rank_index(4)`).
pub const SHORT_RECEIVER_BYTES: u32 = 79;
/// Fixed PIR row width in bytes (native P8 `reinspiring` profile).
pub const ROW_BYTES: u32 = 8_192;

// --- ML-KEM-768 FIPS 203 §7.2 encapsulation key modulus bounds ---

/// ML-KEM prime modulus `q = 3,329` from FIPS 203.
pub const ML_KEM_MODULUS_Q: u16 = 3_329;
/// Module rank `k = 3` for ML-KEM-768.
pub const ML_KEM_768_POLYS_COUNT: u32 = 3;
/// Polynomial degree `n = 256` coefficients per polynomial in ML-KEM.
pub const ML_KEM_POLY_COEFFS_COUNT: u32 = 256;
/// Total 12-bit coefficients in an ML-KEM-768 encapsulation key (`3 * 256 = 768`).
pub const ML_KEM_768_COEFFS_COUNT: u32 = 768;
/// Byte length of `ByteEncode_12(t_hat)` in an ML-KEM-768 encapsulation key (`768 * 12 / 8`).
pub const ML_KEM_768_POLY_BYTES: u32 = 1_152;
/// Byte length of the public seed `rho` appended to `t_hat` (unconstrained 32-byte seed).
pub const ML_KEM_768_SEED_BYTES: u32 = 32;

// --- NU9 per-Ironwood-action `opaque_bytes` & consensus economic bounds ---

/// Magic header for NU9 v1 per-action PKI key registration (`"ZKR1" || ek`).
pub const REGISTRATION_MAGIC: [u8; 4] = *b"ZKR1";
/// Registration action header width in bytes (`"ZKR1"` magic only).
pub const REGISTRATION_HEADER_BYTES: u32 = 4;
/// Exact byte length of one valid `ZKR1` registration action (`4 + 1,184`).
pub const REGISTRATION_ACTION_BYTES: u32 = 1_188;
/// NU9 consensus per-Ironwood-action cap on `opaque_bytes` (room for ML-KEM-1024 + metadata).
pub const ACTION_OPAQUE_BYTES_MAX: u32 = 2_048;
/// Alias matching *Opaque Action Payloads for Ironwood* `MAX_OPAQUE_PAYLOAD_LEN`.
pub const MAX_OPAQUE_PAYLOAD_LEN: u32 = ACTION_OPAQUE_BYTES_MAX;
/// Legacy alias matching earlier draft `MAX_DELIVERY_LEN`.
pub const MAX_DELIVERY_LEN: u32 = MAX_OPAQUE_PAYLOAD_LEN;
/// ZIP 248 Ironwood `bundleType` identifier.
pub const IRONWOOD_BUNDLE_TYPE: u32 = 4;
/// Regtest placeholder `bundleVariant` for the NU9 Ironwood opaque-payload bundle.
pub const IRONWOOD_DELIVERY_VARIANT_REGTEST: u32 = 2;
/// Regtest placeholder NU9 consensus branch ID from *Opaque Action Payloads for Ironwood*.
pub const NU9_BRANCH_ID_REGTEST: u32 = 0x3d9f_4c21;
/// ZIP 218 per-block Ironwood action limit (`OrchardProtocolBlockActionLimit`).
pub const ZIP218_BLOCK_ACTIONS_MAX: u32 = 330;
/// Worst-case NU9 opaque payload bytes per block under ZIP 218 (`330 * 2,048 = 675,840 B`).
pub const ZIP218_BLOCK_DELIVERY_BYTES_MAX: u32 = ZIP218_BLOCK_ACTIONS_MAX * MAX_OPAQUE_PAYLOAD_LEN;
/// ZIP 317 Revision 4 opaque payload fee quantum in bytes (`ceil(opaquePayloadLen / 500)`).
pub const ZIP317_OPAQUE_PAYLOAD_CHUNK_BYTES: u32 = 500;
/// Legacy alias for `ZIP317_OPAQUE_PAYLOAD_CHUNK_BYTES` (`500` bytes).
pub const ZIP317_DELIVERY_CHUNK_BYTES: u32 = ZIP317_OPAQUE_PAYLOAD_CHUNK_BYTES;
/// ZIP 2009 / ZIP 317 marginal fee per logical action in zatoshis.
pub const ZIP317_MARGINAL_FEE_ZAT: u64 = 1_000;
/// BLAKE2b-256 16-byte personalization for hashing one `vOpaquePayloads[i]` entry.
pub const DELIVERY_ENTRY_HASH_PERSONALIZATION: [u8; 16] = *b"ZTxIdIrnDlvEHash";
/// BLAKE2b-256 16-byte personalization for the bundle opaque payload digest.
pub const DELIVERY_DIGEST_PERSONALIZATION: [u8; 16] = *b"ZTxIdIrnDlvrHash";
/// Maximum `ZKR1` registration actions batched into one NU9 Ironwood bundle.
pub const BUNDLE_REGISTRATION_ACTIONS_MAX: u32 = 8;
/// Optional per-block `ZKR1` cap (`32 KiB/block`: <= 27 keys/blk, <= 41.3 GB/yr @ 25s).
pub const BLOCK_OPAQUE_BYTES_MAX: u32 = 32_768;

// --- Payment Discovery (prefix-free `opaquePayloadLen = 1,120`) & PIR geometry bounds ---

/// Truncated discovery tag length in bytes (`128`-bit tag binding off-chain receiver or channel).
pub const DISCOVERY_TAG_BYTES: u32 = 16;
/// Encrypted note/recovery hint length in bytes carried in trailing discovery metadata (`128`-bit).
pub const DISCOVERY_HINT_BYTES: u32 = 16;
/// Total trailing discovery metadata length in bytes (`tag(16) || hint(16)` = `32 B`).
pub const DISCOVERY_METADATA_BYTES: u32 = DISCOVERY_TAG_BYTES + DISCOVERY_HINT_BYTES;
/// Exact byte length of one prefix-free discovery opaque payload (`kem_ct(1,088) || tag(16) || hint(16)`).
pub const DISCOVERY_ACTION_BYTES: u32 = 1_120;
/// Width of block height, tx index, and action index fields in `DiscoveryEntry` (`u32 LE` each).
pub const DISCOVERY_COORD_BYTES: u32 = 4;
/// Fixed PIR discovery entry size in bytes:
/// `kem_ct(1,088) || tag(16) || hint(16) || height(4) || tx_index(4) || action_index(4)`.
pub const DISCOVERY_ENTRY_BYTES: u32 = 1_132;
/// Maximum discovery entries packed into one 8,192 B row (`7 * 1,132 = 7,924 B`).
pub const DISCOVERY_ROW_ENTRIES_COUNT_MAX: u32 = 7;
/// Byte span of the 7 entry slots in one discovery row (`7 * 1,132 = 7,924`).
pub const DISCOVERY_ROW_ENTRIES_BYTES: u32 = 7_924;
/// Mandatory trailing zero-padding byte count per discovery row (`8,192 - 7,924 = 268`).
pub const DISCOVERY_ROW_PADDING_BYTES: u32 = 268;
/// Target accepted `ZKD1` entries that seals the current adaptive Discovery PIR span.
///
/// At `10,000` entries across `4,096` rows (`7` slots/row = `28,672` slots), average row occupancy
/// is `2.44` entries/row (row overflow probability `< 0.5%`), packing ~3.2x more payments per
/// `32 MiB` table than low-traffic fixed epochs while bounding worst-case spam spans to ~31 blocks.
pub const DISCOVERY_SPAN_ENTRIES_TARGET: u32 = 10_000;
/// Maximum consecutive blocks indexed into one adaptive Discovery PIR span (`1 day` at 25 s
/// blocks under ZIP 218: `86,400 / 25 = 3,456`), bounding stale-span wait time during low traffic.
pub const DISCOVERY_SPAN_BLOCKS_MAX: u32 = 3_456;
/// Hard upper bound on total valid `ZKD1` entries (accepted + overflow) in one adaptive span.
///
/// Because spans seal at block boundaries after ingesting a block that pushes
/// `entries_count + overflow_count >= DISCOVERY_SPAN_ENTRIES_TARGET`, a span can index at most
/// `(10,000 - 1) + 330 = 10,329` valid `ZKD1` actions under ZIP 218 (`2.52` avg entries/row vs
/// `7` slots/row). Counting overflow toward the seal target bounds per-span overflow lists even
/// under single-tag flood spam.
pub const DISCOVERY_SPAN_ENTRIES_HARD_MAX: u32 =
    DISCOVERY_SPAN_ENTRIES_TARGET + ZIP218_BLOCK_ACTIONS_MAX - 1;
/// Hard byte cap on one span's serialized public overflow list (`10,329 * 1,132 = 11,692,428 B`).
pub const DISCOVERY_OVERFLOW_BYTES_MAX: u32 =
    DISCOVERY_SPAN_ENTRIES_HARD_MAX * DISCOVERY_ENTRY_BYTES;
/// BLAKE2b-256 16-byte personalization for deriving an account's network-scoped ML-KEM root key.
pub const KEM_ROOT_DERIVATION_PERSONALIZATION: [u8; 16] = *b"Zcash_Irn_KEMRot";
/// BLAKE2b-512 16-byte personalization for deriving 64-byte FIPS 203 `(d, z)` per-address seeds.
pub const KEM_KEY_DERIVATION_PERSONALIZATION: [u8; 16] = *b"Zcash_Irn_KEMKey";

// --- Fixed PKI PIR table geometry (native P8 reinspiring profile: 32 MiB raw) ---

/// Number of rows in one fixed-geometry PIR data table.
pub const TABLE_ROWS_COUNT: u32 = 4_096;
/// Raw byte size of one PIR data table (`4,096 * 8,192 = 32 MiB`).
pub const TABLE_BYTES: u32 = 33_554_432;
/// Fixed self-verifying PKI data entry size in bytes (`digest(32) || ek(1,184) || rank_index(4)`).
pub const DATA_ENTRY_BYTES: u32 = 1_220;
/// Maximum PKI entries packed into one 8,192 B row (`7,320 B` entries + `872 B` strict `0x00` pad).
pub const DATA_ROW_ENTRIES_COUNT_MAX: u32 = 6;
/// Byte span of the 6 entry slots in one PKI data row (`6 * 1,220 = 7,320`).
pub const DATA_ROW_ENTRIES_BYTES: u32 = 7_320;
/// Mandatory trailing zero-padding byte count per PKI data row (`8,192 - 7,320 = 872`).
pub const DATA_ROW_PADDING_BYTES: u32 = 872;
/// Maximum PKI entries stored in one 32 MiB PIR data table (`4,096 * 6 = 24,576`).
pub const DATA_TABLE_ENTRIES_COUNT_MAX: u32 = 24_576;

// --- Native P8 PIR wire sizes (bytes) ---

/// Native P8 public setup payload size in bytes (`GET /registry/v1/public/{session_id}`).
pub const P8_PUBLIC_SETUP_BYTES: u32 = 45_056;
/// Native P8 encrypted query request payload size in bytes.
pub const P8_QUERY_REQUEST_BYTES: u32 = 28_212;
/// Native P8 encrypted query reply payload size in bytes.
pub const P8_QUERY_REPLY_BYTES: u32 = 10_292;

// --- Deterministic execution, finality, and static memory bounds ---

/// Confirmations behind chain tip before anchoring (absorbs routine 1-block tip races).
pub const CONFIRMATION_DEPTH_BLOCKS: u32 = 2;
/// Unconditional deterministic publication cadence in blocks (`100 s` at 25 s blocks, ZIP 218).
pub const PUBLISH_INTERVAL_BLOCKS: u32 = 4;
/// Finality depth matching Zebra `MAX_BLOCK_REORG_HEIGHT` (sealed tables are genuinely final).
pub const FINALITY_DEPTH_BLOCKS: u32 = 1_000;
/// Fixed ring buffer slot count (`FINALITY_DEPTH_BLOCKS + 1` keeps `h_common` inclusive).
pub const BLOCK_STATE_RING_SLOTS_COUNT: u32 = 1_001;
/// Static publication ring buffer capacity (`[active, previous]`).
pub const PUBLICATIONS_RETAINED_COUNT: u32 = 2;
/// Maximum mutable data tables that may differ across a 4-block publication boundary.
pub const MUTABLE_TABLES_DIFF_MAX: u32 = 2;
/// Bounded recovery replay budget per tick (strictly exceeds `PUBLISH_INTERVAL_BLOCKS`).
pub const REPLAY_BLOCKS_PER_TICK_MAX: u32 = 256;
/// Bounded open-addressing probe limit for the startup-keyed deduplication table.
pub const DEDUP_PROBE_STEPS_MAX: u32 = 64;
/// Bounded concurrent in-flight PIR evaluations per query host.
pub const QUERY_CONCURRENCY_MAX: u32 = 16;

// --- Protocol identifiers and SHA-256 domain separators ---

/// Canonical PKI registry protocol identifier reported in `/registry/v1/map`.
pub const PROTOCOL_ID: &str = "ironwood-registry-pir-v1";
/// Canonical Payment Discovery protocol identifier reported in `/discovery/v1/map`.
pub const DISCOVERY_PROTOCOL_ID: &str = "ironwood-discovery-pir/v1";
/// Canonical native P8 PIR profile identifier reported in map documents.
pub const PROFILE_ID: &str = "reinspiring-two-mask-p8-g27x1-m22-dq28-r10-v1";
/// Domain separator for network-scoped ML-KEM-768 key digests.
pub const KEY_DIGEST_DOMAIN: &[u8] = b"zcash/ironwood/registry/v1/ek\0";
/// Domain separator for the sequential registry `running_hash`.
pub const RUNNING_HASH_DOMAIN: &[u8] = b"zcash/ironwood/registry/v1/hash\0";
/// Domain separator for content-addressed PKI PIR table `session_id` derivation.
pub const SESSION_ID_DOMAIN: &[u8] = b"zcash/ironwood/registry/v1/session\0";
/// Domain separator for off-chain-bound first-contact payment discovery tags (ZIP-XXXX §7.3).
pub const FIRST_CONTACT_TAG_DOMAIN: &[u8] = b"zcash/ironwood/discovery/v1/first-contact\0";
/// Domain separator for post-first-contact bilateral channel discovery tags.
pub const CHANNEL_TAG_DOMAIN: &[u8] = b"zcash/ironwood/discovery/v1/channel\0";
/// Domain separator for mapping `(genesis_hash, epoch_id, tag)` to a PIR row index.
pub const DISCOVERY_ROW_DOMAIN: &[u8] = b"zcash/ironwood/discovery/v1/row\0";
/// Domain separator for content-addressed Discovery PIR epoch `session_id` derivation.
pub const DISCOVERY_SESSION_ID_DOMAIN: &[u8] = b"zcash/ironwood/discovery/v1/session\0";

// --- Mandatory PKI & NU9 per-action compile-time invariants ---

const_assert!(SHORT_RECEIVER_BYTES == RECEIVER_BYTES + DIGEST_BYTES + RANK_INDEX_BYTES);
const_assert!(REGISTRATION_HEADER_BYTES == REGISTRATION_MAGIC.len() as u32);
const_assert!(REGISTRATION_ACTION_BYTES == REGISTRATION_HEADER_BYTES + KEY_BYTES);
const_assert!(REGISTRATION_ACTION_BYTES <= ACTION_OPAQUE_BYTES_MAX);
const_assert!(ML_KEM_1024_KEY_BYTES + REGISTRATION_HEADER_BYTES <= ACTION_OPAQUE_BYTES_MAX);
const_assert!(ACTION_OPAQUE_BYTES_MAX <= BLOCK_OPAQUE_BYTES_MAX);
const_assert!(
    BUNDLE_REGISTRATION_ACTIONS_MAX * REGISTRATION_ACTION_BYTES <= BLOCK_OPAQUE_BYTES_MAX
);
const_assert!(DATA_ENTRY_BYTES == DIGEST_BYTES + KEY_BYTES + RANK_INDEX_BYTES);
const_assert!(DATA_ROW_ENTRIES_COUNT_MAX * DATA_ENTRY_BYTES <= ROW_BYTES);
const_assert!(DATA_TABLE_ENTRIES_COUNT_MAX == TABLE_ROWS_COUNT * DATA_ROW_ENTRIES_COUNT_MAX);
const_assert!(CONFIRMATION_DEPTH_BLOCKS < FINALITY_DEPTH_BLOCKS);
const_assert!(BLOCK_STATE_RING_SLOTS_COUNT == FINALITY_DEPTH_BLOCKS + 1);
const_assert!(REPLAY_BLOCKS_PER_TICK_MAX > PUBLISH_INTERVAL_BLOCKS);
const_assert!(PUBLICATIONS_RETAINED_COUNT == 2);

// --- Mandatory Payment Discovery compile-time invariants ---

const_assert!(DISCOVERY_METADATA_BYTES == 32);
const_assert!(
    DISCOVERY_ACTION_BYTES == KEM_CIPHERTEXT_BYTES + DISCOVERY_TAG_BYTES + DISCOVERY_HINT_BYTES
);
const_assert!(DISCOVERY_ACTION_BYTES == KEM_CIPHERTEXT_BYTES + DISCOVERY_METADATA_BYTES);
const_assert!(DISCOVERY_ACTION_BYTES <= ACTION_OPAQUE_BYTES_MAX);
const_assert!(
    DISCOVERY_ENTRY_BYTES
        == KEM_CIPHERTEXT_BYTES
            + DISCOVERY_TAG_BYTES
            + DISCOVERY_HINT_BYTES
            + DISCOVERY_COORD_BYTES * 3
);
const_assert!(
    DISCOVERY_ROW_ENTRIES_BYTES == DISCOVERY_ROW_ENTRIES_COUNT_MAX * DISCOVERY_ENTRY_BYTES
);
const_assert!(DISCOVERY_ROW_ENTRIES_BYTES <= ROW_BYTES);
const_assert!(DISCOVERY_ROW_PADDING_BYTES == ROW_BYTES - DISCOVERY_ROW_ENTRIES_BYTES);
const_assert!(DISCOVERY_ROW_PADDING_BYTES == 268);
const_assert!(DISCOVERY_SPAN_ENTRIES_TARGET == 10_000);
const_assert!(DISCOVERY_SPAN_BLOCKS_MAX == 3_456);
const_assert!(DISCOVERY_SPAN_ENTRIES_HARD_MAX == 10_329);
const_assert!(DISCOVERY_OVERFLOW_BYTES_MAX == 11_692_428);
const_assert!(
    DISCOVERY_SPAN_ENTRIES_HARD_MAX <= TABLE_ROWS_COUNT * DISCOVERY_ROW_ENTRIES_COUNT_MAX
);
const_assert!(MAX_OPAQUE_PAYLOAD_LEN == ACTION_OPAQUE_BYTES_MAX);
const_assert!(MAX_DELIVERY_LEN == ACTION_OPAQUE_BYTES_MAX);
const_assert!(ZIP218_BLOCK_DELIVERY_BYTES_MAX == 675_840);
const_assert!(ZIP317_OPAQUE_PAYLOAD_CHUNK_BYTES == 500);
const_assert!(ZIP317_DELIVERY_CHUNK_BYTES == 500);
const_assert!(TABLE_ROWS_COUNT.is_power_of_two());

// --- Additional structural compile-time invariants ---

const_assert!(RECEIVER_BYTES == DIVERSIFIER_BYTES + PK_D_BYTES);
const_assert!(ML_KEM_768_COEFFS_COUNT == ML_KEM_768_POLYS_COUNT * ML_KEM_POLY_COEFFS_COUNT);
const_assert!(ML_KEM_768_POLY_BYTES * 8 == ML_KEM_768_COEFFS_COUNT * 12);
const_assert!(ML_KEM_768_POLY_BYTES.is_multiple_of(3));
const_assert!(KEY_BYTES == ML_KEM_768_POLY_BYTES + ML_KEM_768_SEED_BYTES);
const_assert!(DATA_ROW_ENTRIES_BYTES == DATA_ROW_ENTRIES_COUNT_MAX * DATA_ENTRY_BYTES);
const_assert!(DATA_ROW_PADDING_BYTES == ROW_BYTES - DATA_ROW_ENTRIES_BYTES);
const_assert!(DATA_ROW_PADDING_BYTES == 872);
const_assert!(TABLE_BYTES == TABLE_ROWS_COUNT * ROW_BYTES);
const_assert!(usize::BITS >= 32);
