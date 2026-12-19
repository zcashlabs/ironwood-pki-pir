//! Explicit operational constants and compile-time invariants from ZIP-XXXY §1,
//! aligned with NU9 per-Ironwood-action `opaque_bytes`.

use ironwood_pki_protocol::{
    ACTION_OPAQUE_BYTES_MAX, BLOCK_OPAQUE_BYTES_MAX, BUNDLE_REGISTRATION_ACTIONS_MAX,
    FINALITY_DEPTH_BLOCKS, KEY_BYTES, REGISTRATION_ACTION_BYTES, REGISTRATION_HEADER_BYTES,
    ZIP317_MARGINAL_FEE_ZAT, const_assert,
};

// --- Derived ZIP 317 Rev 4 fee bounds (NU9 per-action `ZKR1`, 4 logical actions/key) ---

/// ZIP 317 Rev 4 conventional fee for 1 `ZKR1` action (`(1 + ceil(1,188 / 500)) * 1,000 = 4,000`).
pub const SOLO_REGISTRATION_FEE_ZAT: u64 = 4 * ZIP317_MARGINAL_FEE_ZAT;

/// Total opaque bytes across a full 8-action NU9 registration bundle (`8 * 1,188 = 9,504 B`).
pub const FULL_BATCH_BUNDLE_BYTES: u32 =
    BUNDLE_REGISTRATION_ACTIONS_MAX * REGISTRATION_ACTION_BYTES;

/// ZIP 317 Rev 4 conventional fee for a full 8-action `ZKR1` bundle (`8 * 4,000 = 32,000 zat`).
pub const FULL_BATCH_REGISTRATION_FEE_ZAT: u64 =
    BUNDLE_REGISTRATION_ACTIONS_MAX as u64 * SOLO_REGISTRATION_FEE_ZAT;

// --- Wallet confirmation and delay bounds (ZIP-XXXY §1) ---

/// Minimum confirmations (~4.2 min @ 25s blocks, ZIP 218) before displaying an everyday 79 B QR.
pub const SHORT_ADDRESS_CONFIRMATIONS_MIN: u32 = 10;

/// Minimum confirmations matching ZIP-XXXX finality depth for permanently printed/engraved QRs.
pub const PERMANENT_QR_CONFIRMATIONS_MIN: u32 = 1_000;

/// Minimum confirmations before a swept bearer gift link is presented as settled.
pub const GIFT_SWEEP_CONFIRMATIONS_MIN: u32 = 10;

/// Minimum random block delay before shielded self-registration after receiving funds.
pub const SELF_REG_DELAY_BLOCKS_MIN: u32 = 10;

/// Maximum random block delay (~42 min @ 25s blocks, ZIP 218) before shielded self-registration.
pub const SELF_REG_DELAY_BLOCKS_MAX: u32 = 100;

// --- Benefactor relay bounds (statically allocated at startup, ZIP-XXXY §1) ---

/// Fixed queue capacity (~1.2 MiB); relay rejects with `QueueFull` / `HTTP 503` when full.
pub const RELAY_QUEUE_ENTRIES_MAX: u32 = 1_024;

/// Minimum batch size to accumulate unless the hold deadline expires.
pub const RELAY_BATCH_ENTRIES_MIN: u32 = 4;

/// Maximum batch size per NU9 registration bundle, matching `BUNDLE_REGISTRATION_ACTIONS_MAX`.
pub const RELAY_BATCH_ENTRIES_MAX: u32 = 8;

/// Maximum hold time (5 minutes) before flushing a partial batch.
pub const RELAY_HOLD_SECONDS_MAX: u32 = 300;

/// Minimum stateless PoW difficulty (leading zero bits) for open public relays.
pub const RELAY_POW_DIFFICULTY_BITS_MIN: u32 = 20;

/// Maximum possible leading zero bits in a SHA-256 PoW digest.
pub const RELAY_POW_DIFFICULTY_BITS_MAX: u32 = 256;

/// Stateless PoW challenge validity window in seconds (10 minutes).
pub const RELAY_POW_CHALLENGE_SECONDS: u32 = 600;

/// Maximum accepted submissions per client identity within a sliding 1-hour window.
pub const RELAY_CLIENT_SUBMISSIONS_PER_HOUR: u32 = 2;

/// Default operator hourly ZIP 317 fee cap in zatoshis (`0.05 ZEC/hr`, ~1,250 keys/hr).
pub const RELAY_HOURLY_FEE_ZAT_MAX: u64 = 5_000_000;

// --- Sliding window, static table, and wire/URI bounds ---

/// Number of seconds in one sliding rate-limit / fee-budget hour.
pub const HOUR_SECONDS: u32 = 3_600;

/// Fixed capacity of the per-client hourly quota tracker (allocated once at startup).
pub const RELAY_CLIENT_TRACKER_SLOTS_MAX: u32 = 4_096;

/// Fixed capacity of the hourly fee ledger ring (exceeds max solo batches per hour).
pub const RELAY_FEE_LEDGER_SLOTS_MAX: u32 = 2_048;

/// Maximum byte length of a `relay_id` or `network` identifier in PoW challenges.
pub const RELAY_LABEL_BYTES_MAX: u32 = 64;

/// ZIP 321 required query parameter name for full-key PQ payment requests.
pub const REQ_PQEK_PARAM_NAME: &str = "req-pqek";

/// Exact unpadded Base64url character length for a 1,184-byte ML-KEM-768 encapsulation key.
pub const REQ_PQEK_BASE64URL_CHARS: u32 = 1_579;

/// Maximum decoded memo byte length per ZIP 321 (512-byte Zcash memo field).
pub const ZIP321_MEMO_BYTES_MAX: u32 = 512;

/// Maximum total byte length of a ZIP 321 `req-pqek` URI accepted for decoding.
pub const ZIP321_URI_BYTES_MAX: u32 = 4_096;

/// Maximum address string length in a ZIP 321 URI.
pub const ZIP321_ADDRESS_BYTES_MAX: u32 = 512;

/// Maximum number of query parameters accepted in a ZIP 321 URI.
pub const ZIP321_QUERY_PARAMS_MAX: u32 = 16;

/// Maximum HTTP request body size for `POST /relay/v1/submit` (bytes).
pub const HTTP_SUBMIT_BODY_BYTES_MAX: u32 = 4_096;

// --- Cryptographic domain separators (null-terminated) ---

/// Domain separator for stateless HMAC-SHA256 PoW challenges.
pub const POW_CHALLENGE_MAC_DOMAIN: &[u8] = b"zcash/ironwood/relay/v1/pow-challenge\0";

/// Domain separator for SHA-256 PoW work verification.
pub const POW_WORK_HASH_DOMAIN: &[u8] = b"zcash/ironwood/relay/v1/pow-work\0";

/// Domain separator for salting client identifiers in the HTTP layer.
pub const HTTP_CLIENT_ID_DOMAIN: &[u8] = b"zcash/ironwood/relay/v1/client-id\0";

// --- Compile-time assertions enforcing ZIP-XXXY §1 & NU9 invariants ---

const_assert!(REGISTRATION_ACTION_BYTES == REGISTRATION_HEADER_BYTES + KEY_BYTES);
const_assert!(REGISTRATION_ACTION_BYTES <= ACTION_OPAQUE_BYTES_MAX);
const_assert!(SOLO_REGISTRATION_FEE_ZAT == 4_000);
const_assert!(FULL_BATCH_BUNDLE_BYTES == 9_504);
const_assert!(FULL_BATCH_BUNDLE_BYTES <= BLOCK_OPAQUE_BYTES_MAX);
const_assert!(FULL_BATCH_REGISTRATION_FEE_ZAT == 32_000);
const_assert!(
    FULL_BATCH_REGISTRATION_FEE_ZAT
        == BUNDLE_REGISTRATION_ACTIONS_MAX as u64 * SOLO_REGISTRATION_FEE_ZAT
);
const_assert!(FULL_BATCH_REGISTRATION_FEE_ZAT > SOLO_REGISTRATION_FEE_ZAT);

const_assert!(SHORT_ADDRESS_CONFIRMATIONS_MIN == 10);
const_assert!(PERMANENT_QR_CONFIRMATIONS_MIN == FINALITY_DEPTH_BLOCKS);
const_assert!(SHORT_ADDRESS_CONFIRMATIONS_MIN < PERMANENT_QR_CONFIRMATIONS_MIN);
const_assert!(GIFT_SWEEP_CONFIRMATIONS_MIN == 10);
const_assert!(SELF_REG_DELAY_BLOCKS_MIN < SELF_REG_DELAY_BLOCKS_MAX);

const_assert!(RELAY_QUEUE_ENTRIES_MAX == 1_024);
const_assert!(RELAY_QUEUE_ENTRIES_MAX.is_power_of_two());
const_assert!(RELAY_BATCH_ENTRIES_MIN >= 1);
const_assert!(RELAY_BATCH_ENTRIES_MIN <= RELAY_BATCH_ENTRIES_MAX);
const_assert!(RELAY_BATCH_ENTRIES_MAX == BUNDLE_REGISTRATION_ACTIONS_MAX);
const_assert!(RELAY_QUEUE_ENTRIES_MAX >= RELAY_BATCH_ENTRIES_MAX);

const_assert!(RELAY_HOLD_SECONDS_MAX > 0);
const_assert!(RELAY_HOLD_SECONDS_MAX < HOUR_SECONDS);
const_assert!(RELAY_POW_DIFFICULTY_BITS_MIN == 20);
const_assert!(RELAY_POW_DIFFICULTY_BITS_MIN <= RELAY_POW_DIFFICULTY_BITS_MAX);
const_assert!(RELAY_POW_DIFFICULTY_BITS_MAX == 256);
const_assert!(RELAY_POW_CHALLENGE_SECONDS > 0);
const_assert!(RELAY_POW_CHALLENGE_SECONDS <= HOUR_SECONDS);

const_assert!(RELAY_CLIENT_SUBMISSIONS_PER_HOUR >= 1);
const_assert!(RELAY_HOURLY_FEE_ZAT_MAX >= FULL_BATCH_REGISTRATION_FEE_ZAT);
const_assert!(
    (RELAY_FEE_LEDGER_SLOTS_MAX as u64) > RELAY_HOURLY_FEE_ZAT_MAX / SOLO_REGISTRATION_FEE_ZAT
);
const_assert!(RELAY_CLIENT_TRACKER_SLOTS_MAX >= RELAY_QUEUE_ENTRIES_MAX);

// Verify Base64url length: 1,184 bytes = 394 * 3 + 2 -> 394 * 4 + 3 = 1,579 unpadded chars.
const_assert!(KEY_BYTES % 3 == 2);
const_assert!((KEY_BYTES / 3) * 4 + 3 == REQ_PQEK_BASE64URL_CHARS);
const_assert!(ZIP321_URI_BYTES_MAX > REQ_PQEK_BASE64URL_CHARS + ZIP321_ADDRESS_BYTES_MAX);
const_assert!(HTTP_SUBMIT_BODY_BYTES_MAX > REQ_PQEK_BASE64URL_CHARS);
