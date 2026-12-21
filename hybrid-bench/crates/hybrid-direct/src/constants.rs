//! Protocol constants for Hybrid ML-KEM-768 note delivery on Ironwood opaque payloads.
//!
//! Values match `common-hybrid-mlkem` (`ce744571d1`) and `zakura-nu9-opaque` (`27181c097c`):
//! - Primary standard-relay payload size: `1,120 B` (`kem_ct[0..1088] || aux[32]`).
//! - Mined-only payload size under `zakura#3029` standard relay policy: `1,088 B` (`kem_ct`).
//! - Empty variant-2 payload size: `0 B` (also allowed by standard relay policy).
//! - Opaque payload leaf hash personalization: `ZTxIdIrnPaylLeaf`.
//! - Opaque payload list hash personalization: `ZTxIdIrnPaylList`.
//! - ZIP 317 marginal fee chunk size: `500 B` per extra logical action.

use orchard::bundle::opaque_payloads::OpaquePayloadLen;
use orchard::note_encryption::HybridContext;

/// Strict ML-KEM-768 ciphertext length (`1,088 B`).
///
/// Note: under `zakura#3029` standard relay policy (which allows only `0 B` or `1,120 B`),
/// `1,088 B` payloads are mined-only and not relayed as standard transactions.
pub const ENTRY_LEN_STRICT: usize = 1_088;

/// Primary standard-relay opaque payload length: `kem_ct[0..1088] || aux[32]` (`1,120 B`).
pub const ENTRY_LEN_INTEROP_DISCOVERY: usize = 1_120;

/// Length of the trailing auxiliary field in `1,120 B` mode (`tag || hint` or filler).
pub const INTEROP_AUX_LEN: usize = 32;

/// Length of a compact Ironwood action (`nullifier || cmx || ephemeralKey || enc[0..52]`).
pub const COMPACT_ACTION_BYTES: usize = 148;

/// Total compact + standard `1,120 B` opaque payload bytes per action (`148 + 1,120 = 1,268 B`).
pub const COMPACT_WITH_PAYLOAD_1120_BYTES: usize = COMPACT_ACTION_BYTES + ENTRY_LEN_INTEROP_DISCOVERY;

/// Total full ciphertext (`580 + 80 + 32*4 + ...`) modeled wire bytes per action (`820 + 1,120 = 1,940 B`).
pub const FULL_ACTION_WITH_PAYLOAD_1120_BYTES: usize = 820 + ENTRY_LEN_INTEROP_DISCOVERY;

/// Length of an ML-KEM-768 encapsulation key (`ek`).
pub const EK_LEN: usize = 1_184;

/// Length of an ML-KEM-768 shared secret (`ss`).
pub const SHARED_SECRET_LEN: usize = 32;

/// Length of an ML-KEM-768 deterministic keygen seed (`d || z`).
pub const KEM_SEED_LEN: usize = 64;

/// Length of a raw Ironwood/Orchard payment address (`d || pk_d`).
pub const ADDRESS_LEN: usize = 43;

/// Raw receiver type tag for ECDH-only receivers (`0x00 || address(43)`).
pub const ECDH_ONLY_RECEIVER_TAG: u8 = 0x00;

/// Raw receiver type tag for Hybrid ML-KEM-768 receivers (`0x01 || address(43) || ek(1184)`).
pub const HYBRID_RECEIVER_TAG: u8 = 0x01;

/// Raw encoded length of an ECDH-only receiver.
pub const ECDH_ONLY_RECEIVER_LEN: usize = 1 + ADDRESS_LEN;

/// Raw encoded length of a Hybrid ML-KEM-768 receiver.
pub const HYBRID_RECEIVER_LEN: usize = 1 + ADDRESS_LEN + EK_LEN;

/// Raw encoded length of a `HybridViewingKey` (`ak || nk || rivk || d || z || ovk_hybrid`).
pub const HYBRID_VIEWING_KEY_LEN: usize = 192;

/// Length of `ovk_hybrid`.
pub const OVK_HYBRID_LEN: usize = 32;

/// Length of an Orchard/Ironwood `encCiphertext` in bytes.
pub const ENC_CIPHERTEXT_LEN: usize = 580;

/// Public scheme context label bound into hybrid note keys and `ock'`.
pub const HYBRID_CONTEXT: &[u8] = b"ironwood-hybrid-mlkem768-v1";

/// ZIP 32 registered subtree context string for hybrid spending keys.
pub const HYBRID_KEY_CONTEXT: &[u8] = b"Zakura Ironwood hybrid ML-KEM-768 note delivery";

/// Placeholder ZIP number for `RegKD` derivation.
pub const HYBRID_ZIP_NUMBER: u32 = 65_535;

/// ZIP 317 chunk size for Ironwood opaque payload logical action accounting (`zakura#3029`).
pub const ZIP317_OPAQUE_PAYLOAD_CHUNK_SIZE: usize = 500;

/// BLAKE2b personalization for KEM seed derivation (`d || z`).
pub const PERSONAL_KEM_SEED: &[u8; 16] = b"ZakuraIwHybKemSd";

/// BLAKE2b personalization for hybrid outgoing viewing key (`ovk_hybrid`).
pub const PERSONAL_OVK_HYBRID: &[u8; 16] = b"ZakuraIwHybOvk__";

/// BLAKE2b personalization for the per-action opaque payload leaf hash (`ZTxIdIrnPaylLeaf`).
pub const PERSONAL_ENTRY_HASH: &[u8; 16] = b"ZTxIdIrnPaylLeaf";

/// BLAKE2b personalization for the bundle opaque payload list digest (`ZTxIdIrnPaylList`).
pub const PERSONAL_OPAQUE_PAYLOAD_LIST: &[u8; 16] = b"ZTxIdIrnPaylList";

/// BLAKE2b personalization for the hybrid context hash (`context_hash`).
pub const PERSONAL_CONTEXT_HASH: &[u8; 16] = b"ZcashIwDlvHybCtx";

/// BLAKE2b personalization for the hybrid note key (`K`).
pub const PERSONAL_NOTE_KEY: &[u8; 16] = b"ZcashIwDlvHybKDF";

/// BLAKE2b personalization for the hybrid outgoing cipher key (`ock'`).
pub const PERSONAL_OCK: &[u8; 16] = b"ZcashIwDlvHybOck";

// Compile-time invariants matching the specification.
const _: () = assert!(ENTRY_LEN_STRICT + INTEROP_AUX_LEN == ENTRY_LEN_INTEROP_DISCOVERY);
const _: () = assert!(COMPACT_WITH_PAYLOAD_1120_BYTES == 1_268);
const _: () = assert!(FULL_ACTION_WITH_PAYLOAD_1120_BYTES == 1_940);
const _: () = assert!(ECDH_ONLY_RECEIVER_LEN == 44);
const _: () = assert!(HYBRID_RECEIVER_LEN == 1_228);
const _: () = assert!(HYBRID_CONTEXT.len() == 27);
const _: () = assert!(HYBRID_KEY_CONTEXT.len() == 47);
const _: () = assert!(HYBRID_ZIP_NUMBER <= u16::MAX as u32);
const _: () = assert!(96 + KEM_SEED_LEN + OVK_HYBRID_LEN == HYBRID_VIEWING_KEY_LEN);

/// Returns the canonical [`HybridContext`] for `ironwood-hybrid-mlkem768-v1`.
#[must_use]
pub fn hybrid_context() -> HybridContext {
    HybridContext::new(HYBRID_CONTEXT.to_vec()).expect("HYBRID_CONTEXT is 27 bytes (<= 255)")
}

/// Returns [`OpaquePayloadLen`] for the mined-only `1,088 B` ML-KEM-768 ciphertext mode.
#[must_use]
pub fn strict_payload_len() -> OpaquePayloadLen {
    OpaquePayloadLen::new(ENTRY_LEN_STRICT).expect("1088 is within MAX_OPAQUE_PAYLOAD_LEN")
}

/// Returns [`OpaquePayloadLen`] for the primary standard-relay `1,120 B` payload mode.
#[must_use]
pub fn standard_payload_len() -> OpaquePayloadLen {
    OpaquePayloadLen::new(ENTRY_LEN_INTEROP_DISCOVERY)
        .expect("1120 is within MAX_OPAQUE_PAYLOAD_LEN")
}
