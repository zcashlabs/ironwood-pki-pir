//! Standalone zero-PIR Hybrid ML-KEM-768 wallet crate for Ironwood opaque payloads.
//!
//! Built on `common-hybrid-mlkem` (`ce744571d1`) and `lightwallet-protocol`
//! (`lwp-ironwood-opaque` @ `500449b048`), supporting:
//! - Primary standard-relay `1,120 B` payloads (`kem_ct[0..1088] || aux[32]`),
//! - Mined-only `1,088 B` payloads (`kem_ct`),
//! - Real `tonic` gRPC `CompactTxStreamer` client talking directly to `ztreamerd`,
//! - Single-ECDH compact `52 B` and full trial decryption,
//! - Sender output recovery via both full payload and retained `ZTxIdIrnPaylLeaf`.
//!
//! This crate intentionally carries **zero** PIR, relay, `ipir-sp`, `reinspiring`, or
//! `simplepir` dependencies.

pub mod constants;
pub mod decrypt;
pub mod keys;
pub mod receiver;
pub mod scheme;
pub mod stream;
pub mod vectors;

pub use constants::{
    ADDRESS_LEN, COMPACT_ACTION_BYTES, COMPACT_WITH_PAYLOAD_1120_BYTES, ECDH_ONLY_RECEIVER_LEN,
    ECDH_ONLY_RECEIVER_TAG, EK_LEN, ENC_CIPHERTEXT_LEN, ENTRY_LEN_INTEROP_DISCOVERY,
    ENTRY_LEN_STRICT, FULL_ACTION_WITH_PAYLOAD_1120_BYTES, HYBRID_CONTEXT, HYBRID_KEY_CONTEXT,
    HYBRID_RECEIVER_LEN, HYBRID_RECEIVER_TAG, HYBRID_VIEWING_KEY_LEN, HYBRID_ZIP_NUMBER,
    INTEROP_AUX_LEN, KEM_SEED_LEN, OVK_HYBRID_LEN, PERSONAL_CONTEXT_HASH, PERSONAL_ENTRY_HASH,
    PERSONAL_KEM_SEED, PERSONAL_NOTE_KEY, PERSONAL_OCK, PERSONAL_OPAQUE_PAYLOAD_LIST,
    PERSONAL_OVK_HYBRID, SHARED_SECRET_LEN, ZIP317_OPAQUE_PAYLOAD_CHUNK_SIZE, hybrid_context,
    standard_payload_len, strict_payload_len,
};
pub use decrypt::{
    CompactScanOutcome, RecoveryOutcome, ScanMode, ScanOutcome, SweepError, derive_context_hash,
    derive_entry_hash, derive_hybrid_note_key, derive_ock_entry_hash_bound,
    prepare_refused_note_sweep, recover_output, recover_output_with_leaf_hash, scan_action,
    scan_action_with_contribution, scan_compact_action, scan_compact_action_with_contribution,
};
pub use keys::{
    HybridSpendingKey, HybridViewingKey, KemKeyPair, KeyError, derive_kem_seed, derive_ovk_hybrid,
};
pub use receiver::{
    EcdhOnlyReceiver, HybridReceiver, Receiver, ReceiverError, ReceiverSizeMetrics,
    bech32m_char_len, compact_size_len, encode_bech32m, receiver_size_metrics,
    standard_receiver_size_metrics, validate_ek,
};
pub use scheme::{
    DeliveryMode, PreparedHybridBundle, RequestedOutput, SchemeError, build_entry,
    build_entry_with_rng, generate_throwaway_ciphertext, generate_throwaway_ciphertext_with_rng,
    generate_throwaway_entry, prepare_hybrid_bundle, throwaway_filler_generator,
    throwaway_filler_generator_deterministic,
};
