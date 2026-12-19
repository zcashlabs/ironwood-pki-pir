//! NU9 Payment Discovery PIR (`ZKD1`), regtest chain ingestion adapter (`ChainBlockSource`),
//! native P8 Discovery PIR host/client, and real ML-KEM-768 hybrid wallet helpers.

pub mod chain;
pub mod client;
pub mod error;
pub mod map;
pub mod pir;
pub mod server;
pub mod state;
pub mod wallet;

#[cfg(test)]
mod tests;

pub use chain::{
    BlockAction, BlockActions, ChainBlockSource, InMemoryRegtestChain, RPC_BLOCK_TXS_MAX,
    RPC_TX_ACTIONS_MAX, RegtestJsonRpcSource, compute_simulated_block_hash, parse_rpc_block_json,
    rpc_delivery, rpc_opaque_payloads, validate_block_actions,
};
pub use client::{CLIENT_SETUP_CACHE_MAX, CLIENT_STALE_RETRY_MAX, DiscoveryPirClient};
pub use error::DiscoveryError;
pub use map::{DiscoveryEpochDescriptor, DiscoveryMapDocument};
pub use pir::{
    DISCOVERY_QUERY_HEADER_BYTES, DISCOVERY_QUERY_MAGIC, DISCOVERY_QUERY_NONCE_BYTES,
    DiscoveryClientSecret, DiscoveryPirEngine, DiscoveryPirParams, DiscoveryQueryHeader,
    MockDiscoveryRuntime, NativeP8Runtime, P8_RAW_PAYLOAD_BYTES, P8_RAW_REPLY_BYTES,
    PreparedDiscoveryTable, encode_query_frame, encode_reply_frame, parse_query_frame,
    parse_reply_frame,
};
pub use server::{
    DiscoveryPirHost, MAP_SHA256_HEADER, PublishedDiscoverySnapshot, PublishedEpoch,
};
pub use state::{
    BuiltEpochTable, DISCOVERY_ACTIONS_PER_BLOCK_MAX, DISCOVERY_EPOCH_ENTRIES_MAX,
    DISCOVERY_RUNNING_HASH_DOMAIN, DiscoveryConfig, DiscoveryStateMachine, IngestBlockOutcome,
    ReorgOutcome, discovery_running_hash_initial, discovery_running_hash_update,
};
pub use wallet::{
    BundleDecryptedNote, DecryptedNote, HYBRID_BOUND_NOTE_KEY_DOMAIN, HYBRID_NOTE_KEY_DOMAIN,
    IronwoodWalletIdentity, ML_KEM_SEED_BYTES, NOTE_AEAD_TAG_BYTES, OpaqueActionCiphertext,
    derive_bound_hybrid_note_key, derive_hybrid_note_key, dummy_ml_kem_delivery_ciphertext,
    dummy_ml_kem_opaque_payload_1120, is_trial_decryptable_opaque_payload_len, ml_kem_decapsulate,
    ml_kem_encapsulate, seal_hybrid_note_ciphertext, trial_decrypt_bundle,
    trial_decrypt_opaque_payload,
};
