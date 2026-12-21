//! Key-derivation and deterministic ML-KEM-768 whole-action test vectors on `common-hybrid-mlkem`.
//!
//! - Uses `ZTxIdIrnPaylLeaf` for per-action opaque payload leaf hashing.
//! - Primary standard-relay vector: `1,120 B` (`kem_ct[0..1088] || aux[32]`).
//! - Secondary mined-only vector (under `zakura#3029` standard relay policy): `1,088 B` (`kem_ct`).
//! - Verifies compact 52 B single-ECDH scan, full single-ECDH scan, full-payload recovery,
//!   and `ZTxIdIrnPaylLeaf`-only recovery (`try_hybrid_output_recovery_with_leaf_hash`).
//! - No `enc_tag`-bound `ock'` section (indexers retain opaque payloads / `ZTxIdIrnPaylLeaf`).

use orchard::{
    builder::{Builder, BundleType},
    bundle::BundleVersion,
    keys::Scope,
    note_encryption::CompactAction,
    tree::Anchor,
    value::NoteValue,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use zcash_note_encryption::EphemeralKeyBytes;

use crate::constants::{
    ENTRY_LEN_INTEROP_DISCOVERY, ENTRY_LEN_STRICT, HYBRID_CONTEXT, HYBRID_KEY_CONTEXT,
    HYBRID_ZIP_NUMBER, hybrid_context,
};
use crate::decrypt::{
    CompactScanOutcome, RecoveryOutcome, ScanMode, ScanOutcome, derive_context_hash,
    derive_entry_hash, derive_hybrid_note_key, derive_ock_entry_hash_bound, recover_output,
    recover_output_with_leaf_hash, scan_action, scan_compact_action,
};
use crate::keys::{HybridSpendingKey, HybridViewingKey, derive_kem_seed, derive_ovk_hybrid};
use crate::receiver::{EcdhOnlyReceiver, standard_receiver_size_metrics};
use crate::scheme::{DeliveryMode, RequestedOutput, prepare_hybrid_bundle};

fn hash256_hex(data: &[u8]) -> String {
    hex::encode(blake2b_simd::Params::new().hash_length(32).hash(data).as_bytes())
}

/// Exact key-derivation constants (aligned with `ZTxIdIrnPaylLeaf`).
pub mod spec_constants {
    /// Wallet seed `[0x01; 32]`.
    pub const SEED: [u8; 32] = [0x01; 32];

    /// `sk_hybrid` for seed `[01]x32`, coin type `1`, account `0`.
    pub const SK_HYBRID_1_0: &str =
        "501e91d17db00d17b140177d70873f60e83b46d72480fc53d22ed3514bd8ae4f";
    /// `sk_hybrid` for seed `[01]x32`, coin type `133`, account `2`.
    pub const SK_HYBRID_133_2: &str =
        "1b3366901025c55c97af2d3b2b5b0d5be538ef1341c09c66364477a6a24f70e1";

    /// Raw 96-byte FVK `ak || nk || rivk` for `(1, 0)` with `use_qsk = false`.
    pub const FVK_1_0: &str = concat!(
        "f58f1b0e3011f93d66e5876cc4b4d17dad8fb84513e67b9d278878dc83a19735",
        "a9f5042bcb8f4050e14f9d2323e47025a8d8cd39de60bbc86a827d7e2a44082c",
        "94650c2b52918a847286d22ac3852a4bcc1dd804f3c177b394aaa7671af8590b"
    );
    /// Raw 43-byte external address at diversifier index 0 for `(1, 0)`.
    pub const EXT_ADDR_0_1_0: &str =
        "906537a46daa8de3266bb3e214d5b22d72b438d2be8c535f0a0fbce53b7b7fdc466ba624773012e2cb741d";
    /// Raw 43-byte internal address at diversifier index 0 for `(1, 0)`.
    pub const INT_ADDR_0_1_0: &str =
        "99d56c3bd6eeae08c350bca3807692f273597b9b66d114f6379d2691f73a22ec31d39e42444741bf611ca2";

    /// `d || z` for `sk_hybrid = [01]x32`.
    pub const KEM_SEED_01X32: &str = concat!(
        "cf83da5a0f7d74cb695b1049196dd7713cb9ad21cb39b0771527301033fadb95",
        "51f7865e294e0c757ab90130a1bd4a2cae530f5f1eddd40c1b907a3c00357c50"
    );
    /// `ovk_hybrid` for `sk_hybrid = [01]x32`.
    pub const OVK_HYBRID_01X32: &str =
        "15d9e029836bb52ccc8e801a1a4195f0385806d8cbf38b92e5a9867428a419bf";

    /// `d || z` for `sk_hybrid` of seed `[01]x32`, coin type `1`, account `0`.
    pub const KEM_SEED_1_0: &str = concat!(
        "6b7662a4106674e915f088ca8b6f4f0527b253f7cad07763750ead667cb3021e",
        "adbafc1646fc48ac913ebf85a0f0fe2931f1f548091c5b59cbb800aaef27a538"
    );
    /// `ovk_hybrid` for `sk_hybrid` of seed `[01]x32`, coin type `1`, account `0`.
    pub const OVK_HYBRID_1_0: &str =
        "e329553ad30210330661f01c0fa117bab1659db05d727b203eb7d73037e7004f";

    /// `context_hash` of `HybridContext = "ironwood-hybrid-mlkem768-v1"`.
    pub const CONTEXT_HASH: &str =
        "8d4558b61b4931bf854d687bb130f9c78d26b09b0db2060187be02f5764995f4";

    /// Test vector `context_hash` for `context = 0606`.
    pub const NOTE_KDF_CONTEXT_HASH: &str =
        "18fc7ebf4068117970f42b8dc62d09697e30b4a1d9f1b591730f66117e760a77";
}

/// Complete serialized bundle of key-derivation + deterministic ML-KEM-768 opaque-payload vectors.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TestVectorSuite {
    /// Spec reference metadata.
    pub spec_reference: String,
    /// Personalization string used for per-action opaque payload leaf hashing.
    pub payload_leaf_personalization: String,
    /// `HybridContext` ASCII string.
    pub hybrid_context: String,
    /// `HybridKeyContext` ASCII string.
    pub hybrid_key_context: String,
    /// `HybridZipNumber`.
    pub hybrid_zip_number: u32,
    /// Key derivation and `ZTxIdIrnPaylLeaf`-bound KDF vectors.
    pub key_derivation_vectors: KeyDerivationVectors,
    /// Whole-action deterministic ML-KEM-768 vectors (`1,120 B` primary, `1,088 B` mined-only).
    pub mlkem768_vectors: MlKem768Vectors,
    /// Receiver UX size comparison metrics.
    pub receiver_size_metrics: Vec<serde_json::Value>,
}

/// Key derivation and `ZTxIdIrnPaylLeaf`-bound KDF test vectors.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyDerivationVectors {
    pub seed_hex: String,
    pub sk_hybrid_coin1_acct0: String,
    pub sk_hybrid_coin133_acct2: String,
    pub fvk_1_0: String,
    pub external_address_0_1_0: String,
    pub internal_address_0_1_0: String,
    pub kem_seed_sk_01x32: String,
    pub ovk_hybrid_sk_01x32: String,
    pub kem_seed_1_0: String,
    pub ovk_hybrid_1_0: String,
    pub hybrid_viewing_key_192b_1_0: String,
    pub context_hash: String,
    pub note_kdf_payload_hex: String,
    pub note_kdf_payload_leaf_hash: String,
    pub note_kdf_context_hash: String,
    pub note_kdf_k: String,
    pub note_kdf_ock_prime: String,
}

/// Deterministic whole-action test vectors (`1,120 B` primary standard-relay, `1,088 B` mined-only).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MlKem768Vectors {
    pub recipient_ek_1_0_len: usize,
    pub recipient_ek_1_0_blake2b256: String,
    pub recipient_ek_1_0_hex: String,
    pub recipient_hybrid_receiver_1228b_len: usize,
    pub recipient_hybrid_receiver_1228b_blake2b256: String,
    pub sender_seed_hex: String,
    pub sender_ovk_hybrid_hex: String,
    pub standard_1120_action: WholeActionVector,
    pub mined_only_1088_action: WholeActionVector,
    pub refused_ecdh_only_action: RefusedActionVector,
}

/// Serialized whole-action hybrid encryption, compact/full scanning, and recovery vector.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WholeActionVector {
    pub payload_len: usize,
    pub relay_policy_note: String,
    pub action_index: usize,
    pub value_zat: u64,
    pub memo_ascii: String,
    pub builder_rng_seed_hex: String,
    pub scheme_rng_seed_hex: String,
    pub aux_hex: Option<String>,
    pub payload_leaf_hash_hex: String,
    pub opaque_payload_hex: String,
    pub nullifier_hex: String,
    pub cmx_hex: String,
    pub epk_hex: String,
    pub cv_net_hex: String,
    pub enc_ciphertext_hex: String,
    pub out_ciphertext_hex: String,
    pub compact_scan_outcome: String,
    pub full_scan_outcome: String,
    pub recovery_outcome: String,
    pub recovery_with_leaf_hash_outcome: String,
    pub tampered_payload_last_byte_scan: String,
    pub tampered_payload_last_byte_recovery: String,
}

/// Serialized refused ECDH-only payment vector.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RefusedActionVector {
    pub payload_len: usize,
    pub action_index: usize,
    pub value_zat: u64,
    pub nullifier_hex: String,
    pub cmx_hex: String,
    pub epk_hex: String,
    pub enc_ciphertext_hex: String,
    pub opaque_payload_hex: String,
    pub compact_scan_outcome_variant2: String,
    pub full_scan_outcome_variant2: String,
    pub scan_outcome_variant2_spendable: bool,
    pub scan_outcome_coinbase_no_payload: String,
    pub scan_outcome_coinbase_no_payload_spendable: bool,
}

/// Generates and verifies the complete suite of key-derivation and opaque-payload vectors.
#[must_use]
pub fn generate_verified_vector_suite() -> TestVectorSuite {
    let sk_1_0 = HybridSpendingKey::from_seed(&spec_constants::SEED, 1, 0).expect("valid sk (1,0)");
    assert_eq!(hex::encode(sk_1_0.to_bytes()), spec_constants::SK_HYBRID_1_0);

    let sk_133_2 =
        HybridSpendingKey::from_seed(&spec_constants::SEED, 133, 2).expect("valid sk (133,2)");
    assert_eq!(hex::encode(sk_133_2.to_bytes()), spec_constants::SK_HYBRID_133_2);

    let hvk_1_0 = sk_1_0.to_hybrid_viewing_key();
    assert_eq!(hex::encode(hvk_1_0.fvk().to_bytes()), spec_constants::FVK_1_0);
    assert_eq!(
        hex::encode(hvk_1_0.address_at(0, Scope::External).to_raw_address_bytes()),
        spec_constants::EXT_ADDR_0_1_0
    );
    assert_eq!(
        hex::encode(hvk_1_0.address_at(0, Scope::Internal).to_raw_address_bytes()),
        spec_constants::INT_ADDR_0_1_0
    );
    assert_eq!(
        hex::encode(*derive_kem_seed(&[0x01; 32])),
        spec_constants::KEM_SEED_01X32
    );
    assert_eq!(
        hex::encode(*derive_ovk_hybrid(&[0x01; 32])),
        spec_constants::OVK_HYBRID_01X32
    );
    assert_eq!(hex::encode(hvk_1_0.kem().seed()), spec_constants::KEM_SEED_1_0);
    assert_eq!(
        hex::encode(hvk_1_0.ovk_hybrid_bytes()),
        spec_constants::OVK_HYBRID_1_0
    );

    let ctx_hash = derive_context_hash(HYBRID_CONTEXT);
    assert_eq!(hex::encode(ctx_hash), spec_constants::CONTEXT_HASH);

    let kdf_payload = [0x05u8, 0x05, 0x05];
    let kdf_leaf_hash = derive_entry_hash(&kdf_payload);
    let kdf_ctx_hash = derive_context_hash(&[0x06, 0x06]);
    assert_eq!(hex::encode(kdf_ctx_hash), spec_constants::NOTE_KDF_CONTEXT_HASH);
    let kdf_k = derive_hybrid_note_key(
        &[0x01; 32],
        &[0x02; 32],
        &[0x03; 32],
        &[0x04; 32],
        &kdf_leaf_hash,
        &kdf_ctx_hash,
    );
    let kdf_ock_prime = derive_ock_entry_hash_bound(&[0x07; 32], &kdf_leaf_hash, &kdf_ctx_hash);

    let hvk_raw = hvk_1_0.to_raw_bytes();
    let hvk_roundtrip = HybridViewingKey::from_raw_bytes(&*hvk_raw).expect("valid 192B HVK");
    assert_eq!(*hvk_roundtrip.to_raw_bytes(), *hvk_raw);

    let sender_seed = [0x02u8; 32];
    let (_sender_sk, sender_hvk) =
        HybridViewingKey::derive(&sender_seed, 1, 0).expect("valid sender key");
    let recipient_receiver = hvk_1_0.external_receiver(0);
    let recipient_receiver_raw = recipient_receiver.to_raw_bytes();

    // Primary standard-relay vector: 1,120 B.
    let standard_memo = b"ironwood-hybrid-mlkem768-v1 standard 1120B vector";
    let standard_aux = [0xab; 32];
    let standard_vec = build_and_verify_whole_action(
        DeliveryMode::Interop1120,
        ScanMode::Interop1120,
        "standard relay allowed under zakura#3029 (0 B or 1,120 B)",
        &sender_hvk,
        &hvk_1_0,
        75_000,
        standard_memo,
        [0x33; 32],
        [0x44; 32],
        Some(standard_aux),
    );

    // Secondary mined-only vector: 1,088 B.
    let strict_memo = b"ironwood-hybrid-mlkem768-v1 mined-only 1088B vector";
    let strict_vec = build_and_verify_whole_action(
        DeliveryMode::Strict1088,
        ScanMode::Strict1088,
        "mined-only under zakura#3029 standard relay policy",
        &sender_hvk,
        &hvk_1_0,
        50_000,
        strict_memo,
        [0x11; 32],
        [0x22; 32],
        None,
    );

    // Refused ECDH-only vector inside a standard 1,120 B variant-2 bundle.
    let refused_vec = build_and_verify_refused_ecdh_only(&sender_hvk, &hvk_1_0, 12_345, [0x55; 32]);

    let metrics_json = standard_receiver_size_metrics()
        .into_iter()
        .map(|m| serde_json::to_value(m).expect("serialize metrics"))
        .collect();

    TestVectorSuite {
        spec_reference: "common-hybrid-mlkem (ce744571d1) + zakura#3029 (27181c097c) + lwp-ironwood-opaque (500449b048)".to_string(),
        payload_leaf_personalization: "ZTxIdIrnPaylLeaf".to_string(),
        hybrid_context: String::from_utf8(HYBRID_CONTEXT.to_vec()).expect("ASCII"),
        hybrid_key_context: String::from_utf8(HYBRID_KEY_CONTEXT.to_vec()).expect("ASCII"),
        hybrid_zip_number: HYBRID_ZIP_NUMBER,
        key_derivation_vectors: KeyDerivationVectors {
            seed_hex: hex::encode(spec_constants::SEED),
            sk_hybrid_coin1_acct0: hex::encode(sk_1_0.to_bytes()),
            sk_hybrid_coin133_acct2: hex::encode(sk_133_2.to_bytes()),
            fvk_1_0: hex::encode(hvk_1_0.fvk().to_bytes()),
            external_address_0_1_0: hex::encode(
                hvk_1_0.address_at(0, Scope::External).to_raw_address_bytes(),
            ),
            internal_address_0_1_0: hex::encode(
                hvk_1_0.address_at(0, Scope::Internal).to_raw_address_bytes(),
            ),
            kem_seed_sk_01x32: hex::encode(*derive_kem_seed(&[0x01; 32])),
            ovk_hybrid_sk_01x32: hex::encode(*derive_ovk_hybrid(&[0x01; 32])),
            kem_seed_1_0: hex::encode(hvk_1_0.kem().seed()),
            ovk_hybrid_1_0: hex::encode(hvk_1_0.ovk_hybrid_bytes()),
            hybrid_viewing_key_192b_1_0: hex::encode(*hvk_raw),
            context_hash: hex::encode(ctx_hash),
            note_kdf_payload_hex: hex::encode(kdf_payload),
            note_kdf_payload_leaf_hash: hex::encode(kdf_leaf_hash),
            note_kdf_context_hash: hex::encode(kdf_ctx_hash),
            note_kdf_k: hex::encode(kdf_k),
            note_kdf_ock_prime: hex::encode(kdf_ock_prime),
        },
        mlkem768_vectors: MlKem768Vectors {
            recipient_ek_1_0_len: hvk_1_0.ek_bytes().len(),
            recipient_ek_1_0_blake2b256: hash256_hex(hvk_1_0.ek_bytes()),
            recipient_ek_1_0_hex: hex::encode(hvk_1_0.ek_bytes()),
            recipient_hybrid_receiver_1228b_len: recipient_receiver_raw.len(),
            recipient_hybrid_receiver_1228b_blake2b256: hash256_hex(&recipient_receiver_raw),
            sender_seed_hex: hex::encode(sender_seed),
            sender_ovk_hybrid_hex: hex::encode(sender_hvk.ovk_hybrid_bytes()),
            standard_1120_action: standard_vec,
            mined_only_1088_action: strict_vec,
            refused_ecdh_only_action: refused_vec,
        },
        receiver_size_metrics: metrics_json,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_and_verify_whole_action(
    mode: DeliveryMode,
    scan_mode: ScanMode,
    relay_policy_note: &str,
    sender_hvk: &HybridViewingKey,
    recipient_hvk: &HybridViewingKey,
    value_zat: u64,
    memo_ascii: &[u8],
    builder_seed: [u8; 32],
    scheme_seed: [u8; 32],
    aux: Option<[u8; 32]>,
) -> WholeActionVector {
    let mut memo = [0u8; 512];
    memo[..memo_ascii.len()].copy_from_slice(memo_ascii);

    let recipient = recipient_hvk.external_receiver(0);
    let req = match aux {
        Some(a) => RequestedOutput::hybrid_with_aux(recipient.clone(), a),
        None => RequestedOutput::hybrid(recipient.clone()),
    };
    let plan = prepare_hybrid_bundle(mode, &[req], core::iter::empty(), Some(scheme_seed))
        .expect("valid hybrid plan");
    let contrib = plan
        .contributions
        .into_iter()
        .next()
        .flatten()
        .expect("hybrid contribution");

    let version = BundleVersion::ironwood_v3();
    let mut builder = Builder::new(
        BundleType::DEFAULT,
        version,
        version.default_flags(),
        Anchor::empty_tree(),
    )
    .expect("valid ironwood builder");
    builder
        .add_hybrid_output(
            Some(sender_hvk.ovk_hybrid()),
            recipient.address(),
            NoteValue::from_raw(value_zat),
            memo,
            contrib,
            hybrid_context(),
        )
        .expect("add hybrid output");
    builder
        .enable_opaque_payloads(plan.output_payloads)
        .expect("enable opaque payloads");

    let (bundle, meta) = builder
        .build::<i64>(ChaCha20Rng::from_seed(builder_seed))
        .expect("build")
        .expect("non-empty bundle");

    let action_index = meta.output_action_index(0).expect("output action index");
    let action = &bundle.actions()[action_index];
    let payloads = bundle.opaque_payloads().expect("opaque payloads present");
    let payload = payloads.payload(action_index).expect("payload present");
    assert_eq!(payload.len(), mode.entry_len());

    let compact_action = CompactAction::from_parts(
        *action.nullifier(),
        *action.cmx(),
        EphemeralKeyBytes(action.encrypted_note().epk_bytes),
        action.encrypted_note().enc_ciphertext[0..52]
            .try_into()
            .expect("52 B prefix"),
    );

    let compact_scan = scan_compact_action(recipient_hvk, &compact_action, Some(payload), false, scan_mode);
    match &compact_scan {
        CompactScanOutcome::CreditedHybrid {
            scope,
            note,
            address,
        } => {
            assert_eq!(*scope, Scope::External);
            assert_eq!(note.value().inner(), value_zat);
            assert_eq!(*address, recipient.address());
        }
        other => panic!("expected compact CreditedHybrid, got {other:?}"),
    }

    let scan = scan_action(recipient_hvk, action, Some(payload), false, scan_mode);
    match &scan {
        ScanOutcome::CreditedHybrid {
            scope,
            note,
            address,
            memo: got_memo,
        } => {
            assert_eq!(*scope, Scope::External);
            assert_eq!(note.value().inner(), value_zat);
            assert_eq!(*address, recipient.address());
            assert_eq!(*got_memo, memo);
        }
        other => panic!("expected CreditedHybrid, got {other:?}"),
    }

    let leaf_hash = derive_entry_hash(payload);
    let sender_ovk = sender_hvk.ovk_hybrid();
    let recovery = recover_output(&sender_ovk, action, Some(payload));
    assert!(matches!(recovery, RecoveryOutcome::Hybrid { .. }));
    let recovery_leaf = recover_output_with_leaf_hash(&sender_ovk, action, Some(&leaf_hash));
    assert_eq!(recovery_leaf, recovery);

    // Verify full payload binding (including byte 1,119 in 1,120 B mode).
    let mut tampered = payload.to_vec();
    *tampered.last_mut().expect("non-empty") ^= 0x01;
    assert_eq!(
        scan_action(recipient_hvk, action, Some(&tampered), false, scan_mode),
        ScanOutcome::NotForAccount
    );
    assert_eq!(
        recover_output(&sender_ovk, action, Some(&tampered)),
        RecoveryOutcome::NotRecovered
    );
    // Without payload OR leaf hash, hybrid recovery fails.
    assert_eq!(
        recover_output(&sender_ovk, action, None),
        RecoveryOutcome::NotRecovered
    );

    let _ = ENTRY_LEN_INTEROP_DISCOVERY;
    let _ = ENTRY_LEN_STRICT;

    WholeActionVector {
        payload_len: payload.len(),
        relay_policy_note: relay_policy_note.to_string(),
        action_index,
        value_zat,
        memo_ascii: String::from_utf8(memo_ascii.to_vec()).expect("ASCII"),
        builder_rng_seed_hex: hex::encode(builder_seed),
        scheme_rng_seed_hex: hex::encode(scheme_seed),
        aux_hex: aux.map(hex::encode),
        payload_leaf_hash_hex: hex::encode(leaf_hash),
        opaque_payload_hex: hex::encode(payload),
        nullifier_hex: hex::encode(action.nullifier().to_bytes()),
        cmx_hex: hex::encode(action.cmx().to_bytes()),
        epk_hex: hex::encode(action.encrypted_note().epk_bytes),
        cv_net_hex: hex::encode(action.cv_net().to_bytes()),
        enc_ciphertext_hex: hex::encode(action.encrypted_note().enc_ciphertext),
        out_ciphertext_hex: hex::encode(action.encrypted_note().out_ciphertext),
        compact_scan_outcome: "CreditedHybrid(External)".to_string(),
        full_scan_outcome: "CreditedHybrid(External)".to_string(),
        recovery_outcome: "Hybrid".to_string(),
        recovery_with_leaf_hash_outcome: "Hybrid".to_string(),
        tampered_payload_last_byte_scan: "NotForAccount".to_string(),
        tampered_payload_last_byte_recovery: "NotRecovered".to_string(),
    }
}

fn build_and_verify_refused_ecdh_only(
    sender_hvk: &HybridViewingKey,
    recipient_hvk: &HybridViewingKey,
    value_zat: u64,
    builder_seed: [u8; 32],
) -> RefusedActionVector {
    let target_addr = recipient_hvk.address_at(0, Scope::External);
    let plan = prepare_hybrid_bundle(
        DeliveryMode::Interop1120,
        &[RequestedOutput::ecdh_only(EcdhOnlyReceiver::new(target_addr))],
        core::iter::empty(),
        Some([0x66; 32]),
    )
    .expect("plan without known-hybrid list");

    let version = BundleVersion::ironwood_v3();
    let mut builder = Builder::new(
        BundleType::DEFAULT,
        version,
        version.default_flags(),
        Anchor::empty_tree(),
    )
    .expect("valid ironwood builder");
    builder
        .add_output(
            Some(sender_hvk.ovk_hybrid()),
            target_addr,
            NoteValue::from_raw(value_zat),
            [0u8; 512],
        )
        .expect("add ordinary output");
    builder
        .enable_opaque_payloads(plan.output_payloads)
        .expect("enable opaque payloads");

    let (bundle, meta) = builder
        .build::<i64>(ChaCha20Rng::from_seed(builder_seed))
        .expect("build")
        .expect("non-empty bundle");

    let action_index = meta.output_action_index(0).expect("output action index");
    let action = &bundle.actions()[action_index];
    let payload = bundle
        .opaque_payloads()
        .expect("opaque payloads")
        .payload(action_index)
        .expect("payload");

    let compact_action = CompactAction::from_parts(
        *action.nullifier(),
        *action.cmx(),
        EphemeralKeyBytes(action.encrypted_note().epk_bytes),
        action.encrypted_note().enc_ciphertext[0..52]
            .try_into()
            .expect("52 B prefix"),
    );

    let compact_scan =
        scan_compact_action(recipient_hvk, &compact_action, Some(payload), false, ScanMode::Interop1120);
    assert!(matches!(compact_scan, CompactScanOutcome::RefusedEcdhOnly { .. }));
    assert!(!compact_scan.is_spendable());

    let full_scan = scan_action(recipient_hvk, action, Some(payload), false, ScanMode::Interop1120);
    assert!(matches!(full_scan, ScanOutcome::RefusedEcdhOnly { .. }));
    assert!(!full_scan.is_spendable());

    let coinbase_scan = scan_action(recipient_hvk, action, None, true, ScanMode::Interop1120);
    assert!(matches!(coinbase_scan, ScanOutcome::CreditedCoinbase { .. }));
    assert!(coinbase_scan.is_spendable());

    assert!(matches!(
        recover_output(&sender_hvk.ovk_hybrid(), action, Some(payload)),
        RecoveryOutcome::Ordinary { .. }
    ));

    RefusedActionVector {
        payload_len: ENTRY_LEN_INTEROP_DISCOVERY,
        action_index,
        value_zat,
        nullifier_hex: hex::encode(action.nullifier().to_bytes()),
        cmx_hex: hex::encode(action.cmx().to_bytes()),
        epk_hex: hex::encode(action.encrypted_note().epk_bytes),
        enc_ciphertext_hex: hex::encode(action.encrypted_note().enc_ciphertext),
        opaque_payload_hex: hex::encode(payload),
        compact_scan_outcome_variant2: "RefusedEcdhOnly(External)".to_string(),
        full_scan_outcome_variant2: "RefusedEcdhOnly(External)".to_string(),
        scan_outcome_variant2_spendable: false,
        scan_outcome_coinbase_no_payload: "CreditedCoinbase(External)".to_string(),
        scan_outcome_coinbase_no_payload_spendable: true,
    }
}
