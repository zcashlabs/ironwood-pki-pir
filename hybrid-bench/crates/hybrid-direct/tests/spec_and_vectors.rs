//! Comprehensive unit and integration tests for `hybrid-direct` on `common-hybrid-mlkem`.

use hybrid_direct::{
    ADDRESS_LEN, COMPACT_WITH_PAYLOAD_1120_BYTES, ECDH_ONLY_RECEIVER_LEN, ECDH_ONLY_RECEIVER_TAG,
    EK_LEN, ENTRY_LEN_INTEROP_DISCOVERY, ENTRY_LEN_STRICT, FULL_ACTION_WITH_PAYLOAD_1120_BYTES,
    HYBRID_CONTEXT, HYBRID_RECEIVER_LEN, HYBRID_RECEIVER_TAG, HYBRID_VIEWING_KEY_LEN,
    constants::{hybrid_context, standard_payload_len, strict_payload_len},
    decrypt::{
        CompactScanOutcome, RecoveryOutcome, ScanMode, ScanOutcome, SweepError,
        derive_context_hash, derive_entry_hash, prepare_refused_note_sweep, recover_output,
        recover_output_with_leaf_hash, scan_action, scan_action_naive_dual_ecdh,
        scan_compact_action, scan_compact_action_naive_dual_ecdh,
    },
    keys::{
        HybridSpendingKey, HybridViewingKey, KemKeyPair, KeyError, derive_kem_seed,
        derive_ovk_hybrid,
    },
    receiver::{
        EcdhOnlyReceiver, HybridReceiver, Receiver, ReceiverError, bech32m_char_len,
        encode_bech32m, standard_receiver_size_metrics, validate_ek,
    },
    scheme::{DeliveryMode, RequestedOutput, SchemeError, prepare_hybrid_bundle},
    stream::{
        compute_opaque_payloads_digest, compute_payload_leaf_hash, verify_opaque_payload_proof,
    },
    vectors::{generate_verified_vector_suite, spec_constants},
};
use incrementalmerkletree::Hashable;
use orchard::{
    builder::{Builder, BundleType},
    bundle::BundleVersion,
    keys::Scope,
    note_encryption::{CompactAction, HybridContribution},
    tree::Anchor,
    value::NoteValue,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use zcash_note_encryption::EphemeralKeyBytes;
use zeroize::ZeroizeOnDrop;

#[test]
fn key_derivation_vectors_match_exactly() {
    let sk_1_0 = HybridSpendingKey::from_seed(&spec_constants::SEED, 1, 0).unwrap();
    assert_eq!(hex::encode(sk_1_0.to_bytes()), spec_constants::SK_HYBRID_1_0);

    let sk_133_2 = HybridSpendingKey::from_seed(&spec_constants::SEED, 133, 2).unwrap();
    assert_eq!(hex::encode(sk_133_2.to_bytes()), spec_constants::SK_HYBRID_133_2);

    let hvk = sk_1_0.to_hybrid_viewing_key();
    assert_eq!(hex::encode(hvk.fvk().to_bytes()), spec_constants::FVK_1_0);
    assert_eq!(
        hex::encode(hvk.address_at(0, Scope::External).to_raw_address_bytes()),
        spec_constants::EXT_ADDR_0_1_0
    );
    assert_eq!(
        hex::encode(hvk.address_at(0, Scope::Internal).to_raw_address_bytes()),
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
    assert_eq!(hex::encode(hvk.kem().seed()), spec_constants::KEM_SEED_1_0);
    assert_eq!(hex::encode(hvk.ovk_hybrid_bytes()), spec_constants::OVK_HYBRID_1_0);
    assert_eq!(
        hex::encode(derive_context_hash(HYBRID_CONTEXT)),
        spec_constants::CONTEXT_HASH
    );
    assert_eq!(
        hex::encode(derive_context_hash(&[0x06, 0x06])),
        spec_constants::NOTE_KDF_CONTEXT_HASH
    );
    assert_eq!(COMPACT_WITH_PAYLOAD_1120_BYTES, 1_268);
    assert_eq!(FULL_ACTION_WITH_PAYLOAD_1120_BYTES, 1_940);
}

#[test]
fn key_hygiene_and_hvk_raw_encoding() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<HybridSpendingKey>();
    assert_zeroize_on_drop::<KemKeyPair>();
    assert_zeroize_on_drop::<HybridViewingKey>();

    let (sk, hvk) = HybridViewingKey::derive(&[0x01; 32], 1, 0).unwrap();
    assert_eq!(format!("{sk:?}"), "HybridSpendingKey(..)");
    assert!(!format!("{hvk:?}").contains(&hex::encode(hvk.ovk_hybrid_bytes())));
    assert!(!format!("{hvk:?}").contains(&hex::encode(hvk.kem().seed())));

    let raw = hvk.to_raw_bytes();
    assert_eq!(raw.len(), HYBRID_VIEWING_KEY_LEN);
    let decoded = HybridViewingKey::from_raw_bytes(&*raw).unwrap();
    assert_eq!(*decoded.to_raw_bytes(), *raw);
    assert_eq!(decoded.ek_bytes(), hvk.ek_bytes());

    assert_eq!(
        HybridViewingKey::from_raw_bytes(&raw[..191]).unwrap_err(),
        KeyError::InvalidViewingKeyLength(191)
    );
    assert!(matches!(
        HybridSpendingKey::from_seed(&[0x01; 32], 1 << 31, 0),
        Err(KeyError::InvalidCoinType(_))
    ));
    assert!(matches!(
        HybridSpendingKey::from_seed(&[0x01; 32], 1, 1 << 31),
        Err(KeyError::InvalidAccount(_))
    ));
    assert_eq!(hybrid_context().as_bytes(), HYBRID_CONTEXT);
    assert_eq!(strict_payload_len().get(), ENTRY_LEN_STRICT);
    assert_eq!(standard_payload_len().get(), ENTRY_LEN_INTEROP_DISCOVERY);
}

#[test]
fn receiver_encoding_and_fips203_validation() {
    let (_, hvk) = HybridViewingKey::derive(&[0x01; 32], 1, 0).unwrap();
    let addr = hvk.address_at(0, Scope::External);
    let ecdh = EcdhOnlyReceiver::new(addr);
    let ecdh_raw = ecdh.to_raw_bytes();
    assert_eq!(ecdh_raw.len(), ECDH_ONLY_RECEIVER_LEN);
    assert_eq!(ecdh_raw[0], ECDH_ONLY_RECEIVER_TAG);
    assert_eq!(Receiver::from_raw_bytes(&ecdh_raw).unwrap(), Receiver::EcdhOnly(ecdh));

    let hybrid = hvk.external_receiver(0);
    let hybrid_raw = hybrid.to_raw_bytes();
    assert_eq!(hybrid_raw.len(), HYBRID_RECEIVER_LEN);
    assert_eq!(hybrid_raw[0], HYBRID_RECEIVER_TAG);
    assert_eq!(
        Receiver::from_raw_bytes(&hybrid_raw).unwrap(),
        Receiver::Hybrid(hybrid.clone())
    );

    assert_eq!(Receiver::from_raw_bytes(&[]), Err(ReceiverError::Empty));
    assert_eq!(
        Receiver::from_raw_bytes(&[0x02; 44]),
        Err(ReceiverError::UnknownTag(0x02))
    );

    let mut trunc_44 = [0u8; 44];
    trunc_44.copy_from_slice(&hybrid_raw[..44]);
    assert_eq!(
        Receiver::from_raw_bytes(&trunc_44),
        Err(ReceiverError::InvalidLength {
            tag: HYBRID_RECEIVER_TAG,
            expected: HYBRID_RECEIVER_LEN,
            found: 44,
        })
    );

    let bad_ek = [0xffu8; EK_LEN];
    assert_eq!(validate_ek(&bad_ek), Err(ReceiverError::InvalidEncapsulationKey));
    let mut bad_hybrid = hybrid_raw;
    bad_hybrid[1 + ADDRESS_LEN..].copy_from_slice(&bad_ek);
    assert_eq!(
        Receiver::from_raw_bytes(&bad_hybrid),
        Err(ReceiverError::InvalidEncapsulationKey)
    );
    assert_eq!(
        HybridReceiver::new(addr, bad_ek),
        Err(ReceiverError::InvalidEncapsulationKey)
    );

    let encoded = encode_bech32m("u", &hybrid_raw).unwrap();
    assert_eq!(encoded.len(), bech32m_char_len(1, HYBRID_RECEIVER_LEN));
    let metrics = standard_receiver_size_metrics();
    assert_eq!(metrics[2].raw_bytes, 1_228);
    assert_eq!(metrics[2].bech32m_chars, 1_973);
    assert!(metrics[2].fits_static_qr_v40l_alphanumeric);
}

#[test]
fn sender_refuses_ecdh_only_to_hybrid_and_aux_in_strict() {
    let (_, hvk) = HybridViewingKey::derive(&[0x01; 32], 1, 0).unwrap();
    let hybrid = hvk.external_receiver(0);
    let same_addr_ecdh = EcdhOnlyReceiver::new(hybrid.address());

    let err = prepare_hybrid_bundle(
        DeliveryMode::Interop1120,
        &[
            RequestedOutput::hybrid(hybrid.clone()),
            RequestedOutput::ecdh_only(same_addr_ecdh),
        ],
        core::iter::empty(),
        None,
    )
    .unwrap_err();
    assert_eq!(err, SchemeError::EcdhOnlyToHybridReceiver);

    let err = prepare_hybrid_bundle(
        DeliveryMode::Strict1088,
        &[RequestedOutput::ecdh_only(same_addr_ecdh)],
        [hybrid.address()],
        None,
    )
    .unwrap_err();
    assert_eq!(err, SchemeError::EcdhOnlyToHybridReceiver);

    let err = prepare_hybrid_bundle(
        DeliveryMode::Strict1088,
        &[RequestedOutput::hybrid_with_aux(hybrid, [0xaa; 32])],
        core::iter::empty(),
        None,
    )
    .unwrap_err();
    assert_eq!(err, SchemeError::AuxNotAllowedInStrictMode);
}

#[test]
fn single_ecdh_compact_and_full_round_trip_and_leaf_hash_recovery() {
    let (_, sender) = HybridViewingKey::derive(&[0x10; 32], 1, 0).unwrap();
    let (_, recipient) = HybridViewingKey::derive(&[0x20; 32], 1, 0).unwrap();
    let ext_rcv = recipient.external_receiver(0);
    let change_rcv = sender.change_receiver();

    for (mode, scan_mode, aux) in [
        (DeliveryMode::Interop1120, ScanMode::Interop1120, Some([0xcd; 32])),
        (DeliveryMode::Strict1088, ScanMode::Strict1088, None),
    ] {
        let plan = prepare_hybrid_bundle(
            mode,
            &[
                RequestedOutput::Hybrid {
                    receiver: ext_rcv.clone(),
                    aux,
                },
                RequestedOutput::hybrid(change_rcv.clone()),
            ],
            core::iter::empty(),
            Some([0x42; 32]),
        )
        .unwrap();
        let mut contribs = plan.contributions.into_iter();
        let pay_contrib = contribs.next().flatten().unwrap();
        let chg_contrib = contribs.next().flatten().unwrap();

        let version = BundleVersion::ironwood_v3();
        let mut builder = Builder::new(
            BundleType::DEFAULT,
            version,
            version.default_flags(),
            Anchor::empty_tree(),
        )
        .unwrap();
        let mut memo = [0u8; 512];
        memo[..5].copy_from_slice(b"hello");
        builder
            .add_hybrid_output(
                Some(sender.ovk_hybrid()),
                ext_rcv.address(),
                NoteValue::from_raw(10_000),
                memo,
                pay_contrib,
                hybrid_context(),
            )
            .unwrap();
        builder
            .add_hybrid_output(
                Some(sender.ovk_hybrid()),
                change_rcv.address(),
                NoteValue::from_raw(20_000),
                [0u8; 512],
                chg_contrib,
                hybrid_context(),
            )
            .unwrap();
        builder.enable_opaque_payloads(plan.output_payloads).unwrap();

        let (bundle, meta) = builder
            .build::<i64>(ChaCha20Rng::from_seed([0x77; 32]))
            .unwrap()
            .unwrap();

        let payloads = bundle.opaque_payloads().unwrap();
        assert_eq!(payloads.payload_len().get(), mode.entry_len());

        let pay_idx = meta.output_action_index(0).unwrap();
        let chg_idx = meta.output_action_index(1).unwrap();
        let pay_action = &bundle.actions()[pay_idx];
        let pay_payload = payloads.payload(pay_idx).unwrap();
        let chg_action = &bundle.actions()[chg_idx];
        let chg_payload = payloads.payload(chg_idx).unwrap();

        if let Some(a) = aux {
            assert_eq!(&pay_payload[ENTRY_LEN_STRICT..], &a);
            assert_eq!(
                scan_action(&recipient, pay_action, Some(pay_payload), false, ScanMode::Strict1088),
                ScanOutcome::NotForAccount
            );
        }

        // Compact 52 B single-ECDH scan matches full scan & naive dual-ECDH.
        let compact_pay = CompactAction::from_parts(
            *pay_action.nullifier(),
            *pay_action.cmx(),
            EphemeralKeyBytes(pay_action.encrypted_note().epk_bytes),
            pay_action.encrypted_note().enc_ciphertext[0..52].try_into().unwrap(),
        );
        let ss = recipient.decapsulate(pay_payload[..ENTRY_LEN_STRICT].try_into().unwrap());
        let contrib = HybridContribution::from_bytes(*ss);
        let c_single = scan_compact_action(&recipient, &compact_pay, Some(pay_payload), false, scan_mode);
        let c_naive = scan_compact_action_naive_dual_ecdh(
            &recipient,
            &compact_pay,
            Some(pay_payload),
            Some(&contrib),
            false,
        );
        assert_eq!(c_single, c_naive);
        assert!(matches!(c_single, CompactScanOutcome::CreditedHybrid { scope: Scope::External, .. }));

        let f_single = scan_action(&recipient, pay_action, Some(pay_payload), false, scan_mode);
        let f_naive = scan_action_naive_dual_ecdh(
            &recipient,
            pay_action,
            Some(pay_payload),
            Some(&contrib),
            false,
        );
        assert_eq!(f_single, f_naive);
        assert!(matches!(f_single, ScanOutcome::CreditedHybrid { scope: Scope::External, .. }));

        // Sender scans internal change.
        let chg_got = scan_action(&sender, chg_action, Some(chg_payload), false, scan_mode);
        assert!(matches!(chg_got, ScanOutcome::CreditedHybrid { scope: Scope::Internal, .. }));

        // Sender recovers with full payload AND with retained ZTxIdIrnPaylLeaf only.
        let rec_full = recover_output(&sender.ovk_hybrid(), pay_action, Some(pay_payload));
        let leaf = derive_entry_hash(pay_payload);
        let rec_leaf = recover_output_with_leaf_hash(&sender.ovk_hybrid(), pay_action, Some(&leaf));
        assert!(matches!(rec_full, RecoveryOutcome::Hybrid { .. }));
        assert_eq!(rec_leaf, rec_full);

        // Verify digest proof helper with ZTxIdIrnPaylList / ZTxIdIrnPaylLeaf.
        let leaves: Vec<[u8; 32]> = payloads.payloads().map(compute_payload_leaf_hash).collect();
        let digest = compute_opaque_payloads_digest(mode.entry_len() as u32, &leaves).unwrap();
        let siblings: Vec<[u8; 32]> = leaves
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != pay_idx)
            .map(|(_, h)| *h)
            .collect();
        verify_opaque_payload_proof(
            mode.entry_len() as u32,
            pay_idx as u32,
            pay_payload,
            &siblings,
            &digest,
        )
        .unwrap();
    }
}

#[test]
fn refused_ecdh_only_compact_detection_and_sweep_helper() {
    let (_, sender) = HybridViewingKey::derive(&[0x30; 32], 1, 0).unwrap();
    let (_, recipient) = HybridViewingKey::derive(&[0x40; 32], 1, 0).unwrap();
    let target_addr = recipient.address_at(0, Scope::External);

    let plan = prepare_hybrid_bundle(
        DeliveryMode::Interop1120,
        &[RequestedOutput::ecdh_only(EcdhOnlyReceiver::new(target_addr))],
        core::iter::empty(),
        None,
    )
    .unwrap();

    let version = BundleVersion::ironwood_v3();
    let mut builder = Builder::new(
        BundleType::DEFAULT,
        version,
        version.default_flags(),
        Anchor::empty_tree(),
    )
    .unwrap();
    builder
        .add_output(
            Some(sender.ovk_hybrid()),
            target_addr,
            NoteValue::from_raw(50_000),
            [0u8; 512],
        )
        .unwrap();
    builder.enable_opaque_payloads(plan.output_payloads).unwrap();
    let (bundle, meta) = builder
        .build::<i64>(ChaCha20Rng::from_seed([0x88; 32]))
        .unwrap()
        .unwrap();

    let idx = meta.output_action_index(0).unwrap();
    let action = &bundle.actions()[idx];
    let payload = bundle.opaque_payloads().unwrap().payload(idx).unwrap();
    let compact = CompactAction::from_parts(
        *action.nullifier(),
        *action.cmx(),
        EphemeralKeyBytes(action.encrypted_note().epk_bytes),
        action.encrypted_note().enc_ciphertext[0..52].try_into().unwrap(),
    );

    // Compact pass statelessly detects RefusedEcdhOnly (NOT spendable).
    let c_res = scan_compact_action(&recipient, &compact, Some(payload), false, ScanMode::Interop1120);
    assert!(c_res.is_refused());
    assert!(!c_res.is_spendable());

    // Variant-0 coinbase with NO payload is credited.
    let c_cb = scan_compact_action(&recipient, &compact, None, true, ScanMode::Interop1120);
    assert!(matches!(c_cb, CompactScanOutcome::CreditedCoinbase { .. }));
    assert!(c_cb.is_spendable());

    // Verify 0 B variant-2 payload is distinguishable from variant 0 (`Some(&[])` vs `None`).
    let c_empty_v2 = scan_compact_action(&recipient, &compact, Some(&[]), true, ScanMode::Interop1120);
    assert!(c_empty_v2.is_refused());

    // Verify sweep helper rejects fee >= value and prepares a valid hybrid opaque-payload builder.
    let refused_note = *c_res.note().unwrap();
    let empty_hash = orchard::tree::MerkleHashOrchard::empty_root(0.into());
    let dummy_path = orchard::tree::MerklePath::from_parts(0, [empty_hash; 32]);
    let note_anchor: Anchor = dummy_path.root(orchard::note::ExtractedNoteCommitment::from(
        refused_note.commitment(),
    ));
    let err = prepare_refused_note_sweep(
        &recipient,
        refused_note,
        dummy_path.clone(),
        note_anchor,
        50_000,
        None,
        DeliveryMode::Interop1120,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        SweepError::InsufficientValue {
            note_value: 50_000,
            fee: 50_000
        }
    ));
    let sweep_builder = prepare_refused_note_sweep(
        &recipient,
        refused_note,
        dummy_path,
        note_anchor,
        10_000,
        None,
        DeliveryMode::Interop1120,
    )
    .unwrap();
    assert_eq!(sweep_builder.bundle_version(), BundleVersion::ironwood_v3());
    assert!(sweep_builder.has_hybrid_outputs());
}

#[test]
fn vector_suite_is_deterministic_and_syncable() {
    let suite_a = generate_verified_vector_suite();
    let suite_b = generate_verified_vector_suite();
    let json_a = serde_json::to_string_pretty(&suite_a).unwrap();
    let json_b = serde_json::to_string_pretty(&suite_b).unwrap();
    assert_eq!(json_a, json_b, "vector suite generation must be deterministic");
    assert_eq!(suite_a.payload_leaf_personalization, "ZTxIdIrnPaylLeaf");

    let docs_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/test-vectors/mlkem768-vectors.json");
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::create_dir_all(docs_path.parent().unwrap()).unwrap();
        std::fs::write(&docs_path, format!("{json_a}\n")).unwrap();
    }
}
