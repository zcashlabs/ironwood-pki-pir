//! Exhaustive positive-space and negative-space unit tests for `ironwood-pki-protocol`.

use crate::*;

/// Builds a deterministic valid ML-KEM-768 encapsulation key where every 12-bit coefficient is
/// `< 3,329` and the 32-byte `rho` seed carries arbitrary bytes derived from `seed`.
fn make_valid_ek(seed: u8) -> EncapsulationKey {
    let mut bytes = [0u8; KEY_BYTES as usize];
    for chunk_index in 0..(ML_KEM_768_POLY_BYTES / 3) {
        let c0 = ((chunk_index * 17 + u32::from(seed) * 131) % u32::from(ML_KEM_MODULUS_Q)) as u16;
        let c1 = ((chunk_index * 29 + u32::from(seed) * 257) % u32::from(ML_KEM_MODULUS_Q)) as u16;
        pack_two_12bit_coeffs(&mut bytes, chunk_index, c0, c1);
    }
    // Fill rho (bytes 1,152..1,184) with high bytes including 0xff to test unconstrained seed.
    for offset in ML_KEM_768_POLY_BYTES..KEY_BYTES {
        bytes[u32_to_usize(offset)] = 0xffu8.wrapping_sub(seed).wrapping_sub(offset as u8);
    }
    EncapsulationKey::from_bytes(bytes).expect("constructed ML-KEM-768 key must be valid")
}

/// Packs two 12-bit little-endian coefficients into 3 bytes at `chunk_index * 3`.
fn pack_two_12bit_coeffs(
    bytes: &mut [u8; KEY_BYTES as usize],
    chunk_index: u32,
    c0: u16,
    c1: u16,
) {
    assert!(c0 < 4_096);
    assert!(c1 < 4_096);
    let offset = u32_to_usize(chunk_index * 3);
    bytes[offset] = (c0 & 0xff) as u8;
    bytes[offset + 1] = (((c0 >> 8) & 0x0f) | ((c1 & 0x0f) << 4)) as u8;
    bytes[offset + 2] = ((c1 >> 4) & 0xff) as u8;
}

#[test]
fn explicit_divisions_and_burn_economics() {
    assert_eq!(div_floor_u32(0, 6), 0);
    assert_eq!(div_floor_u32(5, 6), 0);
    assert_eq!(div_floor_u32(6, 6), 1);
    assert_eq!(div_floor_u32(24_575, 24_576), 0);
    assert_eq!(div_floor_u32(24_576, 24_576), 1);

    assert_eq!(div_exact_u32(1_184, KEY_BYTES), 1);
    assert_eq!(div_exact_u32(9_472, KEY_BYTES), 8);
    assert_eq!(div_ceil_u32(0, DATA_TABLE_ENTRIES_COUNT_MAX), 0);
    assert_eq!(div_ceil_u32(1, DATA_TABLE_ENTRIES_COUNT_MAX), 1);
    assert_eq!(div_ceil_u32(24_576, DATA_TABLE_ENTRIES_COUNT_MAX), 1);
    assert_eq!(div_ceil_u32(24_577, DATA_TABLE_ENTRIES_COUNT_MAX), 2);
    assert_eq!(div_ceil_u32(u32::MAX, DATA_TABLE_ENTRIES_COUNT_MAX), 174_763);

    // Under the 500-byte fee quantum: 1,088 B, 1,120 B, and 1,188 B all cost 1 + 3 = 4 logical actions (4,000 zat).
    assert_eq!(zip317_registration_bundle_fee_zat(1), 4_000);
    assert_eq!(zip317_registration_bundle_fee_zat(8), 32_000);
    assert_eq!(zip317_opaque_payload_logical_actions(1, KEM_CIPHERTEXT_BYTES), 3);
    assert_eq!(zip317_opaque_payload_logical_actions(1, DISCOVERY_ACTION_BYTES), 3);
    assert_eq!(zip317_delivery_logical_actions(1, REGISTRATION_ACTION_BYTES), 3);
}

#[test]
#[should_panic]
fn div_exact_panics_on_non_multiple() {
    let _ = div_exact_u32(1_185, KEY_BYTES);
}

#[test]
#[should_panic]
fn div_floor_panics_on_zero_denominator() {
    let _ = div_floor_u32(10, 0);
}

#[test]
fn fips203_modulus_boundary_positive_and_negative() {
    let mut max_valid = [0u8; KEY_BYTES as usize];
    for chunk_index in 0..(ML_KEM_768_POLY_BYTES / 3) {
        pack_two_12bit_coeffs(&mut max_valid, chunk_index, 3_328, 3_328);
    }
    max_valid[u32_to_usize(ML_KEM_768_POLY_BYTES)..].fill(0xff);
    assert!(validate_fips203_ek_bytes(&max_valid).is_ok());
    assert!(EncapsulationKey::from_bytes(max_valid).is_ok());

    let mut bad_first_even = max_valid;
    pack_two_12bit_coeffs(&mut bad_first_even, 0, 3_329, 3_328);
    assert_eq!(
        validate_fips203_ek_bytes(&bad_first_even),
        Err(ProtocolError::InvalidMlKemModulus {
            coeff_index: 0,
            coeff_value: 3_329,
        })
    );

    let mut bad_last_odd = max_valid;
    pack_two_12bit_coeffs(&mut bad_last_odd, 383, 3_328, 3_329);
    assert_eq!(
        validate_fips203_ek_bytes(&bad_last_odd),
        Err(ProtocolError::InvalidMlKemModulus {
            coeff_index: 767,
            coeff_value: 3_329,
        })
    );

    assert_eq!(
        EncapsulationKey::from_slice(&max_valid[..1_183]),
        Err(ProtocolError::InvalidLength {
            context: "EncapsulationKey",
            expected_bytes: KEY_BYTES,
            actual_bytes: 1_183,
        })
    );
}

#[test]
fn key_digest_domain_and_network_separation() {
    let ek = make_valid_ek(7);
    let genesis_a = [0x11u8; 32];
    let genesis_b = [0x22u8; 32];

    let digest_a = KeyDigest::compute(&genesis_a, &ek);
    let digest_b = KeyDigest::compute(&genesis_b, &ek);
    assert_ne!(digest_a, digest_b);

    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"zcash/ironwood/registry/v1/ek\0");
    preimage.extend_from_slice(&genesis_a);
    preimage.extend_from_slice(ek.as_bytes());
    assert_eq!(*digest_a.as_bytes(), sha256_bytes(&preimage));

    let hex_str = digest_a.to_hex();
    assert_eq!(KeyDigest::from_hex(&hex_str), Ok(digest_a));
    assert!(KeyDigest::from_hex(&hex_str.to_uppercase()).is_err());
    assert!(KeyDigest::from_hex("abcd").is_err());
}

#[test]
fn short_receiver_wire_layout_and_negative_length() {
    let genesis = [0x01u8; 32];
    let ek = make_valid_ek(3);
    let digest = ek.digest(&genesis);
    let diversifier = [0xaau8; 11];
    let pk_d = [0xbbu8; 32];
    let rank_index = 24_576 * 2 + 5 * 6 + 4;

    let short = ShortReceiver::new(diversifier, pk_d, digest, rank_index);
    let wire = short.to_bytes();
    assert_eq!(wire.len(), 79);
    assert_eq!(&wire[0..11], &diversifier);
    assert_eq!(&wire[11..43], &pk_d);
    assert_eq!(&wire[43..75], digest.as_bytes());
    assert_eq!(&wire[75..79], &rank_index.to_le_bytes());

    let decoded = ShortReceiver::from_slice(&wire).expect("valid 79-byte short receiver");
    assert_eq!(decoded, short);
    assert_eq!(
        decoded.slot_address(),
        SlotAddress {
            table_index: 2,
            row_index: 5,
            slot_index: 4,
        }
    );

    assert!(ShortReceiver::from_slice(&wire[..78]).is_err());
    assert!(ShortReceiver::from_slice(&[0u8; 80]).is_err());
}

#[test]
fn registration_action_encode_parse_and_negative_cases() {
    let genesis = [0x42u8; 32];
    let ek = make_valid_ek(11);
    let encoded = encode_registration_action(&ek);
    assert_eq!(encoded.len(), u32_to_usize(REGISTRATION_ACTION_BYTES));
    assert_eq!(&encoded[0..4], &REGISTRATION_MAGIC);

    match parse_registration_action(&encoded) {
        RegistrationActionOutcome::Valid(ek_ref) => {
            assert_eq!(ek_ref.as_bytes(), ek.as_bytes());
            assert_eq!(ek_ref.digest(&genesis), ek.digest(&genesis));
            assert_eq!(ek_ref.to_owned_key(), ek);
        }
        other => panic!("expected Valid registration action, got {other:?}"),
    }

    // Unrecognized magic, short buffers, and ZKD1 actions are ignored silently.
    assert_eq!(parse_registration_action(b"ZKR"), RegistrationActionOutcome::Ignored);
    assert_eq!(parse_registration_action(b"ZKR2xxxx"), RegistrationActionOutcome::Ignored);
    let disc = encode_discovery_action(
        DiscoveryTag::from_bytes([1u8; 16]),
        &[2u8; KEM_CIPHERTEXT_BYTES as usize],
        &[3u8; DISCOVERY_HINT_BYTES as usize],
    );
    assert_eq!(parse_registration_action(&disc), RegistrationActionOutcome::Ignored);

    // Wrong length after ZKR1 magic -> Malformed(InvalidLength).
    assert_eq!(
        parse_registration_action(b"ZKR1"),
        RegistrationActionOutcome::Malformed(RegistrationMalformedReason::InvalidLength {
            payload_bytes: 4
        })
    );
    assert_eq!(
        parse_registration_action(&encoded[..1_187]),
        RegistrationActionOutcome::Malformed(RegistrationMalformedReason::InvalidLength {
            payload_bytes: 1_187
        })
    );
    let mut double_key = Vec::with_capacity(4 + 2 * u32_to_usize(KEY_BYTES));
    double_key.extend_from_slice(&REGISTRATION_MAGIC);
    double_key.extend_from_slice(ek.as_bytes());
    double_key.extend_from_slice(ek.as_bytes());
    assert_eq!(
        parse_registration_action(&double_key),
        RegistrationActionOutcome::Malformed(RegistrationMalformedReason::InvalidLength {
            payload_bytes: 4 + 2 * u64::from(KEY_BYTES)
        })
    );

    // Exact length 1,188 with invalid FIPS-203 coefficient -> Malformed(InvalidMlKemModulus).
    let mut bad_ek_action = encoded;
    let mut bad_key = *ek.as_bytes();
    pack_two_12bit_coeffs(&mut bad_key, 42, 3_329, 0);
    bad_ek_action[4..].copy_from_slice(&bad_key);
    assert_eq!(
        parse_registration_action(&bad_ek_action),
        RegistrationActionOutcome::Malformed(RegistrationMalformedReason::InvalidMlKemModulus {
            coeff_index: 84,
            coeff_value: 3_329,
        })
    );
}

#[test]
fn sorted_distinct_registration_order_positive_and_negative() {
    let genesis = [0x33u8; 32];
    let keys = [make_valid_ek(1), make_valid_ek(2), make_valid_ek(3)];
    let (order, count) =
        sorted_distinct_registration_order(&keys, &genesis).expect("3 distinct keys must sort");
    assert_eq!(count, 3);
    let d0 = keys[u32_to_usize(order[0])].digest(&genesis);
    let d1 = keys[u32_to_usize(order[1])].digest(&genesis);
    let d2 = keys[u32_to_usize(order[2])].digest(&genesis);
    assert!(d0 < d1);
    assert!(d1 < d2);

    assert!(matches!(
        sorted_distinct_registration_order(&[], &genesis),
        Err(ProtocolError::InvalidBundleActionCount { actions_count: 0 })
    ));
    let nine_keys: Vec<EncapsulationKey> = (0u8..9).map(make_valid_ek).collect();
    assert!(matches!(
        sorted_distinct_registration_order(&nine_keys, &genesis),
        Err(ProtocolError::InvalidBundleActionCount { actions_count: 9 })
    ));
    let dup = [keys[0].clone(), keys[0].clone()];
    assert!(matches!(
        sorted_distinct_registration_order(&dup, &genesis),
        Err(ProtocolError::DuplicateRegistrationKey { .. })
    ));
}

#[test]
fn discovery_tags_epochs_and_row_index() {
    let genesis_a = [0x11u8; 32];
    let genesis_b = [0x22u8; 32];
    let d_a = [0x01u8; 11];
    let d_b = [0x02u8; 11];
    let pk_a = [0x03u8; 32];
    let pk_b = [0x04u8; 32];
    let ek_digest = make_valid_ek(9).digest(&genesis_a);

    // ZIP-XXXX §7.3 #1: first_contact_tag MUST change if d, pk_d, ek_digest, or genesis changes.
    let tag_base = first_contact_tag(&genesis_a, &d_a, &pk_a, &ek_digest);
    assert_ne!(tag_base, first_contact_tag(&genesis_a, &d_b, &pk_a, &ek_digest));
    assert_ne!(tag_base, first_contact_tag(&genesis_a, &d_a, &pk_b, &ek_digest));
    assert_ne!(tag_base, first_contact_tag(&genesis_b, &d_a, &pk_a, &ek_digest));
    assert_ne!(
        tag_base,
        first_contact_tag(&genesis_a, &d_a, &pk_a, &make_valid_ek(10).digest(&genesis_a))
    );

    // Channel tags depend on shared secret, counter, and genesis hash.
    let ss = [0x77u8; 32];
    let ch0 = channel_tag(&genesis_a, &ss, 0);
    let ch1 = channel_tag(&genesis_a, &ss, 1);
    assert_ne!(ch0, ch1);
    assert_ne!(ch0, channel_tag(&genesis_b, &ss, 0));

    // Tag hex round-trip + uppercase rejection.
    let hex_str = tag_base.to_hex();
    assert_eq!(DiscoveryTag::from_hex(&hex_str), Ok(tag_base));
    assert!(DiscoveryTag::from_hex(&hex_str.to_uppercase()).is_err());

    // Adaptive count-or-day span sealing predicate (10,000 entries OR 3,456 blocks = 1 day).
    assert!(!is_discovery_span_sealed(100, 100, 0));
    assert!(!is_discovery_span_sealed(100, 100, DISCOVERY_SPAN_ENTRIES_TARGET - 1));
    assert!(is_discovery_span_sealed(100, 100, DISCOVERY_SPAN_ENTRIES_TARGET));
    assert!(is_discovery_span_sealed(100, 130, DISCOVERY_SPAN_ENTRIES_HARD_MAX));
    assert!(!is_discovery_span_sealed(
        100,
        100 + DISCOVERY_SPAN_BLOCKS_MAX - 2,
        0
    ));
    assert!(is_discovery_span_sealed(
        100,
        100 + DISCOVERY_SPAN_BLOCKS_MAX - 1,
        0
    ));

    let row_e0 = discovery_row_index(&genesis_a, 0, tag_base);
    let row_e1 = discovery_row_index(&genesis_a, 1, tag_base);
    assert!(row_e0 < TABLE_ROWS_COUNT);
    assert!(row_e1 < TABLE_ROWS_COUNT);
    assert_eq!(row_e0, discovery_row_index(&genesis_a, 0, tag_base));

    let s0 = discovery_session_id(&genesis_a, 0, &[0x11u8; 32], &[0x22u8; 32], &[0x33u8; 32]);
    let s1 = discovery_session_id(&genesis_a, 1, &[0x11u8; 32], &[0x22u8; 32], &[0x33u8; 32]);
    let s0_diff_ovf =
        discovery_session_id(&genesis_a, 0, &[0x11u8; 32], &[0x22u8; 32], &[0x44u8; 32]);
    assert_ne!(s0, s1);
    assert_ne!(s0, s0_diff_ovf);

    // Deterministic network-scoped ML-KEM-768 seed derivation (FIPS 203 (d, z)).
    let acct_secret = [0x88u8; 32];
    let root_a = derive_account_kem_root(&acct_secret, &genesis_a);
    let root_b = derive_account_kem_root(&acct_secret, &genesis_b);
    assert_ne!(root_a, root_b);
    let seed_ext_0 = derive_diversified_kem_seed(&root_a, KemDerivationScope::External, 0);
    let seed_ext_1 = derive_diversified_kem_seed(&root_a, KemDerivationScope::External, 1);
    let seed_int_0 = derive_diversified_kem_seed(&root_a, KemDerivationScope::Internal, 0);
    assert_eq!(
        seed_ext_0,
        derive_diversified_kem_seed(&root_a, KemDerivationScope::External, 0)
    );
    assert_ne!(seed_ext_0, seed_ext_1);
    assert_ne!(seed_ext_0, seed_int_0);
}

#[test]
fn discovery_action_and_row_codec_positive_and_negative() {
    let tag_a = DiscoveryTag::from_bytes([0x1au8; 16]);
    let tag_b = DiscoveryTag::from_bytes([0x2bu8; 16]);
    let ct_a = [0x3cu8; KEM_CIPHERTEXT_BYTES as usize];
    let hint_a = [0x5eu8; DISCOVERY_HINT_BYTES as usize];
    let action_a = encode_discovery_action(tag_a, &ct_a, &hint_a);
    assert_eq!(action_a.len(), u32_to_usize(DISCOVERY_ACTION_BYTES));
    // Verify exact kem_ct(0..1088) || tag(1088..1104) || hint(1104..1120) layout.
    assert_eq!(&action_a[0..1_088], &ct_a);
    assert_eq!(&action_a[1_088..1_104], tag_a.as_bytes());
    assert_eq!(&action_a[1_104..1_120], &hint_a);

    // Verify encode_opaque_payload_with_filler places kem_ct first and 32 B metadata trailing.
    let mut filler = [0u8; 32];
    filler[0..16].copy_from_slice(tag_a.as_bytes());
    filler[16..32].copy_from_slice(&hint_a);
    assert_eq!(encode_opaque_payload_with_filler(&ct_a, &filler), action_a);

    let parsed_a = match parse_discovery_action(&action_a) {
        DiscoveryActionOutcome::Valid(p) => p,
        other => panic!("expected Valid discovery action, got {other:?}"),
    };
    assert_eq!(parsed_a.kem_ciphertext(), &ct_a);
    assert_eq!(parsed_a.tag(), tag_a);
    assert_eq!(parsed_a.hint(), &hint_a);
    let entry_a = parsed_a.to_entry(500, 2, 1);
    assert_eq!(entry_a.opaque_payload(), action_a);

    // Verify DiscoveryEntry wire bytes start with verbatim vOpaquePayloads[i] followed by coords.
    let wire_a = entry_a.to_bytes();
    assert_eq!(wire_a.len(), 1_132);
    assert_eq!(&wire_a[0..1_120], &action_a);
    assert_eq!(&wire_a[1_120..1_124], &500u32.to_le_bytes());
    assert_eq!(&wire_a[1_124..1_128], &2u32.to_le_bytes());
    assert_eq!(&wire_a[1_128..1_132], &1u32.to_le_bytes());
    assert_eq!(DiscoveryEntry::decode(&wire_a), entry_a);
    let entry_b = DiscoveryEntry {
        tag: tag_b,
        kem_ciphertext: [0x4du8; KEM_CIPHERTEXT_BYTES as usize],
        hint: [0x6fu8; DISCOVERY_HINT_BYTES as usize],
        height: 501,
        tx_index: 0,
        action_index: 3,
    };

    // ZKR1 and non-1,120-byte payloads are ignored cleanly under prefix-free discovery parsing.
    let reg_action = encode_registration_action(&make_valid_ek(1));
    assert_eq!(parse_discovery_action(&reg_action), DiscoveryActionOutcome::Ignored);
    assert_eq!(parse_discovery_action(b"short"), DiscoveryActionOutcome::Ignored);
    assert_eq!(parse_discovery_action(&action_a[..1_119]), DiscoveryActionOutcome::Ignored);

    // Encode 2 discovery entries into a dirty buffer -> verify strict zero pad & decode.
    let mut row = [0xa5u8; ROW_BYTES as usize];
    encode_discovery_row(&mut row, &[entry_a.clone(), entry_b.clone()]);
    let decoded = decode_discovery_row(&row).expect("valid 2-entry discovery row");
    assert_eq!(decoded.occupied_slots_count(), 2);
    assert_eq!(decoded.entry(0), Some(&entry_a));
    assert_eq!(decoded.entry(1), Some(&entry_b));
    assert!(decoded.entry(2).is_none());
    let matches_a: Vec<&DiscoveryEntry> = decoded.matching_entries(tag_a).collect();
    assert_eq!(matches_a, vec![&entry_a]);

    // Negative: non-zero byte in trailing 268-byte pad (7,924 and 8,191) fails closed.
    for &pad_offset in &[7_924u32, 8_191u32] {
        let mut bad_pad = row;
        bad_pad[u32_to_usize(pad_offset)] = 0x01;
        assert_eq!(
            decode_discovery_row(&bad_pad),
            Err(ProtocolError::NonZeroPadding {
                byte_offset: pad_offset,
                byte_value: 0x01
            })
        );
    }

    // Negative: non-zero byte in slot 3 after empty slot 2 violates contiguous packing.
    let mut gapped = row;
    let gap_offset = 3 * DISCOVERY_ENTRY_BYTES;
    gapped[u32_to_usize(gap_offset)] = 0x99;
    assert_eq!(
        decode_discovery_row(&gapped),
        Err(ProtocolError::NonZeroPadding {
            byte_offset: gap_offset,
            byte_value: 0x99
        })
    );

    // Lossless overflow encode/decode positive + negative ordering/bounds checks.
    let ovf_bytes = encode_discovery_overflow(&[entry_a.clone(), entry_b.clone()]);
    let decoded_ovf = decode_discovery_overflow(&ovf_bytes, 2, 500, 501).expect("valid overflow");
    assert_eq!(decoded_ovf, vec![entry_a.clone(), entry_b.clone()]);
    assert!(decode_discovery_overflow(&ovf_bytes, 2, 501, 502).is_err());
    let reversed = encode_discovery_overflow(&[entry_b, entry_a]);
    assert!(decode_discovery_overflow(&reversed, 2, 500, 501).is_err());
}

#[test]
fn verify_discovery_table_zero_padding_positive_and_negative() {
    let mut table = vec![0u8; u32_to_usize(TABLE_BYTES)];
    let mut row_counts = [0u8; TABLE_ROWS_COUNT as usize];
    assert!(verify_discovery_table_zero_padding(&table, &row_counts).is_ok());

    table[u32_to_usize(ROW_BYTES + 10)] = 0x42;
    assert_eq!(
        verify_discovery_table_zero_padding(&table, &row_counts),
        Err(ProtocolError::NonZeroPadding {
            byte_offset: 10,
            byte_value: 0x42
        })
    );
    row_counts[1] = 1;
    assert!(verify_discovery_table_zero_padding(&table, &row_counts).is_ok());
    row_counts[1] = 8;
    assert_eq!(
        verify_discovery_table_zero_padding(&table, &row_counts),
        Err(ProtocolError::InvalidDiscoveryRowCount { entries_count: 8 })
    );
}

#[test]
fn slot_address_bijection_and_boundary_crossings() {
    let boundaries = [
        0u32,
        1,
        5,
        6,
        24_575,
        24_576,
        24_577,
        49_151,
        49_152,
        u32::MAX - 1,
        u32::MAX,
    ];
    for rank in boundaries {
        let addr = SlotAddress::from_rank(rank);
        assert_eq!(addr.to_rank(), Some(rank));
    }

    assert_eq!(
        SlotAddress::from_rank(24_575),
        SlotAddress {
            table_index: 0,
            row_index: 4_095,
            slot_index: 5,
        }
    );
    assert_eq!(
        SlotAddress::from_rank(24_576),
        SlotAddress {
            table_index: 1,
            row_index: 0,
            slot_index: 0,
        }
    );

    let bad_row = SlotAddress {
        table_index: 0,
        row_index: TABLE_ROWS_COUNT,
        slot_index: 0,
    };
    assert_eq!(bad_row.to_rank(), None);
    assert!(bad_row.to_rank_checked().is_err());

    let overflow_addr = SlotAddress {
        table_index: u32::MAX,
        row_index: 0,
        slot_index: 0,
    };
    assert_eq!(overflow_addr.to_rank(), None);
}

fn sample_data_row(genesis: &[u8; 32]) -> ([u8; ROW_BYTES as usize], [DataEntry; 3], u32, u32) {
    let table_index = 1;
    let row_index = 2;
    let base_rank = table_index * DATA_TABLE_ENTRIES_COUNT_MAX + row_index * 6;
    let entries = [
        DataEntry::new(genesis, make_valid_ek(1), base_rank),
        DataEntry::new(genesis, make_valid_ek(2), base_rank + 1),
        DataEntry::new(genesis, make_valid_ek(3), base_rank + 2),
    ];
    let mut row = [0xa5u8; ROW_BYTES as usize];
    encode_data_row(&mut row, table_index, row_index, &entries, genesis);
    (row, entries, table_index, row_index)
}

#[test]
fn data_row_encode_decode_positive() {
    let genesis = [0x99u8; 32];
    let (row, entries, table_index, row_index) = sample_data_row(&genesis);
    let table_entries_count = row_index * 6 + 3;
    assert_eq!(row_occupied_slots_count(table_entries_count, row_index), 3);

    for (idx, expected) in entries.iter().enumerate() {
        let addr = SlotAddress {
            table_index,
            row_index,
            slot_index: idx as u32,
        };
        let decoded =
            decode_row_entry(&row, &genesis, table_entries_count, addr, &expected.digest)
                .expect("occupied slot must decode");
        assert_eq!(decoded, *expected);
    }
    let decoded_row = decode_data_row(&row, &genesis, table_index, row_index, 3)
        .expect("full row decode must succeed");
    assert_eq!(decoded_row.occupied_slots_count(), 3);
    assert_eq!(decoded_row.entry(2), Some(&entries[2]));
    assert!(decoded_row.entry(3).is_none());
}

#[test]
fn data_row_negative_space_padding_and_tampering() {
    let genesis = [0x99u8; 32];
    let (row, entries, table_index, row_index) = sample_data_row(&genesis);
    let table_entries_count = row_index * 6 + 3;
    let slot0 = SlotAddress {
        table_index,
        row_index,
        slot_index: 0,
    };

    let unocc = SlotAddress {
        table_index,
        row_index,
        slot_index: 3,
    };
    assert!(matches!(
        decode_row_entry(&row, &genesis, table_entries_count, unocc, &entries[0].digest),
        Err(ProtocolError::SlotUnoccupied {
            slot_index: 3,
            occupied_slots_count: 3
        })
    ));

    let mut dirty_slot = row;
    let dirty_offset = 3 * DATA_ENTRY_BYTES + 17;
    dirty_slot[u32_to_usize(dirty_offset)] = 0x01;
    assert_eq!(
        verify_row_zero_padding(&dirty_slot, 3),
        Err(ProtocolError::NonZeroPadding {
            byte_offset: dirty_offset,
            byte_value: 0x01
        })
    );
    assert!(
        decode_row_entry(&dirty_slot, &genesis, table_entries_count, slot0, &entries[0].digest)
            .is_err()
    );

    for &pad_offset in &[7_320u32, 8_191u32] {
        let mut dirty_pad = row;
        dirty_pad[u32_to_usize(pad_offset)] = 0x80;
        assert_eq!(
            verify_row_zero_padding(&dirty_pad, 3),
            Err(ProtocolError::NonZeroPadding {
                byte_offset: pad_offset,
                byte_value: 0x80
            })
        );
    }

    let mut bad_rank = row;
    bad_rank[u32_to_usize(DIGEST_BYTES + KEY_BYTES)] ^= 0x01;
    assert!(matches!(
        decode_row_entry(&bad_rank, &genesis, table_entries_count, slot0, &entries[0].digest),
        Err(ProtocolError::RankIndexMismatch { .. })
    ));

    let mut bad_ek = row;
    bad_ek[u32_to_usize(DIGEST_BYTES + ML_KEM_768_POLY_BYTES)] ^= 0x01;
    assert!(matches!(
        decode_row_entry(&bad_ek, &genesis, table_entries_count, slot0, &entries[0].digest),
        Err(ProtocolError::DigestMismatch { .. })
    ));
}

fn sample_map_document(genesis: [u8; 32], anchor_hash: [u8; 32]) -> MapDocument {
    let ek = make_valid_ek(5);
    let digest = ek.digest(&genesis);
    let running = running_hash_update(&running_hash_initial(), &digest);
    let t0 = TableDescriptor::new(
        &genesis,
        0,
        DATA_TABLE_ENTRIES_COUNT_MAX,
        TableState::Final,
        [0x11u8; 32],
        [0x22u8; 32],
    );
    let t1 = TableDescriptor::new(
        &genesis,
        1,
        12,
        TableState::Open,
        [0x33u8; 32],
        [0x44u8; 32],
    );
    MapDocument::new(MapDocumentParams {
        network: "mainnet".to_owned(),
        genesis_hash: genesis,
        activation_height: 100,
        anchor_height: 1_200,
        anchor_hash,
        total_entries_count: DATA_TABLE_ENTRIES_COUNT_MAX + 12,
        running_hash: running,
        tables: vec![t0, t1],
    })
    .expect("valid map document")
}

#[test]
fn map_document_canonical_json_and_tick_alignment() {
    assert_eq!(TableState::from_geometry(100, None, 2_000), TableState::Open);
    assert_eq!(
        TableState::from_geometry(DATA_TABLE_ENTRIES_COUNT_MAX, Some(1_001), 2_000),
        TableState::Closed
    );
    assert_eq!(
        TableState::from_geometry(DATA_TABLE_ENTRIES_COUNT_MAX, Some(1_000), 2_000),
        TableState::Final
    );

    assert!(is_publish_tick(100, 100));
    assert!(is_publish_tick(104, 100));
    assert!(!is_publish_tick(105, 100));
    assert_eq!(latest_publish_anchor(101, 100), None);
    assert_eq!(latest_publish_anchor(102, 100), Some(100));
    assert_eq!(latest_publish_anchor(105, 100), Some(100));
    assert_eq!(latest_publish_anchor(106, 100), Some(104));

    let doc = sample_map_document([0x07u8; 32], [0x55u8; 32]);
    let (json_bytes, map_sha256) = doc
        .to_canonical_json_with_sha256()
        .expect("canonical json encode");
    let json_str = std::str::from_utf8(&json_bytes).expect("utf-8 json");
    assert!(!json_str.contains('\n'));
    assert!(!json_str.contains(' '));

    let roundtrip = MapDocument::from_canonical_json(&json_bytes, Some(&map_sha256))
        .expect("canonical json decode");
    assert_eq!(roundtrip, doc);

    let mut padded_json = json_bytes.clone();
    padded_json.push(b' ');
    assert!(MapDocument::from_canonical_json(&padded_json, None).is_err());

    let mut wrong_sha = map_sha256;
    wrong_sha[0] ^= 0xff;
    assert!(MapDocument::from_canonical_json(&json_bytes, Some(&wrong_sha)).is_err());
}

#[test]
fn map_document_freshness_and_invariant_rejections() {
    let genesis = [0x07u8; 32];
    let anchor_hash = [0x55u8; 32];
    let doc = sample_map_document(genesis, anchor_hash);

    assert!(doc.validate_freshness(1_202, &genesis, &anchor_hash).is_ok());
    assert!(doc.validate_freshness(1_206, &genesis, &anchor_hash).is_ok());
    assert!(doc.validate_freshness(1_201, &genesis, &anchor_hash).is_err());
    assert!(doc.validate_freshness(1_207, &genesis, &anchor_hash).is_err());
    assert!(doc.validate_freshness(1_202, &[0xffu8; 32], &anchor_hash).is_err());
    assert!(doc.validate_freshness(1_202, &genesis, &[0xffu8; 32]).is_err());

    let mut bad_session = doc.clone();
    bad_session.tables[0].session_id = SessionId::from_bytes([0u8; 32]);
    assert!(bad_session.validate_invariants().is_err());

    let mut bad_sum = doc.clone();
    bad_sum.total_entries_count += 1;
    assert!(bad_sum.validate_invariants().is_err());

    let mut bad_finality = doc;
    bad_finality.tables[0].state = TableState::Closed;
    bad_finality.tables[1].entries_count = DATA_TABLE_ENTRIES_COUNT_MAX;
    bad_finality.tables[1].state = TableState::Final;
    bad_finality.total_entries_count = 2 * DATA_TABLE_ENTRIES_COUNT_MAX;
    assert!(bad_finality.validate_invariants().is_err());
}

#[test]
fn verify_table_zero_padding_positive_and_negative() {
    let mut table = vec![0u8; u32_to_usize(TABLE_BYTES)];
    assert!(verify_table_zero_padding(&table, 0).is_ok());
    assert!(verify_table_zero_padding(&table, 1).is_ok());
    assert!(verify_table_zero_padding(&table, DATA_TABLE_ENTRIES_COUNT_MAX).is_ok());

    table[u32_to_usize(ROW_BYTES)] = 0x01;
    assert_eq!(
        verify_table_zero_padding(&table, 6),
        Err(ProtocolError::NonZeroPadding {
            byte_offset: 0,
            byte_value: 0x01
        })
    );
    assert!(verify_table_zero_padding(&table, 7).is_ok());

    assert!(verify_table_zero_padding(&table[..100], 0).is_err());
    assert!(verify_table_zero_padding(&table, DATA_TABLE_ENTRIES_COUNT_MAX + 1).is_err());
}

#[test]
fn nu9_delivery_digest_matches_frozen_zip_test_vectors() {
    // Frozen test vectors from Opaque Action Payloads for Ironwood (#Test Vectors).
    let entry_ab = [0xabu8];
    let h_ab = delivery_entry_hash(&entry_ab).expect("1-byte entry hash");
    assert_eq!(
        hex::encode(h_ab),
        "b8d271ecacce6799b1253cee23fe8701771853a92df0c954bd0a9d028dac609e"
    );
    let d1 = ironwood_delivery_digest_from_entries(1, &[&entry_ab]).expect("vector 1");
    assert_eq!(
        hex::encode(d1),
        "3f34e9506914b36b396c41323e00c2517383266491ee12c0277a88c615e2416d"
    );

    let e3_0 = [0x00u8, 0x01, 0x02];
    let e3_1 = [0x03u8, 0x04, 0x05];
    let d3 = ironwood_delivery_digest_from_entries(3, &[&e3_0, &e3_1]).expect("vector 2");
    assert_eq!(
        hex::encode(d3),
        "bf56ab306f1f3984a3668d490a7a6471d85b29d080f2bf7fd5049dbd58bbe1d6"
    );

    let e1088_0 = [0x01u8; 1_088];
    let e1088_1 = [0x02u8; 1_088];
    let d1088 =
        ironwood_delivery_digest_from_entries(1_088, &[&e1088_0, &e1088_1]).expect("vector 3");
    assert_eq!(
        hex::encode(d1088),
        "5b7ce30209d3db918e8caa262edfcf80ead3c5bc5790017663f34d6aded9c9b1"
    );

    // Single-entry authentication against ironwood_delivery_digest via sibling hash.
    let h_sibling = delivery_entry_hash(&e1088_1).expect("sibling hash");
    assert!(verify_delivery_entry_against_digest(1_088, 0, &e1088_0, &[h_sibling], &d1088).is_ok());
    let mut tampered = e1088_0;
    tampered[0] ^= 0xFF;
    assert!(matches!(
        verify_delivery_entry_against_digest(1_088, 0, &tampered, &[h_sibling], &d1088),
        Err(ProtocolError::DigestMismatch { .. })
    ));

    // Negative cases: deliveryLen == 0, > 2,048, empty bundle, mismatched lengths.
    assert!(matches!(
        encode_delivery_compact_size(0),
        Err(ProtocolError::InvalidDeliveryLength { delivery_len: 0 })
    ));
    assert!(matches!(
        encode_delivery_compact_size(MAX_DELIVERY_LEN + 1),
        Err(ProtocolError::InvalidDeliveryLength { .. })
    ));
    assert!(matches!(
        ironwood_delivery_digest(1, &[]),
        Err(ProtocolError::InvalidDeliveryBundle { .. })
    ));
    assert!(matches!(
        ironwood_delivery_digest_from_entries(3, &[&e3_0, &entry_ab]),
        Err(ProtocolError::InvalidDeliveryBundle { .. })
    ));

    // ZIP 317 Revision 4 extra logical actions: ceil(opaquePayloadLen / 500) per action.
    assert_eq!(zip317_opaque_payload_logical_actions(1, 1), 1);
    assert_eq!(zip317_opaque_payload_logical_actions(1, 500), 1);
    assert_eq!(zip317_opaque_payload_logical_actions(1, 501), 2);
    assert_eq!(zip317_opaque_payload_logical_actions(1, 1_000), 2);
    assert_eq!(zip317_opaque_payload_logical_actions(1, 1_088), 3);
    assert_eq!(zip317_opaque_payload_logical_actions(1, 1_120), 3);
    assert_eq!(zip317_opaque_payload_logical_actions(1, 1_188), 3);
    assert_eq!(zip317_opaque_payload_logical_actions(1, 1_500), 3);
    assert_eq!(zip317_opaque_payload_logical_actions(1, 1_501), 4);
    assert_eq!(zip317_opaque_payload_logical_actions(1, 2_048), 5);
    assert_eq!(zip317_delivery_logical_actions(8, 1_188), 24);
}
