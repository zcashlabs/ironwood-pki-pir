//! Exact TX sizes, ZIP 317 logical actions & fees (`500 B` live `zakura#3029` / `#944`
//! chunk size, compared alongside `272 B` legacy PR #3029 and `512 B` — BOTH per-action
//! and per-bundle!), and exact address / Bech32m / QR / multipart UR metrics.

use serde::Serialize;

/// Standard ZIP 317 marginal fee in Zakura (`zcash_primitives::transaction::fees::zip317`).
pub const ZIP317_MARGINAL_FEE_LIVE_ZAT: u64 = 5_000;
/// ZIP 2009 / Ironwood reduced marginal fee referenced in `ironwood-pki-protocol`.
pub const ZIP2009_MARGINAL_FEE_ZAT: u64 = 1_000;
/// ZIP 317 minimum grace actions.
pub const ZIP317_GRACE_ACTIONS: usize = 2;

/// Ironwood action serialized wire size excluding opaque payload, proof, and spendAuthSig (`884 B`).
pub const IRONWOOD_ACTION_BODY_BYTES: usize = 884;
/// Zakura PR #3029 snapshot baseline (2 actions, 4 B payload each).
pub const PR3029_SNAP_TX_BYTES: usize = 9_197;
/// Derived fixed non-action-body overhead from `v7_delivery_transaction.snap`.
pub const PR3029_SNAP_BASE_BYTES: usize = PR3029_SNAP_TX_BYTES - 2 * (IRONWOOD_ACTION_BODY_BYTES + 4);

#[derive(Clone, Debug, Serialize)]
pub struct FeeMatrixRow {
    pub n_actions: usize,
    pub payload_len_bytes: usize,
    pub chunk_size_bytes: usize,
    pub billing_mode: &'static str,
    pub relay_policy_note: &'static str,
    pub base_logical_actions: usize,
    pub extra_payload_logical_actions: usize,
    pub total_logical_actions: usize,
    pub billed_logical_actions_with_grace: usize,
    pub fee_zat_at_5000_per_la: u64,
    pub fee_zat_at_1000_per_la: u64,
    pub estimated_tx_size_bytes: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct Zip317Report {
    pub kind: &'static str,
    pub pr3029_snap_reference: String,
    pub live_zakura_chunk_size_bytes: usize,
    pub pr3029_snap_tx_bytes_2act_4b_payload: usize,
    pub pr3029_action_body_bytes_incl_sig: usize,
    pub pr3029_base_overhead_bytes_at_2act: usize,
    pub grace_actions: usize,
    pub marginal_fee_live_zip317_zat: u64,
    pub marginal_fee_zip2009_zat: u64,
    pub note: String,
    pub rows: Vec<FeeMatrixRow>,
}

/// Computes exact ZIP 317 logical actions and fee matrix with live `500 B` chunk size (`zakura#3029` / `#944`)
/// alongside `272 B` (historical) and `512 B` comparison rows.
pub fn compute_zip317_matrix() -> Zip317Report {
    let mut rows = Vec::new();
    for &n_actions in &[1usize, 2, 4, 8, 16] {
        for &(payload_len, relay_note) in &[
            (0usize, "standard relay allowed (0 B)"),
            (1_120usize, "standard relay allowed (1,120 B primary)"),
            (1_088usize, "mined-only under zakura#3029 relay policy"),
        ] {
            let prefix_delta = if payload_len >= 253 { 2 } else { 0 };
            let estimated_tx_size_bytes = PR3029_SNAP_BASE_BYTES
                + prefix_delta
                + n_actions * (IRONWOOD_ACTION_BODY_BYTES + payload_len);

            if payload_len == 0 {
                let billed = n_actions.max(ZIP317_GRACE_ACTIONS);
                rows.push(FeeMatrixRow {
                    n_actions,
                    payload_len_bytes: 0,
                    chunk_size_bytes: 0,
                    billing_mode: "none",
                    relay_policy_note: relay_note,
                    base_logical_actions: n_actions,
                    extra_payload_logical_actions: 0,
                    total_logical_actions: n_actions,
                    billed_logical_actions_with_grace: billed,
                    fee_zat_at_5000_per_la: (billed as u64) * ZIP317_MARGINAL_FEE_LIVE_ZAT,
                    fee_zat_at_1000_per_la: (billed as u64) * ZIP2009_MARGINAL_FEE_ZAT,
                    estimated_tx_size_bytes,
                });
                continue;
            }

            // Live 500 B (#944 / zakura#3029) first, plus 272 B (old) and 512 B comparisons.
            for &chunk in &[500usize, 272, 512] {
                let extra_per_action = n_actions * payload_len.div_ceil(chunk);
                let total_per_action = n_actions + extra_per_action;
                let billed_per_action = total_per_action.max(ZIP317_GRACE_ACTIONS);
                rows.push(FeeMatrixRow {
                    n_actions,
                    payload_len_bytes: payload_len,
                    chunk_size_bytes: chunk,
                    billing_mode: "per_action",
                    relay_policy_note: relay_note,
                    base_logical_actions: n_actions,
                    extra_payload_logical_actions: extra_per_action,
                    total_logical_actions: total_per_action,
                    billed_logical_actions_with_grace: billed_per_action,
                    fee_zat_at_5000_per_la: (billed_per_action as u64) * ZIP317_MARGINAL_FEE_LIVE_ZAT,
                    fee_zat_at_1000_per_la: (billed_per_action as u64) * ZIP2009_MARGINAL_FEE_ZAT,
                    estimated_tx_size_bytes,
                });

                let extra_per_bundle = (n_actions * payload_len).div_ceil(chunk);
                let total_per_bundle = n_actions + extra_per_bundle;
                let billed_per_bundle = total_per_bundle.max(ZIP317_GRACE_ACTIONS);
                rows.push(FeeMatrixRow {
                    n_actions,
                    payload_len_bytes: payload_len,
                    chunk_size_bytes: chunk,
                    billing_mode: "per_bundle",
                    relay_policy_note: relay_note,
                    base_logical_actions: n_actions,
                    extra_payload_logical_actions: extra_per_bundle,
                    total_logical_actions: total_per_bundle,
                    billed_logical_actions_with_grace: billed_per_bundle,
                    fee_zat_at_5000_per_la: (billed_per_bundle as u64) * ZIP317_MARGINAL_FEE_LIVE_ZAT,
                    fee_zat_at_1000_per_la: (billed_per_bundle as u64) * ZIP2009_MARGINAL_FEE_ZAT,
                    estimated_tx_size_bytes,
                });
            }
        }
    }

    Zip317Report {
        kind: "measured",
        pr3029_snap_reference: "zakura-nu9-opaque (27181c097c) zip317::OPAQUE_PAYLOAD_CHUNK_SIZE = 500".to_string(),
        live_zakura_chunk_size_bytes: 500,
        pr3029_snap_tx_bytes_2act_4b_payload: PR3029_SNAP_TX_BYTES,
        pr3029_action_body_bytes_incl_sig: IRONWOOD_ACTION_BODY_BYTES,
        pr3029_base_overhead_bytes_at_2act: PR3029_SNAP_BASE_BYTES,
        grace_actions: ZIP317_GRACE_ACTIONS,
        marginal_fee_live_zip317_zat: ZIP317_MARGINAL_FEE_LIVE_ZAT,
        marginal_fee_zip2009_zat: ZIP2009_MARGINAL_FEE_ZAT,
        note: "Live zakura#3029 (27181c097c) / common#944 bills nActions * ceil(opaquePayloadLen / 500) extra logical actions. Under 500 B per-action chunks, BOTH 1,088 B and 1,120 B add 3 extra LA/action (4 total LA/action). Standard relay accepts only 0 B or 1,120 B.".to_string(),
        rows,
    }
}

// --- Bech32m (BIP 350) encoder for exact verified char counts ---

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut ret = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        ret.push(b >> 5);
    }
    ret.push(0);
    for b in hrp.bytes() {
        ret.push(b & 31);
    }
    ret
}

fn convert_8_to_5(data: &[u8]) -> Vec<u8> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut ret = Vec::with_capacity((data.len() * 8).div_ceil(5));
    for &byte in data {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            ret.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        ret.push(((acc << (5 - bits)) & 31) as u8);
    }
    ret
}

/// Real Bech32m encoding (without the BIP-173 90-char cap, matching ZIP 316 UA practice).
pub fn encode_bech32m(hrp: &str, payload: &[u8]) -> String {
    let data = convert_8_to_5(payload);
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    let polymod = bech32_polymod(&values) ^ BECH32M_CONST;
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for d in data {
        out.push(BECH32_CHARSET[usize::from(d)] as char);
    }
    for i in 0..6 {
        let v = ((polymod >> (5 * (5 - i))) & 31) as usize;
        out.push(BECH32_CHARSET[v] as char);
    }
    out
}

fn cbor_bytes_header_len(len: usize) -> usize {
    if len < 24 {
        1
    } else if len <= u8::MAX as usize {
        2
    } else if len <= u16::MAX as usize {
        3
    } else {
        5
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct AddressUxRow {
    pub label: &'static str,
    pub raw_bytes: usize,
    pub bech32m_hrp_u_chars: usize,
    pub bech32m_hrp_utest_chars: usize,
    pub zip316_ua_raw_bytes_incl_tlv_and_16b_pad: usize,
    pub zip316_ua_bech32m_hrp_u_chars: usize,
    pub fits_qr_v40_l_alphanumeric: bool,
    pub fits_qr_v40_l_binary: bool,
    pub fits_qr_v40_m_alphanumeric: bool,
    pub fits_practical_qr_v20_m_alnum: bool,
    pub fits_practical_qr_v25_l_alnum: bool,
    pub ur_cbor_bytes: usize,
    pub ur_140b_min_parts_raw: usize,
    pub ur_140b_min_parts_cbor: usize,
    pub ur_100b_min_parts_cbor: usize,
    pub ur_200b_min_parts_cbor: usize,
    pub ur_140b_approx_chars_per_frame: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct AddressQrReport {
    pub kind: &'static str,
    pub qr_v40_l_binary_bytes: usize,
    pub qr_v40_l_alnum_chars: usize,
    pub qr_v40_m_binary_bytes: usize,
    pub qr_v40_m_alnum_chars: usize,
    pub qr_v25_l_alnum_chars: usize,
    pub qr_v20_m_alnum_chars: usize,
    pub rows: Vec<AddressUxRow>,
}

fn measure_address(label: &'static str, raw_bytes: usize, ua_typecode_bytes: usize) -> AddressUxRow {
    let payload: Vec<u8> = (0..raw_bytes).map(|i| (i & 0xff) as u8).collect();
    let enc_u = encode_bech32m("u", &payload);
    let enc_utest = encode_bech32m("utest", &payload);
    let expected_u_len = 1 + 1 + (raw_bytes * 8).div_ceil(5) + 6;
    assert_eq!(enc_u.len(), expected_u_len);

    let len_compact = if raw_bytes <= 252 { 1 } else { 3 };
    let ua_raw_len = ua_typecode_bytes + len_compact + raw_bytes + 16;
    let ua_payload = vec![0xabu8; ua_raw_len];
    let ua_enc_u = encode_bech32m("u", &ua_payload);

    let cbor_len = cbor_bytes_header_len(raw_bytes) + raw_bytes;
    let ur_140_raw = raw_bytes.div_ceil(140);
    let ur_140_cbor = cbor_len.div_ceil(140);
    let ur_100_cbor = cbor_len.div_ceil(100);
    let ur_200_cbor = cbor_len.div_ceil(200);

    AddressUxRow {
        label,
        raw_bytes,
        bech32m_hrp_u_chars: enc_u.len(),
        bech32m_hrp_utest_chars: enc_utest.len(),
        zip316_ua_raw_bytes_incl_tlv_and_16b_pad: ua_raw_len,
        zip316_ua_bech32m_hrp_u_chars: ua_enc_u.len(),
        fits_qr_v40_l_alphanumeric: enc_u.len() <= 4_296,
        fits_qr_v40_l_binary: raw_bytes <= 2_953,
        fits_qr_v40_m_alphanumeric: enc_u.len() <= 3_391,
        fits_practical_qr_v20_m_alnum: enc_u.len() <= 1_249,
        fits_practical_qr_v25_l_alnum: enc_u.len() <= 1_853,
        ur_cbor_bytes: cbor_len,
        ur_140b_min_parts_raw: ur_140_raw,
        ur_140b_min_parts_cbor: ur_140_cbor,
        ur_100b_min_parts_cbor: ur_100_cbor,
        ur_200b_min_parts_cbor: ur_200_cbor,
        ur_140b_approx_chars_per_frame: if ur_140_cbor == 1 {
            10 + 2 * cbor_len + 8
        } else {
            15 + 2 * (140 + 16) + 8
        },
    }
}

pub fn compute_address_qr_metrics() -> AddressQrReport {
    AddressQrReport {
        kind: "measured",
        qr_v40_l_binary_bytes: 2_953,
        qr_v40_l_alnum_chars: 4_296,
        qr_v40_m_binary_bytes: 2_331,
        qr_v40_m_alnum_chars: 3_391,
        qr_v25_l_alnum_chars: 1_853,
        qr_v20_m_alnum_chars: 1_249,
        rows: vec![
            measure_address("ecdh_only_raw_44B", 44, 1),
            measure_address("compact_short_pq_receiver_79B", 79, 1),
            measure_address("hybrid_mlkem768_raw_1228B", 1_228, 3),
        ],
    }
}
