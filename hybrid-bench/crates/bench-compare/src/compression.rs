//! Wire-byte compression measurements (`zstd` levels 1, 3, 9) proving ML-KEM-768 ciphertext
//! incompressibility (~1.00x) across per-action, per-block, and Discovery PIR frame payloads.

use serde::Serialize;

use crate::dataset::{
    BenchAction, COMPACT_ACTION_BYTES, MODE1_COMPACT_1268_BYTES, MODE2_FULL_1940_BYTES,
};

#[derive(Clone, Debug, Serialize)]
pub struct CompressionRow {
    pub kind: &'static str,
    pub label: String,
    pub actions_in_sample: usize,
    pub raw_bytes: usize,
    pub raw_bytes_per_action: f64,
    pub zstd_l1_bytes: usize,
    pub zstd_l1_ratio: f64,
    pub zstd_l1_savings_pct: f64,
    pub zstd_l3_bytes: usize,
    pub zstd_l3_ratio: f64,
    pub zstd_l3_savings_pct: f64,
    pub zstd_l9_bytes: usize,
    pub zstd_l9_ratio: f64,
    pub zstd_l9_savings_pct: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CompressionReport {
    pub kind: &'static str,
    pub note: &'static str,
    pub rows: Vec<CompressionRow>,
}

fn measure_payload(label: impl Into<String>, actions_in_sample: usize, data: &[u8]) -> CompressionRow {
    let raw = data.len();
    let l1 = zstd::bulk::compress(data, 1).expect("zstd l1").len();
    let l3 = zstd::bulk::compress(data, 3).expect("zstd l3").len();
    let l9 = zstd::bulk::compress(data, 9).expect("zstd l9").len();
    let ratio = |c: usize| (c as f64) / (raw as f64);
    let savings = |c: usize| (1.0 - ratio(c)) * 100.0;
    CompressionRow {
        kind: "measured",
        label: label.into(),
        actions_in_sample,
        raw_bytes: raw,
        raw_bytes_per_action: if actions_in_sample > 0 {
            (raw as f64) / (actions_in_sample as f64)
        } else {
            raw as f64
        },
        zstd_l1_bytes: l1,
        zstd_l1_ratio: ratio(l1),
        zstd_l1_savings_pct: savings(l1),
        zstd_l3_bytes: l3,
        zstd_l3_ratio: ratio(l3),
        zstd_l3_savings_pct: savings(l3),
        zstd_l9_bytes: l9,
        zstd_l9_ratio: ratio(l9),
        zstd_l9_savings_pct: savings(l9),
    }
}

/// Runs real zstd compression benchmarks across Mode 0/1/2/3 payloads.
pub fn run_compression_bench(
    actions: &[BenchAction],
    pir_public_setup: Option<&[u8]>,
    pir_query_frame: Option<&[u8]>,
    pir_reply_frame: Option<&[u8]>,
) -> CompressionReport {
    assert!(actions.len() >= 330, "need at least 330 actions (ZIP 218 max block)");
    let mut rows = Vec::new();

    let a0 = &actions[0];
    rows.push(measure_payload("per_action_mode0_compact_148B", 1, &a0.compact_148()));
    rows.push(measure_payload("per_action_enc_ciphertext_580B", 1, &a0.enc_ciphertext));
    rows.push(measure_payload("per_action_full_excl_payload_820B", 1, &a0.full_excl_delivery()));
    rows.push(measure_payload("per_action_mlkem768_ct_1088B", 1, &a0.delivery_1088));
    rows.push(measure_payload("per_action_payload_1120B", 1, &a0.delivery_1120));
    rows.push(measure_payload(
        "per_action_mode1_compact_1268B",
        1,
        &a0.mode1_compact_1268_bytes(),
    ));
    rows.push(measure_payload(
        "per_action_mode2_full_1940B",
        1,
        &a0.mode2_full_1940_bytes(),
    ));

    for &n in &[10usize, 50, 100, 330] {
        let slice = &actions[..n];
        let mut mode0_buf = Vec::with_capacity(n * COMPACT_ACTION_BYTES);
        let mut payload_1120_buf = Vec::with_capacity(n * 1_120);
        let mut mode1_buf = Vec::with_capacity(n * MODE1_COMPACT_1268_BYTES);
        let mut mode2_buf = Vec::with_capacity(n * MODE2_FULL_1940_BYTES);

        for a in slice {
            mode0_buf.extend_from_slice(&a.compact_148());
            payload_1120_buf.extend_from_slice(&a.delivery_1120);
            mode1_buf.extend_from_slice(&a.mode1_compact_1268_bytes());
            mode2_buf.extend_from_slice(&a.mode2_full_1940_bytes());
        }

        rows.push(measure_payload(format!("block_{n}act_mode0_compact_148B"), n, &mode0_buf));
        rows.push(measure_payload(format!("block_{n}act_payload_only_1120B"), n, &payload_1120_buf));
        rows.push(measure_payload(format!("block_{n}act_mode1_compact_1268B"), n, &mode1_buf));
        rows.push(measure_payload(format!("block_{n}act_mode2_full_1940B"), n, &mode2_buf));
    }

    if actions.len() >= 1_000 {
        let n = actions.len().min(10_000);
        let mut payload_1120_buf = Vec::with_capacity(n * 1_120);
        let mut mode1_buf = Vec::with_capacity(n * MODE1_COMPACT_1268_BYTES);
        for a in &actions[..n] {
            payload_1120_buf.extend_from_slice(&a.delivery_1120);
            mode1_buf.extend_from_slice(&a.mode1_compact_1268_bytes());
        }
        rows.push(measure_payload(format!("batch_{n}act_payload_only_1120B"), n, &payload_1120_buf));
        rows.push(measure_payload(format!("batch_{n}act_mode1_compact_1268B"), n, &mode1_buf));
    }

    if let Some(setup) = pir_public_setup {
        rows.push(measure_payload("pir_p8_public_setup_45056B", 0, setup));
    }
    if let Some(query) = pir_query_frame {
        rows.push(measure_payload("pir_p8_query_frame_28212B", 0, query));
    }
    if let Some(reply) = pir_reply_frame {
        rows.push(measure_payload("pir_p8_reply_frame_10292B", 0, reply));
    }

    CompressionReport {
        kind: "measured",
        note: "zstd bulk compression on genuine FIPS 203 ML-KEM-768 ciphertexts and random-distributed NU9 action fields; confirms why ztreamerd stores ironwood_payloads uncompressed in LMDB (ratio >= 1.00).",
        rows,
    }
}
