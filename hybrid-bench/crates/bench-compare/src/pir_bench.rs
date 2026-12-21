//! Mode 3: Opt-in Discovery PIR (`ironwood-pki-discovery`) Native P8 benchmark.
//!
//! Uses `ironwood-pki-discovery` HTTP server (`DiscoveryPirHost::router()` on loopback TCP)
//! and client (`DiscoveryPirClient::new_http`) with a real `4,096 × 8,192 B = 32 MiB` span table,
//! `10,000` entries/span, real overflow handling, `ZTxIdIrnPaylLeaf` / `ZTxIdIrnPaylList`
//! digest verification, and trial decryption on hits only.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hybrid_direct::stream::{
    compute_opaque_payloads_digest, compute_payload_leaf_hash, verify_opaque_payload_proof,
};
use ironwood_pki_discovery::{
    BlockAction, ChainBlockSource, DiscoveryConfig, DiscoveryPirClient, DiscoveryPirEngine,
    DiscoveryPirHost, DiscoveryQueryHeader, DiscoveryStateMachine, InMemoryRegtestChain,
    encode_query_frame, encode_reply_frame,
};
use ironwood_pki_pir::QueryScratchPool;
use ironwood_pki_protocol::{
    DISCOVERY_ACTION_BYTES, DISCOVERY_ROW_ENTRIES_COUNT_MAX, DISCOVERY_SPAN_ENTRIES_TARGET,
    DiscoveryTag, P8_PUBLIC_SETUP_BYTES, P8_QUERY_REPLY_BYTES, P8_QUERY_REQUEST_BYTES,
    TABLE_BYTES, TABLE_ROWS_COUNT, discovery_row_index,
};
use serde::Serialize;
use tokio::net::TcpListener;

use crate::dataset::{BENCH_ACTIVATION_HEIGHT, BENCH_GENESIS_HASH, BenchAction};
use crate::stats::{MemorySnapshot, SampleStats, bench_durations};

#[derive(Clone, Debug, Serialize)]
pub struct PirHttpBatchRow {
    pub batch_actions: usize,
    pub hits_in_batch: usize,
    pub overflow_count: u32,
    pub overflow_bytes: usize,
    pub cold_first_query_ms: SampleStats,
    pub warm_cached_setup_query_ms: SampleStats,
    pub cold_total_http_wire_bytes: u64,
    pub warm_total_http_wire_bytes: u64,
    pub cold_wire_bytes_breakdown: String,
    pub warm_wire_bytes_breakdown: String,
    pub map_json_bytes: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct PirBenchReport {
    pub kind: &'static str,
    pub table_rows: u32,
    pub table_row_bytes: u32,
    pub table_raw_bytes: u32,
    pub span_entries_target: u32,
    pub max_entries_per_row: u32,
    pub p8_public_setup_bytes: u32,
    pub p8_query_request_bytes: u32,
    pub p8_query_reply_bytes: u32,
    pub span_10k_entries_accepted: u32,
    pub span_10k_entries_overflow: u32,
    pub span_10k_overflow_rate_pct: f64,
    pub span_10k_theoretical_poisson_row_overflow_pct: f64,
    pub span_10k_theoretical_poisson_entry_overflow_pct: f64,
    pub table_build_from_state_ms: SampleStats,
    pub native_p8_preprocess_32mib_ms: SampleStats,
    pub client_query_build_ms: SampleStats,
    pub server_p8_answer_ms: SampleStats,
    pub client_reply_decode_ms: SampleStats,
    pub entry_digest_verify_us: SampleStats,
    pub rss_before_table_prep: MemorySnapshot,
    pub rss_after_table_prep: MemorySnapshot,
    pub rss_delta_mib_for_prepared_table: f64,
    pub http_batches: Vec<PirHttpBatchRow>,
}

/// Captures sample PIR frames (for compression testing) alongside full timing/HTTP metrics.
pub struct PirBenchArtifacts {
    pub report: PirBenchReport,
    pub sample_public_setup: Vec<u8>,
    pub sample_query_frame: Vec<u8>,
    pub sample_reply_frame: Vec<u8>,
}

fn poisson_overflow_stats(lambda: f64, k: usize) -> (f64, f64) {
    let mut cdf = 0.0f64;
    let mut term = (-lambda).exp();
    cdf += term;
    let mut e_x_le_k = 0.0f64;
    for i in 1..=k {
        term *= lambda / (i as f64);
        cdf += term;
        e_x_le_k += (i as f64) * term;
    }
    let row_overflow_prob = (1.0 - cdf).max(0.0);
    let e_excess = (lambda - e_x_le_k - (k as f64) * row_overflow_prob).max(0.0);
    let entry_overflow_frac = e_excess / lambda;
    (row_overflow_prob, entry_overflow_frac)
}

fn build_state_for_slice(slice: &[BenchAction]) -> (InMemoryRegtestChain, DiscoveryStateMachine) {
    let mut by_height: HashMap<u32, Vec<BlockAction>> = HashMap::new();
    for a in slice {
        by_height.entry(a.height).or_default().push(BlockAction {
            tx_index: a.tx_index,
            action_index: a.action_index,
            opaque_bytes: a.delivery_1120.to_vec(),
        });
    }
    let mut heights: Vec<u32> = by_height.keys().copied().collect();
    heights.sort_unstable();

    let mut chain = InMemoryRegtestChain::new(BENCH_GENESIS_HASH);
    let mut state = DiscoveryStateMachine::new(DiscoveryConfig::new(
        BENCH_GENESIS_HASH,
        BENCH_ACTIVATION_HEIGHT,
        4,
    ));

    for h in heights {
        let mut acts = by_height.remove(&h).expect("height present");
        acts.sort_by_key(|x| (x.tx_index, x.action_index));
        let block = chain.mine_block(acts).expect("mine block");
        let _ = state
            .ingest_block(block.height, block.block_hash, &block.actions)
            .expect("ingest block");
    }
    (chain, state)
}

/// Runs the Native P8 Discovery PIR benchmark with `ZTxIdIrnPaylLeaf` / `ZTxIdIrnPaylList` verification.
pub async fn run_pir_bench<F>(
    actions: &[BenchAction],
    target_tag: DiscoveryTag,
    mut trial_decrypt_hit: F,
) -> PirBenchArtifacts
where
    F: FnMut(&BenchAction),
{
    assert!(actions.len() >= 10_000, "PIR bench expects >= 10,000 actions");

    let engine = DiscoveryPirEngine::native_p8(BENCH_GENESIS_HASH);
    let rss_before_table_prep = MemorySnapshot::capture();

    let mut tx_entries: HashMap<(u32, u32), Vec<usize>> = HashMap::new();
    for (idx, a) in actions.iter().enumerate() {
        tx_entries.entry((a.height, a.tx_index)).or_default().push(idx);
    }
    type BundleMeta = ([u8; 32], Vec<[u8; 32]>);
    let mut tx_bundle_meta: HashMap<(u32, u32), BundleMeta> = HashMap::new();
    for (&key, idxs) in &tx_entries {
        let leaves: Vec<[u8; 32]> = idxs
            .iter()
            .map(|&i| compute_payload_leaf_hash(actions[i].delivery_1120.as_slice()))
            .collect();
        let digest = compute_opaque_payloads_digest(DISCOVERY_ACTION_BYTES, &leaves)
            .expect("bundle digest");
        tx_bundle_meta.insert(key, (digest, leaves));
    }

    let (_chain_10k, mut state_10k) = build_state_for_slice(&actions[..10_000]);
    let (accepted_10k, overflow_10k) = state_10k.epoch_counts(0).expect("epoch 0 counts");

    let mut scratch_table = vec![0u8; TABLE_BYTES as usize];
    let build_table_durs = bench_durations(1, 5, || {
        let built = state_10k
            .build_epoch_table_into(0, &mut scratch_table)
            .expect("build_epoch_table_into");
        std::hint::black_box(built.rows_sha256);
    });
    let built_10k = state_10k
        .build_epoch_table_into(0, &mut scratch_table)
        .expect("build_epoch_table_into final");

    let p8_prep_durs = bench_durations(1, 3, || {
        let rt = engine
            .prepare_table(&scratch_table, &built_10k.row_counts)
            .expect("prepare_table");
        std::hint::black_box(rt.public_sha256());
    });

    let host_10k = Arc::new(DiscoveryPirHost::new(engine.clone()));
    let _map_10k = host_10k
        .publish_from_state(&mut state_10k)
        .expect("publish_from_state 10k");
    let rss_after_table_prep = MemorySnapshot::capture();

    let prepared_rt = engine
        .prepare_table(&scratch_table, &built_10k.row_counts)
        .expect("prepare_table for microbench");
    let public_setup_bytes = prepared_rt.public_setup_bytes().to_vec();
    let sample_row_idx = discovery_row_index(&BENCH_GENESIS_HASH, 0, target_tag);

    let query_build_durs = bench_durations(3, 20, || {
        let (_sec, payload) = engine
            .prepare_client_query(sample_row_idx)
            .expect("prepare_client_query");
        std::hint::black_box(payload);
    });

    let (sample_secret, sample_raw_query) = engine
        .prepare_client_query(sample_row_idx)
        .expect("sample query");
    let sample_header = DiscoveryQueryHeader::new(
        ironwood_pki_protocol::SessionId::from_bytes([0x42u8; 32]),
        [0x07u8; 16],
    );
    let sample_query_frame = encode_query_frame(&sample_header, &sample_raw_query);

    let scratch_pool = QueryScratchPool::new(1).expect("scratch pool");
    let server_answer_durs = bench_durations(3, 20, || {
        let mut guard = scratch_pool.try_acquire().expect("scratch");
        let reply = prepared_rt
            .answer_raw(&sample_raw_query, guard.as_mut_slice())
            .expect("answer_raw");
        std::hint::black_box(reply);
    });

    let sample_raw_reply = {
        let mut guard = scratch_pool.try_acquire().expect("scratch");
        prepared_rt
            .answer_raw(&sample_raw_query, guard.as_mut_slice())
            .expect("sample reply")
    };
    let sample_reply_frame = encode_reply_frame(&sample_header, &sample_raw_reply);

    let client_decode_durs = bench_durations(3, 20, || {
        let row = engine
            .decode_client_reply(&sample_secret, &public_setup_bytes, &sample_raw_reply)
            .expect("decode_client_reply");
        std::hint::black_box(row);
    });

    // Opaque payload proof verification microbenchmark (ZTxIdIrnPaylLeaf + ZTxIdIrnPaylList)
    let hit_idx = actions.iter().position(|a| a.is_hit).unwrap_or(0);
    let hit_action = &actions[hit_idx];
    let sibling_indices = tx_entries
        .get(&(hit_action.height, hit_action.tx_index))
        .expect("siblings");
    let leaves: Vec<[u8; 32]> = sibling_indices
        .iter()
        .map(|&i| compute_payload_leaf_hash(actions[i].delivery_1120.as_slice()))
        .collect();
    let bundle_digest = compute_opaque_payloads_digest(DISCOVERY_ACTION_BYTES, &leaves)
        .expect("bundle digest");
    let pos_in_tx = sibling_indices
        .iter()
        .position(|&i| i == hit_idx)
        .unwrap_or(0);
    let other_sibling_hashes: Vec<[u8; 32]> = leaves
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != pos_in_tx)
        .map(|(_, h)| *h)
        .collect();
    let verify_durs = bench_durations(50, 1_000, || {
        verify_opaque_payload_proof(
            DISCOVERY_ACTION_BYTES,
            pos_in_tx as u32,
            hit_action.delivery_1120.as_slice(),
            &other_sibling_hashes,
            &bundle_digest,
        )
        .expect("verify payload");
    });

    let mut http_batches = Vec::new();
    for &batch_size in &[100usize, 1_000, 10_000] {
        let slice = &actions[..batch_size];
        let hits_in_batch = slice.iter().filter(|a| a.is_hit).count();
        let (chain, mut state) = build_state_for_slice(slice);
        let tip_height = chain.tip_height().expect("tip");
        let tip_hash = chain.block_actions(tip_height).expect("tip block").block_hash;

        let host = Arc::new(DiscoveryPirHost::new(engine.clone()));
        let map_doc = host.publish_from_state(&mut state).expect("publish");
        let (map_json_bytes, _) = map_doc.to_canonical_json_with_sha256().expect("map json");
        let ep0 = map_doc.epoch(0).expect("epoch 0");
        let overflow_count = ep0.overflow_count;
        let overflow_bytes = (overflow_count as usize) * 1_132;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let base_url = format!("http://{addr}");
        let router = host.router();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let mut verify_hit = |height: u32, tx_index: u32, action_index: u32, entry: &[u8]| {
            if let Some(idxs) = tx_entries.get(&(height, tx_index))
                && let Some((digest, leaves)) = tx_bundle_meta.get(&(height, tx_index))
                && let Some(pos) = idxs
                    .iter()
                    .position(|&i| actions[i].action_index == action_index)
            {
                let siblings: Vec<[u8; 32]> = leaves
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != pos)
                    .map(|(_, h)| *h)
                    .collect();
                verify_opaque_payload_proof(
                    DISCOVERY_ACTION_BYTES,
                    pos as u32,
                    entry,
                    &siblings,
                    digest,
                )
                .expect("PIR hit digest verification");
            }
            if let Some(a) = slice
                .iter()
                .find(|a| a.height == height && a.tx_index == tx_index && a.action_index == action_index)
            {
                trial_decrypt_hit(a);
            }
        };

        let mut cold_durs: Vec<Duration> = Vec::with_capacity(10);
        for _ in 0..2 {
            let mut client = DiscoveryPirClient::new_http(&base_url, engine.clone()).expect("client");
            let matches = client
                .query_verified_tag(0, target_tag, tip_height, &tip_hash)
                .await
                .expect("warmup query");
            for m in &matches {
                verify_hit(m.height, m.tx_index, m.action_index, &m.opaque_payload());
            }
        }
        for _ in 0..10 {
            let mut client = DiscoveryPirClient::new_http(&base_url, engine.clone()).expect("client");
            let t0 = Instant::now();
            let matches = client
                .query_verified_tag(0, target_tag, tip_height, &tip_hash)
                .await
                .expect("cold query");
            for m in &matches {
                verify_hit(m.height, m.tx_index, m.action_index, &m.opaque_payload());
            }
            cold_durs.push(t0.elapsed());
        }

        let mut warm_client =
            DiscoveryPirClient::new_http(&base_url, engine.clone()).expect("warm client");
        let _ = warm_client
            .query_verified_tag(0, target_tag, tip_height, &tip_hash)
            .await
            .expect("prime warm cache");
        let mut warm_durs: Vec<Duration> = Vec::with_capacity(15);
        for _ in 0..15 {
            let t0 = Instant::now();
            let matches = warm_client
                .query_verified_tag(0, target_tag, tip_height, &tip_hash)
                .await
                .expect("warm query");
            for m in &matches {
                verify_hit(m.height, m.tx_index, m.action_index, &m.opaque_payload());
            }
            warm_durs.push(t0.elapsed());
        }

        server_task.abort();

        let map_len = map_json_bytes.len() as u64;
        let cold_wire = map_len
            + u64::from(P8_PUBLIC_SETUP_BYTES)
            + u64::from(P8_QUERY_REQUEST_BYTES)
            + u64::from(P8_QUERY_REPLY_BYTES)
            + (overflow_bytes as u64);
        let warm_wire =
            map_len + u64::from(P8_QUERY_REQUEST_BYTES) + u64::from(P8_QUERY_REPLY_BYTES);

        http_batches.push(PirHttpBatchRow {
            batch_actions: batch_size,
            hits_in_batch,
            overflow_count,
            overflow_bytes,
            cold_first_query_ms: SampleStats::from_durations_ms(&cold_durs),
            warm_cached_setup_query_ms: SampleStats::from_durations_ms(&warm_durs),
            cold_total_http_wire_bytes: cold_wire,
            warm_total_http_wire_bytes: warm_wire,
            cold_wire_bytes_breakdown: format!(
                "map({map_len}) + setup({P8_PUBLIC_SETUP_BYTES}) + req({P8_QUERY_REQUEST_BYTES}) + reply({P8_QUERY_REPLY_BYTES}) + overflow({overflow_bytes})"
            ),
            warm_wire_bytes_breakdown: format!(
                "map({map_len}) + req({P8_QUERY_REQUEST_BYTES}) + reply({P8_QUERY_REPLY_BYTES})"
            ),
            map_json_bytes: map_json_bytes.len(),
        });
    }

    let lambda = (DISCOVERY_SPAN_ENTRIES_TARGET as f64) / (TABLE_ROWS_COUNT as f64);
    let (row_ov_prob, entry_ov_frac) =
        poisson_overflow_stats(lambda, DISCOVERY_ROW_ENTRIES_COUNT_MAX as usize);
    let theoretical_row_overflow_pct = row_ov_prob * 100.0;
    let theoretical_entry_overflow_pct = entry_ov_frac * 100.0;
    let total_10k = (accepted_10k + overflow_10k) as f64;
    let actual_overflow_pct = if total_10k > 0.0 {
        (overflow_10k as f64) * 100.0 / total_10k
    } else {
        0.0
    };

    let report = PirBenchReport {
        kind: "measured",
        table_rows: TABLE_ROWS_COUNT,
        table_row_bytes: 8_192,
        table_raw_bytes: TABLE_BYTES,
        span_entries_target: DISCOVERY_SPAN_ENTRIES_TARGET,
        max_entries_per_row: DISCOVERY_ROW_ENTRIES_COUNT_MAX,
        p8_public_setup_bytes: P8_PUBLIC_SETUP_BYTES,
        p8_query_request_bytes: P8_QUERY_REQUEST_BYTES,
        p8_query_reply_bytes: P8_QUERY_REPLY_BYTES,
        span_10k_entries_accepted: accepted_10k,
        span_10k_entries_overflow: overflow_10k,
        span_10k_overflow_rate_pct: actual_overflow_pct,
        span_10k_theoretical_poisson_row_overflow_pct: theoretical_row_overflow_pct,
        span_10k_theoretical_poisson_entry_overflow_pct: theoretical_entry_overflow_pct,
        table_build_from_state_ms: SampleStats::from_durations_ms(&build_table_durs),
        native_p8_preprocess_32mib_ms: SampleStats::from_durations_ms(&p8_prep_durs),
        client_query_build_ms: SampleStats::from_durations_ms(&query_build_durs),
        server_p8_answer_ms: SampleStats::from_durations_ms(&server_answer_durs),
        client_reply_decode_ms: SampleStats::from_durations_ms(&client_decode_durs),
        entry_digest_verify_us: SampleStats::from_durations_us(&verify_durs),
        rss_before_table_prep,
        rss_after_table_prep,
        rss_delta_mib_for_prepared_table: rss_after_table_prep.vm_rss_mib
            - rss_before_table_prep.vm_rss_mib,
        http_batches,
    };

    PirBenchArtifacts {
        report,
        sample_public_setup: public_setup_bytes,
        sample_query_frame,
        sample_reply_frame,
    }
}
