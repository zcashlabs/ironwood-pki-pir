//! `bench-compare`: Apples-to-apples benchmark comparing:
//! - Mode 0: Classical Ironwood (`148 B/action`, `ztreamerd` `GetBlockRange([IRONWOOD])`)
//! - Mode 1 (primary zero-PIR baseline): Compact + `1,120 B` payload (`1,268 B/action`, single-ECDH)
//! - Mode 2 (comparison row): Full + `1,120 B` payload (`1,940 B/action`, single-ECDH)
//! - Mode 3: Opt-in Discovery PIR (`1,120 B`, Native P8 + `ztreamerd` `GetTransaction` on matches)

mod compression;
mod cpu_bench;
mod dataset;
mod http_direct_bench;
mod modeling;
mod pir_bench;
mod report;
mod rss_worker;
mod sender_bench;
mod stats;
mod zip317_and_ux;
mod ztreamer_bench;

use std::path::PathBuf;
use std::time::Instant;

use hybrid_direct::{
    DeliveryMode, ENTRY_LEN_INTEROP_DISCOVERY, HybridViewingKey, ScanMode, scan_action,
    standard_receiver_size_metrics,
};
use ironwood_pki_protocol::DiscoveryTag;
use orchard::note_encryption::CompactAction;

use crate::dataset::{
    COMPACT_ACTION_BYTES, FULL_ACTION_EXCL_DELIVERY_BYTES, MASTER_SEED, MODE1_COMPACT_1268_BYTES,
    MODE2_FULL_1940_BYTES, generate_dataset,
};
use crate::modeling::{MeasuredModelInputs, compute_modeled_report};
use crate::report::{FullBenchmarkResults, MeasuredBundle, write_reports};
use crate::stats::HostInfo;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--rss-role") {
        let role = args.get(pos + 1).expect("missing role after --rss-role");
        let server_url = args
            .iter()
            .position(|a| a == "--server-url")
            .and_then(|p| args.get(p + 1))
            .map(String::as_str);
        rss_worker::run_rss_role(role, server_url).await;
        return;
    }

    let t_start = Instant::now();
    let host = HostInfo::capture(&MASTER_SEED);
    eprintln!(
        "=== bench-compare ({} profile, CPU={}, {} logical CPUs) ===",
        host.build_profile, host.cpu_model, host.logical_cpus
    );

    let sender_seed = [0x02u8; 32];
    let (_sender_sk, sender_hvk) =
        HybridViewingKey::derive(&sender_seed, 133, 0).expect("sender key");
    let accounts_hvks: Vec<HybridViewingKey> = (0..10u32)
        .map(|acct| {
            HybridViewingKey::derive(&MASTER_SEED, 133, acct)
                .expect("account key")
                .1
        })
        .collect();
    let target_hvk = &accounts_hvks[0];
    let target_ek_bytes: [u8; 1184] = *target_hvk.ek_bytes();
    let target_tag = DiscoveryTag::from_bytes([0xde; 16]);
    let target_aux = {
        let mut aux = [0u8; 32];
        aux[0..16].copy_from_slice(target_tag.as_bytes());
        aux[16..32].copy_from_slice(&[0x55; 16]);
        aux
    };

    let (real_action_1120, real_entry_1120) = cpu_bench::build_real_ironwood_action(
        &sender_hvk,
        target_hvk,
        DeliveryMode::Interop1120,
        75_000,
        b"bench-compare standard 1120B real hybrid action",
        [0x33; 32],
        [0x44; 32],
        Some(target_aux),
    );
    let real_compact_1120 = CompactAction::from(&real_action_1120);

    let t0 = Instant::now();
    let hit_indices = [7usize, 42, 85, 512, 2_048, 5_555, 8_888, 9_991];
    let actions = generate_dataset(10_000, 100, &target_ek_bytes, target_tag, &hit_indices);
    eprintln!(
        "[1/8] Generated {} deterministic actions in {:.2}s",
        actions.len(),
        t0.elapsed().as_secs_f64()
    );

    let t0 = Instant::now();
    let client_cpu = cpu_bench::run_cpu_bench(
        &actions,
        &accounts_hvks,
        &real_action_1120,
        &real_entry_1120,
        &real_compact_1120,
    );
    eprintln!(
        "[2/8] Client CPU bench done in {:.2}s (compact single-ECDH {:.2} us vs naive {:.2} us = {:.2}x)",
        t0.elapsed().as_secs_f64(),
        client_cpu.compact_single_ecdh_us_per_action.median,
        client_cpu.compact_naive_dual_ecdh_us_per_action.median,
        client_cpu.compact_single_ecdh_speedup_x,
    );

    let t0 = Instant::now();
    let ztreamer_grpc = ztreamer_bench::run_ztreamer_bench(&sender_hvk, target_hvk)
        .await
        .expect("live ztreamerd gRPC benchmark");
    eprintln!(
        "[3/8] Live ztreamerd gRPC bench done in {:.2}s (Mode0 {:.1} B/act, Mode1 {:.1} B/act, RSS {:.2} MiB, LMDB delta {} B)",
        t0.elapsed().as_secs_f64(),
        ztreamer_grpc.mode0_wire_bytes_per_action,
        ztreamer_grpc.mode1_wire_bytes_per_action,
        ztreamer_grpc.ztreamerd_vm_rss_mib,
        ztreamer_grpc.lmdb_growth_bytes_for_v2,
    );

    let t0 = Instant::now();
    let pir_artifacts = pir_bench::run_pir_bench(&actions, target_tag, |_hit_action| {
        let out = scan_action(
            target_hvk,
            &real_action_1120,
            Some(&real_entry_1120),
            false,
            ScanMode::Interop1120,
        );
        debug_assert!(out.is_spendable());
    })
    .await;
    eprintln!(
        "[4/8] Discovery PIR Native P8 bench done in {:.2}s (prep med={:.1} ms, answer med={:.2} ms)",
        t0.elapsed().as_secs_f64(),
        pir_artifacts.report.native_p8_preprocess_32mib_ms.median,
        pir_artifacts.report.server_p8_answer_ms.median,
    );

    let compression = compression::run_compression_bench(
        &actions,
        Some(&pir_artifacts.sample_public_setup),
        Some(&pir_artifacts.sample_query_frame),
        Some(&pir_artifacts.sample_reply_frame),
    );
    eprintln!("[5/8] zstd compression bench done ({} rows)", compression.rows.len());

    let t0 = Instant::now();
    let compacts_for_http: Vec<CompactAction> =
        (0..10_000).map(|_| real_compact_1120.clone()).collect();
    let direct_http =
        http_direct_bench::run_direct_http_bench(&actions, |mode, raw_bytes, batch| match mode {
            "mode0" => {
                let _hits = cpu_bench::scan_mode0_batch_1t(target_hvk, &compacts_for_http[..batch]);
            }
            "mode1" => {
                let stride = MODE1_COMPACT_1268_BYTES;
                let payloads: Vec<&[u8]> = (0..batch)
                    .map(|i| &raw_bytes[i * stride + COMPACT_ACTION_BYTES..i * stride + stride])
                    .collect();
                let _hits = cpu_bench::scan_mode1_compact_batch_1t(
                    target_hvk,
                    &real_compact_1120,
                    &payloads,
                    ScanMode::Interop1120,
                );
            }
            "mode2" => {
                let stride = MODE2_FULL_1940_BYTES;
                let payloads: Vec<&[u8]> = (0..batch)
                    .map(|i| {
                        &raw_bytes[i * stride + FULL_ACTION_EXCL_DELIVERY_BYTES..i * stride + stride]
                    })
                    .collect();
                let _hits = cpu_bench::scan_mode2_full_batch_1t(
                    target_hvk,
                    &real_action_1120,
                    &payloads,
                    ScanMode::Interop1120,
                );
            }
            _ => unreachable!(),
        })
        .await;
    eprintln!(
        "[6/8] Loopback TCP Modes 0/1/2 bench done in {:.2}s",
        t0.elapsed().as_secs_f64()
    );

    let t0 = Instant::now();
    let sender_cost = sender_bench::run_sender_bench(&target_ek_bytes);
    eprintln!(
        "[7/8] Sender cost bench done in {:.2}s",
        t0.elapsed().as_secs_f64()
    );

    let t0 = Instant::now();
    let rss_memory = rss_worker::measure_isolated_rss_all();
    eprintln!(
        "[8/8] Isolated Peak RSS measurements done in {:.2}s",
        t0.elapsed().as_secs_f64()
    );

    let zip317_fees_and_tx_sizes = zip317_and_ux::compute_zip317_matrix();
    let address_and_qr_ux = zip317_and_ux::compute_address_qr_metrics();
    let hd_metrics = standard_receiver_size_metrics();
    for (ours, hd) in address_and_qr_ux.rows.iter().zip(hd_metrics.iter()) {
        assert_eq!(ours.raw_bytes, hd.raw_bytes);
        assert_eq!(ours.bech32m_hrp_u_chars, hd.bech32m_chars);
    }

    let find_us = |mode: &str, threads: usize| -> f64 {
        client_cpu
            .throughput_rows
            .iter()
            .find(|r| r.mode == mode && r.threads == threads && r.accounts == 1)
            .expect("throughput row present")
            .us_per_action_median
    };
    let pir_10k_row = pir_artifacts
        .report
        .http_batches
        .iter()
        .find(|r| r.batch_actions == 10_000)
        .expect("pir 10k batch");
    let pir_server_1span_rss = rss_memory
        .roles
        .iter()
        .find(|r| r.role == "pir_server_1span_32mib")
        .map(|r| r.vm_rss_mib)
        .unwrap_or(32.0);
    let pir_server_2slot_rss = rss_memory
        .roles
        .iter()
        .find(|r| r.role == "pir_server_2slot_ring_32mib")
        .map(|r| r.vm_rss_mib)
        .unwrap_or(64.0);
    let baseline_rss = rss_memory
        .roles
        .iter()
        .find(|r| r.role == "baseline")
        .map(|r| r.vm_rss_mib)
        .unwrap_or(0.0);

    let measured_inputs = MeasuredModelInputs {
        mode0_wire_bytes_per_action: COMPACT_ACTION_BYTES as f64,
        mode1_wire_bytes_per_action: (COMPACT_ACTION_BYTES + ENTRY_LEN_INTEROP_DISCOVERY) as f64,
        mode2_wire_bytes_per_action: (FULL_ACTION_EXCL_DELIVERY_BYTES + ENTRY_LEN_INTEROP_DISCOVERY)
            as f64,
        mode0_cpu_us_per_action_1t: find_us("mode0_compact_148B", 1),
        mode1_cpu_us_per_action_1t: find_us("mode1_compact_1268B", 1),
        mode2_cpu_us_per_action_1t: find_us("mode2_full_1940B", 1),
        mode0_cpu_us_per_action_4t: find_us("mode0_compact_148B", 4),
        mode1_cpu_us_per_action_4t: find_us("mode1_compact_1268B", 4),
        mode2_cpu_us_per_action_4t: find_us("mode2_full_1940B", 4),
        pir_span_entries_target: pir_artifacts.report.span_entries_target as f64,
        pir_map_bytes: pir_10k_row.map_json_bytes as f64,
        pir_setup_bytes: pir_artifacts.report.p8_public_setup_bytes as f64,
        pir_query_req_bytes: pir_artifacts.report.p8_query_request_bytes as f64,
        pir_query_reply_bytes: pir_artifacts.report.p8_query_reply_bytes as f64,
        pir_avg_overflow_bytes_per_span: pir_10k_row.overflow_bytes as f64,
        pir_client_query_build_ms: pir_artifacts.report.client_query_build_ms.median,
        pir_client_reply_decode_ms: pir_artifacts.report.client_reply_decode_ms.median,
        pir_server_answer_ms: pir_artifacts.report.server_p8_answer_ms.median,
        pir_server_prep_32mib_ms: pir_artifacts.report.native_p8_preprocess_32mib_ms.median,
        pir_server_table_ram_mib: (pir_server_1span_rss - baseline_rss).max(32.0),
        pir_server_2slot_ring_ram_mib: (pir_server_2slot_rss - baseline_rss).max(64.0),
        pir_hit_trial_decrypt_us: find_us("mode2_full_1940B", 1),
        assumed_hits_per_account_per_window: 5.0,
    };

    let modeled = compute_modeled_report(measured_inputs);

    let results = FullBenchmarkResults {
        schema_version: "2.0.0",
        generated_by: "cargo run --release -p bench-compare",
        host,
        measured: MeasuredBundle {
            kind: "measured",
            compression,
            client_cpu,
            ztreamer_grpc,
            discovery_pir: pir_artifacts.report,
            direct_http,
            sender_cost,
            rss_memory,
            zip317_fees_and_tx_sizes,
            address_and_qr_ux,
        },
        modeled,
    };

    let out_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../results");
    write_reports(&results, &out_dir);
    eprintln!(
        "=== Done in {:.2}s! Wrote {} and {} ===",
        t_start.elapsed().as_secs_f64(),
        out_dir.join("results.json").display(),
        out_dir.join("summary.md").display()
    );
}
