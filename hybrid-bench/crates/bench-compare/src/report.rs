//! Report writer producing strictly separated `results/results.json` and readable
//! `results/summary.md`.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::compression::CompressionReport;
use crate::cpu_bench::CpuBenchReport;
use crate::http_direct_bench::DirectHttpReport;
use crate::modeling::ModeledReport;
use crate::pir_bench::PirBenchReport;
use crate::rss_worker::RssReport;
use crate::sender_bench::SenderBenchReport;
use crate::stats::HostInfo;
use crate::zip317_and_ux::{AddressQrReport, Zip317Report};
use crate::ztreamer_bench::ZtreamerBenchReport;

#[derive(Clone, Debug, Serialize)]
pub struct MeasuredBundle {
    pub kind: &'static str,
    pub compression: CompressionReport,
    pub client_cpu: CpuBenchReport,
    pub ztreamer_grpc: ZtreamerBenchReport,
    pub discovery_pir: PirBenchReport,
    pub direct_http: DirectHttpReport,
    pub sender_cost: SenderBenchReport,
    pub rss_memory: RssReport,
    pub zip317_fees_and_tx_sizes: Zip317Report,
    pub address_and_qr_ux: AddressQrReport,
}

#[derive(Clone, Debug, Serialize)]
pub struct FullBenchmarkResults {
    pub schema_version: &'static str,
    pub generated_by: &'static str,
    pub host: HostInfo,
    pub measured: MeasuredBundle,
    pub modeled: ModeledReport,
}

pub fn write_reports(results: &FullBenchmarkResults, out_dir: &Path) {
    fs::create_dir_all(out_dir).expect("create results dir");
    let json_path = out_dir.join("results.json");
    let md_path = out_dir.join("summary.md");

    let json = serde_json::to_string_pretty(results).expect("serialize results.json");
    fs::write(&json_path, json).expect("write results.json");

    let md = render_summary_md(results);
    fs::write(&md_path, md).expect("write summary.md");
}

fn render_summary_md(r: &FullBenchmarkResults) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# Ironwood Hybrid ML-KEM-768 (`ztreamerd` Compact `1,268 B`) vs. Discovery PIR\n");
    let _ = writeln!(
        s,
        "> **Modes:** **Mode 0** = Classical Ironwood (`148 B/act`, `GetBlockRange([IRONWOOD])`); **Mode 1 (primary zero-PIR baseline)** = Compact + `1,120 B` payload (`1,268 B/act`, `GetBlockRange([IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS])`); **Mode 2** = Full + `1,120 B` payload reference row (`1,940 B/act`); **Mode 3** = Opt-in Discovery PIR (`1,120 B`, Native P8 + `GetTransaction` on matches).\n"
    );
    let _ = writeln!(
        s,
        "> **Strict separation:** Sections 1–8 report **`\"kind\": \"measured\"`** values collected directly on the benchmark host (`cargo run --release -p bench-compare`). Sections 9–11 report **`\"kind\": \"modeled\"`** projections derived strictly from measured inputs and explicit formulas in `results.json`.\n"
    );

    let _ = writeln!(s, "## Host & Harness");
    let _ = writeln!(s, "- CPU: `{}` ({} logical CPUs, Rayon default threads: {})", r.host.cpu_model, r.host.logical_cpus, r.host.rayon_default_threads);
    let _ = writeln!(s, "- RAM: `{:.1} GiB` | OS/Arch: `{}/{}`", r.host.total_ram_gib, r.host.os, r.host.arch);
    let _ = writeln!(s, "- Toolchain: `{}` | Profile: `{}`", r.host.rustc_version, r.host.build_profile);
    let _ = writeln!(s, "- Seed: `{}` (`{}`)", r.host.master_seed_ascii, r.host.master_seed_hex);
    let _ = writeln!(s, "- Stack: `common-hybrid-mlkem` (`ce744571d1`) + `zakura-nu9-opaque` (`27181c097c`) + `lwp-ironwood-opaque` (`500449b048`) + `ztreamer-ironwood-opaque` (`76a5699398`)\n");

    // 1. Real ztreamerd gRPC CompactTxStreamer
    let z = &r.measured.ztreamer_grpc;
    let _ = writeln!(s, "## 1. Live `ztreamerd` gRPC `CompactTxStreamer` & LMDB (`measured`)");
    let _ = writeln!(s, "- Mined variant-2 workload: `{}` blocks, `{}` real `1,120 B` actions (`{}` raw payload bytes)", z.v2_blocks_mined, z.v2_actions_mined, z.v2_total_raw_payload_bytes);
    let _ = writeln!(s, "| RPC / Metric | Median | p95 | Wire B (total / per act) |");
    let _ = writeln!(s, "| --- | ---: | ---: | ---: |");
    let _ = writeln!(s, "| Mode 0 `GetBlockRange([IRONWOOD])` | {:.2} ms | {:.2} ms | {} / {:.1} B |", z.mode0_get_block_range_ms.median, z.mode0_get_block_range_ms.p95, z.mode0_wire_bytes_total, z.mode0_wire_bytes_per_action);
    let _ = writeln!(s, "| Mode 1 `GetBlockRange([IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS])` | {:.2} ms | {:.2} ms | {} / {:.1} B |", z.mode1_get_block_range_ms.median, z.mode1_get_block_range_ms.p95, z.mode1_wire_bytes_total, z.mode1_wire_bytes_per_action);
    let _ = writeln!(s, "| Mode 1 `GetBlockRange` + compact 52 B scan | {:.2} ms | {:.2} ms | {} / {:.1} B |", z.mode1_get_block_range_plus_compact_scan_ms.median, z.mode1_get_block_range_plus_compact_scan_ms.p95, z.mode1_wire_bytes_total, z.mode1_wire_bytes_per_action);
    let _ = writeln!(s, "| `GetTransaction` (PIR hit enhancement) | {:.2} ms | {:.2} ms | {} B raw tx |", z.get_transaction_ms.median, z.get_transaction_ms.p95, z.get_transaction_raw_bytes);
    let _ = writeln!(s, "- **LMDB `ironwood_payloads` (uncompressed):** before `{}` B -> after `{}` B (delta **`{}` B**, `{:.2}x` raw payload bytes; `sealed_ranges`/`mutable_blocks` unchanged)", z.lmdb_dir_bytes_before_v2, z.lmdb_dir_bytes_after_v2, z.lmdb_growth_bytes_for_v2, z.lmdb_overhead_ratio_vs_raw_payload);
    let _ = writeln!(s, "- **Isolated `ztreamerd` OS subprocess RSS:** `VmRSS = {:.2} MiB`, peak `VmHWM = {:.2} MiB`\n", z.ztreamerd_vm_rss_mib, z.ztreamerd_vm_hwm_mib);

    // 2. Wire bytes & zstd
    let _ = writeln!(s, "## 2. Wire Bytes & zstd Compression (`measured`)");
    let _ = writeln!(s, "| Payload | Actions | Raw B | Raw B/act | zstd L1 B (ratio) | zstd L3 B (ratio) | zstd L9 B (ratio) |");
    let _ = writeln!(s, "| --- | ---: | ---: | ---: | ---: | ---: | ---: |");
    for row in &r.measured.compression.rows {
        let _ = writeln!(
            s,
            "| `{}` | {} | {} | {:.1} | {} ({:.4}x) | {} ({:.4}x) | {} ({:.4}x) |",
            row.label, row.actions_in_sample, row.raw_bytes, row.raw_bytes_per_action,
            row.zstd_l1_bytes, row.zstd_l1_ratio, row.zstd_l3_bytes, row.zstd_l3_ratio,
            row.zstd_l9_bytes, row.zstd_l9_ratio,
        );
    }
    let _ = writeln!(s);

    // 3. Client CPU microbenchmarks
    let _ = writeln!(s, "## 3. Client CPU Microbenchmarks (`measured`)");
    let c = &r.measured.client_cpu;
    let _ = writeln!(s, "| Operation | Median (us) | p95 (us) | Mean (us) |");
    let _ = writeln!(s, "| --- | ---: | ---: | ---: |");
    let _ = writeln!(s, "| ML-KEM-768 Decaps (1 account) | {:.2} | {:.2} | {:.2} |", c.mlkem_decaps_us.median, c.mlkem_decaps_us.p95, c.mlkem_decaps_us.mean);
    let _ = writeln!(s, "| Pallas ECDH (`ivk * epk`) | {:.2} | {:.2} | {:.2} |", c.pallas_ecdh_us.median, c.pallas_ecdh_us.p95, c.pallas_ecdh_us.mean);
    let _ = writeln!(s, "| Hybrid KDF (`ZTxIdIrnPaylLeaf` + ctx + KDF) | {:.2} | {:.2} | {:.2} |", c.hybrid_kdf_us.median, c.hybrid_kdf_us.p95, c.hybrid_kdf_us.mean);
    let _ = writeln!(s, "| ChaCha20-Poly1305 AEAD decrypt (580 B) | {:.2} | {:.2} | {:.2} |", c.aead_decrypt_580b_us.median, c.aead_decrypt_580b_us.p95, c.aead_decrypt_580b_us.mean);
    let _ = writeln!(s, "| Payload proof verify (`ZTxIdIrnPaylLeaf` + `List`) | {:.2} | {:.2} | {:.2} |\n", r.measured.discovery_pir.entry_digest_verify_us.median, r.measured.discovery_pir.entry_digest_verify_us.p95, r.measured.discovery_pir.entry_digest_verify_us.mean);

    let _ = writeln!(s, "### Trial-Decryption Latency (miss action, pre-decapsulated)");
    let _ = writeln!(s, "| Scan Path | Median (us/act) |");
    let _ = writeln!(s, "| --- | ---: |");
    let _ = writeln!(s, "| Compact 52 B (`try_compact_hybrid_or_ecdh_note_decryption`) | {:.2} |", c.compact_single_ecdh_us_per_action.median);
    let _ = writeln!(s, "| Full 580 B (`try_hybrid_or_ecdh_note_decryption`) | {:.2} |\n", c.full_single_ecdh_us_per_action.median);

    let _ = writeln!(s, "### Multi-Account Trial-Decrypt Throughput (`actions/sec`, incl. ML-KEM Decaps)");
    let _ = writeln!(s, "| Mode | Threads | Accounts (A) | Median (ms / batch) | p95 (ms / batch) | us / action | Actions/sec (median) |");
    let _ = writeln!(s, "| --- | ---: | ---: | ---: | ---: | ---: | ---: |");
    for row in &c.throughput_rows {
        let _ = writeln!(
            s,
            "| `{}` | {}T | {} | {:.2} | {:.2} | {:.2} | {:.0} |",
            row.mode, row.threads, row.accounts, row.batch_ms.median, row.batch_ms.p95,
            row.us_per_action_median, row.actions_per_sec_median,
        );
    }
    let _ = writeln!(s);

    // 4. Discovery PIR (Mode 3)
    let p = &r.measured.discovery_pir;
    let _ = writeln!(s, "## 4. Opt-In Discovery PIR — Native P8 (`measured`)");
    let _ = writeln!(s, "- Geometry: `{} x {} B` = `{} B` (32 MiB), target `{} entries/span`, `{}` slots/row", p.table_rows, p.table_row_bytes, p.table_raw_bytes, p.span_entries_target, p.max_entries_per_row);
    let _ = writeln!(s, "- 10,000-entry span overflow: **{} accepted / {} overflow ({:.3}% vs theoretical Poisson entry overflow {:.3}%)**", p.span_10k_entries_accepted, p.span_10k_entries_overflow, p.span_10k_overflow_rate_pct, p.span_10k_theoretical_poisson_entry_overflow_pct);
    let _ = writeln!(s, "- Wire sizes: setup `{} B`, query `{} B`, reply `{} B`", p.p8_public_setup_bytes, p.p8_query_request_bytes, p.p8_query_reply_bytes);
    let _ = writeln!(s, "- Timings (med / p95 ms): prep `{:.2} / {:.2}`, query build `{:.2} / {:.2}`, server answer `{:.2} / {:.2}`, reply decode `{:.2} / {:.2}`\n", p.native_p8_preprocess_32mib_ms.median, p.native_p8_preprocess_32mib_ms.p95, p.client_query_build_ms.median, p.client_query_build_ms.p95, p.server_p8_answer_ms.median, p.server_p8_answer_ms.p95, p.client_reply_decode_ms.median, p.client_reply_decode_ms.p95);

    let _ = writeln!(s, "| Batch actions | Hits | Overflow entries (B) | Cold 1st query med/p95 (ms) | Warm cached med/p95 (ms) | Cold wire B | Warm wire B |");
    let _ = writeln!(s, "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
    for row in &p.http_batches {
        let _ = writeln!(
            s,
            "| {} | {} | {} ({} B) | {:.2} / {:.2} | {:.2} / {:.2} | {} | {} |",
            row.batch_actions, row.hits_in_batch, row.overflow_count, row.overflow_bytes,
            row.cold_first_query_ms.median, row.cold_first_query_ms.p95,
            row.warm_cached_setup_query_ms.median, row.warm_cached_setup_query_ms.p95,
            row.cold_total_http_wire_bytes, row.warm_total_http_wire_bytes,
        );
    }
    let _ = writeln!(s);

    // 5. Loopback TCP streaming Modes 0/1/2
    let _ = writeln!(s, "## 5. Loopback TCP Streaming — Modes 0/1/2 (`measured`)");
    let _ = writeln!(s, "| Mode | Batch | Raw wire B | zstd L3 B (ratio) | Fetch-only raw med/p95 (ms) | Fetch+Scan 1T med/p95 (ms) |");
    let _ = writeln!(s, "| --- | ---: | ---: | ---: | ---: | ---: |");
    for row in &r.measured.direct_http.rows {
        let _ = writeln!(
            s,
            "| `{}` | {} | {} | {} ({:.4}x) | {:.2} / {:.2} | {:.2} / {:.2} |",
            row.mode, row.batch_actions, row.wire_bytes_raw, row.wire_bytes_zstd_l3,
            row.zstd_l3_ratio, row.http_fetch_only_raw_ms.median, row.http_fetch_only_raw_ms.p95,
            row.http_fetch_plus_scan_raw_ms.median, row.http_fetch_plus_scan_raw_ms.p95,
        );
    }
    let _ = writeln!(s);

    // 6. Sender cost
    let sb = &r.measured.sender_cost;
    let _ = writeln!(s, "## 6. Sender Cost & Uniform ML-KEM-768 Retry Overhead (`measured`)");
    let _ = writeln!(s, "| Operation | Median (us) | p95 (us) | Mean (us) |");
    let _ = writeln!(s, "| --- | ---: | ---: | ---: |");
    let _ = writeln!(s, "| ML-KEM-768 KeyGen | {:.2} | {:.2} | {:.2} |", sb.mlkem_keygen_us.median, sb.mlkem_keygen_us.p95, sb.mlkem_keygen_us.mean);
    let _ = writeln!(s, "| ML-KEM-768 Encaps | {:.2} | {:.2} | {:.2} |", sb.mlkem_encaps_us.median, sb.mlkem_encaps_us.p95, sb.mlkem_encaps_us.mean);
    let _ = writeln!(s, "| Throwaway filler `1,120 B` (`FillerPayload::Generator`) | {:.2} | {:.2} | {:.2} |", sb.throwaway_filler_interop_1120_us.median, sb.throwaway_filler_interop_1120_us.p95, sb.throwaway_filler_interop_1120_us.mean);
    let _ = writeln!(s, "| Throwaway filler `1,088 B` (mined-only) | {:.2} | {:.2} | {:.2} |", sb.throwaway_filler_keygen_plus_encaps_us.median, sb.throwaway_filler_keygen_plus_encaps_us.p95, sb.throwaway_filler_keygen_plus_encaps_us.mean);
    let _ = writeln!(s, "| `B2-1088` Encaps + rejection retry | {:.2} | {:.2} | {:.2} |\n", sb.b2_1088_encaps_plus_retry_us.median, sb.b2_1088_encaps_plus_retry_us.p95, sb.b2_1088_encaps_plus_retry_us.mean);

    // 7. Isolated RSS memory
    let _ = writeln!(s, "## 7. Isolated OS Subprocess Peak RSS (`VmHWM` / `VmRSS`, `measured`)");
    let _ = writeln!(s, "| Role | Peak `VmHWM` (MiB) | Current `VmRSS` (MiB) |");
    let _ = writeln!(s, "| --- | ---: | ---: |");
    let _ = writeln!(s, "| `ztreamerd_remote_ironwood_payloads` | {:.2} | {:.2} |", z.ztreamerd_vm_hwm_mib, z.ztreamerd_vm_rss_mib);
    for row in &r.measured.rss_memory.roles {
        let _ = writeln!(s, "| `{}` | {:.2} | {:.2} |", row.role, row.vm_hwm_mib, row.vm_rss_mib);
    }
    let _ = writeln!(s);

    // 8. ZIP 317 500 B fee table (#944 / zakura#3029) & UX
    let _ = writeln!(s, "## 8. ZIP 317 `500 B` Fee Table (`zakura#3029` / `#944`) & Address UX (`measured`)");
    let _ = writeln!(s, "| Actions | Payload B | Chunk B | Billing | Extra LA | Total LA | Fee @ 5,000 zat/LA | Fee @ 1,000 zat/LA | Est TX B | Relay Policy |");
    let _ = writeln!(s, "| ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |");
    for row in r.measured.zip317_fees_and_tx_sizes.rows.iter().filter(|x| x.n_actions == 2 && x.chunk_size_bytes != 272) {
        let _ = writeln!(
            s,
            "| {} | {} | {} | `{}` | {} | {} | {} | {} | {} | {} |",
            row.n_actions, row.payload_len_bytes, row.chunk_size_bytes, row.billing_mode,
            row.extra_payload_logical_actions, row.total_logical_actions,
            row.fee_zat_at_5000_per_la, row.fee_zat_at_1000_per_la, row.estimated_tx_size_bytes,
            row.relay_policy_note,
        );
    }
    let _ = writeln!(s);

    // 9. Exact Crossovers (modeled)
    let _ = writeln!(s, "## 9. Exact Crossover Thresholds — Mode 1 Compact `1,268 B` vs. Discovery PIR (`modeled`)");
    let _ = writeln!(
        s,
        "- **Server daily-sync egress crossover (1 account, cold setup):** Mode 1 (`1,268 B`) equals Discovery PIR at **`{:.1} actions/day`**.\n",
        r.modeled.egress_crossover_actions_per_day_mode1_vs_pir_cold_daily_sync,
    );
    let _ = writeln!(s, "| Offline window | Network tier | A | Wire crossover M1 vs PIR (act/day) | Sync 4T M1 vs PIR (act/day) | Sync 1T M1 vs PIR (act/day) |");
    let _ = writeln!(s, "| --- | --- | ---: | ---: | ---: | ---: |");
    for row in r.modeled.crossovers.iter().filter(|x| x.accounts == 1 || x.accounts == 5) {
        let _ = writeln!(
            s,
            "| {} | `{}` | {} | {:.1} | {:.1} | {:.1} |",
            row.offline_window, row.network_tier, row.accounts,
            row.crossover_actions_per_day_wire_bytes_mode1_vs_pir_cold,
            row.crossover_actions_per_day_sync_time_4t_mode1_vs_pir_cold,
            row.crossover_actions_per_day_sync_time_1t_mode1_vs_pir_cold,
        );
    }
    let _ = writeln!(s);

    // 10. Server economics
    let _ = writeln!(s, "## 10. Server Economics per 1,000 Active Wallets (`modeled`)");
    let _ = writeln!(s, "| Daily actions | Spans/day | Mode 0 GB/mo | Mode 1 (`1,268 B`) GB/mo | Mode 2 (`1,940 B`) GB/mo | PIR Warm GB/mo | PIR Cold GB/mo | M1 / PIR-Cold | PIR CPU avg | PIR RAM (MiB) |");
    let _ = writeln!(s, "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
    for row in &r.modeled.server_economics_per_1000_wallets {
        let _ = writeln!(
            s,
            "| {} | {:.0} | {:.2} | {:.2} | {:.2} | {:.2} | {:.2} | {:.2}x | {:.4} | {:.1} |",
            row.daily_volume, row.mode3_pir_spans_created_per_day,
            row.mode0_monthly_egress_gb, row.mode1_monthly_egress_gb, row.mode2_monthly_egress_gb,
            row.mode3_pir_monthly_egress_gb_warm_span, row.mode3_pir_monthly_egress_gb_incl_cold_setup,
            row.nonpir_egress_ratio_mode1_over_pir_cold,
            row.mode3_pir_server_cpu_cores_avg, row.mode3_pir_server_ram_mib_2slot_plus_scratch,
        );
    }
    let _ = writeln!(s);

    // 11. Mobile LTE Sync Projections
    let _ = writeln!(s, "## 11. Selected Sync Projections — Mobile LTE, `A=1` (`modeled`)");
    let _ = writeln!(s, "| Daily actions | Window | Actions | Spans | Mode 0 (s) | Mode 1 `1,268 B` (s) | Mode 2 `1,940 B` (s) | PIR Cold (s) | PIR Warm (s) | Winner (M1 vs PIR) |");
    let _ = writeln!(s, "| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |");
    for row in r.modeled.sync_projections.iter().filter(|x| {
        x.network_tier == "mobile_lte_10mbps_60ms"
            && x.accounts == 1
            && (x.offline_window == "1d" || x.offline_window == "30d" || x.offline_window == "1yr")
    }) {
        let _ = writeln!(
            s,
            "| {} | {} | {:.0} | {} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | `{}` ({:.2}x) |",
            row.daily_volume, row.offline_window, row.actions_in_window, row.pir_spans_in_window,
            row.mode0_sync_s_4t, row.mode1_sync_s_4t, row.mode2_sync_s_4t,
            row.mode3_pir_sync_s_cold, row.mode3_pir_sync_s_warm,
            row.winner_mode1_vs_pir_cold, row.speedup_pir_cold_over_mode1,
        );
    }
    s
}
