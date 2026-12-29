//! Strictly modeled (`"kind": "modeled"`) network, mobile, scale, server-economics, and
//! exact crossover projections comparing:
//! - Mode 0: Classical Ironwood (`148 B/action`)
//! - Mode 1 (primary zero-PIR baseline): Compact + `1,120 B` payload (`1,268 B/action`, single-ECDH)
//! - Mode 2 (comparison row): Full + `1,120 B` payload (`1,940 B/action`, single-ECDH)
//! - Mode 3: Opt-in Discovery PIR (`1,120 B`, Native P8 + `GetTransaction` on matches)

use serde::Serialize;

/// Daily action volumes evaluated (including ZIP 218 worst case).
pub const DAILY_VOLUMES: &[u64] = &[
    100,
    1_000,
    10_000,
    50_000,
    100_000,
    330_000,
    1_140_480, // ZIP 218 worst-case: 330 actions/block * 3,456 blocks/day (25s block time)
];

/// Offline windows evaluated (label, hours).
pub const OFFLINE_WINDOWS: &[(&str, f64)] = &[
    ("1h", 1.0),
    ("1d", 24.0),
    ("7d", 7.0 * 24.0),
    ("30d", 30.0 * 24.0),
    ("1yr", 365.0 * 24.0),
];

/// Network tier parameters.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct NetworkTier {
    pub name: &'static str,
    pub bandwidth_mbps: f64,
    pub rtt_ms: f64,
    pub effective_utilization: f64,
}

pub const NETWORK_TIERS: &[NetworkTier] = &[
    NetworkTier {
        name: "fiber_100mbps_10ms",
        bandwidth_mbps: 100.0,
        rtt_ms: 10.0,
        effective_utilization: 0.85,
    },
    NetworkTier {
        name: "mobile_lte_10mbps_60ms",
        bandwidth_mbps: 10.0,
        rtt_ms: 60.0,
        effective_utilization: 0.85,
    },
    NetworkTier {
        name: "constrained_2mbps_150ms",
        bandwidth_mbps: 2.0,
        rtt_ms: 150.0,
        effective_utilization: 0.85,
    },
];

/// Measured host inputs fed into the modeled projections.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct MeasuredModelInputs {
    pub mode0_wire_bytes_per_action: f64,
    pub mode1_wire_bytes_per_action: f64,
    pub mode2_wire_bytes_per_action: f64,
    pub mode0_cpu_us_per_action_1t: f64,
    pub mode1_cpu_us_per_action_1t: f64,
    pub mode2_cpu_us_per_action_1t: f64,
    pub mode0_cpu_us_per_action_4t: f64,
    pub mode1_cpu_us_per_action_4t: f64,
    pub mode2_cpu_us_per_action_4t: f64,
    pub pir_span_entries_target: f64,
    pub pir_map_bytes: f64,
    pub pir_setup_bytes: f64,
    pub pir_query_req_bytes: f64,
    pub pir_query_reply_bytes: f64,
    pub pir_avg_overflow_bytes_per_span: f64,
    pub pir_client_query_build_ms: f64,
    pub pir_client_reply_decode_ms: f64,
    pub pir_server_answer_ms: f64,
    pub pir_server_prep_32mib_ms: f64,
    pub pir_server_table_ram_mib: f64,
    pub pir_server_2slot_ring_ram_mib: f64,
    pub pir_hit_trial_decrypt_us: f64,
    pub assumed_hits_per_account_per_window: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SyncProjectionRow {
    pub daily_volume: u64,
    pub offline_window: &'static str,
    pub window_hours: f64,
    pub actions_in_window: f64,
    pub pir_spans_in_window: u64,
    pub network_tier: &'static str,
    pub accounts: usize,
    pub mode0_wire_bytes: f64,
    pub mode1_wire_bytes: f64,
    pub mode2_wire_bytes: f64,
    pub mode3_pir_wire_bytes_cold_setup: f64,
    pub mode3_pir_wire_bytes_warm_setup: f64,
    pub mode0_sync_s_4t: f64,
    pub mode1_sync_s_4t: f64,
    pub mode2_sync_s_4t: f64,
    pub mode3_pir_sync_s_cold: f64,
    pub mode3_pir_sync_s_warm: f64,
    pub mode1_net_only_s: f64,
    pub mode2_net_only_s: f64,
    pub mode3_pir_net_only_s_cold: f64,
    /// Winner between Mode 1 (Compact 1,268 B Zero-PIR) and Mode 3 (Discovery PIR cold setup).
    pub winner_mode1_vs_pir_cold: &'static str,
    pub speedup_pir_cold_over_mode1: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ServerEconomicsRow {
    pub daily_volume: u64,
    pub active_wallets: u64,
    pub syncs_per_wallet_per_day: f64,
    pub accounts_per_wallet: usize,
    pub mode0_monthly_egress_gb: f64,
    pub mode1_monthly_egress_gb: f64,
    pub mode2_monthly_egress_gb: f64,
    pub mode3_pir_monthly_egress_gb_warm_span: f64,
    pub mode3_pir_monthly_egress_gb_incl_cold_setup: f64,
    pub mode3_pir_queries_per_sec_avg: f64,
    pub mode3_pir_server_cpu_cores_avg: f64,
    pub mode3_pir_server_cpu_cores_10x_burst: f64,
    pub mode3_pir_server_ram_mib_2slot_plus_scratch: f64,
    pub mode3_pir_spans_created_per_day: f64,
    pub mode3_pir_span_prep_cpu_cores_avg: f64,
    pub nonpir_egress_ratio_mode1_over_pir_cold: f64,
    pub nonpir_egress_ratio_mode2_over_pir_cold: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CrossoverRow {
    pub offline_window: &'static str,
    pub window_hours: f64,
    pub network_tier: &'static str,
    pub accounts: usize,
    /// Exact `actions/day` where `Mode 1 (Compact 1,268 B) sync_s == Mode 3 (PIR cold) sync_s`.
    pub crossover_actions_per_day_sync_time_4t_mode1_vs_pir_cold: f64,
    /// Exact `actions/day` where `Mode 2 (Full 1,940 B) sync_s == Mode 3 (PIR cold) sync_s`.
    pub crossover_actions_per_day_sync_time_4t_mode2_vs_pir_cold: f64,
    /// Exact `actions/day` where `Mode 1 (Compact 1,268 B) wire bytes == Mode 3 (PIR cold) wire bytes`.
    pub crossover_actions_per_day_wire_bytes_mode1_vs_pir_cold: f64,
    /// Exact `actions/day` where `Mode 1 (Compact 1,268 B) 1T sync_s == Mode 3 (PIR cold) sync_s`.
    pub crossover_actions_per_day_sync_time_1t_mode1_vs_pir_cold: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ModeledReport {
    pub kind: &'static str,
    pub formulas: Vec<String>,
    pub assumptions: Vec<String>,
    pub measured_inputs: MeasuredModelInputs,
    pub sync_projections: Vec<SyncProjectionRow>,
    pub server_economics_per_1000_wallets: Vec<ServerEconomicsRow>,
    pub egress_crossover_actions_per_day_mode1_vs_pir_cold_daily_sync: f64,
    pub egress_crossover_actions_per_day_mode2_vs_pir_cold_daily_sync: f64,
    pub crossovers: Vec<CrossoverRow>,
}

fn pir_spans(actions: f64, window_hours: f64, span_target: f64) -> f64 {
    let by_volume = (actions / span_target).ceil();
    let by_time = (window_hours / 24.0).ceil();
    by_volume.max(by_time).max(1.0)
}

fn wire_bytes_pir(
    spans: f64,
    accounts: usize,
    cold_setup: bool,
    inp: &MeasuredModelInputs,
) -> f64 {
    let a = accounts as f64;
    let map_bytes = inp.pir_map_bytes;
    let setup_bytes = if cold_setup {
        spans * inp.pir_setup_bytes
    } else {
        0.0
    };
    let overflow_bytes = spans * inp.pir_avg_overflow_bytes_per_span;
    let query_bytes = a * spans * (inp.pir_query_req_bytes + inp.pir_query_reply_bytes);
    map_bytes + setup_bytes + overflow_bytes + query_bytes
}

fn transfer_seconds(bytes: f64, net: NetworkTier, rtt_trips: f64) -> f64 {
    let bps = net.bandwidth_mbps * 1_000_000.0 * net.effective_utilization;
    (bytes * 8.0) / bps + rtt_trips * (net.rtt_ms / 1_000.0)
}

fn sync_seconds_nonpir(
    actions: f64,
    wire_per_action: f64,
    cpu_us_per_action: f64,
    accounts: usize,
    net: NetworkTier,
) -> f64 {
    let bytes = actions * wire_per_action;
    let net_s = transfer_seconds(bytes, net, 2.0);
    let cpu_s = (actions * (accounts as f64) * cpu_us_per_action) / 1_000_000.0;
    net_s + cpu_s
}

fn sync_seconds_pir(
    actions: f64,
    window_hours: f64,
    accounts: usize,
    net: NetworkTier,
    cold_setup: bool,
    inp: &MeasuredModelInputs,
) -> f64 {
    let spans = pir_spans(actions, window_hours, inp.pir_span_entries_target);
    let a = accounts as f64;
    let bytes = wire_bytes_pir(spans, accounts, cold_setup, inp);
    let rtt_trips = 2.0 + if cold_setup { 1.0 } else { 0.0 } + spans.min(4.0);
    let net_s = transfer_seconds(bytes, net, rtt_trips);
    let query_cpu_s =
        (a * spans * (inp.pir_client_query_build_ms + inp.pir_client_reply_decode_ms)) / 1_000.0;
    let hit_cpu_s =
        (a * inp.assumed_hits_per_account_per_window * inp.pir_hit_trial_decrypt_us) / 1_000_000.0;
    net_s + query_cpu_s + hit_cpu_s
}

fn solve_crossover_actions_per_day<F>(mut diff_nonpir_minus_pir: F) -> f64
where
    F: FnMut(f64) -> f64,
{
    let mut lo = 1.0f64;
    let mut hi = 1_000_000_000.0f64;
    if diff_nonpir_minus_pir(lo) >= 0.0 {
        return lo;
    }
    if diff_nonpir_minus_pir(hi) < 0.0 {
        return hi;
    }
    for _ in 0..80 {
        let mid = 0.5 * (lo + hi);
        if diff_nonpir_minus_pir(mid) >= 0.0 {
            hi = mid;
        } else {
            lo = mid;
        }
        if (hi - lo) < 0.1 {
            break;
        }
    }
    0.5 * (lo + hi)
}

pub fn compute_modeled_report(inp: MeasuredModelInputs) -> ModeledReport {
    let formulas = vec![
        "actions_in_window = daily_volume * (window_hours / 24)".to_string(),
        "pir_spans = max(1, ceil(actions_in_window / 10000), ceil(window_hours / 24))".to_string(),
        "nonpir_wire_bytes(mode, actions) = actions * mode_wire_bytes_per_action (Mode 0=148 B, Mode 1=1268 B, Mode 2=1940 B)".to_string(),
        "pir_wire_bytes(spans, A, cold) = map_bytes + (cold ? spans * 45056 : 0) + spans * avg_overflow_bytes + A * spans * (28212 + 10292)".to_string(),
        "net_transfer_s = (wire_bytes * 8) / (bandwidth_mbps * 1e6 * 0.85) + rtt_trips * (rtt_ms / 1000)".to_string(),
        "nonpir_sync_s = net_transfer_s(2 RTT) + actions * A * measured_single_ecdh_cpu_us_per_action / 1e6".to_string(),
        "pir_sync_s = net_transfer_s(2 + cold + min(spans,4) RTT) + A * spans * (query_build_ms + reply_decode_ms) / 1000 + A * assumed_hits * hit_trial_decrypt_us / 1e6".to_string(),
        "server_egress_gb_per_month(1000 wallets) = 1000 * 30 * daily_bytes_per_wallet / 1e9 (decimal GB)".to_string(),
        "pir_server_cpu_cores_avg = (1000 * syncs_per_day * A * spans_per_sync / 86400) * (pir_server_answer_ms / 1000)".to_string(),
    ];

    let assumptions = vec![
        "Mode 1 (Compact 1,268 B/action via ztreamerd GetBlockRange([IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS]) + single-ECDH compact scan) is the PRIMARY zero-PIR baseline.".to_string(),
        "Mode 2 (Full 1,940 B/action, single-ECDH full scan) is retained as a comparison row.".to_string(),
        "Effective TCP/TLS/HTTP/gRPC utilization = 0.85 for all 3 network tiers.".to_string(),
        "Server economics: 1,000 active wallets, 1 sync/day, 1 account/wallet.".to_string(),
        "Discovery PIR client caches immutable 45,056 B public setup per span; cold column fetches setup fresh, warm column reuses cached setup.".to_string(),
        "ZIP 218 worst-case daily volume = 330 actions/block * 3,456 blocks/day (25s block time) = 1,140,480 actions/day.".to_string(),
    ];

    let mut sync_projections = Vec::new();
    for &vol in DAILY_VOLUMES {
        for &(win_label, win_hours) in OFFLINE_WINDOWS {
            let actions = (vol as f64) * (win_hours / 24.0);
            let spans_f = pir_spans(actions, win_hours, inp.pir_span_entries_target);
            let spans_u = spans_f as u64;
            for &net in NETWORK_TIERS {
                for &accounts in &[1usize, 5] {
                    let m0_b = actions * inp.mode0_wire_bytes_per_action;
                    let m1_b = actions * inp.mode1_wire_bytes_per_action;
                    let m2_b = actions * inp.mode2_wire_bytes_per_action;
                    let m3_cold_b = wire_bytes_pir(spans_f, accounts, true, &inp);
                    let m3_warm_b = wire_bytes_pir(spans_f, accounts, false, &inp);

                    let m0_s = sync_seconds_nonpir(actions, inp.mode0_wire_bytes_per_action, inp.mode0_cpu_us_per_action_4t, accounts, net);
                    let m1_s = sync_seconds_nonpir(actions, inp.mode1_wire_bytes_per_action, inp.mode1_cpu_us_per_action_4t, accounts, net);
                    let m2_s = sync_seconds_nonpir(actions, inp.mode2_wire_bytes_per_action, inp.mode2_cpu_us_per_action_4t, accounts, net);
                    let m3_cold_s = sync_seconds_pir(actions, win_hours, accounts, net, true, &inp);
                    let m3_warm_s = sync_seconds_pir(actions, win_hours, accounts, net, false, &inp);

                    let m1_net_s = transfer_seconds(m1_b, net, 2.0);
                    let m2_net_s = transfer_seconds(m2_b, net, 2.0);
                    let m3_net_s = transfer_seconds(m3_cold_b, net, 3.0 + spans_f.min(4.0));

                    let winner = if m3_cold_s < m1_s {
                        "mode3_discovery_pir"
                    } else {
                        "mode1_compact_1268B"
                    };

                    sync_projections.push(SyncProjectionRow {
                        daily_volume: vol,
                        offline_window: win_label,
                        window_hours: win_hours,
                        actions_in_window: actions,
                        pir_spans_in_window: spans_u,
                        network_tier: net.name,
                        accounts,
                        mode0_wire_bytes: m0_b,
                        mode1_wire_bytes: m1_b,
                        mode2_wire_bytes: m2_b,
                        mode3_pir_wire_bytes_cold_setup: m3_cold_b,
                        mode3_pir_wire_bytes_warm_setup: m3_warm_b,
                        mode0_sync_s_4t: m0_s,
                        mode1_sync_s_4t: m1_s,
                        mode2_sync_s_4t: m2_s,
                        mode3_pir_sync_s_cold: m3_cold_s,
                        mode3_pir_sync_s_warm: m3_warm_s,
                        mode1_net_only_s: m1_net_s,
                        mode2_net_only_s: m2_net_s,
                        mode3_pir_net_only_s_cold: m3_net_s,
                        winner_mode1_vs_pir_cold: winner,
                        speedup_pir_cold_over_mode1: m1_s / m3_cold_s.max(1e-9),
                    });
                }
            }
        }
    }

    let active_wallets = 1_000u64;
    let syncs_per_day = 1.0f64;
    let accounts_per_wallet = 1usize;
    let mut server_economics_per_1000_wallets = Vec::new();
    for &vol in DAILY_VOLUMES {
        let actions_day = vol as f64;
        let spans_day = pir_spans(actions_day, 24.0, inp.pir_span_entries_target);
        let gb_factor = (active_wallets as f64) * 30.0 * syncs_per_day / 1_000_000_000.0;

        let m0_gb = actions_day * inp.mode0_wire_bytes_per_action * gb_factor;
        let m1_gb = actions_day * inp.mode1_wire_bytes_per_action * gb_factor;
        let m2_gb = actions_day * inp.mode2_wire_bytes_per_action * gb_factor;
        let m3_warm_gb = wire_bytes_pir(spans_day, accounts_per_wallet, false, &inp) * gb_factor;
        let m3_cold_gb = wire_bytes_pir(spans_day, accounts_per_wallet, true, &inp) * gb_factor;

        let qps_avg = ((active_wallets as f64) * syncs_per_day * (accounts_per_wallet as f64) * spans_day) / 86_400.0;
        let cpu_cores_avg = qps_avg * (inp.pir_server_answer_ms / 1_000.0);
        let prep_cores_avg = (spans_day / 86_400.0) * (inp.pir_server_prep_32mib_ms / 1_000.0);

        server_economics_per_1000_wallets.push(ServerEconomicsRow {
            daily_volume: vol,
            active_wallets,
            syncs_per_wallet_per_day: syncs_per_day,
            accounts_per_wallet,
            mode0_monthly_egress_gb: m0_gb,
            mode1_monthly_egress_gb: m1_gb,
            mode2_monthly_egress_gb: m2_gb,
            mode3_pir_monthly_egress_gb_warm_span: m3_warm_gb,
            mode3_pir_monthly_egress_gb_incl_cold_setup: m3_cold_gb,
            mode3_pir_queries_per_sec_avg: qps_avg,
            mode3_pir_server_cpu_cores_avg: cpu_cores_avg,
            mode3_pir_server_cpu_cores_10x_burst: cpu_cores_avg * 10.0,
            mode3_pir_server_ram_mib_2slot_plus_scratch: inp.pir_server_2slot_ring_ram_mib,
            mode3_pir_spans_created_per_day: spans_day,
            mode3_pir_span_prep_cpu_cores_avg: prep_cores_avg,
            nonpir_egress_ratio_mode1_over_pir_cold: m1_gb / m3_cold_gb.max(1e-9),
            nonpir_egress_ratio_mode2_over_pir_cold: m2_gb / m3_cold_gb.max(1e-9),
        });
    }

    let continuous_spans = |actions: f64, win_h: f64| -> f64 {
        (actions / inp.pir_span_entries_target)
            .max(win_h / 24.0)
            .max(1.0)
    };

    let egress_crossover_m1 = solve_crossover_actions_per_day(|vol| {
        let s = continuous_spans(vol, 24.0);
        vol * inp.mode1_wire_bytes_per_action - wire_bytes_pir(s, 1, true, &inp)
    });
    let egress_crossover_m2 = solve_crossover_actions_per_day(|vol| {
        let s = continuous_spans(vol, 24.0);
        vol * inp.mode2_wire_bytes_per_action - wire_bytes_pir(s, 1, true, &inp)
    });

    let mut crossovers = Vec::new();
    for &(win_label, win_hours) in OFFLINE_WINDOWS {
        for &net in NETWORK_TIERS {
            for &accounts in &[1usize, 2, 5, 10] {
                let x_4t_m1 = solve_crossover_actions_per_day(|vol| {
                    let actions = vol * (win_hours / 24.0);
                    let spans = continuous_spans(actions, win_hours);
                    let nonpir = sync_seconds_nonpir(actions, inp.mode1_wire_bytes_per_action, inp.mode1_cpu_us_per_action_4t, accounts, net);
                    let bytes_pir = wire_bytes_pir(spans, accounts, true, &inp);
                    let pir = transfer_seconds(bytes_pir, net, 3.0 + spans.min(4.0))
                        + ((accounts as f64) * spans * (inp.pir_client_query_build_ms + inp.pir_client_reply_decode_ms)) / 1_000.0
                        + ((accounts as f64) * inp.assumed_hits_per_account_per_window * inp.pir_hit_trial_decrypt_us) / 1_000_000.0;
                    nonpir - pir
                });
                let x_4t_m2 = solve_crossover_actions_per_day(|vol| {
                    let actions = vol * (win_hours / 24.0);
                    let spans = continuous_spans(actions, win_hours);
                    let nonpir = sync_seconds_nonpir(actions, inp.mode2_wire_bytes_per_action, inp.mode2_cpu_us_per_action_4t, accounts, net);
                    let bytes_pir = wire_bytes_pir(spans, accounts, true, &inp);
                    let pir = transfer_seconds(bytes_pir, net, 3.0 + spans.min(4.0))
                        + ((accounts as f64) * spans * (inp.pir_client_query_build_ms + inp.pir_client_reply_decode_ms)) / 1_000.0
                        + ((accounts as f64) * inp.assumed_hits_per_account_per_window * inp.pir_hit_trial_decrypt_us) / 1_000_000.0;
                    nonpir - pir
                });
                let x_wire_m1 = solve_crossover_actions_per_day(|vol| {
                    let actions = vol * (win_hours / 24.0);
                    let spans = continuous_spans(actions, win_hours);
                    actions * inp.mode1_wire_bytes_per_action - wire_bytes_pir(spans, accounts, true, &inp)
                });
                let x_1t_m1 = solve_crossover_actions_per_day(|vol| {
                    let actions = vol * (win_hours / 24.0);
                    let spans = continuous_spans(actions, win_hours);
                    let nonpir = sync_seconds_nonpir(actions, inp.mode1_wire_bytes_per_action, inp.mode1_cpu_us_per_action_1t, accounts, net);
                    let bytes_pir = wire_bytes_pir(spans, accounts, true, &inp);
                    let pir = transfer_seconds(bytes_pir, net, 3.0 + spans.min(4.0))
                        + ((accounts as f64) * spans * (inp.pir_client_query_build_ms + inp.pir_client_reply_decode_ms)) / 1_000.0
                        + ((accounts as f64) * inp.assumed_hits_per_account_per_window * inp.pir_hit_trial_decrypt_us) / 1_000_000.0;
                    nonpir - pir
                });

                crossovers.push(CrossoverRow {
                    offline_window: win_label,
                    window_hours: win_hours,
                    network_tier: net.name,
                    accounts,
                    crossover_actions_per_day_sync_time_4t_mode1_vs_pir_cold: x_4t_m1,
                    crossover_actions_per_day_sync_time_4t_mode2_vs_pir_cold: x_4t_m2,
                    crossover_actions_per_day_wire_bytes_mode1_vs_pir_cold: x_wire_m1,
                    crossover_actions_per_day_sync_time_1t_mode1_vs_pir_cold: x_1t_m1,
                });
            }
        }
    }

    ModeledReport {
        kind: "modeled",
        formulas,
        assumptions,
        measured_inputs: inp,
        sync_projections,
        server_economics_per_1000_wallets,
        egress_crossover_actions_per_day_mode1_vs_pir_cold_daily_sync: egress_crossover_m1,
        egress_crossover_actions_per_day_mode2_vs_pir_cold_daily_sync: egress_crossover_m2,
        crossovers,
    }
}
