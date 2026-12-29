//! Isolated subprocess Peak RSS (`VmHWM`) measurements for clean client & server memory
//! comparisons between Non-PIR streaming and Discovery PIR (32 MiB span table).

use std::io::{BufRead, BufReader, Write as _};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use ironwood_pki_discovery::{
    BlockAction, DiscoveryConfig, DiscoveryPirClient, DiscoveryPirEngine, DiscoveryPirHost,
    DiscoveryStateMachine, InMemoryRegtestChain,
};
use ironwood_pki_protocol::DiscoveryTag;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

use crate::dataset::{
    BENCH_ACTIVATION_HEIGHT, BENCH_GENESIS_HASH, COMPACT_ACTION_BYTES,
    FULL_ACTION_EXCL_DELIVERY_BYTES,
};
use crate::stats::MemorySnapshot;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RssRoleMeasurement {
    pub role: String,
    pub vm_hwm_bytes: u64,
    pub vm_rss_bytes: u64,
    pub vm_hwm_mib: f64,
    pub vm_rss_mib: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct RssReport {
    pub kind: &'static str,
    pub method: &'static str,
    pub roles: Vec<RssRoleMeasurement>,
}

/// Executes a single isolated RSS measurement role in the current process and prints JSON.
pub async fn run_rss_role(role: &str, server_url: Option<&str>) {
    if role == "pir_serve_ephemeral" {
        let engine = DiscoveryPirEngine::native_p8(BENCH_GENESIS_HASH);
        let mut state = build_dummy_10k_state();
        let host = Arc::new(DiscoveryPirHost::new(engine));
        let _map = host.publish_from_state(&mut state).expect("publish");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        println!("http://{addr}");
        std::io::stdout().flush().expect("flush url");
        let router = host.router();
        let _ = axum::serve(listener, router).await;
        return;
    }

    let snap = match role {
        "baseline" => MemorySnapshot::capture(),
        "nonpir_client_stream_10k" => {
            // Streaming client buffers at most one 64-action compact+payload chunk (~81 KiB) while scanning 10k actions
            let mut chunk = vec![0x42u8; 64 * (COMPACT_ACTION_BYTES + 1_120)];
            for i in (0..chunk.len()).step_by(4096) {
                chunk[i] = chunk[i].wrapping_add(1);
            }
            let mut acc = 0u64;
            for _ in 0..(10_000 / 64 + 1) {
                for b in chunk.iter().step_by(64) {
                    acc = acc.wrapping_add(u64::from(*b));
                }
            }
            std::hint::black_box((chunk.as_ptr(), acc));
            MemorySnapshot::capture()
        }
        "nonpir_server_10k_mem" => {
            // Minimal stateless server holding 10,000 Mode 2 actions (~18.5 MiB) + Mode 0 (~1.4 MiB) resident in RAM.
            let mut mode2_buf = vec![0x55u8; 10_000 * (FULL_ACTION_EXCL_DELIVERY_BYTES + 1_120)];
            let mut mode0_buf = vec![0x11u8; 10_000 * COMPACT_ACTION_BYTES];
            let mut acc = 0u64;
            for (i, b) in mode2_buf.iter_mut().step_by(4096).enumerate() {
                *b = (i as u8).wrapping_add(0x55);
                acc = acc.wrapping_add(u64::from(*b));
            }
            for (i, b) in mode0_buf.iter_mut().step_by(4096).enumerate() {
                *b = (i as u8).wrapping_add(0x11);
                acc = acc.wrapping_add(u64::from(*b));
            }
            std::hint::black_box((mode2_buf.as_ptr(), mode0_buf.as_ptr(), acc));
            let snap = MemorySnapshot::capture();
            drop(mode2_buf);
            drop(mode0_buf);
            snap
        }
        "pir_state_10k_only" => {
            let state = build_dummy_10k_state();
            std::hint::black_box(&state);
            MemorySnapshot::capture()
        }
        "pir_server_1span_32mib" => {
            let engine = DiscoveryPirEngine::native_p8(BENCH_GENESIS_HASH);
            let mut state = build_dummy_10k_state();
            let host = Arc::new(DiscoveryPirHost::new(engine));
            let _map = host.publish_from_state(&mut state).expect("publish");
            let snap = MemorySnapshot::capture();
            std::hint::black_box(&host);
            snap
        }
        "pir_server_2slot_ring_32mib" => {
            // Simulates steady-state 2-slot publication ring holding active + previous prepared 32 MiB span.
            let engine = DiscoveryPirEngine::native_p8(BENCH_GENESIS_HASH);
            let mut state = build_dummy_10k_state();
            let host = Arc::new(DiscoveryPirHost::new(engine));
            let _m1 = host.publish_from_state(&mut state).expect("publish 1");
            // Push 1 more block so slot 2 holds a freshly prepared table alongside slot 1
            ingest_dummy_block(&mut state, 10_000, 2);
            let _m2 = host.publish_from_state(&mut state).expect("publish 2");
            let snap = MemorySnapshot::capture();
            std::hint::black_box(&host);
            snap
        }
        "pir_client_cached_setup" => {
            let base_url = server_url
                .expect("pir_client_cached_setup requires --server-url pointing to separate server subprocess");
            let engine = DiscoveryPirEngine::native_p8(BENCH_GENESIS_HASH);
            let mut client = DiscoveryPirClient::new_http(base_url, engine).expect("client");
            let tag = DiscoveryTag::from_bytes([0x11u8; 16]);
            let _ = client.query_tag(0, tag).await.expect("query 1");
            // Second warm query using cached setup to represent steady-state client RSS.
            let _ = client.query_tag(0, tag).await.expect("query 2");
            let snap = MemorySnapshot::capture();
            std::hint::black_box(&client);
            snap
        }
        other => panic!("unknown --rss-role {other}"),
    };

    let out = RssRoleMeasurement {
        role: role.to_string(),
        vm_hwm_bytes: snap.vm_hwm_bytes,
        vm_rss_bytes: snap.vm_rss_bytes,
        vm_hwm_mib: snap.vm_hwm_mib,
        vm_rss_mib: snap.vm_rss_mib,
    };
    println!("{}", serde_json::to_string(&out).expect("serialize rss"));
}

fn build_dummy_10k_state() -> DiscoveryStateMachine {
    let mut chain = InMemoryRegtestChain::new(BENCH_GENESIS_HASH);
    let mut state = DiscoveryStateMachine::new(DiscoveryConfig::new(
        BENCH_GENESIS_HASH,
        BENCH_ACTIVATION_HEIGHT,
        4,
    ));
    let mut remaining = 10_000usize;
    let mut seq = 0u32;
    while remaining > 0 {
        let take = remaining.min(100);
        let mut acts = Vec::with_capacity(take);
        for j in 0..take {
            let mut payload = vec![0x33u8; 1_120];
            let s = seq.to_le_bytes();
            payload[1088..1092].copy_from_slice(&s);
            payload[1092..1096].copy_from_slice(&(seq.wrapping_mul(2654435761)).to_le_bytes());
            acts.push(BlockAction {
                tx_index: (j / 2) as u32 + 1,
                action_index: (j % 2) as u32,
                opaque_bytes: payload,
            });
            seq += 1;
        }
        let block = chain.mine_block(acts).expect("mine");
        let _ = state
            .ingest_block(block.height, block.block_hash, &block.actions)
            .expect("ingest");
        remaining -= take;
    }
    state
}

fn ingest_dummy_block(state: &mut DiscoveryStateMachine, start_seq: u32, count: usize) {
    let tip = state.last_height().unwrap_or(0);
    let prev_hash = state.last_block_hash();
    let mut acts = Vec::with_capacity(count);
    for j in 0..count {
        let seq = start_seq + (j as u32);
        let mut payload = vec![0x77u8; 1_120];
        payload[1088..1092].copy_from_slice(&seq.to_le_bytes());
        acts.push(BlockAction {
            tx_index: (j / 2) as u32 + 1,
            action_index: (j % 2) as u32,
            opaque_bytes: payload,
        });
    }
    let bh = ironwood_pki_discovery::compute_simulated_block_hash(
        &BENCH_GENESIS_HASH,
        tip + 1,
        &prev_hash,
        &acts,
    );
    let block = ironwood_pki_discovery::BlockActions {
        height: tip + 1,
        block_hash: bh,
        prev_block_hash: prev_hash,
        actions: acts,
    };
    let _ = state
        .ingest_block(block.height, block.block_hash, &block.actions)
        .expect("ingest extra");
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Spawns isolated child processes of the current binary to capture clean Peak RSS (`VmHWM`)
/// for every client & server role without cross-contamination.
pub fn measure_isolated_rss_all() -> RssReport {
    let exe = std::env::current_exe().expect("current_exe");
    let roles = [
        "baseline",
        "nonpir_client_stream_10k",
        "nonpir_server_10k_mem",
        "pir_state_10k_only",
        "pir_server_1span_32mib",
        "pir_server_2slot_ring_32mib",
    ];
    let mut results = Vec::with_capacity(roles.len() + 1);
    for role in roles {
        let out = Command::new(&exe)
            .arg("--rss-role")
            .arg(role)
            .output()
            .expect("spawn rss child");
        assert!(
            out.status.success(),
            "rss child {role} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let line = String::from_utf8(out.stdout).expect("utf8 stdout");
        let parsed: RssRoleMeasurement =
            serde_json::from_str(line.trim()).expect("parse rss json");
        results.push(parsed);
    }

    // Measure `pir_client_cached_setup` in its own clean OS process talking to a SEPARATE
    // `pir_serve_ephemeral` server subprocess over loopback TCP so server RAM is 100% excluded.
    let mut server_child = Command::new(&exe)
        .arg("--rss-role")
        .arg("pir_serve_ephemeral")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn pir_serve_ephemeral");
    let stdout = server_child
        .stdout
        .take()
        .expect("piped stdout from pir_serve_ephemeral");
    let _guard = ChildGuard(server_child);

    let mut url_line = String::new();
    BufReader::new(stdout)
        .read_line(&mut url_line)
        .expect("read ephemeral PIR server URL");
    let server_url = url_line.trim();
    assert!(
        server_url.starts_with("http://127.0.0.1:"),
        "unexpected ephemeral server URL: {server_url:?}"
    );

    let client_out = Command::new(&exe)
        .arg("--rss-role")
        .arg("pir_client_cached_setup")
        .arg("--server-url")
        .arg(server_url)
        .output()
        .expect("spawn pir_client_cached_setup");
    drop(_guard);
    assert!(
        client_out.status.success(),
        "rss child pir_client_cached_setup failed: {}",
        String::from_utf8_lossy(&client_out.stderr)
    );
    let line = String::from_utf8(client_out.stdout).expect("utf8 stdout");
    let parsed: RssRoleMeasurement =
        serde_json::from_str(line.trim()).expect("parse client rss json");
    results.push(parsed);

    RssReport {
        kind: "measured",
        method: "strictly isolated per-role subprocess VmHWM & VmRSS from /proc/self/status; pir_client_cached_setup queries a separate pir_serve_ephemeral OS process over loopback TCP so zero server state resides in client RAM",
        roles: results,
    }
}
