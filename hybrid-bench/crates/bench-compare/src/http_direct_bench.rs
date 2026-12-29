//! Live loopback HTTP streaming benchmark for Non-PIR Modes 0, 1, and 2 across 100, 1,000,
//! and 10,000 actions (148 B, 1,268 B compact+payload, 1,940 B full+payload).

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

use crate::dataset::{
    BenchAction, COMPACT_ACTION_BYTES, MODE1_COMPACT_1268_BYTES, MODE2_FULL_1940_BYTES,
};
use crate::stats::SampleStats;

#[derive(Clone, Deserialize)]
struct StreamParams {
    #[serde(default)]
    n: usize,
    #[serde(default)]
    zstd: i32,
}

struct StreamState {
    mode0_compact: Vec<u8>,
    mode1_compact_1268: Vec<u8>,
    mode2_full_1940: Vec<u8>,
}

impl StreamState {
    fn from_actions(actions: &[BenchAction]) -> Self {
        let n = actions.len();
        let mut mode0_compact = Vec::with_capacity(n * COMPACT_ACTION_BYTES);
        let mut mode1_compact_1268 = Vec::with_capacity(n * MODE1_COMPACT_1268_BYTES);
        let mut mode2_full_1940 = Vec::with_capacity(n * MODE2_FULL_1940_BYTES);

        for a in actions {
            mode0_compact.extend_from_slice(&a.compact_148());
            mode1_compact_1268.extend_from_slice(&a.mode1_compact_1268_bytes());
            mode2_full_1940.extend_from_slice(&a.mode2_full_1940_bytes());
        }
        Self {
            mode0_compact,
            mode1_compact_1268,
            mode2_full_1940,
        }
    }
}

async fn handle_stream(
    State(state): State<Arc<StreamState>>,
    Path(mode): Path<String>,
    Query(params): Query<StreamParams>,
) -> Response {
    let (buf, stride): (&[u8], usize) = match mode.as_str() {
        "mode0" => (&state.mode0_compact, COMPACT_ACTION_BYTES),
        "mode1" => (&state.mode1_compact_1268, MODE1_COMPACT_1268_BYTES),
        "mode2" => (&state.mode2_full_1940, MODE2_FULL_1940_BYTES),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let take_bytes = if params.n == 0 {
        buf.len()
    } else {
        (params.n * stride).min(buf.len())
    };
    let slice = &buf[..take_bytes];
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if params.zstd > 0 {
        let compressed = zstd::bulk::compress(slice, params.zstd).expect("zstd compress");
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("zstd"));
        (StatusCode::OK, headers, Bytes::from(compressed)).into_response()
    } else {
        (StatusCode::OK, headers, Bytes::copy_from_slice(slice)).into_response()
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DirectHttpBatchRow {
    pub mode: &'static str,
    pub batch_actions: usize,
    pub bytes_per_action_raw: usize,
    pub wire_bytes_raw: usize,
    pub wire_bytes_zstd_l3: usize,
    pub zstd_l3_ratio: f64,
    pub http_fetch_plus_scan_raw_ms: SampleStats,
    pub http_fetch_only_raw_ms: SampleStats,
    pub http_fetch_only_zstd_l3_ms: SampleStats,
}

#[derive(Clone, Debug, Serialize)]
pub struct DirectHttpReport {
    pub kind: &'static str,
    pub note: &'static str,
    pub rows: Vec<DirectHttpBatchRow>,
}

pub async fn run_direct_http_bench<F>(actions: &[BenchAction], scan_fn: F) -> DirectHttpReport
where
    F: Fn(&str, &[u8], usize),
{
    assert!(actions.len() >= 10_000, "need 10,000 actions for HTTP bench");
    let state = Arc::new(StreamState::from_actions(&actions[..10_000]));
    let router = Router::new()
        .route("/stream/:mode", get(handle_stream))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}");
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::builder().build().expect("reqwest client");
    let modes: &[(&str, usize)] = &[
        ("mode0", COMPACT_ACTION_BYTES),
        ("mode1", MODE1_COMPACT_1268_BYTES),
        ("mode2", MODE2_FULL_1940_BYTES),
    ];

    let mut rows = Vec::new();
    for &(mode_key, stride) in modes {
        for &batch in &[100usize, 1_000, 10_000] {
            let url_raw = format!("{base_url}/stream/{mode_key}?n={batch}&zstd=0");
            let url_zstd = format!("{base_url}/stream/{mode_key}?n={batch}&zstd=3");
            let repeats = if batch >= 10_000 { 7 } else { 15 };
            let warmup = 2;

            let mut fetch_raw_durs: Vec<Duration> = Vec::with_capacity(repeats);
            let mut wire_bytes_raw = 0usize;
            for i in 0..(warmup + repeats) {
                let t0 = Instant::now();
                let body = client
                    .get(&url_raw)
                    .send()
                    .await
                    .expect("get raw")
                    .bytes()
                    .await
                    .expect("bytes raw");
                let dt = t0.elapsed();
                wire_bytes_raw = body.len();
                if i >= warmup {
                    fetch_raw_durs.push(dt);
                }
            }

            let mut fetch_zstd_durs: Vec<Duration> = Vec::with_capacity(repeats);
            let mut wire_bytes_zstd = 0usize;
            for i in 0..(warmup + repeats) {
                let t0 = Instant::now();
                let body = client
                    .get(&url_zstd)
                    .send()
                    .await
                    .expect("get zstd")
                    .bytes()
                    .await
                    .expect("bytes zstd");
                let dt = t0.elapsed();
                wire_bytes_zstd = body.len();
                if i >= warmup {
                    fetch_zstd_durs.push(dt);
                }
            }

            let mut e2e_durs: Vec<Duration> = Vec::with_capacity(repeats);
            for i in 0..(warmup + repeats) {
                let t0 = Instant::now();
                let body = client
                    .get(&url_raw)
                    .send()
                    .await
                    .expect("get e2e")
                    .bytes()
                    .await
                    .expect("bytes e2e");
                scan_fn(mode_key, &body, batch);
                let dt = t0.elapsed();
                if i >= warmup {
                    e2e_durs.push(dt);
                }
            }

            rows.push(DirectHttpBatchRow {
                mode: mode_key,
                batch_actions: batch,
                bytes_per_action_raw: stride,
                wire_bytes_raw,
                wire_bytes_zstd_l3: wire_bytes_zstd,
                zstd_l3_ratio: (wire_bytes_zstd as f64) / (wire_bytes_raw as f64),
                http_fetch_plus_scan_raw_ms: SampleStats::from_durations_ms(&e2e_durs),
                http_fetch_only_raw_ms: SampleStats::from_durations_ms(&fetch_raw_durs),
                http_fetch_only_zstd_l3_ms: SampleStats::from_durations_ms(&fetch_zstd_durs),
            });
        }
    }

    server_task.abort();

    DirectHttpReport {
        kind: "measured",
        note: "Loopback TCP streaming Modes 0 (148 B), 1 (Compact 1,268 B), and 2 (Full 1,940 B) with single-ECDH trial decryption. Real ztreamerd gRPC CompactTxStreamer metrics are reported separately in ztreamer_grpc.",
        rows,
    }
}
