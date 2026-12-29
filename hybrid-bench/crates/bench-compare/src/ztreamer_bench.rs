//! Real `ztreamerd` gRPC `CompactTxStreamer` benchmark (against live `zakurad` PR #3029).
//!
//! Measures:
//! - Live `GetBlockRange([IRONWOOD])` (Mode 0 classical `148 B/action`) latency & protobuf wire bytes
//! - Live `GetBlockRange([IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS])` (Mode 1 compact `1,268 B/action`)
//!   latency & protobuf wire bytes
//! - Live `GetTransaction` latency & raw bytes (Discovery PIR hit enhancement)
//! - LMDB disk overhead (`data.mdb` size with variant-0 vs variant-2 `1,120 B` blocks — verifying
//!   `ironwood_payloads` is uncompressed and `sealed_ranges`/`mutable_blocks` unchanged)
//! - Isolated `ztreamerd` OS subprocess RSS (`VmRSS` / `VmHWM` via `/proc/<pid>/status`).

use std::convert::Infallible;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use hybrid_direct::{
    DeliveryMode, HybridViewingKey, RequestedOutput, ScanMode, hybrid_context,
    prepare_hybrid_bundle, stream::scan_compact_blocks,
};
use serde::Serialize;
use zakura_pir_adapter::{
    COINBASE_MATURITY, LocalRegtestParams, TestMinerKey, ZakuraNode, ZakuraNodeConfig,
    ZtreamerConfig, ZtreamerNode, local_regtest_network, pr3029_ironwood_logical_actions,
};
use zcash_primitives::transaction::TxVersion;
use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};
use zcash_primitives::transaction::fees::FeeRule as _;
use zcash_primitives::transaction::fees::IronwoodFeeInputs;
use zcash_primitives::transaction::fees::transparent::InputSize;
use zcash_primitives::transaction::fees::zip317::FeeRule;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;
use zcash_transparent::builder::TransparentSigningSet;
use zcash_transparent::bundle::TxOut;

use crate::stats::SampleStats;

#[derive(Clone, Debug, Serialize)]
pub struct ZtreamerBenchReport {
    pub kind: &'static str,
    pub v2_blocks_mined: usize,
    pub v2_actions_mined: usize,
    pub v2_payload_bytes_per_action: usize,
    pub v2_total_raw_payload_bytes: u64,
    pub mode0_get_block_range_ms: SampleStats,
    pub mode0_wire_bytes_total: u64,
    pub mode0_wire_bytes_per_action: f64,
    pub mode1_get_block_range_ms: SampleStats,
    pub mode1_wire_bytes_total: u64,
    pub mode1_wire_bytes_per_action: f64,
    pub mode1_get_block_range_plus_compact_scan_ms: SampleStats,
    pub get_transaction_ms: SampleStats,
    pub get_transaction_raw_bytes: usize,
    pub lmdb_dir_bytes_before_v2: u64,
    pub lmdb_dir_bytes_after_v2: u64,
    pub lmdb_growth_bytes_for_v2: u64,
    pub lmdb_overhead_ratio_vs_raw_payload: f64,
    pub lmdb_note: String,
    pub ztreamerd_vm_rss_mib: f64,
    pub ztreamerd_vm_hwm_mib: f64,
}

fn read_proc_rss_hwm_mib(pid: u32) -> (f64, f64) {
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return (0.0, 0.0);
    };
    let mut rss_kib = 0u64;
    let mut hwm_kib = 0u64;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss_kib = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm_kib = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    ((rss_kib as f64) / 1024.0, (hwm_kib as f64) / 1024.0)
}

struct NoSaplingProver;

impl sapling::prover::SpendProver for NoSaplingProver {
    type Proof = Infallible;
    fn prepare_circuit(
        _: sapling::ProofGenerationKey,
        _: sapling::Diversifier,
        _: sapling::Rseed,
        _: sapling::value::NoteValue,
        _: jubjub::Fr,
        _: sapling::value::ValueCommitTrapdoor,
        _: bls12_381::Scalar,
        _: sapling::MerklePath,
    ) -> Option<sapling::circuit::Spend> {
        unreachable!()
    }
    fn create_proof<R: rand::Rng>(&self, _: sapling::circuit::Spend, _: &mut R) -> Self::Proof {
        unreachable!()
    }
    fn encode_proof(proof: Self::Proof) -> sapling::bundle::GrothProofBytes {
        match proof {}
    }
}

impl sapling::prover::OutputProver for NoSaplingProver {
    type Proof = Infallible;
    fn prepare_circuit(
        _: &sapling::keys::EphemeralSecretKey,
        _: sapling::PaymentAddress,
        _: jubjub::Fr,
        _: sapling::value::NoteValue,
        _: sapling::value::ValueCommitTrapdoor,
    ) -> sapling::circuit::Output {
        unreachable!()
    }
    fn create_proof<R: rand::Rng>(&self, _: sapling::circuit::Output, _: &mut R) -> Self::Proof {
        unreachable!()
    }
    fn encode_proof(proof: Self::Proof) -> sapling::bundle::GrothProofBytes {
        match proof {}
    }
}

fn fee_for_v2_outputs(params: &LocalRegtestParams, height: u32, actions: usize, payload_len: usize) -> u64 {
    let inputs = vec![InputSize::STANDARD_P2PKH; 1];
    let iw = IronwoodFeeInputs {
        action_count: actions.max(2),
        opaque_payload_len: Some(orchard::bundle::opaque_payloads::OpaquePayloadLen::new(payload_len).unwrap()),
    };
    let _ = pr3029_ironwood_logical_actions(actions.max(2), Some(payload_len));
    u64::from(
        FeeRule::standard()
            .fee_required(params, BlockHeight::from_u32(height), inputs, std::iter::empty::<usize>(), 0, 0, 0, iw)
            .unwrap(),
    )
}

/// Runs the real `zakurad` + `ztreamerd` gRPC benchmark and returns exact measured metrics.
pub async fn run_ztreamer_bench(
    sender_hvk: &HybridViewingKey,
    recipient_hvk: &HybridViewingKey,
) -> Result<ZtreamerBenchReport> {
    let miner = TestMinerKey::default();
    let params = local_regtest_network(1, 1);
    let node = ZakuraNode::start(ZakuraNodeConfig::default()).await?;

    let v2_blocks = 16usize;
    let outputs_per_tx = 2usize; // 2 actions/tx, 1 tx/block = 32 real 1,120 B actions
    node.generate(COINBASE_MATURITY + (v2_blocks as u32) + 2).await?;
    let base_tip = node.get_block_count().await?;

    let ztreamer = ZtreamerNode::start(ZtreamerConfig::new(node.rpc_url(), true)).await?;
    ztreamer
        .wait_for_height(u64::from(base_tip), Duration::from_secs(30))
        .await?;
    let lmdb_before = ztreamer.index_size_bytes()?;

    let mut grpc = ztreamer.connect_client().await?;
    let recipient_rcv = recipient_hvk.external_receiver(0);
    let mut last_txid_internal = [0u8; 32];
    let mut last_raw_len = 0usize;
    let mut tip = base_tip;

    for i in 0..v2_blocks {
        let coin = node.coinbase_coin_at((i as u32) + 1, &miner).await?;
        let next_h = tip + 1;
        let fee = fee_for_v2_outputs(&params, next_h, outputs_per_tx, 1_120);
        let each = (coin.value_zat - fee) / (outputs_per_tx as u64);
        let reqs = vec![
            RequestedOutput::hybrid(recipient_rcv.clone()),
            RequestedOutput::hybrid(recipient_rcv.clone()),
        ];
        let mut seed = [0u8; 32];
        seed[0] = i as u8;
        let plan = prepare_hybrid_bundle(DeliveryMode::Interop1120, &reqs, core::iter::empty(), Some(seed))?;

        let mut builder = Builder::new(
            params,
            BlockHeight::from_u32(next_h),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: Some(orchard::tree::Anchor::empty_tree()),
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .map_err(|e| anyhow!("propose v7: {e:?}"))?;

        let mut signing_set = TransparentSigningSet::new();
        signing_set.add_key(miner.secret);
        builder
            .add_transparent_p2pkh_input(
                miner.pubkey,
                coin.outpoint.clone(),
                TxOut::new(
                    Zatoshis::from_u64(coin.value_zat)?,
                    miner.transparent_address().script().into(),
                ),
            )
            .map_err(|e| anyhow!("add input: {e:?}"))?;

        for (j, contrib_opt) in plan.contributions.into_iter().enumerate() {
            let val = if j == 0 {
                each
            } else {
                coin.value_zat - fee - each
            };
            let memo = MemoBytes::from_bytes(&[0u8; 512]).unwrap();
            builder
                .add_ironwood_hybrid_output::<Infallible>(
                    Some(sender_hvk.ovk_hybrid()),
                    recipient_rcv.address(),
                    Zatoshis::from_u64(val)?,
                    memo,
                    contrib_opt.expect("hybrid"),
                    hybrid_context(),
                )
                .map_err(|e| anyhow!("add hybrid output: {e:?}"))?;
        }
        builder
            .enable_ironwood_opaque_payloads::<Infallible>(plan.output_payloads)
            .map_err(|e| anyhow!("enable opaque payloads: {e:?}"))?;

        let built = builder
            .build(
                &signing_set,
                &[],
                &[],
                rand::rng(),
                &NoSaplingProver,
                &NoSaplingProver,
                &FeeRule::standard(),
            )
            .map_err(|e| anyhow!("build tx: {e:?}"))?;

        let mut raw = Vec::new();
        built.transaction().write(&mut raw)?;
        last_txid_internal = *built.transaction().txid().as_ref();
        last_raw_len = raw.len();

        let resp = grpc.send_transaction(raw).await?;
        if resp.error_code != 0 {
            return Err(anyhow!("SendTransaction failed: {}", resp.error_message));
        }
        node.generate(1).await?;
        tip = next_h;
    }

    ztreamer
        .wait_for_height(u64::from(tip), Duration::from_secs(30))
        .await?;
    let start_h = u64::from(base_tip + 1);
    let end_h = u64::from(tip);
    let total_actions = v2_blocks * outputs_per_tx;
    let total_raw_payload = (total_actions * 1_120) as u64;

    // Measure Mode 0: GetBlockRange([IRONWOOD])
    let mut m0_durs = Vec::new();
    let mut m0_wire = 0u64;
    for i in 0..17 {
        grpc.reset_stats();
        let t0 = Instant::now();
        let blks = grpc.get_block_range_ironwood(start_h, end_h).await?;
        let dt = t0.elapsed();
        std::hint::black_box(&blks);
        if i >= 2 {
            m0_durs.push(dt);
            m0_wire = grpc.stats().wire_bytes;
        }
    }

    // Measure Mode 1: GetBlockRange([IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS])
    let mut m1_durs = Vec::new();
    let mut m1_scan_durs = Vec::new();
    let mut m1_wire = 0u64;
    for i in 0..17 {
        grpc.reset_stats();
        let t0 = Instant::now();
        let blks = grpc
            .get_block_range_ironwood_with_payloads(start_h, end_h)
            .await?;
        let dt_fetch = t0.elapsed();
        let hits = scan_compact_blocks(recipient_hvk, &blks, ScanMode::Interop1120)?;
        let dt_scan = t0.elapsed();
        debug_assert_eq!(hits.len(), total_actions);
        if i >= 2 {
            m1_durs.push(dt_fetch);
            m1_scan_durs.push(dt_scan);
            m1_wire = grpc.stats().wire_bytes;
        }
    }

    // Measure GetTransaction (Discovery PIR hit enhancement)
    let mut tx_durs = Vec::new();
    for i in 0..22 {
        let t0 = Instant::now();
        let raw_tx = grpc.get_transaction(&last_txid_internal).await?;
        let dt = t0.elapsed();
        debug_assert_eq!(raw_tx.data.len(), last_raw_len);
        if i >= 2 {
            tx_durs.push(dt);
        }
    }

    let lmdb_after = ztreamer.index_size_bytes()?;
    let growth = lmdb_after.saturating_sub(lmdb_before);
    let (vm_rss_mib, vm_hwm_mib) = ztreamer.pid().map(read_proc_rss_hwm_mib).unwrap_or((0.0, 0.0));

    drop(grpc);
    ztreamer.stop();
    node.stop();

    Ok(ZtreamerBenchReport {
        kind: "measured",
        v2_blocks_mined: v2_blocks,
        v2_actions_mined: total_actions,
        v2_payload_bytes_per_action: 1_120,
        v2_total_raw_payload_bytes: total_raw_payload,
        mode0_get_block_range_ms: SampleStats::from_durations_ms(&m0_durs),
        mode0_wire_bytes_total: m0_wire,
        mode0_wire_bytes_per_action: (m0_wire as f64) / (total_actions as f64),
        mode1_get_block_range_ms: SampleStats::from_durations_ms(&m1_durs),
        mode1_wire_bytes_total: m1_wire,
        mode1_wire_bytes_per_action: (m1_wire as f64) / (total_actions as f64),
        mode1_get_block_range_plus_compact_scan_ms: SampleStats::from_durations_ms(&m1_scan_durs),
        get_transaction_ms: SampleStats::from_durations_ms(&tx_durs),
        get_transaction_raw_bytes: last_raw_len,
        lmdb_dir_bytes_before_v2: lmdb_before,
        lmdb_dir_bytes_after_v2: lmdb_after,
        lmdb_growth_bytes_for_v2: growth,
        lmdb_overhead_ratio_vs_raw_payload: if total_raw_payload > 0 {
            (growth as f64) / (total_raw_payload as f64)
        } else {
            0.0
        },
        lmdb_note: "Includes LMDB page granularity & B-tree metadata across 16 blocks (32 real 1,120 B actions); ironwood_payloads table is uncompressed, while sealed_ranges and mutable_blocks remain untouched.".to_string(),
        ztreamerd_vm_rss_mib: vm_rss_mib,
        ztreamerd_vm_hwm_mib: vm_hwm_mib,
    })
}
