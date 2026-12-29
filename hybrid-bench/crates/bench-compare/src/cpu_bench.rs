//! Client CPU microbenchmarks and multi-account (`A ∈ {1, 2, 5, 10}`) 1T & 4T Rayon throughput
//! wired directly to `hybrid-direct` and `common-hybrid-mlkem` (`ZTxIdIrnPaylLeaf`,
//! single-ECDH reuse vs naive dual-ECDH comparison).

use std::time::{Duration, Instant};

use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInOut};
use hybrid_direct::{
    CompactScanOutcome, DeliveryMode, ENTRY_LEN_INTEROP_DISCOVERY, ENTRY_LEN_STRICT,
    HYBRID_CONTEXT, HybridViewingKey, RequestedOutput, ScanMode, ScanOutcome,
    decrypt::{
        scan_action_naive_dual_ecdh, scan_action_with_contribution,
        scan_compact_action_naive_dual_ecdh, scan_compact_action_with_contribution,
    },
    derive_context_hash, derive_entry_hash, derive_hybrid_note_key, hybrid_context,
    prepare_hybrid_bundle, scan_action, scan_compact_action,
};
use orchard::{
    Action,
    builder::{Builder, BundleType},
    bundle::BundleVersion,
    keys::Scope,
    note_encryption::{CompactAction, HybridContribution, IronwoodDomain},
    tree::Anchor,
    value::NoteValue,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use serde::Serialize;
use zcash_note_encryption::{Domain as _, EphemeralKeyBytes, try_compact_note_decryption};

use crate::dataset::BenchAction;
use crate::stats::{SampleStats, bench_durations};

#[derive(Clone, Debug, Serialize)]
pub struct ThroughputRow {
    pub mode: &'static str,
    pub threads: usize,
    pub accounts: usize,
    pub batch_actions: usize,
    pub batch_ms: SampleStats,
    pub us_per_action_median: f64,
    pub actions_per_sec_median: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CpuBenchReport {
    pub kind: &'static str,
    pub accounts_tested: Vec<usize>,
    pub threads_tested: Vec<usize>,
    pub batch_actions: usize,
    pub mlkem_decaps_us: SampleStats,
    pub pallas_ecdh_us: SampleStats,
    pub hybrid_kdf_us: SampleStats,
    pub aead_decrypt_580b_us: SampleStats,
    /// Single-account per-action naive dual-ECDH vs single-ECDH reuse (compact 52 B).
    pub compact_naive_dual_ecdh_us_per_action: SampleStats,
    pub compact_single_ecdh_us_per_action: SampleStats,
    pub compact_single_ecdh_speedup_x: f64,
    /// Single-account per-action naive dual-ECDH vs single-ECDH reuse (full 580 B).
    pub full_naive_dual_ecdh_us_per_action: SampleStats,
    pub full_single_ecdh_us_per_action: SampleStats,
    pub full_single_ecdh_speedup_x: f64,
    pub real_hit_verify_passed: bool,
    pub throughput_rows: Vec<ThroughputRow>,
}

/// Builds one genuine, cryptographically valid Ironwood `Action<()>` targeting `recipient_hvk`
/// using `common-hybrid-mlkem`'s `add_hybrid_output` + `enable_opaque_payloads`.
#[allow(clippy::too_many_arguments)]
pub fn build_real_ironwood_action(
    sender_hvk: &HybridViewingKey,
    recipient_hvk: &HybridViewingKey,
    mode: DeliveryMode,
    value_zat: u64,
    memo_bytes: &[u8],
    builder_seed: [u8; 32],
    scheme_seed: [u8; 32],
    aux: Option<[u8; 32]>,
) -> (Action<()>, Vec<u8>) {
    let mut memo = [0u8; 512];
    let n = memo_bytes.len().min(512);
    memo[..n].copy_from_slice(&memo_bytes[..n]);

    let recipient = recipient_hvk.external_receiver(0);
    let req = match aux {
        Some(a) => RequestedOutput::hybrid_with_aux(recipient.clone(), a),
        None => RequestedOutput::hybrid(recipient.clone()),
    };
    let plan = prepare_hybrid_bundle(mode, &[req], core::iter::empty(), Some(scheme_seed))
        .expect("valid hybrid plan");
    let contrib = plan
        .contributions
        .into_iter()
        .next()
        .flatten()
        .expect("hybrid contribution");

    let version = BundleVersion::ironwood_v3();
    let mut builder = Builder::new(
        BundleType::DEFAULT,
        version,
        version.default_flags(),
        Anchor::empty_tree(),
    )
    .expect("valid ironwood builder");
    builder
        .add_hybrid_output(
            Some(sender_hvk.ovk_hybrid()),
            recipient.address(),
            NoteValue::from_raw(value_zat),
            memo,
            contrib,
            hybrid_context(),
        )
        .expect("add hybrid output");
    builder
        .enable_opaque_payloads(plan.output_payloads)
        .expect("enable opaque payloads");

    let (bundle, meta) = builder
        .build::<i64>(ChaCha20Rng::from_seed(builder_seed))
        .expect("build")
        .expect("non-empty bundle");
    let action_index = meta.output_action_index(0).expect("action index");
    let src_action = &bundle.actions()[action_index];
    let payload = bundle
        .opaque_payloads()
        .expect("opaque payloads")
        .payload(action_index)
        .expect("payload")
        .to_vec();

    let action: Action<()> = src_action.clone().map(|_| ());
    (action, payload)
}

/// Runs a real Mode 0 compact trial-decrypt scan over `batch` actions for a single account.
pub fn scan_mode0_batch_1t(hvk: &HybridViewingKey, compacts: &[CompactAction]) -> usize {
    let ivk_ext = hvk.ivk(Scope::External);
    let ivk_int = hvk.ivk(Scope::Internal);
    let mut hits = 0usize;
    for c in compacts {
        let domain = IronwoodDomain::for_compact_action(c);
        if try_compact_note_decryption(&domain, ivk_ext, c).is_some()
            || try_compact_note_decryption(&domain, ivk_int, c).is_some()
        {
            hits += 1;
        }
    }
    hits
}

/// Runs a real Mode 1 compact `1,268 B/action` scan over `payloads` using single-ECDH reuse.
pub fn scan_mode1_compact_batch_1t(
    hvk: &HybridViewingKey,
    compact_template: &CompactAction,
    payloads: &[&[u8]],
    scan_mode: ScanMode,
) -> usize {
    let mut hits = 0usize;
    for &p in payloads {
        if scan_compact_action(hvk, compact_template, Some(p), false, scan_mode).is_spendable() {
            hits += 1;
        }
    }
    hits
}

/// Runs a real Mode 2 full `1,940 B/action` scan over `payloads` using single-ECDH reuse.
pub fn scan_mode2_full_batch_1t(
    hvk: &HybridViewingKey,
    action_template: &Action<()>,
    payloads: &[&[u8]],
    scan_mode: ScanMode,
) -> usize {
    let mut hits = 0usize;
    for &p in payloads {
        if scan_action(hvk, action_template, Some(p), false, scan_mode).is_spendable() {
            hits += 1;
        }
    }
    hits
}

/// Executes primitive microbenchmarks, direct single-ECDH vs naive dual-ECDH speedup, and
/// multi-account (`A ∈ {1, 2, 5, 10}`) 1T & 4T Rayon throughput.
#[allow(clippy::too_many_arguments)]
pub fn run_cpu_bench(
    actions: &[BenchAction],
    accounts_hvks: &[HybridViewingKey],
    real_action_1120: &Action<()>,
    real_entry_1120: &[u8],
    real_compact_1120: &CompactAction,
) -> CpuBenchReport {
    assert!(accounts_hvks.len() >= 10, "need 10 derived accounts");
    assert!(actions.len() >= 1_000, "need >= 1,000 actions for CPU bench");

    let target_hvk = &accounts_hvks[0];
    let miss_hvk = &accounts_hvks[1];

    // Verify real hit decryption on both compact and full paths.
    let c_hit = scan_compact_action(
        target_hvk,
        real_compact_1120,
        Some(real_entry_1120),
        false,
        ScanMode::Interop1120,
    );
    assert!(matches!(c_hit, CompactScanOutcome::CreditedHybrid { .. }));
    let f_hit = scan_action(
        target_hvk,
        real_action_1120,
        Some(real_entry_1120),
        false,
        ScanMode::Interop1120,
    );
    assert!(matches!(f_hit, ScanOutcome::CreditedHybrid { .. }));

    // 1. Primitive microbenchmarks (median / p95 in us)
    let ct_1088: &[u8; ENTRY_LEN_STRICT] = actions[0].delivery_1088[..ENTRY_LEN_STRICT]
        .try_into()
        .expect("1088 B ct");
    let decaps_durs = bench_durations(50, 1_000, || {
        let ss = target_hvk.decapsulate(ct_1088);
        std::hint::black_box(*ss);
    });

    let ivk_ext = target_hvk.ivk(Scope::External);
    let epk_bytes = EphemeralKeyBytes(real_action_1120.encrypted_note().epk_bytes);
    let pallas_durs = bench_durations(50, 1_000, || {
        let epk = IronwoodDomain::epk(&epk_bytes).expect("valid epk");
        let prepared_epk = IronwoodDomain::prepare_epk(epk);
        let ss = IronwoodDomain::ka_agree_dec(ivk_ext, &prepared_epk);
        std::hint::black_box(ss);
    });

    let kdf_durs = bench_durations(50, 2_000, || {
        let eh = derive_entry_hash(real_entry_1120);
        let ch = derive_context_hash(HYBRID_CONTEXT);
        let k = derive_hybrid_note_key(
            &[0x11; 32],
            &[0x22; 32],
            &epk_bytes.0,
            &real_action_1120.cmx().to_bytes(),
            &eh,
            &ch,
        );
        std::hint::black_box(k);
    });

    let key = [0x42u8; 32];
    let cipher = ChaCha20Poly1305::new((&key).into());
    let nonce = [0u8; 12];
    let mut ct_buf = real_action_1120.encrypted_note().enc_ciphertext;
    let pt_ref = vec![0x7au8; 564];
    ct_buf[..564].copy_from_slice(&pt_ref);
    let tag = cipher
        .encrypt_inout_detached((&nonce).into(), &[], (&mut ct_buf[..564]).into())
        .expect("encrypt");
    ct_buf[564..580].copy_from_slice(tag.as_slice());
    let aead_durs = bench_durations(50, 2_000, || {
        let mut work = ct_buf;
        let (body, tag_bytes) = work.split_at_mut(564);
        let res = cipher.decrypt_inout_detached(
            (&nonce).into(),
            &[],
            body.into(),
            (&*tag_bytes).try_into().expect("16-byte tag"),
        );
        std::hint::black_box(res.is_ok());
    });

    // 2. Direct single-ECDH reuse vs old naive dual-ECDH comparison on real MISS actions
    let miss_contrib = HybridContribution::from_bytes(*miss_hvk.decapsulate(ct_1088));
    let miss_payload = &actions[0].delivery_1120[..ENTRY_LEN_INTEROP_DISCOVERY];

    let compact_naive_durs = bench_durations(50, 500, || {
        let out = scan_compact_action_naive_dual_ecdh(
            miss_hvk,
            real_compact_1120,
            Some(miss_payload),
            Some(&miss_contrib),
            false,
        );
        std::hint::black_box(out);
    });
    let compact_single_durs = bench_durations(50, 500, || {
        let out = scan_compact_action_with_contribution(
            miss_hvk,
            real_compact_1120,
            Some(miss_payload),
            Some(&miss_contrib),
            false,
        );
        std::hint::black_box(out);
    });
    let full_naive_durs = bench_durations(50, 500, || {
        let out = scan_action_naive_dual_ecdh(
            miss_hvk,
            real_action_1120,
            Some(miss_payload),
            Some(&miss_contrib),
            false,
        );
        std::hint::black_box(out);
    });
    let full_single_durs = bench_durations(50, 500, || {
        let out = scan_action_with_contribution(
            miss_hvk,
            real_action_1120,
            Some(miss_payload),
            Some(&miss_contrib),
            false,
        );
        std::hint::black_box(out);
    });

    let c_naive_stats = SampleStats::from_durations_us(&compact_naive_durs);
    let c_single_stats = SampleStats::from_durations_us(&compact_single_durs);
    let f_naive_stats = SampleStats::from_durations_us(&full_naive_durs);
    let f_single_stats = SampleStats::from_durations_us(&full_single_durs);

    // 3. Full trial-decrypt throughput across Modes 0/1/2, 1T & 4T Rayon, A in {1, 2, 5, 10}
    let batch_n = 500usize;
    let compacts: Vec<CompactAction> = (0..batch_n).map(|_| real_compact_1120.clone()).collect();
    let payloads_1120: Vec<&[u8]> = actions[..batch_n]
        .iter()
        .map(|a| &a.delivery_1120[..ENTRY_LEN_INTEROP_DISCOVERY])
        .collect();

    let mut throughput_rows = Vec::new();
    let pool_1t = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .expect("1T pool");
    let pool_4t = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .build()
        .expect("4T pool");

    for &(threads, pool) in &[(1usize, &pool_1t), (4usize, &pool_4t)] {
        for &acct_count in &[1usize, 2, 5, 10] {
            let accts = &accounts_hvks[..acct_count];
            let repeats = if acct_count >= 10 && threads == 1 {
                3
            } else {
                5
            };
            let warmup = 1;

            // Mode 0: Classical Ironwood (148 B compact, ECDH-only)
            let mut m0_durs: Vec<Duration> = Vec::with_capacity(repeats);
            for i in 0..(warmup + repeats) {
                let t0 = Instant::now();
                let found: usize = pool.install(|| {
                    compacts
                        .par_iter()
                        .map(|c| {
                            let domain = IronwoodDomain::for_compact_action(c);
                            let mut h = 0usize;
                            for hvk in accts {
                                if try_compact_note_decryption(&domain, hvk.ivk(Scope::External), c)
                                    .is_some()
                                    || try_compact_note_decryption(
                                        &domain,
                                        hvk.ivk(Scope::Internal),
                                        c,
                                    )
                                    .is_some()
                                {
                                    h += 1;
                                }
                            }
                            h
                        })
                        .sum()
                });
                let dt = t0.elapsed();
                std::hint::black_box(found);
                if i >= warmup {
                    m0_durs.push(dt);
                }
            }
            let m0_stats = SampleStats::from_durations_ms(&m0_durs);
            throughput_rows.push(ThroughputRow {
                mode: "mode0_compact_148B",
                threads,
                accounts: acct_count,
                batch_actions: batch_n,
                us_per_action_median: (m0_stats.median * 1_000.0) / (batch_n as f64),
                actions_per_sec_median: (batch_n as f64) / (m0_stats.median / 1_000.0),
                batch_ms: m0_stats,
            });

            // Mode 1 (NEW primary zero-PIR baseline): Compact 1,268 B/act, single-ECDH reuse
            let mut m1_durs: Vec<Duration> = Vec::with_capacity(repeats);
            for i in 0..(warmup + repeats) {
                let t0 = Instant::now();
                let found: usize = pool.install(|| {
                    payloads_1120
                        .par_iter()
                        .map(|&payload| {
                            let mut h = 0usize;
                            for hvk in accts {
                                if scan_compact_action(
                                    hvk,
                                    real_compact_1120,
                                    Some(payload),
                                    false,
                                    ScanMode::Interop1120,
                                )
                                .is_spendable()
                                {
                                    h += 1;
                                }
                            }
                            h
                        })
                        .sum()
                });
                let dt = t0.elapsed();
                std::hint::black_box(found);
                if i >= warmup {
                    m1_durs.push(dt);
                }
            }
            let m1_stats = SampleStats::from_durations_ms(&m1_durs);
            throughput_rows.push(ThroughputRow {
                mode: "mode1_compact_1268B",
                threads,
                accounts: acct_count,
                batch_actions: batch_n,
                us_per_action_median: (m1_stats.median * 1_000.0) / (batch_n as f64),
                actions_per_sec_median: (batch_n as f64) / (m1_stats.median / 1_000.0),
                batch_ms: m1_stats,
            });

            // Mode 2 (comparison row): Full 1,940 B/act, single-ECDH reuse
            let mut m2_durs: Vec<Duration> = Vec::with_capacity(repeats);
            for i in 0..(warmup + repeats) {
                let t0 = Instant::now();
                let found: usize = pool.install(|| {
                    payloads_1120
                        .par_iter()
                        .map(|&payload| {
                            let mut h = 0usize;
                            for hvk in accts {
                                if scan_action(
                                    hvk,
                                    real_action_1120,
                                    Some(payload),
                                    false,
                                    ScanMode::Interop1120,
                                )
                                .is_spendable()
                                {
                                    h += 1;
                                }
                            }
                            h
                        })
                        .sum()
                });
                let dt = t0.elapsed();
                std::hint::black_box(found);
                if i >= warmup {
                    m2_durs.push(dt);
                }
            }
            let m2_stats = SampleStats::from_durations_ms(&m2_durs);
            throughput_rows.push(ThroughputRow {
                mode: "mode2_full_1940B",
                threads,
                accounts: acct_count,
                batch_actions: batch_n,
                us_per_action_median: (m2_stats.median * 1_000.0) / (batch_n as f64),
                actions_per_sec_median: (batch_n as f64) / (m2_stats.median / 1_000.0),
                batch_ms: m2_stats,
            });
        }
    }

    CpuBenchReport {
        kind: "measured",
        accounts_tested: vec![1, 2, 5, 10],
        threads_tested: vec![1, 4],
        batch_actions: batch_n,
        mlkem_decaps_us: SampleStats::from_durations_us(&decaps_durs),
        pallas_ecdh_us: SampleStats::from_durations_us(&pallas_durs),
        hybrid_kdf_us: SampleStats::from_durations_us(&kdf_durs),
        aead_decrypt_580b_us: SampleStats::from_durations_us(&aead_durs),
        compact_naive_dual_ecdh_us_per_action: c_naive_stats.clone(),
        compact_single_ecdh_us_per_action: c_single_stats.clone(),
        compact_single_ecdh_speedup_x: c_naive_stats.median / c_single_stats.median.max(1e-9),
        full_naive_dual_ecdh_us_per_action: f_naive_stats.clone(),
        full_single_ecdh_us_per_action: f_single_stats.clone(),
        full_single_ecdh_speedup_x: f_naive_stats.median / f_single_stats.median.max(1e-9),
        real_hit_verify_passed: true,
        throughput_rows,
    }
}
