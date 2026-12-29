//! Sender-side CPU cost benchmarks:
//! - Genuine FIPS 203 `ML-KEM-768` encapsulation (hybrid payment output).
//! - Genuine throwaway filler generation (`KeyGen + Encaps` per non-hybrid action, required
//!   for anonymity-set indistinguishability in `MlKem768DeliveryScheme`).
//! - `B2-1088` uniform-encoded ML-KEM-768 retry overhead (`K_min = 222`, exact heavy-coeff
//!   rejection sampling matching `exp8-uniform-mlkem`, vs. `B2-1120` 0-retry baseline).

use std::time::{Duration, Instant};

use ml_kem::kem::KeyExport as _;
use ml_kem::{DecapsulationKey, MlKem768, Seed};
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde::Serialize;

use crate::dataset::derive_subseed;
use crate::stats::{SampleStats, bench_durations};

const MLKEM_Q: usize = 3_329;
const N_U_COEFFS: usize = 768;
const B2_1088_K_MIN: usize = 222;
/// `c = 899 / 1000` acceptance factor from `exp8-uniform-mlkem` `UniformMlKemCoder::b2_1088()`.
const B2_1088_C_NUM: u64 = 899;
const B2_1088_C_DEN: u64 = 1_000;

/// Exact FIPS 203 `Compress_10` preimage classification (`true` iff preimage size == 4).
fn build_u10_heavy_table() -> [bool; 1024] {
    let mut counts = [0u8; 1024];
    for x in 0..MLKEM_Q {
        let d = (((x * 1024) + (MLKEM_Q / 2)) / MLKEM_Q) & 1023;
        counts[d] += 1;
    }
    let mut heavy = [false; 1024];
    let mut n_heavy = 0usize;
    let mut n_light = 0usize;
    for d in 0..1024 {
        match counts[d] {
            4 => {
                heavy[d] = true;
                n_heavy += 1;
            }
            3 => {
                n_light += 1;
            }
            other => panic!("unexpected FIPS 203 Compress_10 preimage count {other} for d={d}"),
        }
    }
    assert_eq!(n_heavy, 257, "expected 257 heavy 10-bit ML-KEM-768 u coeffs");
    assert_eq!(n_light, 767, "expected 767 light 10-bit ML-KEM-768 u coeffs");
    heavy
}

#[inline]
fn count_heavy_u(ct: &[u8], heavy: &[bool; 1024]) -> usize {
    debug_assert_eq!(ct.len(), 1088);
    let mut k = 0usize;
    for g in 0..192 {
        let b = &ct[5 * g..5 * g + 5];
        let b0 = b[0] as usize;
        let b1 = b[1] as usize;
        let b2 = b[2] as usize;
        let b3 = b[3] as usize;
        let b4 = b[4] as usize;
        let d0 = b0 | ((b1 & 0x03) << 8);
        let d1 = (b1 >> 2) | ((b2 & 0x0f) << 6);
        let d2 = (b2 >> 4) | ((b3 & 0x3f) << 4);
        let d3 = (b3 >> 6) | (b4 << 2);
        k += usize::from(heavy[d0])
            + usize::from(heavy[d1])
            + usize::from(heavy[d2])
            + usize::from(heavy[d3]);
    }
    k
}

#[derive(Clone, Debug, Serialize)]
pub struct SenderBenchReport {
    pub kind: &'static str,
    pub mlkem_keygen_us: SampleStats,
    pub mlkem_encaps_us: SampleStats,
    pub throwaway_filler_keygen_plus_encaps_us: SampleStats,
    pub throwaway_filler_interop_1120_us: SampleStats,
    pub b2_1088_accepted_samples: usize,
    pub b2_1088_total_encaps_attempts: usize,
    pub b2_1088_empirical_k_ge_222_rate: f64,
    pub b2_1088_empirical_accept_rate_with_c: f64,
    pub b2_1088_empirical_mean_attempts_per_output: f64,
    pub b2_1088_theoretical_z_k_ge_222: f64,
    pub b2_1088_theoretical_mean_attempts_with_c: f64,
    pub b2_1088_encaps_plus_retry_us: SampleStats,
    pub b2_1088_retry_overhead_ratio_vs_single_encaps: f64,
    pub b2_1120_extra_retries: u32,
    pub b2_1120_note: &'static str,
}

fn exact_binom_tail(n: usize, k_min: usize, p: f64) -> f64 {
    let lp = p.ln();
    let lq = (1.0 - p).ln();
    let mut log_comb = 0.0f64;
    let mut tail = 0.0f64;
    for k in 0..=n {
        if k > 0 {
            log_comb += ((n - k + 1) as f64).ln() - (k as f64).ln();
        }
        if k >= k_min {
            tail += (log_comb + (k as f64) * lp + ((n - k) as f64) * lq).exp();
        }
    }
    tail
}

pub fn run_sender_bench(target_ek_bytes: &[u8; 1184]) -> SenderBenchReport {
    let ek = ml_kem::EncapsulationKey::<MlKem768>::new(
        &ml_kem::array::Array::try_from(&target_ek_bytes[..]).expect("1184 B ek"),
    )
    .expect("valid target ek");
    let mut rng = ChaCha20Rng::from_seed(derive_subseed(b"sender-bench", 0));

    // 1. KeyGen latency
    let mut seed_idx = 0u64;
    let keygen_durs = bench_durations(50, 500, || {
        let mut d_z = [0u8; 64];
        rng.fill_bytes(&mut d_z);
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(d_z));
        std::hint::black_box(dk.encapsulation_key().to_bytes());
        seed_idx += 1;
    });
    let _ = seed_idx;

    // 2. Encaps latency (hybrid payment output)
    let mut m_idx = 0u64;
    let encaps_durs = bench_durations(50, 500, || {
        let mut m = [0u8; 32];
        rng.fill_bytes(&mut m);
        let (ct, ss) = ek.encapsulate_deterministic(&ml_kem::array::Array::from(m));
        std::hint::black_box((ct, ss));
        m_idx += 1;
    });
    let _ = m_idx;

    // 3. Throwaway filler (real `hybrid_direct::generate_throwaway_entry` KeyGen + Encaps)
    let filler_durs = bench_durations(50, 500, || {
        let entry = hybrid_direct::generate_throwaway_entry(hybrid_direct::DeliveryMode::Strict1088);
        std::hint::black_box(entry);
    });
    let filler_1120_durs = bench_durations(50, 500, || {
        let entry = hybrid_direct::generate_throwaway_entry(hybrid_direct::DeliveryMode::Interop1120);
        std::hint::black_box(entry);
    });

    // 4. B2-1088 uniform-encoded ML-KEM-768 rejection sampling retry overhead
    // Measures actual `ML-KEM.Encaps` + `count_heavy_u` + `K >= 222` + `c = 899/1000` acceptance gate.
    // (Note: full conditional range-coder CPU cost is measured separately in exp8; here we measure
    // the exact encapsulation + rejection retry loop overhead cleanly.)
    let heavy = build_u10_heavy_table();
    let accepted_target = 300usize;
    let mut total_attempts = 0usize;
    let mut k_ge_222_hits = 0usize;
    let mut b2_durs: Vec<Duration> = Vec::with_capacity(accepted_target);

    // Warmup
    for _ in 0..20 {
        let mut m = [0u8; 32];
        rng.fill_bytes(&mut m);
        let (ct, _ss) = ek.encapsulate_deterministic(&ml_kem::array::Array::from(m));
        std::hint::black_box(count_heavy_u(ct.as_slice(), &heavy));
    }

    for _ in 0..accepted_target {
        let t0 = Instant::now();
        loop {
            total_attempts += 1;
            let mut m = [0u8; 32];
            rng.fill_bytes(&mut m);
            let (ct, ss) = ek.encapsulate_deterministic(&ml_kem::array::Array::from(m));
            let k = count_heavy_u(ct.as_slice(), &heavy);
            std::hint::black_box(&ss);
            if k >= B2_1088_K_MIN {
                k_ge_222_hits += 1;
                let draw = rng.next_u64() % B2_1088_C_DEN;
                if draw < B2_1088_C_NUM {
                    break;
                }
            }
        }
        b2_durs.push(t0.elapsed());
    }

    let mlkem_keygen_us = SampleStats::from_durations_us(&keygen_durs);
    let mlkem_encaps_us = SampleStats::from_durations_us(&encaps_durs);
    let throwaway_filler_keygen_plus_encaps_us = SampleStats::from_durations_us(&filler_durs);
    let throwaway_filler_interop_1120_us = SampleStats::from_durations_us(&filler_1120_durs);
    let b2_1088_encaps_plus_retry_us = SampleStats::from_durations_us(&b2_durs);

    let p_h = 1028.0 / (MLKEM_Q as f64);
    let z_theory = exact_binom_tail(N_U_COEFFS, B2_1088_K_MIN, p_h);
    let c_theory = (B2_1088_C_NUM as f64) / (B2_1088_C_DEN as f64);
    let mean_attempts_theory = 1.0 / (z_theory * c_theory);

    let empirical_k_rate = (k_ge_222_hits as f64) / (total_attempts as f64);
    let empirical_acc_rate = (accepted_target as f64) / (total_attempts as f64);
    let empirical_mean_attempts = (total_attempts as f64) / (accepted_target as f64);
    let retry_ratio = b2_1088_encaps_plus_retry_us.mean / mlkem_encaps_us.mean;

    SenderBenchReport {
        kind: "measured",
        mlkem_keygen_us,
        mlkem_encaps_us,
        throwaway_filler_keygen_plus_encaps_us,
        throwaway_filler_interop_1120_us,
        b2_1088_accepted_samples: accepted_target,
        b2_1088_total_encaps_attempts: total_attempts,
        b2_1088_empirical_k_ge_222_rate: empirical_k_rate,
        b2_1088_empirical_accept_rate_with_c: empirical_acc_rate,
        b2_1088_empirical_mean_attempts_per_output: empirical_mean_attempts,
        b2_1088_theoretical_z_k_ge_222: z_theory,
        b2_1088_theoretical_mean_attempts_with_c: mean_attempts_theory,
        b2_1088_encaps_plus_retry_us,
        b2_1088_retry_overhead_ratio_vs_single_encaps: retry_ratio,
        b2_1120_extra_retries: 0,
        b2_1120_note: "B2-1120 (1,120 B) has worst-case self-info 8,793.13 bits < 8,960 bits (166.87-bit margin), requiring K_min=0 and 0 retries.",
    }
}
