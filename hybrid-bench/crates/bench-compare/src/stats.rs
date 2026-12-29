//! Deterministic statistics (median, p95, min, max, mean, stddev), host metadata capture,
//! and Linux `/proc/self/status` peak RSS (`VmHWM`) & current RSS (`VmRSS`) helpers.

use std::fs;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Calibrated summary statistics over a non-empty sample slice.
///
/// Percentiles use linear interpolation between closest ranks on sorted values:
/// `pos = p * (n - 1)`, `lo = floor(pos)`, `hi = ceil(pos)`,
/// `value = sorted[lo] + (pos - lo) * (sorted[hi] - sorted[lo])`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SampleStats {
    pub count: usize,
    pub min: f64,
    pub median: f64,
    pub p95: f64,
    pub max: f64,
    pub mean: f64,
    pub stddev: f64,
    pub unit: String,
}

impl SampleStats {
    pub fn from_values(mut values: Vec<f64>, unit: impl Into<String>) -> Self {
        assert!(!values.is_empty(), "SampleStats requires at least 1 sample");
        values.sort_by(|a, b| a.total_cmp(b));
        let n = values.len();
        let min = values[0];
        let max = values[n - 1];
        let median = percentile_sorted(&values, 0.50);
        let p95 = percentile_sorted(&values, 0.95);
        let sum: f64 = values.iter().sum();
        let mean = sum / (n as f64);
        let variance = if n > 1 {
            values
                .iter()
                .map(|v| {
                    let d = v - mean;
                    d * d
                })
                .sum::<f64>()
                / ((n - 1) as f64)
        } else {
            0.0
        };
        Self {
            count: n,
            min,
            median,
            p95,
            max,
            mean,
            stddev: variance.sqrt(),
            unit: unit.into(),
        }
    }

    pub fn from_durations_ms(durations: &[Duration]) -> Self {
        let vals: Vec<f64> = durations.iter().map(|d| d.as_secs_f64() * 1_000.0).collect();
        Self::from_values(vals, "ms")
    }

    pub fn from_durations_us(durations: &[Duration]) -> Self {
        let vals: Vec<f64> = durations.iter().map(|d| d.as_secs_f64() * 1_000_000.0).collect();
        Self::from_values(vals, "us")
    }
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    debug_assert!(!sorted.is_empty());
    if sorted.len() == 1 {
        return sorted[0];
    }
    let pos = p.clamp(0.0, 1.0) * ((sorted.len() - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        let frac = pos - (lo as f64);
        sorted[lo] + frac * (sorted[hi] - sorted[lo])
    }
}

/// Runs `warmup` unmeasured iterations followed by `repeats` measured iterations.
pub fn bench_durations<F>(warmup: usize, repeats: usize, mut f: F) -> Vec<Duration>
where
    F: FnMut(),
{
    for _ in 0..warmup {
        f();
    }
    let mut out = Vec::with_capacity(repeats);
    for _ in 0..repeats {
        let t0 = Instant::now();
        f();
        out.push(t0.elapsed());
    }
    out
}

/// Reads `VmHWM` (peak resident set size) and `VmRSS` (current resident set size) in bytes
/// from `/proc/self/status` on Linux.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct MemorySnapshot {
    pub vm_hwm_bytes: u64,
    pub vm_rss_bytes: u64,
    pub vm_hwm_mib: f64,
    pub vm_rss_mib: f64,
}

impl MemorySnapshot {
    pub fn capture() -> Self {
        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        let vm_hwm_kib = parse_proc_status_kib(&status, "VmHWM:").unwrap_or(0);
        let vm_rss_kib = parse_proc_status_kib(&status, "VmRSS:").unwrap_or(0);
        let vm_hwm_bytes = vm_hwm_kib * 1024;
        let vm_rss_bytes = vm_rss_kib * 1024;
        Self {
            vm_hwm_bytes,
            vm_rss_bytes,
            vm_hwm_mib: (vm_hwm_bytes as f64) / (1024.0 * 1024.0),
            vm_rss_mib: (vm_rss_bytes as f64) / (1024.0 * 1024.0),
        }
    }
}

fn parse_proc_status_kib(content: &str, key: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

/// Host hardware and software environment recorded in `results.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostInfo {
    pub os: String,
    pub arch: String,
    pub cpu_model: String,
    pub logical_cpus: usize,
    pub rayon_default_threads: usize,
    pub total_ram_bytes: u64,
    pub total_ram_gib: f64,
    pub rustc_version: String,
    pub build_profile: String,
    pub master_seed_ascii: String,
    pub master_seed_hex: String,
    pub percentile_method: String,
}

impl HostInfo {
    pub fn capture(master_seed: &[u8; 32]) -> Self {
        let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let cpu_model = cpuinfo
            .lines()
            .find_map(|l| l.strip_prefix("model name"))
            .and_then(|rest| rest.split_once(':'))
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_else(|| "unknown".to_string());

        let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let total_ram_kib = parse_proc_status_kib(&meminfo, "MemTotal:").unwrap_or(0);
        let total_ram_bytes = total_ram_kib * 1024;

        let logical_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);

        let rustc_version = std::process::Command::new("rustc")
            .arg("--version")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "unknown".to_string());

        let build_profile = if cfg!(debug_assertions) {
            "debug".to_string()
        } else {
            "release".to_string()
        };

        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            cpu_model,
            logical_cpus,
            rayon_default_threads: rayon::current_num_threads(),
            total_ram_bytes,
            total_ram_gib: (total_ram_bytes as f64) / (1024.0 * 1024.0 * 1024.0),
            rustc_version,
            build_profile,
            master_seed_ascii: String::from_utf8_lossy(master_seed).to_string(),
            master_seed_hex: hex::encode(master_seed),
            percentile_method: "linear_interpolation_closest_rank".to_string(),
        }
    }
}
