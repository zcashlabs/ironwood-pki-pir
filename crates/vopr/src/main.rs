//! CLI entry point for the deterministic 64-bit-seed PIR-VOPR simulator (`ironwood-pki-vopr`).
//!
//! Usage:
//!   `ironwood-pki-vopr [--seed <u64|0xHEX>] [--blocks <u32>] [--boundary] [--swarm[=<profile>]]
//!                      [--seeds <u32>] [--shrink] [--shrink-budget <u32>] [--native-p8]`

use std::process::ExitCode;

use ironwood_pki_protocol::PUBLISH_INTERVAL_BLOCKS;
use ironwood_pki_vopr::{
    DEFAULT_SHRINK_MAX_EVALS, DiscoveryVoprConfig, FailureClass, PkiVoprConfig, ShrinkBudget,
    SwarmProfile, format_trace_report, replay_discovery_trace, replay_pki_trace,
    run_discovery_e2e_roundtrip, run_discovery_vopr, run_discovery_vopr_recorded,
    run_pki_e2e_mock_suite, run_pki_e2e_native_p8_roundtrip, run_pki_vopr, run_pki_vopr_recorded,
    run_shrinker_self_test, shrink_trace,
};

const DEFAULT_SEED: u64 = 0x5a43_4153_4850_4952;
const DEFAULT_BLOCKS: u32 = 160;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct CliArgs {
    seed: u64,
    seeds_count: u32,
    blocks: u32,
    boundary_mode: bool,
    swarm_mode: bool,
    swarm_profile_override: Option<SwarmProfile>,
    shrink_mode: bool,
    shrink_budget: u32,
    native_p8: bool,
    show_help: bool,
}

fn main() -> ExitCode {
    let args = match parse_cli_args(std::env::args().skip(1)) {
        Ok(parsed) => parsed,
        Err(msg) => {
            eprintln!("error: {msg}");
            print_usage();
            return ExitCode::from(2);
        }
    };
    if args.show_help {
        print_usage();
        return ExitCode::SUCCESS;
    }

    assert!(args.blocks >= PUBLISH_INTERVAL_BLOCKS);
    assert!(args.blocks >= 16);
    assert!(args.seeds_count >= 1);
    println!(
        "PIR-VOPR start: seed=0x{:016x} ({}) seeds={} blocks={} boundary={} \
         swarm={} profile={:?} shrink={} native_p8={}",
        args.seed,
        args.seed,
        args.seeds_count,
        args.blocks,
        args.boundary_mode,
        args.swarm_mode,
        args.swarm_profile_override,
        args.shrink_mode,
        args.native_p8
    );

    let budget = ShrinkBudget {
        max_evals: args.shrink_budget,
        ..ShrinkBudget::default()
    };

    for idx in 0..args.seeds_count {
        let run_seed = args.seed.wrapping_add(u64::from(idx));
        let exit = run_single_seed(run_seed, args, budget);
        if exit != ExitCode::SUCCESS {
            return exit;
        }
    }

    if args.shrink_mode {
        let self_test = run_shrinker_self_test(args.seed);
        print!("{}", format_trace_report(&self_test));
        println!(
            "Shrinker Self-Check PASS: {} -> {} steps (evals={}, class={:?})",
            self_test.original_len,
            self_test.minimized_len,
            self_test.evals_used,
            self_test.failure_class
        );
    }

    run_async_e2e_suite(args.seed, args.native_p8);
    println!("PIR-VOPR ALL CHECKS PASSED (seed={})", args.seed);
    ExitCode::SUCCESS
}

fn run_single_seed(seed: u64, args: CliArgs, budget: ShrinkBudget) -> ExitCode {
    let pki_cfg = build_pki_config(seed, args);
    let disc_cfg = build_discovery_config(seed, args);

    if args.shrink_mode {
        let (pki_summary, pki_trace) = run_pki_vopr_recorded(pki_cfg);
        let pki_replay = replay_pki_trace(
            seed,
            pki_cfg.activation_height,
            pki_cfg.data_tables_capacity_max,
            &pki_trace,
        );
        if pki_replay != FailureClass::None {
            let shrunk = shrink_trace(seed, &pki_trace, budget, |cand| {
                replay_pki_trace(
                    seed,
                    pki_cfg.activation_height,
                    pki_cfg.data_tables_capacity_max,
                    cand,
                )
            });
            eprint!("{}", format_trace_report(&shrunk));
            return ExitCode::FAILURE;
        }
        println!(
            "PKI VOPR PASS (profile={}, trace_steps={}): {pki_summary:?}",
            pki_summary.swarm_profile.as_str(),
            pki_trace.len()
        );

        let (disc_summary, disc_trace) = run_discovery_vopr_recorded(disc_cfg);
        let disc_replay = replay_discovery_trace(seed, disc_cfg.activation_height, &disc_trace);
        if disc_replay != FailureClass::None {
            let shrunk = shrink_trace(seed, &disc_trace, budget, |cand| {
                replay_discovery_trace(seed, disc_cfg.activation_height, cand)
            });
            eprint!("{}", format_trace_report(&shrunk));
            return ExitCode::FAILURE;
        }
        println!(
            "Discovery VOPR PASS (profile={}, trace_steps={}): {disc_summary:?}",
            disc_summary.swarm_profile.as_str(),
            disc_trace.len()
        );
    } else {
        let pki_summary = run_pki_vopr(pki_cfg);
        println!(
            "PKI VOPR PASS (profile={}): {pki_summary:?}",
            pki_summary.swarm_profile.as_str()
        );

        let disc_summary = run_discovery_vopr(disc_cfg);
        println!(
            "Discovery VOPR PASS (profile={}): {disc_summary:?}",
            disc_summary.swarm_profile.as_str()
        );
    }
    ExitCode::SUCCESS
}

fn build_pki_config(seed: u64, args: CliArgs) -> PkiVoprConfig {
    if args.boundary_mode {
        PkiVoprConfig::boundary_and_finality(seed)
    } else if args.swarm_mode {
        match args.swarm_profile_override {
            Some(profile) => PkiVoprConfig::with_swarm_profile(seed, args.blocks, profile),
            None => PkiVoprConfig::swarm(seed, args.blocks),
        }
    } else {
        PkiVoprConfig::standard(seed, args.blocks)
    }
}

fn build_discovery_config(seed: u64, args: CliArgs) -> DiscoveryVoprConfig {
    if args.boundary_mode {
        DiscoveryVoprConfig::finality_and_deep_reorgs(seed)
    } else if args.swarm_mode {
        match args.swarm_profile_override {
            Some(profile) => DiscoveryVoprConfig::with_swarm_profile(seed, args.blocks, profile),
            None => DiscoveryVoprConfig::swarm(seed, args.blocks),
        }
    } else {
        DiscoveryVoprConfig::standard(seed, args.blocks)
    }
}

fn run_async_e2e_suite(seed: u64, native_p8: bool) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime for vopr e2e");
    const { assert!(PUBLISH_INTERVAL_BLOCKS == 4) };

    let mock_e2e = runtime.block_on(run_pki_e2e_mock_suite(seed));
    println!("PKI E2E Mock PASS: {mock_e2e:?}");

    let disc_mock_count = runtime.block_on(run_discovery_e2e_roundtrip(seed, false));
    assert!(disc_mock_count == 4);
    println!("Discovery E2E Mock PASS: entries_verified={disc_mock_count}");

    if native_p8 {
        let pki_p8 = runtime.block_on(run_pki_e2e_native_p8_roundtrip(seed));
        assert!(pki_p8 == 3);
        let disc_p8 = runtime.block_on(run_discovery_e2e_roundtrip(seed, true));
        assert!(disc_p8 == 4);
        println!("Native P8 E2E PASS: pki_lookups={pki_p8} discovery_entries={disc_p8}");
    }
}

fn parse_cli_args<I>(mut iter: I) -> Result<CliArgs, String>
where
    I: Iterator<Item = String>,
{
    let mut args = CliArgs {
        seed: DEFAULT_SEED,
        seeds_count: 1,
        blocks: DEFAULT_BLOCKS,
        boundary_mode: false,
        swarm_mode: false,
        swarm_profile_override: None,
        shrink_mode: false,
        shrink_budget: DEFAULT_SHRINK_MAX_EVALS,
        native_p8: false,
        show_help: false,
    };
    while let Some(flag) = iter.next() {
        apply_cli_flag(&mut args, &flag, &mut iter)?;
    }
    if !args.show_help {
        if args.blocks < 16 {
            return Err("--blocks must be at least 16".to_owned());
        }
        assert!(args.blocks >= 16);
        assert!(args.blocks >= PUBLISH_INTERVAL_BLOCKS);
    }
    Ok(args)
}

fn apply_cli_flag<I>(args: &mut CliArgs, flag: &str, iter: &mut I) -> Result<(), String>
where
    I: Iterator<Item = String>,
{
    assert!(!flag.is_empty());
    if let Some(raw_profile) = flag.strip_prefix("--swarm=") {
        args.swarm_mode = true;
        args.swarm_profile_override = Some(SwarmProfile::parse(raw_profile)?);
        return Ok(());
    }
    match flag {
        "--seed" => {
            let raw = iter
                .next()
                .ok_or_else(|| "--seed requires a u64 argument".to_owned())?;
            args.seed = parse_u64_arg(&raw)?;
        }
        "--seeds" => {
            let raw = iter
                .next()
                .ok_or_else(|| "--seeds requires a u32 argument".to_owned())?;
            args.seeds_count = parse_positive_u32("--seeds", &raw)?;
        }
        "--blocks" => {
            let raw = iter
                .next()
                .ok_or_else(|| "--blocks requires a u32 argument".to_owned())?;
            args.blocks = parse_positive_u32("--blocks", &raw)?;
        }
        "--boundary" => args.boundary_mode = true,
        "--swarm" => args.swarm_mode = true,
        "--swarm-profile" => {
            let raw = iter
                .next()
                .ok_or_else(|| "--swarm-profile requires a profile name".to_owned())?;
            args.swarm_mode = true;
            args.swarm_profile_override = Some(SwarmProfile::parse(&raw)?);
        }
        "--shrink" => args.shrink_mode = true,
        "--shrink-budget" => {
            let raw = iter
                .next()
                .ok_or_else(|| "--shrink-budget requires a u32 argument".to_owned())?;
            args.shrink_budget = parse_positive_u32("--shrink-budget", &raw)?;
            args.shrink_mode = true;
        }
        "--native-p8" => args.native_p8 = true,
        "--help" | "-h" => args.show_help = true,
        other => return Err(format!("unknown argument: {other}")),
    }
    assert!(args.seeds_count >= 1);
    Ok(())
}

fn parse_positive_u32(flag: &str, raw: &str) -> Result<u32, String> {
    assert!(!flag.is_empty());
    let val = raw
        .parse::<u32>()
        .map_err(|_| format!("invalid {flag} value: {raw}"))?;
    if val == 0 {
        return Err(format!("{flag} must be at least 1"));
    }
    assert!(val >= 1);
    Ok(val)
}

fn parse_u64_arg(raw: &str) -> Result<u64, String> {
    if raw.is_empty() {
        return Err("--seed value cannot be empty".to_owned());
    }
    let parsed = if let Some(hex_digits) = raw.strip_prefix("0x") {
        u64::from_str_radix(hex_digits, 16)
    } else {
        raw.parse::<u64>()
    };
    const { assert!(DEFAULT_SEED != 0) };
    parsed.map_err(|_| format!("invalid --seed value: {raw}"))
}

fn print_usage() {
    const { assert!(DEFAULT_BLOCKS >= 16) };
    const { assert!(DEFAULT_SEED != 0) };
    println!(
        "Usage: ironwood-pki-vopr [--seed <u64|0xHEX>] [--seeds <u32>] [--blocks <u32>] \
         [--boundary] [--swarm[=<profile>]] [--swarm-profile <name>] [--shrink] \
         [--shrink-budget <u32>] [--native-p8]"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_swarm_and_shrink_flags() {
        let args = parse_cli_args(
            [
                "--seed",
                "0xdeadbeef",
                "--seeds",
                "4",
                "--blocks",
                "64",
                "--swarm=reorg-storm",
                "--shrink",
                "--shrink-budget",
                "256",
            ]
            .into_iter()
            .map(String::from),
        )
        .expect("parse cli args");
        assert_eq!(args.seed, 0xdeadbeef);
        assert_eq!(args.seeds_count, 4);
        assert_eq!(args.blocks, 64);
        assert!(args.swarm_mode);
        assert_eq!(args.swarm_profile_override, Some(SwarmProfile::ReorgStorm));
        assert!(args.shrink_mode);
        assert_eq!(args.shrink_budget, 256);
    }
}
