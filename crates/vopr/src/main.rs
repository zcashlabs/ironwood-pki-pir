//! CLI entry point for the deterministic 64-bit-seed PIR-VOPR simulator (`ironwood-pki-vopr`).
//!
//! Usage:
//!   `ironwood-pki-vopr --seed <u64> --blocks <u32> [--boundary] [--native-p8]`

use std::process::ExitCode;

use ironwood_pki_protocol::PUBLISH_INTERVAL_BLOCKS;
use ironwood_pki_vopr::{
    DiscoveryVoprConfig, PkiVoprConfig, run_discovery_e2e_roundtrip, run_discovery_vopr,
    run_pki_e2e_mock_suite, run_pki_e2e_native_p8_roundtrip, run_pki_vopr,
};

const DEFAULT_SEED: u64 = 0x5a43_4153_4850_4952;
const DEFAULT_BLOCKS: u32 = 160;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct CliArgs {
    seed: u64,
    blocks: u32,
    boundary_mode: bool,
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
    println!(
        "PIR-VOPR start: seed={} blocks={} boundary={} native_p8={}",
        args.seed, args.blocks, args.boundary_mode, args.native_p8
    );

    let pki_cfg = if args.boundary_mode {
        PkiVoprConfig::boundary_and_finality(args.seed)
    } else {
        PkiVoprConfig::standard(args.seed, args.blocks)
    };
    let pki_summary = run_pki_vopr(pki_cfg);
    println!("PKI VOPR PASS: {pki_summary:?}");

    let disc_cfg = if args.boundary_mode {
        DiscoveryVoprConfig::finality_and_deep_reorgs(args.seed)
    } else {
        DiscoveryVoprConfig::standard(args.seed, args.blocks)
    };
    let disc_summary = run_discovery_vopr(disc_cfg);
    println!("Discovery VOPR PASS: {disc_summary:?}");

    run_async_e2e_suite(args.seed, args.native_p8);
    println!("PIR-VOPR ALL CHECKS PASSED (seed={})", args.seed);
    ExitCode::SUCCESS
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
        blocks: DEFAULT_BLOCKS,
        boundary_mode: false,
        native_p8: false,
        show_help: false,
    };
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--seed" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--seed requires a u64 argument".to_owned())?;
                args.seed = parse_u64_arg(&raw)?;
            }
            "--blocks" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--blocks requires a u32 argument".to_owned())?;
                args.blocks = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --blocks value: {raw}"))?;
            }
            "--boundary" => args.boundary_mode = true,
            "--native-p8" => args.native_p8 = true,
            "--help" | "-h" => args.show_help = true,
            other => return Err(format!("unknown argument: {other}")),
        }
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

fn parse_u64_arg(raw: &str) -> Result<u64, String> {
    assert!(!raw.is_empty());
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
        "Usage: ironwood-pki-vopr [--seed <u64|0xHEX>] [--blocks <u32>] [--boundary] [--native-p8]"
    );
}
