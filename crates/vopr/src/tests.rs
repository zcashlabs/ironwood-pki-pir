//! Multi-seed deterministic PIR-VOPR regression test suite for PKI PIR (`ZKR1`) and Payment
//! Discovery PIR (`ZKD1`).

use crate::discovery_vopr::{
    DiscoveryVoprConfig, run_discovery_e2e_roundtrip, run_discovery_vopr,
};
use crate::e2e::{run_pki_e2e_mock_suite, run_pki_e2e_native_p8_roundtrip};
use crate::prng::VoprPrng;
use crate::sim::{PkiVoprConfig, run_pki_vopr};

#[test]
fn prng_is_100_percent_deterministic_for_same_seed() {
    let mut a = VoprPrng::new(0x1234_5678_9abc_def0);
    let mut b = VoprPrng::new(0x1234_5678_9abc_def0);
    let mut c = VoprPrng::new(0x1234_5678_9abc_def1);
    for _ in 0..64 {
        let va = a.next_u64();
        let vb = b.next_u64();
        assert_eq!(va, vb);
    }
    assert_eq!(a.next_valid_ek(), b.next_valid_ek());
    assert_ne!(a.next_u64(), c.next_u64());
}

#[test]
fn pki_vopr_multi_seed_equivalence_with_reorgs_and_crashes() {
    let seeds: [u64; 5] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_002a,
        0xdead_beef_cafe_babe,
        0x5a43_4153_4850_4952,
        0xffff_ffff_0000_1337,
    ];
    for seed in seeds {
        let cfg = PkiVoprConfig::standard(seed, 128);
        let summary = run_pki_vopr(cfg);
        assert_eq!(summary.seed, seed);
        assert!(summary.ticks_verified_count >= 30);
        assert_eq!(summary.oracle_hash_checks_count, summary.ticks_verified_count);
        assert!(summary.reorgs_executed_count >= 4);
        assert!(summary.max_reorg_depth_executed >= 100);
        assert!(summary.slot_boundary_crossed);
    }
}

#[test]
fn pki_vopr_table_boundary_24575_to_24576_finality_and_depth_1000_reorgs() {
    let seed = 0x7a63_6173_6800_0999;
    let cfg = PkiVoprConfig::boundary_and_finality(seed);
    let summary = run_pki_vopr(cfg);
    assert_eq!(summary.seed, seed);
    assert!(summary.slot_boundary_crossed);
    assert!(summary.table_boundary_crossed);
    assert!(summary.final_table_observed);
    assert!(summary.final_entries_count > 24_576);
    assert!(summary.final_tables_count >= 2);
    assert!(summary.reorgs_executed_count >= 7);
    assert_eq!(summary.max_reorg_depth_executed, 1_000);
    assert!(summary.crashes_recovered_count >= 3);
}

#[test]
fn discovery_vopr_multi_seed_epochs_overflow_reorgs_and_finality() {
    let fast_seeds: [u64; 3] = [11, 2_026, 0xc0ff_ee00_0001];
    for seed in fast_seeds {
        let summary = run_discovery_vopr(DiscoveryVoprConfig::standard(seed, 180));
        assert_eq!(summary.seed, seed);
        assert!(summary.active_epochs_count >= 2);
        assert!(summary.final_overflow_count >= 1);
        assert!(summary.reorgs_executed_count >= 4);
        assert!(summary.crashes_recovered_count >= 1);
    }

    let deep = run_discovery_vopr(DiscoveryVoprConfig::finality_and_deep_reorgs(0x4449_5343_1000));
    assert!(deep.final_epoch_observed);
    assert!(deep.active_epochs_count >= 2);
    assert_eq!(deep.max_reorg_depth_executed, 1_000);
    assert!(deep.reorgs_executed_count >= 7);
    assert!(deep.final_overflow_count >= 1);

    let daily =
        run_discovery_vopr(DiscoveryVoprConfig::daily_time_seal_and_finality(0x4449_5343_3456));
    assert!(daily.final_epoch_observed);
    assert_eq!(daily.active_epochs_count, 2);
    assert_eq!(daily.max_reorg_depth_executed, 1_000);
    assert!(daily.reorgs_executed_count >= 9);
    assert!(daily.crashes_recovered_count >= 4);
}

#[tokio::test]
async fn pki_e2e_mock_409_retry_tampered_rows_and_stale_maps() {
    let summary = run_pki_e2e_mock_suite(0x0000_cafe_0000_0007).await;
    assert_eq!(summary.mock_lookups_verified, 3);
    assert_eq!(summary.tampered_row_rejections, 5);
    assert_eq!(summary.stale_map_rejections, 4);
    assert!(summary.retry_409_verified);
}

#[tokio::test]
async fn pki_e2e_real_native_p8_encrypted_pir_roundtrip() {
    let verified = run_pki_e2e_native_p8_roundtrip(0x5038_0000_0000_0042).await;
    assert_eq!(verified, 3);
}

#[tokio::test]
async fn discovery_e2e_mock_and_real_native_p8_roundtrip() {
    let mock_verified = run_discovery_e2e_roundtrip(0x4431_0001, false).await;
    assert_eq!(mock_verified, 4);

    let native_verified = run_discovery_e2e_roundtrip(0x4431_0002, true).await;
    assert_eq!(native_verified, 4);
}
