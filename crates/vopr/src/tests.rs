//! Multi-seed deterministic PIR-VOPR regression test suite for PKI PIR (`ZKR1`) and Payment
//! Discovery PIR (`ZKD1`).

use std::collections::HashSet;

use ironwood_pki_protocol::{
    DISCOVERY_SPAN_ENTRIES_TARGET, discovery_row_index, encode_registration_action,
};

use crate::discovery_vopr::{
    DiscoveryVoprConfig, run_discovery_e2e_roundtrip, run_discovery_vopr,
    run_discovery_vopr_recorded,
};
use crate::e2e::{run_pki_e2e_mock_suite, run_pki_e2e_native_p8_roundtrip};
use crate::prng::{SimAction, VoprPrng};
use crate::shrink::{
    FailureClass, ShrinkBudget, SimTraceAction, replay_discovery_trace, replay_pki_trace,
    run_shrinker_self_test, shrink_sim_actions,
};
use crate::sim::{PkiVoprConfig, run_pki_vopr, run_pki_vopr_recorded};
use crate::swarm::{ALL_SWARM_PROFILES, SwarmProfile, find_colliding_discovery_tags};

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

#[test]
fn swarm_profile_selection_covers_all_profiles_and_roundtrips_names() {
    let mut seen = HashSet::new();
    for seed in 0..64u64 {
        let profile = SwarmProfile::from_seed(seed);
        assert_eq!(profile, SwarmProfile::from_seed(seed));
        seen.insert(profile);
    }
    assert_eq!(seen.len(), ALL_SWARM_PROFILES.len());
    for profile in ALL_SWARM_PROFILES {
        assert_eq!(SwarmProfile::parse(profile.as_str()).unwrap(), profile);
    }
    assert!(SwarmProfile::parse("nonexistent-profile").is_err());
}

#[test]
fn discovery_bucket_collision_finder_produces_distinct_same_row_tags() {
    let genesis = [0x42u8; 32];
    let mut prng_a = VoprPrng::new(0x5049_525f_434f_4c4c);
    let mut prng_b = VoprPrng::new(0x5049_525f_434f_4c4c);
    let (row_a, tags_a) = find_colliding_discovery_tags(&mut prng_a, &genesis, 0, 5);
    let (row_b, tags_b) = find_colliding_discovery_tags(&mut prng_b, &genesis, 0, 5);
    assert_eq!(row_a, row_b);
    assert_eq!(tags_a, tags_b);
    assert!(tags_a.len() >= 3);
    for tag in &tags_a {
        assert_eq!(discovery_row_index(&genesis, 0, *tag), row_a);
    }
    let unique: HashSet<_> = tags_a.iter().copied().collect();
    assert_eq!(unique.len(), tags_a.len());
}

#[test]
fn pki_vopr_swarm_all_profiles_multi_seed() {
    let profile_seeds: [(SwarmProfile, u64); 6] = [
        (SwarmProfile::Balanced, 0x1001),
        (SwarmProfile::ReorgStorm, 0x2002),
        (SwarmProfile::DuplicatePromotion, 0x3003),
        (SwarmProfile::DiscoveryOverflowCollision, 0x4004),
        (SwarmProfile::BoundaryCliff, 0x5005),
        (SwarmProfile::MalformedFlood, 0x6006),
    ];

    for (profile, seed) in profile_seeds {
        let cfg = PkiVoprConfig::with_swarm_profile(seed, 56, profile);
        let summary = run_pki_vopr(cfg);
        assert_eq!(summary.seed, seed);
        assert_eq!(summary.swarm_profile, profile);
        assert!(summary.ticks_verified_count >= 14);
        assert!(summary.reorgs_executed_count >= 3);
        match profile {
            SwarmProfile::ReorgStorm => {
                assert!(summary.reorgs_executed_count >= 8);
            }
            SwarmProfile::DuplicatePromotion => {
                assert!(summary.duplicate_promotions_verified >= 1);
            }
            SwarmProfile::BoundaryCliff => {
                assert!(summary.slot_boundary_crossed);
                assert!(summary.boundary_cliffs_exercised >= 1);
            }
            SwarmProfile::MalformedFlood => {
                assert!(summary.malformed_probes_verified >= 5);
            }
            SwarmProfile::DiscoveryOverflowCollision | SwarmProfile::Balanced => {}
        }
    }

    // Multi-seed randomized swarm sweep: every 64-bit seed selects its own extreme profile.
    for seed in 0x9000..0x900cu64 {
        let summary = run_pki_vopr(PkiVoprConfig::swarm(seed, 44));
        assert_eq!(summary.seed, seed);
        assert_eq!(summary.swarm_profile, SwarmProfile::from_seed(seed));
        assert!(summary.ticks_verified_count >= 11);
    }
}

#[test]
fn discovery_vopr_swarm_all_profiles_multi_seed() {
    let profile_seeds: [(SwarmProfile, u64, u32); 6] = [
        (SwarmProfile::Balanced, 0x7101, 48),
        (SwarmProfile::ReorgStorm, 0x7202, 48),
        (SwarmProfile::DuplicatePromotion, 0x7303, 48),
        (SwarmProfile::DiscoveryOverflowCollision, 0x7404, 48),
        (SwarmProfile::BoundaryCliff, 0x7505, 48),
        (SwarmProfile::MalformedFlood, 0x7606, 48),
    ];

    for (profile, seed, blocks) in profile_seeds {
        let cfg = DiscoveryVoprConfig::with_swarm_profile(seed, blocks, profile);
        let summary = run_discovery_vopr(cfg);
        assert_eq!(summary.seed, seed);
        assert_eq!(summary.swarm_profile, profile);
        assert!(summary.publications_verified_count >= 1);
        match profile {
            SwarmProfile::DiscoveryOverflowCollision => {
                assert!(summary.collision_tags_used >= 3);
                assert!(summary.final_overflow_count >= 50);
                assert!(summary.reorgs_executed_count >= 3);
            }
            SwarmProfile::BoundaryCliff => {
                assert!(summary.active_epochs_count >= 2);
                let total_indexed =
                    summary.final_entries_count + (summary.final_overflow_count as u32);
                assert!(total_indexed >= DISCOVERY_SPAN_ENTRIES_TARGET);
                assert!(summary.boundary_cliffs_exercised >= 1);
            }
            SwarmProfile::ReorgStorm => {
                assert!(summary.reorgs_executed_count >= 6);
            }
            SwarmProfile::MalformedFlood => {
                assert!(summary.malformed_probes_verified >= 5);
            }
            SwarmProfile::DuplicatePromotion | SwarmProfile::Balanced => {}
        }
    }

    // Multi-seed randomized Discovery swarm sweep.
    for seed in 0xa100..0xa108u64 {
        let summary = run_discovery_vopr(DiscoveryVoprConfig::swarm(seed, 44));
        assert_eq!(summary.seed, seed);
        assert_eq!(summary.swarm_profile, SwarmProfile::from_seed(seed));
        assert!(summary.publications_verified_count >= 1);
    }
}

#[test]
fn pki_and_discovery_recorded_traces_replay_deterministically() {
    let pki_seed = 0x504b_495f_5452_4143;
    let pki_cfg =
        PkiVoprConfig::with_swarm_profile(pki_seed, 32, SwarmProfile::DuplicatePromotion);
    let (pki_summary, pki_trace) = run_pki_vopr_recorded(pki_cfg);
    assert!(!pki_trace.is_empty());
    assert!(pki_summary.reorgs_executed_count >= 2);
    assert_eq!(
        replay_pki_trace(
            pki_seed,
            pki_cfg.activation_height,
            pki_cfg.data_tables_capacity_max,
            &pki_trace,
        ),
        FailureClass::None
    );

    let disc_seed = 0x4449_5343_5452_4143;
    let disc_cfg = DiscoveryVoprConfig::with_swarm_profile(
        disc_seed,
        28,
        SwarmProfile::DiscoveryOverflowCollision,
    );
    let (disc_summary, disc_trace) = run_discovery_vopr_recorded(disc_cfg);
    assert!(!disc_trace.is_empty());
    assert!(disc_summary.final_overflow_count >= 20);
    assert_eq!(
        replay_discovery_trace(disc_seed, disc_cfg.activation_height, &disc_trace),
        FailureClass::None
    );
}

#[test]
fn shrinker_reduces_100_step_trace_with_reorg_bug_to_at_most_5_steps_deterministically() {
    let seed = 0x5348_5249_4e4b_0001;
    let r1 = run_shrinker_self_test(seed);
    let r2 = run_shrinker_self_test(seed);

    // 100% deterministic replay and exact failure-class preservation.
    assert_eq!(r1, r2);
    assert_eq!(r1.seed, seed);
    assert_eq!(r1.original_len, 100);
    assert!(
        r1.minimized_len <= 5,
        "expected <= 5 steps, got {}",
        r1.minimized_len
    );
    assert_eq!(r1.minimized_len, 3);
    assert_eq!(r1.failure_class, FailureClass::SyntheticBugA);
    assert!(r1.evals_used <= ShrinkBudget::default().max_evals);

    // Verify reorg simplification reduced depth 12 -> exact minimal threshold 3,
    // and inner action shrinking removed irrelevant actions from setup & trigger blocks.
    match &r1.trace[0] {
        SimTraceAction::IngestBlock { fork_id, actions } => {
            assert_eq!(*fork_id, 0);
            assert_eq!(actions.len(), 1);
        }
        other => panic!("expected setup IngestBlock at [0], got {other:?}"),
    }
    match &r1.trace[1] {
        SimTraceAction::Reorg {
            depth,
            fork_id,
            replacement_blocks,
        } => {
            assert_eq!(*depth, 3);
            assert_eq!(*fork_id, 1);
            assert!(replacement_blocks.iter().all(Vec::is_empty));
        }
        other => panic!("expected simplified Reorg at [1], got {other:?}"),
    }
    match &r1.trace[2] {
        SimTraceAction::IngestBlock { fork_id, actions } => {
            assert_eq!(*fork_id, 0);
            assert_eq!(actions.len(), 1);
        }
        other => panic!("expected trigger IngestBlock at [2], got {other:?}"),
    }
}

#[test]
fn shrinker_reduces_100_step_sim_actions_vec_to_at_most_5_actions_deterministically() {
    let seed = 0x5348_5249_4e4b_0002;
    let mut prng = VoprPrng::new(seed);
    let setup_payload = encode_registration_action(&prng.next_valid_ek()).to_vec();
    let mid_tag = prng.next_discovery_tag();
    let mid_payload = prng.next_valid_zkd1_action(mid_tag);
    let trigger_payload = encode_registration_action(&prng.next_valid_ek()).to_vec();

    // Build a 100-action Vec<SimAction> with 97 noise actions and 3 interacting culprit actions.
    let mut actions: Vec<SimAction> = Vec::with_capacity(100);
    for idx in 0..100u32 {
        let opaque_bytes = match idx {
            11 => setup_payload.clone(),
            57 => mid_payload.clone(),
            91 => trigger_payload.clone(),
            _ => prng.next_ignored_action(),
        };
        actions.push(SimAction {
            tx_index: idx + 1,
            action_index: idx % 4,
            opaque_bytes,
        });
    }
    assert_eq!(actions.len(), 100);

    let eval_fn = |cand: &[SimAction]| -> FailureClass {
        let mut saw_setup = false;
        let mut saw_mid = false;
        for a in cand {
            if a.opaque_bytes == setup_payload {
                saw_setup = true;
            } else if a.opaque_bytes == mid_payload && saw_setup {
                saw_mid = true;
            } else if a.opaque_bytes == trigger_payload {
                if saw_setup && saw_mid {
                    return FailureClass::SyntheticBugA;
                }
                return FailureClass::SyntheticBugB;
            }
        }
        FailureClass::None
    };

    let budget = ShrinkBudget::default();
    let r1 = shrink_sim_actions(seed, &actions, budget, eval_fn);
    let r2 = shrink_sim_actions(seed, &actions, budget, eval_fn);

    assert_eq!(r1, r2);
    assert_eq!(r1.seed, seed);
    assert_eq!(r1.original_len, 100);
    assert!(r1.minimized_len <= 5);
    assert_eq!(r1.minimized_len, 3);
    assert_eq!(r1.failure_class, FailureClass::SyntheticBugA);
    assert!(r1.evals_used <= budget.max_evals);
    assert_eq!(r1.trace[0].opaque_bytes, setup_payload);
    assert_eq!(r1.trace[1].opaque_bytes, mid_payload);
    assert_eq!(r1.trace[2].opaque_bytes, trigger_payload);
    // Coordinates converged to canonical minimum (tx_index=1, action_index=0).
    for a in &r1.trace {
        assert_eq!(a.tx_index, 1);
        assert_eq!(a.action_index, 0);
    }
    let report = r1.format_report();
    assert!(report.contains("0x534852494e4b0002"));
    assert!(report.contains("SyntheticBugA"));
}
