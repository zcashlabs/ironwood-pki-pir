//! Positive and negative unit tests for Payment Discovery PIR, reorgs, overflow bounds,
//! JSON-RPC adapter, real native P8 HTTP round-trips, and real ML-KEM-768 wallet ops.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use ironwood_pki_protocol::{
    ACTION_OPAQUE_BYTES_MAX, DISCOVERY_ROW_ENTRIES_COUNT_MAX, DISCOVERY_SPAN_BLOCKS_MAX,
    DISCOVERY_SPAN_ENTRIES_HARD_MAX, DISCOVERY_SPAN_ENTRIES_TARGET, FINALITY_DEPTH_BLOCKS,
    KEM_CIPHERTEXT_BYTES, KemDerivationScope, P8_PUBLIC_SETUP_BYTES, SessionId, TABLE_BYTES,
    TableState, channel_tag, derive_account_kem_root, encode_discovery_action,
    encode_registration_action, first_contact_tag, sha256_bytes, u32_to_usize,
};
use serde_json::json;
use tokio::net::TcpListener;
use tower::ServiceExt as _;

use crate::chain::{
    BlockAction, ChainBlockSource, InMemoryRegtestChain, parse_rpc_block_json,
    validate_block_actions,
};
use crate::client::DiscoveryPirClient;
use crate::error::DiscoveryError;
use crate::map::DiscoveryEpochDescriptor;
use crate::pir::{DiscoveryPirEngine, DiscoveryQueryHeader, encode_query_frame};
use crate::server::{DiscoveryPirHost, MAP_SHA256_HEADER, PublishedDiscoverySnapshot};
use crate::state::{DiscoveryConfig, DiscoveryStateMachine};
use crate::wallet::{IronwoodWalletIdentity, derive_hybrid_note_key, ml_kem_encapsulate};

const TEST_GENESIS: [u8; 32] = [0x42u8; 32];
const TEST_ACTIVATION: u32 = 10;

fn make_discovery_action(
    tag_byte: u8,
    ct_seed: u8,
    tx_index: u32,
    action_index: u32,
) -> BlockAction {
    let tag = ironwood_pki_protocol::DiscoveryTag::from_bytes([tag_byte; 16]);
    let mut ct = [ct_seed; KEM_CIPHERTEXT_BYTES as usize];
    ct[0] = tag_byte ^ ct_seed;
    let hint = [ct_seed; 16];
    let payload = encode_discovery_action(tag, &ct, &hint);
    BlockAction {
        tx_index,
        action_index,
        opaque_bytes: payload.to_vec(),
    }
}

#[test]
fn state_machine_ignores_zkr1_counts_malformed_and_enforces_7_slot_overflow() {
    let config = DiscoveryConfig::new(TEST_GENESIS, TEST_ACTIVATION, 2);
    let mut state = DiscoveryStateMachine::new(config);
    let wallet = IronwoodWalletIdentity::from_seed([1u8; 11], [2u8; 32], [3u8; 64]).unwrap();
    let reg_payload = encode_registration_action(wallet.ek()).to_vec();

    // 10 entries with identical tag -> 7 accepted into row, 3 overflowed; non-1,120 B ignored.
    let mut actions = vec![
        BlockAction {
            tx_index: 1,
            action_index: 0,
            opaque_bytes: reg_payload,
        },
        BlockAction {
            tx_index: 1,
            action_index: 1,
            opaque_bytes: b"non_discovery_short".to_vec(),
        },
    ];
    for idx in 0..10u32 {
        actions.push(make_discovery_action(0x77, idx as u8 + 1, 2 + idx, 0));
    }

    let outcome = state.ingest_block(TEST_ACTIVATION, [0x11; 32], &actions).unwrap();
    assert_eq!(outcome.epoch_id, Some(0));
    assert_eq!(outcome.accepted_entries_count, DISCOVERY_ROW_ENTRIES_COUNT_MAX);
    assert_eq!(outcome.overflow_entries_count, 3);
    assert_eq!(outcome.malformed_actions_count, 0);
    assert_eq!(state.total_entries_count(), 7);
    assert_eq!(state.total_overflow_count(), 3);
    assert_eq!(state.malformed_actions_total(), 0);
    assert_eq!(state.epoch_counts(0).unwrap(), (7, 3));

    let mut table_buf = vec![0u8; u32_to_usize(TABLE_BYTES)];
    let built = state.build_epoch_table_into(0, &mut table_buf).unwrap();
    assert_eq!(built.entries_count, 7);
    assert_eq!(built.overflow_count, 3);
    assert_eq!(built.state, TableState::Open);
}

#[test]
fn state_machine_reorg_inclusive_h_common_restores_entries_overflow_and_hash() {
    let config = DiscoveryConfig::new(TEST_GENESIS, TEST_ACTIVATION, 3);
    let mut state = DiscoveryStateMachine::new(config);
    let mut reference = DiscoveryStateMachine::new(config);
    let mut chain = InMemoryRegtestChain::new(TEST_GENESIS);

    chain.mine_empty_blocks(TEST_ACTIVATION - 1).unwrap();
    // Block 10 (h_common): 5 entries on tag 0xAA.
    let mut b10 = Vec::new();
    for i in 0..5u32 {
        b10.push(make_discovery_action(0xAA, i as u8 + 1, 1 + i, 0));
    }
    chain.mine_block(b10).unwrap();
    // Block 11 (fork A): 4 more entries on tag 0xAA -> 2 fit, 2 overflow!
    let mut b11 = Vec::new();
    for i in 0..4u32 {
        b11.push(make_discovery_action(0xAA, 20 + i as u8, 1 + i, 0));
    }
    chain.mine_block(b11).unwrap();
    // Block 12 (fork A): 1 entry on tag 0xBB.
    chain
        .mine_block(vec![make_discovery_action(0xBB, 99, 1, 0)])
        .unwrap();

    assert_eq!(state.sync_from_source(&chain, 32).unwrap(), 13);
    assert_eq!(state.total_entries_count(), 8);
    assert_eq!(state.total_overflow_count(), 2);

    // Reference only syncs up to h_common = 10, then sees Fork B.
    for h in 0..=TEST_ACTIVATION {
        let blk = chain.block_actions(h).unwrap();
        reference
            .ingest_block(blk.height, blk.block_hash, &blk.actions)
            .unwrap();
    }

    // Reorg state back to h_common = 10 (inclusive) and verify exact equality with reference.
    let reorg = state.reorg_to(TEST_ACTIVATION).unwrap();
    assert_eq!(reorg.truncated_blocks_count, 2);
    assert_eq!(reorg.truncated_entries_count, 3);
    assert_eq!(reorg.truncated_overflow_count, 2);
    assert!(state.is_catching_up());
    assert_eq!(state.total_entries_count(), reference.total_entries_count());
    assert_eq!(state.total_overflow_count(), reference.total_overflow_count());
    assert_eq!(state.running_hash(), reference.running_hash());
    assert_eq!(state.epoch_counts(0).unwrap(), (5, 0));

    // Reorg chain to Fork B and replay both machines.
    let fork_b = vec![vec![make_discovery_action(0xCC, 55, 1, 0)]];
    chain.reorg_and_mine(TEST_ACTIVATION, fork_b).unwrap();
    state.sync_from_source(&chain, 16).unwrap();
    reference.sync_from_source(&chain, 16).unwrap();

    assert!(!state.is_catching_up());
    assert_eq!(state.total_entries_count(), 6);
    assert_eq!(state.running_hash(), reference.running_hash());
}

#[test]
fn state_machine_rejects_reorg_beyond_finality_and_negative_inputs() {
    let config = DiscoveryConfig::new(TEST_GENESIS, 1, 4);
    let mut state = DiscoveryStateMachine::new(config);
    for h in 0..=(DISCOVERY_SPAN_BLOCKS_MAX + FINALITY_DEPTH_BLOCKS + 5) {
        state.ingest_block(h, [h as u8; 32], &[]).unwrap();
    }
    let tip = state.last_height().unwrap();
    // Span 0 sealed after 3,456 blocks (height 3,456), so at tip >= 4,456 span 0 is Final.
    assert_eq!(state.epoch_bounds(0).unwrap(), (1, DISCOVERY_SPAN_BLOCKS_MAX, true));
    assert_eq!(state.epoch_state_at(0, tip).unwrap(), TableState::Final);
    assert_eq!(state.active_epochs_count(), 2);

    let err = state.reorg_to(tip - FINALITY_DEPTH_BLOCKS - 1).unwrap_err();
    assert!(matches!(err, DiscoveryError::ReorgBeyondFinality { .. }));
    let err_ahead = state.reorg_to(tip + 1).unwrap_err();
    assert!(matches!(err_ahead, DiscoveryError::InvalidReorgAncestor { .. }));
    let err_height = state.ingest_block(tip + 2, [0u8; 32], &[]).unwrap_err();
    assert!(matches!(err_height, DiscoveryError::InvalidHeight { .. }));

    // Negative action validation: overlong action, overlong block, non-canonical order.
    let huge = vec![BlockAction {
        tx_index: 1,
        action_index: 0,
        opaque_bytes: vec![0u8; u32_to_usize(ACTION_OPAQUE_BYTES_MAX) + 1],
    }];
    assert!(matches!(
        validate_block_actions(1, &huge),
        Err(DiscoveryError::ActionOpaqueBytesExceeded { .. })
    ));

    let bad_order = vec![
        BlockAction {
            tx_index: 2,
            action_index: 0,
            opaque_bytes: vec![1u8; 4],
        },
        BlockAction {
            tx_index: 1,
            action_index: 0,
            opaque_bytes: vec![1u8; 4],
        },
    ];
    assert!(matches!(
        validate_block_actions(1, &bad_order),
        Err(DiscoveryError::NonCanonicalActionOrder { .. })
    ));

    let mut over_block = Vec::new();
    let over_count = ironwood_pki_protocol::ZIP218_BLOCK_ACTIONS_MAX + 1;
    for i in 0..over_count {
        over_block.push(BlockAction {
            tx_index: 1 + i,
            action_index: 0,
            opaque_bytes: vec![0u8; u32_to_usize(ACTION_OPAQUE_BYTES_MAX)],
        });
    }
    assert!(matches!(
        validate_block_actions(1, &over_block),
        Err(DiscoveryError::BlockOpaqueBytesExceeded { .. })
    ));
}

#[test]
fn rpc_block_json_parser_skips_coinbase_and_rejects_malformed() {
    let valid_action = make_discovery_action(0x5A, 7, 1, 0);
    let block_hash_hex = hex::encode([0xAAu8; 32]);
    let prev_hash_hex = hex::encode([0x99u8; 32]);
    let rpc_json = json!({
        "height": 42,
        "hash": block_hash_hex,
        "previousblockhash": prev_hash_hex,
        "tx": [
            {
                "ironwood": {
                    "actions": [{ "opaque_bytes": hex::encode(&valid_action.opaque_bytes) }]
                }
            },
            {
                "ironwood": {
                    "actions": [
                        { "opaque_bytes": hex::encode(&valid_action.opaque_bytes) },
                        { "opaque_bytes": "" }
                    ]
                }
            }
        ]
    });

    let parsed = parse_rpc_block_json(&rpc_json).unwrap();
    assert_eq!(parsed.height, 42);
    assert_eq!(parsed.block_hash, [0xAAu8; 32]);
    assert_eq!(parsed.prev_block_hash, [0x99u8; 32]);
    // Coinbase tx[0] was skipped; only tx[1] action[0] kept.
    assert_eq!(parsed.actions.len(), 1);
    assert_eq!(parsed.actions[0], valid_action);

    let bad_hex = json!({
        "height": 42,
        "hash": block_hash_hex,
        "previousblockhash": prev_hash_hex,
        "tx": [ {}, { "actions": [{ "opaque_bytes": "not-valid-hex!!" }] } ]
    });
    assert!(matches!(
        parse_rpc_block_json(&bad_hex),
        Err(DiscoveryError::ChainSource(_))
    ));
}

#[tokio::test]
async fn real_native_p8_discovery_pir_roundtrip_over_live_http() {
    let config = DiscoveryConfig::new(TEST_GENESIS, TEST_ACTIVATION, 2);
    let mut state = DiscoveryStateMachine::new(config);
    let wallet = IronwoodWalletIdentity::generate_random().unwrap();
    let ek_digest = wallet.ek_digest(&TEST_GENESIS);
    let tag = first_contact_tag(&TEST_GENESIS, &wallet.diversifier, &wallet.pk_d, &ek_digest);
    let (kem_ct, ss_alice) = ml_kem_encapsulate(wallet.ek()).unwrap();
    let hint = [0x33u8; 16];
    let action_bytes = encode_discovery_action(tag, &kem_ct, &hint);

    let blk_action = BlockAction {
        tx_index: 1,
        action_index: 0,
        opaque_bytes: action_bytes.to_vec(),
    };
    state
        .ingest_block(TEST_ACTIVATION, [0x22u8; 32], &[blk_action])
        .unwrap();

    let engine = DiscoveryPirEngine::native_p8(TEST_GENESIS);
    let host = Arc::new(DiscoveryPirHost::new(engine.clone()));
    let map = host.publish_from_state(&mut state).unwrap();
    assert_eq!(map.epochs.len(), 1);
    assert_eq!(map.epochs[0].entries_count, 1);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = host.clone().router();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let mut client = DiscoveryPirClient::new_http(format!("http://{addr}"), engine).unwrap();
    let found = client.query_tag(0, tag).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].tag, tag);
    assert_eq!(found[0].kem_ciphertext, kem_ct);
    assert_eq!(found[0].hint, hint);
    assert_eq!(found[0].height, TEST_ACTIVATION);

    let ss_bob = wallet.decapsulate(&found[0].kem_ciphertext).unwrap();
    assert_eq!(ss_alice, ss_bob);
    let key_a = derive_hybrid_note_key(
        &TEST_GENESIS,
        &wallet.diversifier,
        &wallet.pk_d,
        &ek_digest,
        &ss_alice,
    );
    let key_b = derive_hybrid_note_key(
        &TEST_GENESIS,
        &wallet.diversifier,
        &wallet.pk_d,
        &ek_digest,
        &ss_bob,
    );
    assert_eq!(key_a, key_b);
    assert_eq!(
        channel_tag(&TEST_GENESIS, &ss_alice, 1),
        channel_tag(&TEST_GENESIS, &ss_bob, 1)
    );
    let absent_tag = ironwood_pki_protocol::DiscoveryTag::from_bytes([0xFEu8; 16]);
    assert!(client.query_tag(0, absent_tag).await.unwrap().is_empty());
    server_task.abort();
}

#[tokio::test]
async fn host_http_error_statuses_and_stale_409() {
    let config = DiscoveryConfig::new(TEST_GENESIS, 1, 10);
    let mut state = DiscoveryStateMachine::new(config);
    let engine = DiscoveryPirEngine::mock(TEST_GENESIS);
    let host = Arc::new(DiscoveryPirHost::new(engine.clone()));
    let router = host.clone().router();

    let uninit = send_req(&router, Method::GET, "/discovery/v1/map", Body::empty()).await;
    assert_eq!(uninit.status(), StatusCode::SERVICE_UNAVAILABLE);

    state
        .ingest_block(1, [1u8; 32], &[make_discovery_action(0x11, 1, 1, 0)])
        .unwrap();
    let map1 = host.publish_from_state(&mut state).unwrap();
    let sid1 = map1.epochs[0].session_id;
    let map_resp = send_req(&router, Method::GET, "/discovery/v1/map", Body::empty()).await;
    assert_eq!(map_resp.status(), StatusCode::OK);
    assert!(map_resp.headers().contains_key(MAP_SHA256_HEADER));

    let setup_path = format!("/discovery/v1/setup/{sid1}");
    let setup_resp = send_req(&router, Method::GET, &setup_path, Body::empty()).await;
    assert_eq!(setup_resp.status(), StatusCode::OK);
    let setup_len = http_body_util::BodyExt::collect(setup_resp.into_body())
        .await
        .unwrap()
        .to_bytes()
        .len();
    assert_eq!(setup_len, u32_to_usize(P8_PUBLIC_SETUP_BYTES));

    let bad_hex = send_req(&router, Method::GET, "/discovery/v1/setup/NOTHEX", Body::empty()).await;
    assert_eq!(bad_hex.status(), StatusCode::BAD_REQUEST);

    // Publish 2 more snapshots so sid1 is evicted from the 2-slot ring -> 409 stale_routing.
    state
        .ingest_block(2, [2u8; 32], &[make_discovery_action(0x22, 2, 1, 0)])
        .unwrap();
    let _map2 = host.publish_from_state(&mut state).unwrap();
    state
        .ingest_block(3, [3u8; 32], &[make_discovery_action(0x33, 3, 1, 0)])
        .unwrap();
    let _map3 = host.publish_from_state(&mut state).unwrap();

    let (_, raw_payload) = engine.prepare_client_query(0).unwrap();
    let stale_frame =
        encode_query_frame(&DiscoveryQueryHeader::new(sid1, [9u8; 16]), &raw_payload);
    let query_path = format!("/discovery/v1/query/{sid1}");
    let stale_resp =
        send_req(&router, Method::POST, &query_path, Body::from(stale_frame)).await;
    assert_eq!(stale_resp.status(), StatusCode::CONFLICT);
}

async fn send_req(
    router: &axum::Router,
    method: Method,
    uri: &str,
    body: Body,
) -> axum::response::Response {
    router
        .clone()
        .oneshot(Request::builder().method(method).uri(uri).body(body).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn host_rejects_mismatched_session_catchup_and_final_epoch_mutation() {
    let config = DiscoveryConfig::new(TEST_GENESIS, 1, 36);
    let mut state = DiscoveryStateMachine::new(config);
    let engine = DiscoveryPirEngine::mock(TEST_GENESIS);
    let host = Arc::new(DiscoveryPirHost::new(engine.clone()));
    let router = host.clone().router();

    state
        .ingest_block(1, [1u8; 32], &[make_discovery_action(0x11, 1, 1, 0)])
        .unwrap();
    let sid1 = host.publish_from_state(&mut state).unwrap().epochs[0].session_id;
    let (_, raw_payload) = engine.prepare_client_query(0).unwrap();
    let bad_sid = SessionId::from_bytes([0xFFu8; 32]);
    let bad_frame =
        encode_query_frame(&DiscoveryQueryHeader::new(bad_sid, [9u8; 16]), &raw_payload);
    let query_path = format!("/discovery/v1/query/{sid1}");
    let mismatch = send_req(&router, Method::POST, &query_path, Body::from(bad_frame)).await;
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);

    host.set_catching_up(true);
    let client = DiscoveryPirClient::new_router(router, engine.clone());
    assert!(matches!(
        client.fetch_map().await,
        Err(DiscoveryError::ServiceUnavailable)
    ));
    host.set_catching_up(false);

    for h in 2..=(DISCOVERY_SPAN_BLOCKS_MAX + FINALITY_DEPTH_BLOCKS + 2) {
        state.ingest_block(h, [h as u8; 32], &[]).unwrap();
    }
    let final_map = host.publish_from_state(&mut state).unwrap();
    assert_eq!(final_map.epochs[0].state, TableState::Final);

    let mut forged_map = final_map.clone();
    let mut forged_rows_sha = forged_map.epochs[0].rows_sha256;
    forged_rows_sha[0] ^= 0xFF;
    forged_map.epochs[0] = DiscoveryEpochDescriptor::new(
        &TEST_GENESIS,
        0,
        forged_map.epochs[0].start_height,
        forged_map.epochs[0].end_height,
        forged_map.anchor_height,
        forged_map.epochs[0].entries_count,
        forged_map.epochs[0].overflow_count,
        forged_rows_sha,
        forged_map.epochs[0].public_sha256,
        forged_map.epochs[0].overflow_sha256,
    );
    let dummy_table = vec![0u8; u32_to_usize(TABLE_BYTES)];
    let dummy_rt = Arc::new(engine.prepare_table(&dummy_table, &[0u8; 4_096]).unwrap());
    let epochs = forged_map
        .epochs
        .iter()
        .map(|desc| {
            Arc::new(crate::server::PublishedEpoch {
                descriptor: desc.clone(),
                runtime: dummy_rt.clone(),
                overflow_bytes: axum::body::Bytes::new(),
            })
        })
        .collect();
    let forged_snap = Arc::new(PublishedDiscoverySnapshot::new(forged_map, epochs).unwrap());
    assert!(matches!(
        host.publish_snapshot(forged_snap),
        Err(DiscoveryError::FinalEpochMutation { epoch_id: 0 })
    ));
}

#[test]
fn ml_kem_768_tampered_ciphertext_fails_shared_secret_equality() {
    let bob = IronwoodWalletIdentity::from_seed([0xA1; 11], [0xB2; 32], [0xC3; 64]).unwrap();
    let (mut ct, ss_alice) = ml_kem_encapsulate(bob.ek()).unwrap();
    assert_eq!(bob.decapsulate(&ct).unwrap(), ss_alice);

    // Flip 1 bit in ciphertext -> FIPS 203 implicit rejection yields distinct secret.
    ct[17] ^= 0x01;
    let ss_rejected = bob.decapsulate(&ct).unwrap();
    assert_ne!(ss_alice, ss_rejected);

    // Off-chain receiver (d, pk_d) binding changes first_contact_tag even for identical ek_digest.
    let digest = bob.ek_digest(&TEST_GENESIS);
    let tag1 = first_contact_tag(&TEST_GENESIS, &bob.diversifier, &bob.pk_d, &digest);
    let mut other_d = bob.diversifier;
    other_d[0] ^= 1;
    let tag2 = first_contact_tag(&TEST_GENESIS, &other_d, &bob.pk_d, &digest);
    assert_ne!(tag1, tag2);
}

#[test]
fn ingest_block_is_atomic_on_mid_block_entry_capacity_exceeded() {
    let config = DiscoveryConfig {
        genesis_hash: TEST_GENESIS,
        activation_height: TEST_ACTIVATION,
        epochs_capacity_max: 2,
        entries_capacity_max: 3,
    };
    let mut state = DiscoveryStateMachine::new(config);
    let b10 = vec![
        make_discovery_action(0x10, 1, 1, 0),
        make_discovery_action(0x11, 2, 2, 0),
    ];
    state.ingest_block(TEST_ACTIVATION, [0xAA; 32], &b10).unwrap();
    let hash_before = state.running_hash();

    // Block 11 would insert 2 entries (total 4 > capacity 3) -> must fail atomically.
    let b11 = vec![
        make_discovery_action(0x12, 3, 1, 0),
        make_discovery_action(0x13, 4, 2, 0),
    ];
    let err = state
        .ingest_block(TEST_ACTIVATION + 1, [0xBB; 32], &b11)
        .unwrap_err();
    assert!(matches!(err, DiscoveryError::EntryCapacityExceeded { .. }));
    assert_eq!(state.last_height(), Some(TEST_ACTIVATION));
    assert_eq!(state.total_entries_count(), 2);
    assert_eq!(state.epoch_counts(0).unwrap(), (2, 0));
    assert_eq!(state.running_hash(), hash_before);
}

#[tokio::test]
async fn publish_refuses_catchup_and_fail_closed_map_and_cached_setup_checks() {
    let config = DiscoveryConfig::new(TEST_GENESIS, TEST_ACTIVATION, 2);
    let mut state = DiscoveryStateMachine::new(config);
    state
        .ingest_block(TEST_ACTIVATION, [1u8; 32], &[make_discovery_action(0x21, 1, 1, 0)])
        .unwrap();
    state
        .ingest_block(TEST_ACTIVATION + 1, [2u8; 32], &[make_discovery_action(0x22, 2, 1, 0)])
        .unwrap();

    let engine = DiscoveryPirEngine::mock(TEST_GENESIS);
    let host = Arc::new(DiscoveryPirHost::new(engine.clone()));
    let map = host.publish_from_state(&mut state).unwrap();

    // Non-canonical JSON (extra leading whitespace) must be rejected fail-closed.
    let (canonical_json, _) = map.to_canonical_json_with_sha256().unwrap();
    let padded_json = format!(" {canonical_json}");
    assert!(matches!(
        crate::map::DiscoveryMapDocument::from_canonical_json(&padded_json),
        Err(DiscoveryError::IntegrityMismatch { .. })
    ));

    // Cached setup fetch with mismatched expected_public_sha256 returns Err (no panic).
    let mut client = DiscoveryPirClient::new_router(host.clone().router(), engine);
    let desc = &map.epochs[0];
    let _setup = client
        .fetch_setup(desc.session_id, desc.public_sha256)
        .await
        .unwrap();
    let mut wrong_sha = desc.public_sha256;
    wrong_sha[0] ^= 0xFF;
    assert!(matches!(
        client.fetch_setup(desc.session_id, wrong_sha).await,
        Err(DiscoveryError::IntegrityMismatch { .. })
    ));

    // After reorg_to, state is catching up -> publish_from_state refuses with ServiceUnavailable.
    let _ = state.reorg_to(TEST_ACTIVATION).unwrap();
    assert!(state.is_catching_up());
    assert!(matches!(
        host.publish_from_state(&mut state),
        Err(DiscoveryError::ServiceUnavailable)
    ));
    assert!(host.is_catching_up());
}

#[test]
fn debug_formatting_redacts_rpc_credentials_and_kem_seed() {
    let rpc = crate::chain::RegtestJsonRpcSource::new(
        "http://rpcuser:super_secret_pw@127.0.0.1:18232/rpc".to_owned(),
        Some(("admin".to_owned(), "hunter2_password".to_owned())),
        TEST_GENESIS,
    )
    .expect("rpc source");
    let rpc_dbg = format!("{rpc:?}");
    assert!(!rpc_dbg.contains("super_secret_pw"));
    assert!(!rpc_dbg.contains("hunter2_password"));
    assert!(rpc_dbg.contains("<redacted>"));

    let secret_seed = [0x5A; 64];
    let wallet = IronwoodWalletIdentity::from_seed([0x11; 11], [0x22; 32], secret_seed).unwrap();
    let wallet_dbg = format!("{wallet:?}");
    assert!(!wallet_dbg.contains("90, 90, 90"));
    assert!(!wallet_dbg.contains("5a5a5a5a"));
    assert!(wallet_dbg.contains("<redacted>"));
}

#[test]
fn malformed_discovery_map_anchor_and_overflow_return_err_without_panicking() {
    use crate::map::DiscoveryMapDocument;

    let bad_anchor = DiscoveryMapDocument {
        protocol: ironwood_pki_protocol::DISCOVERY_PROTOCOL_ID.to_owned(),
        profile: ironwood_pki_protocol::PROFILE_ID.to_owned(),
        genesis_hash: TEST_GENESIS,
        activation_height: 100,
        span_blocks_max: DISCOVERY_SPAN_BLOCKS_MAX,
        span_entries_target: DISCOVERY_SPAN_ENTRIES_TARGET,
        anchor_height: 50,
        anchor_hash: [0x11; 32],
        total_entries_count: 0,
        total_overflow_count: 0,
        running_hash: [0x22; 32],
        epochs: vec![DiscoveryEpochDescriptor {
            epoch_id: 0,
            start_height: 100,
            end_height: 100,
            entries_count: 0,
            overflow_count: 0,
            state: TableState::Open,
            rows_sha256: [0x33; 32],
            public_sha256: [0x44; 32],
            overflow_sha256: sha256_bytes(&[]),
            session_id: SessionId::from_bytes([0x55; 32]),
        }],
    };
    let json = serde_json::to_string(&bad_anchor).unwrap();
    assert!(matches!(
        DiscoveryMapDocument::from_canonical_json(&json),
        Err(DiscoveryError::IntegrityMismatch { .. })
    ));

    // Span exceeding DISCOVERY_SPAN_BLOCKS_MAX or DISCOVERY_SPAN_ENTRIES_HARD_MAX fails cleanly.
    let mut too_wide = bad_anchor.clone();
    too_wide.anchor_height = 100 + DISCOVERY_SPAN_BLOCKS_MAX;
    too_wide.epochs[0].end_height = 100 + DISCOVERY_SPAN_BLOCKS_MAX;
    assert!(matches!(
        too_wide.validate_invariants(),
        Err(DiscoveryError::IntegrityMismatch { .. })
    ));

    let mut too_full = bad_anchor.clone();
    too_full.anchor_height = 100;
    too_full.total_entries_count = DISCOVERY_SPAN_ENTRIES_HARD_MAX + 1;
    too_full.epochs[0].entries_count = DISCOVERY_SPAN_ENTRIES_HARD_MAX + 1;
    assert!(matches!(
        too_full.validate_invariants(),
        Err(DiscoveryError::IntegrityMismatch { .. })
    ));

    // Unsealed non-final span or non-contiguous span gap must fail cleanly without panicking.
    let mut unsealed_gap = bad_anchor;
    unsealed_gap.anchor_height = 105;
    unsealed_gap.epochs[0].end_height = 101;
    unsealed_gap.epochs.push(DiscoveryEpochDescriptor {
        epoch_id: 1,
        start_height: 103,
        end_height: 105,
        entries_count: 0,
        overflow_count: 0,
        state: TableState::Open,
        rows_sha256: [0x33; 32],
        public_sha256: [0x44; 32],
        overflow_sha256: sha256_bytes(&[]),
        session_id: SessionId::from_bytes([0x55; 32]),
    });
    assert!(matches!(
        unsealed_gap.validate_invariants(),
        Err(DiscoveryError::IntegrityMismatch { .. })
    ));
}

#[tokio::test]
async fn lossless_overflow_recovery_freshness_and_deterministic_kem_restore() {
    // 1. Deterministic diversified ML-KEM keypair derivation reproduces identical ek & tag.
    let acct_secret = [0x91u8; 32];
    let kem_root = derive_account_kem_root(&acct_secret, &TEST_GENESIS);
    let w_orig = IronwoodWalletIdentity::derive_diversified(
        &kem_root,
        KemDerivationScope::External,
        42,
        [0x11; 11],
        [0x22; 32],
    )
    .unwrap();
    let w_restored = IronwoodWalletIdentity::derive_diversified(
        &kem_root,
        KemDerivationScope::External,
        42,
        [0x11; 11],
        [0x22; 32],
    )
    .unwrap();
    assert_eq!(w_orig.ek(), w_restored.ek());
    let tag = first_contact_tag(
        &TEST_GENESIS,
        &w_orig.diversifier,
        &w_orig.pk_d,
        &w_orig.ek_digest(&TEST_GENESIS),
    );

    // 2. Flood 10 payments onto the exact same tag -> 7 in PIR row + 3 in lossless overflow.
    let config = DiscoveryConfig::new(TEST_GENESIS, TEST_ACTIVATION, 2);
    let mut state = DiscoveryStateMachine::new(config);
    let mut actions = Vec::new();
    let mut expected_secrets = Vec::new();
    for idx in 0..10u32 {
        let (ct, ss) = ml_kem_encapsulate(w_orig.ek()).unwrap();
        let payload = encode_discovery_action(tag, &ct, &[idx as u8; 16]);
        actions.push(BlockAction {
            tx_index: 1 + idx,
            action_index: 0,
            opaque_bytes: payload.to_vec(),
        });
        expected_secrets.push(ss);
    }
    let anchor_hash = [0xABu8; 32];
    state.ingest_block(TEST_ACTIVATION, anchor_hash, &actions).unwrap();

    let engine = DiscoveryPirEngine::mock(TEST_GENESIS);
    let host = Arc::new(DiscoveryPirHost::new(engine.clone()));
    let map = host.publish_from_state(&mut state).unwrap();
    assert_eq!(map.epochs[0].entries_count, 7);
    assert_eq!(map.epochs[0].overflow_count, 3);
    assert_ne!(map.epochs[0].overflow_sha256, sha256_bytes(&[]));

    // 3. Trusted freshness check accepts fresh anchor and rejects stale / mismatched anchor.
    let mut client = DiscoveryPirClient::new_router(host.clone().router(), engine);
    assert!(client.fetch_verified_map(TEST_ACTIVATION + 2, &anchor_hash).await.is_ok());
    assert!(client.fetch_verified_map(TEST_ACTIVATION + 7, &anchor_hash).await.is_err());
    assert!(client.fetch_verified_map(TEST_ACTIVATION + 2, &[0xFF; 32]).await.is_err());

    // 4. Restored wallet recovers ALL 10 payments (7 PIR + 3 overflow) and decapsulates all 10.
    let recovered = client.query_tag(0, tag).await.unwrap();
    assert_eq!(recovered.len(), 10);
    for (entry, expected_ss) in recovered.iter().zip(expected_secrets.iter()) {
        assert_eq!(w_restored.decapsulate(&entry.kem_ciphertext).unwrap(), *expected_ss);
    }
}

#[test]
fn adaptive_count_triggered_sealing_and_reorg_across_seal_boundary() {
    let config = DiscoveryConfig::new(TEST_GENESIS, 10, 3);
    let mut state = DiscoveryStateMachine::new(config);
    let mut reference = DiscoveryStateMachine::new(config);

    // Build 32 blocks of 330 distinct ZKD1 actions (~10,560 total) to trigger the 10,000-entry
    // count seal well before the 3,456-block daily limit.
    let mut blocks: Vec<(u32, [u8; 32], Vec<BlockAction>)> = Vec::new();
    for offset in 0..33u32 {
        let h = 10 + offset;
        let mut actions = Vec::with_capacity(330);
        for idx in 0..330u32 {
            let mut tag = [0u8; 16];
            tag[0..4].copy_from_slice(&h.to_le_bytes());
            tag[4..8].copy_from_slice(&idx.to_le_bytes());
            let ct = [(idx & 0xff) as u8; KEM_CIPHERTEXT_BYTES as usize];
            let payload = encode_discovery_action(
                ironwood_pki_protocol::DiscoveryTag::from_bytes(tag),
                &ct,
                &[1u8; 16],
            );
            actions.push(BlockAction {
                tx_index: 1 + idx,
                action_index: 0,
                opaque_bytes: payload.to_vec(),
            });
        }
        blocks.push((h, [offset as u8; 32], actions));
    }

    let mut seal_height = None;
    for (h, hash, actions) in &blocks {
        let out = state.ingest_block(*h, *hash, actions).unwrap();
        if seal_height.is_none() && state.epoch_bounds(0).unwrap().2 {
            seal_height = Some(*h);
            assert_eq!(out.epoch_id, Some(0));
        }
    }
    let seal_h = seal_height.expect("count trigger must seal span 0");
    let (s0_start, s0_end, s0_closed) = state.epoch_bounds(0).unwrap();
    assert_eq!(s0_start, 10);
    assert_eq!(s0_end, seal_h);
    assert!(s0_closed);
    let (s0_entries, _) = state.epoch_counts(0).unwrap();
    assert!(s0_entries >= DISCOVERY_SPAN_ENTRIES_TARGET);
    assert!(s0_entries <= DISCOVERY_SPAN_ENTRIES_HARD_MAX);
    assert_eq!(state.active_epochs_count(), 2);
    assert_eq!(state.epoch_for_height(seal_h), Some(0));
    assert_eq!(state.epoch_for_height(seal_h + 1), Some(1));

    // Reorg back to seal_h - 1: span 1 must disappear and span 0 must reopen cleanly.
    let reorg_target = seal_h - 1;
    state.reorg_to(reorg_target).unwrap();
    assert_eq!(state.active_epochs_count(), 1);
    assert_eq!(state.epoch_bounds(0).unwrap(), (10, reorg_target, false));

    // Reference ingests blocks 10..=reorg_target fresh and must match state byte-for-byte.
    for (h, hash, actions) in blocks.iter().take((reorg_target - 10 + 1) as usize) {
        reference.ingest_block(*h, *hash, actions).unwrap();
    }
    assert_eq!(state.total_entries_count(), reference.total_entries_count());
    assert_eq!(state.total_overflow_count(), reference.total_overflow_count());
    assert_eq!(state.running_hash(), reference.running_hash());
    assert_eq!(state.epoch_bounds(0).unwrap(), reference.epoch_bounds(0).unwrap());

    // Replay the remaining blocks after reorg and verify span 0 seals at the exact same height.
    for (h, hash, actions) in blocks.iter().skip((reorg_target - 10 + 1) as usize) {
        state.ingest_block(*h, *hash, actions).unwrap();
    }
    state.finish_catchup();
    assert_eq!(state.active_epochs_count(), 2);
    assert_eq!(state.epoch_bounds(0).unwrap(), (10, seal_h, true));
}

#[test]
fn sync_from_source_marks_partial_sync_catching_up_and_rejects_lower_tip() {
    let mut chain = crate::chain::InMemoryRegtestChain::new(TEST_GENESIS);
    for h in 1..=5u32 {
        chain.mine_block(vec![make_discovery_action(h as u8, 1, 1, 0)]).unwrap();
    }
    let mut state = DiscoveryStateMachine::new(DiscoveryConfig::new(TEST_GENESIS, 1, 4));
    let host = DiscoveryPirHost::new(DiscoveryPirEngine::mock(TEST_GENESIS));

    // Bounded sync of 2 blocks out of 5 must keep catching_up == true and block publishing.
    let synced = state.sync_from_source(&chain, 2).unwrap();
    assert_eq!(synced, 2);
    assert!(state.is_catching_up());
    assert!(matches!(
        host.publish_from_state(&mut state),
        Err(DiscoveryError::ServiceUnavailable)
    ));

    // Syncing remaining blocks clears catching_up and enables publishing.
    let rest = state.sync_from_source(&chain, 10).unwrap();
    assert_eq!(rest, 4);
    assert!(!state.is_catching_up());
    assert!(host.publish_from_state(&mut state).is_ok());

    // A shorter chain tip (< local height 5) must fail and quarantine state as catching_up.
    let mut shorter = crate::chain::InMemoryRegtestChain::new(TEST_GENESIS);
    shorter.mine_block(vec![]).unwrap();
    shorter.mine_block(vec![]).unwrap();
    assert!(matches!(
        state.sync_from_source(&shorter, 10),
        Err(DiscoveryError::ChainSource(_))
    ));
    assert!(state.is_catching_up());
}

#[tokio::test]
async fn discovery_client_rejects_oversized_http_map_body() {
    use axum::routing::get;

    let huge = vec![b'x'; u32_to_usize(crate::client::CLIENT_MAP_BODY_BYTES_MAX) + 1];
    let app = axum::Router::new().route(
        "/discovery/v1/map",
        get(move || {
            let body = huge.clone();
            async move { (StatusCode::OK, body) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = DiscoveryPirClient::new_http(
        format!("http://{addr}"),
        DiscoveryPirEngine::mock(TEST_GENESIS),
    )
    .unwrap();
    assert!(matches!(
        client.fetch_map().await,
        Err(DiscoveryError::HttpClient(_))
    ));
    server.abort();
}

#[test]
fn dummy_ml_kem_ciphertext_and_bound_hybrid_kdf_properties() {
    let dummy_a = crate::wallet::dummy_ml_kem_delivery_ciphertext().unwrap();
    let dummy_b = crate::wallet::dummy_ml_kem_delivery_ciphertext().unwrap();
    assert_eq!(dummy_a.len(), 1_088);
    assert_ne!(dummy_a, dummy_b);

    let bob = IronwoodWalletIdentity::from_seed([0xA1; 11], [0xB2; 32], [0xC3; 64]).unwrap();
    let digest = bob.ek_digest(&TEST_GENESIS);
    let entry = [0x42u8; 1_120];
    let epk = [0x11u8; 32];
    let cmx = [0x22u8; 32];
    let ecdh_ss = [0x33u8; 32];
    let kem_ss = [0x44u8; 32];

    let k_base = crate::wallet::derive_bound_hybrid_note_key(
        &TEST_GENESIS,
        &bob.diversifier,
        &bob.pk_d,
        &digest,
        &entry,
        &epk,
        &cmx,
        &ecdh_ss,
        &kem_ss,
    );
    let mut entry_flipped = entry;
    entry_flipped[500] ^= 1;
    let k_diff_entry = crate::wallet::derive_bound_hybrid_note_key(
        &TEST_GENESIS,
        &bob.diversifier,
        &bob.pk_d,
        &digest,
        &entry_flipped,
        &epk,
        &cmx,
        &ecdh_ss,
        &kem_ss,
    );
    let mut epk_flipped = epk;
    epk_flipped[0] ^= 1;
    let k_diff_epk = crate::wallet::derive_bound_hybrid_note_key(
        &TEST_GENESIS,
        &bob.diversifier,
        &bob.pk_d,
        &digest,
        &entry,
        &epk_flipped,
        &cmx,
        &ecdh_ss,
        &kem_ss,
    );
    let mut cmx_flipped = cmx;
    cmx_flipped[0] ^= 1;
    let k_diff_cmx = crate::wallet::derive_bound_hybrid_note_key(
        &TEST_GENESIS,
        &bob.diversifier,
        &bob.pk_d,
        &digest,
        &entry,
        &epk,
        &cmx_flipped,
        &ecdh_ss,
        &kem_ss,
    );
    assert_ne!(k_base, k_diff_entry);
    assert_ne!(k_base, k_diff_epk);
    assert_ne!(k_base, k_diff_cmx);
}

#[test]
fn ziggura_variant_two_rpc_checks_cardinality_length_digest_and_byte_order() {
    use crate::chain::{rpc_delivery, rpc_display_hash, rpc_opaque_payloads};
    let iw_legacy = serde_json::json!({
        "bundleVariant": 2, "deliveryLen": 1, "actions": [{}], "vDelivery": ["ab"],
        "ironwood_delivery_digest": "3f34e9506914b36b396c41323e00c2517383266491ee12c0277a88c615e2416d"
    });
    let block_legacy = serde_json::json!({
        "height": 256, "hash": "ab".repeat(32), "previousblockhash": "ce".repeat(32),
        "tx": [{}, {"ironwood": iw_legacy}]
    });
    let parsed_legacy = parse_rpc_block_json(&block_legacy).unwrap();
    assert_eq!(parsed_legacy.actions[0].opaque_bytes, [0xab]);
    assert_eq!(
        rpc_display_hash(&format!("01{}", "00".repeat(31))).unwrap()[31],
        1
    );

    // Also accept Opaque Action Payloads for Ironwood JSON-RPC field names (`opaquePayloadLen`,
    // `vOpaquePayloads`, `ironwood_opaque_payloads_digest` / `ironwood_opaque_payload_digest`).
    let iw_opaque = serde_json::json!({
        "bundleVariant": 2, "opaquePayloadLen": 1, "actions": [{}], "vOpaquePayloads": ["ab"],
        "ironwood_opaque_payloads_digest": "3f34e9506914b36b396c41323e00c2517383266491ee12c0277a88c615e2416d"
    });
    let block_opaque = serde_json::json!({
        "height": 256, "hash": "ab".repeat(32), "previousblockhash": "ce".repeat(32),
        "tx": [{}, {"ironwood": iw_opaque}]
    });
    let parsed_opaque = parse_rpc_block_json(&block_opaque).unwrap();
    assert_eq!(parsed_opaque.actions[0].opaque_bytes, [0xab]);
    assert_eq!(rpc_opaque_payloads(&iw_opaque).unwrap(), vec![vec![0xab]]);
    assert_eq!(rpc_delivery(&iw_opaque).unwrap(), vec![vec![0xab]]);

    // Conflicting new and legacy fields must fail closed.
    let mut conflicting = iw_opaque.clone();
    conflicting["vDelivery"] = serde_json::json!(["cd"]);
    assert!(rpc_opaque_payloads(&conflicting).is_err());

    for (field, bad) in [
        ("vDelivery", serde_json::json!(["aa"])),
        ("actions", serde_json::json!([])),
        ("deliveryLen", serde_json::json!(2049)),
        ("bundleVariant", serde_json::json!(0)),
        ("bundleVariant", serde_json::json!(1)),
        ("ironwood_delivery_digest", serde_json::json!(null)),
    ] {
        let mut malformed = iw_legacy.clone();
        malformed[field] = bad;
        assert!(rpc_delivery(&malformed).is_err());
        let mut bad_block = block_legacy.clone();
        bad_block["tx"][1]["ironwood"] = malformed;
        assert!(parse_rpc_block_json(&bad_block).is_err());
    }
    for txs in [json!([]), json!([{}, "txid"]), json!([{"ironwood": iw_legacy}])] {
        let mut bad = block_legacy.clone();
        bad["tx"] = txs;
        assert!(parse_rpc_block_json(&bad).is_err());
    }
}

#[test]
fn direct_ml_kem_trial_decryption_base_1088_and_mixed_1120_and_fail_closed() {
    use ironwood_pki_protocol::{
        encode_opaque_payload_with_filler, encode_registration_action, first_contact_tag,
    };

    let bob_pir = IronwoodWalletIdentity::from_seed([0x11; 11], [0x22; 32], [0x33; 64]).unwrap();
    let carol_non_pir =
        IronwoodWalletIdentity::from_seed([0x44; 11], [0x55; 32], [0x66; 64]).unwrap();
    let dave_other =
        IronwoodWalletIdentity::from_seed([0x77; 11], [0x88; 32], [0x99; 64]).unwrap();

    // 1. Direct trial decryption on a 1,088-byte base ML-KEM payload (zero PIR).
    let (ct_base, ss_base) = ml_kem_encapsulate(carol_non_pir.ek()).unwrap();
    let epk_base = [0xA1u8; 32];
    let cmx_base = [0xA2u8; 32];
    let ecdh_base = [0xA3u8; 32];
    let plaintext_base = b"base-1088-ml-kem-note-plaintext".to_vec();
    let (enc_base, key_base) = crate::wallet::seal_hybrid_note_ciphertext(
        &TEST_GENESIS,
        &carol_non_pir.diversifier,
        &carol_non_pir.pk_d,
        &carol_non_pir.ek_digest(&TEST_GENESIS),
        &ct_base,
        &epk_base,
        &cmx_base,
        &ecdh_base,
        &ss_base,
        &plaintext_base,
    )
    .unwrap();
    let action_base = crate::wallet::OpaqueActionCiphertext {
        opaque_payload: &ct_base,
        ephemeral_key: epk_base,
        cmx: cmx_base,
        ecdh_shared_secret: ecdh_base,
        enc_ciphertext: &enc_base,
    };
    let dec_base = carol_non_pir
        .trial_decrypt_opaque_payload(&TEST_GENESIS, &action_base)
        .expect("1,088 B base ML-KEM payload must trial-decrypt directly without PIR");
    assert_eq!(dec_base.plaintext, plaintext_base);
    assert_eq!(dec_base.kem_shared_secret, ss_base);
    assert_eq!(dec_base.note_key, key_base);
    assert_eq!(dec_base.discovery_metadata, None);

    // Wrong key fails closed cleanly without panicking.
    assert!(
        dave_other
            .trial_decrypt_opaque_payload(&TEST_GENESIS, &action_base)
            .is_none()
    );

    // 2. Mixed 1,120-byte bundle:
    //    - action 0: PIR recipient Bob (`kem_ct || tag || hint`)
    //    - action 1: non-PIR recipient Carol (`kem_ct || 32 B random filler`)
    //    - action 2: throwaway dummy change output (`dummy_kem_ct || 32 B random filler`)
    let (ct_bob, ss_bob) = ml_kem_encapsulate(bob_pir.ek()).unwrap();
    let bob_tag = first_contact_tag(
        &TEST_GENESIS,
        &bob_pir.diversifier,
        &bob_pir.pk_d,
        &bob_pir.ek_digest(&TEST_GENESIS),
    );
    let bob_hint = [0x5Au8; 16];
    let payload_bob = encode_discovery_action(bob_tag, &ct_bob, &bob_hint);
    assert_eq!(&payload_bob[0..1_088], &ct_bob);
    assert_eq!(&payload_bob[1_088..1_104], bob_tag.as_bytes());
    assert_eq!(&payload_bob[1_104..1_120], &bob_hint);

    let epk_bob = [0xB1u8; 32];
    let cmx_bob = [0xB2u8; 32];
    let ecdh_bob = [0xB3u8; 32];
    let plaintext_bob = b"pir-tagged-1120-note-plaintext".to_vec();
    let (enc_bob, key_bob) = crate::wallet::seal_hybrid_note_ciphertext(
        &TEST_GENESIS,
        &bob_pir.diversifier,
        &bob_pir.pk_d,
        &bob_pir.ek_digest(&TEST_GENESIS),
        &payload_bob,
        &epk_bob,
        &cmx_bob,
        &ecdh_bob,
        &ss_bob,
        &plaintext_bob,
    )
    .unwrap();

    let (ct_carol, ss_carol) = ml_kem_encapsulate(carol_non_pir.ek()).unwrap();
    let carol_filler = [0xCDu8; 32];
    let payload_carol = encode_opaque_payload_with_filler(&ct_carol, &carol_filler);
    let epk_carol = [0xC1u8; 32];
    let cmx_carol = [0xC2u8; 32];
    let ecdh_carol = [0xC3u8; 32];
    let plaintext_carol = b"non-pir-filler-1120-note-plaintext".to_vec();
    let (enc_carol, key_carol) = crate::wallet::seal_hybrid_note_ciphertext(
        &TEST_GENESIS,
        &carol_non_pir.diversifier,
        &carol_non_pir.pk_d,
        &carol_non_pir.ek_digest(&TEST_GENESIS),
        &payload_carol,
        &epk_carol,
        &cmx_carol,
        &ecdh_carol,
        &ss_carol,
        &plaintext_carol,
    )
    .unwrap();

    let payload_dummy = crate::wallet::dummy_ml_kem_opaque_payload_1120().unwrap();
    let enc_dummy = vec![0xEEu8; 580];

    let mixed_bundle = [
        crate::wallet::OpaqueActionCiphertext {
            opaque_payload: &payload_bob,
            ephemeral_key: epk_bob,
            cmx: cmx_bob,
            ecdh_shared_secret: ecdh_bob,
            enc_ciphertext: &enc_bob,
        },
        crate::wallet::OpaqueActionCiphertext {
            opaque_payload: &payload_carol,
            ephemeral_key: epk_carol,
            cmx: cmx_carol,
            ecdh_shared_secret: ecdh_carol,
            enc_ciphertext: &enc_carol,
        },
        crate::wallet::OpaqueActionCiphertext {
            opaque_payload: &payload_dummy,
            ephemeral_key: [0xD1u8; 32],
            cmx: [0xD2u8; 32],
            ecdh_shared_secret: [0xD3u8; 32],
            enc_ciphertext: &enc_dummy,
        },
    ];

    // Non-PIR trial decryption of Bob's `tag || hint` 1,120-byte action succeeds directly!
    let bob_hits = bob_pir.trial_decrypt_bundle(&TEST_GENESIS, &mixed_bundle);
    assert_eq!(bob_hits.len(), 1);
    assert_eq!(bob_hits[0].action_index, 0);
    assert_eq!(bob_hits[0].note.plaintext, plaintext_bob);
    assert_eq!(bob_hits[0].note.kem_shared_secret, ss_bob);
    assert_eq!(bob_hits[0].note.note_key, key_bob);
    assert_eq!(
        bob_hits[0].note.discovery_metadata.as_ref().unwrap()[0..16],
        *bob_tag.as_bytes()
    );
    assert_eq!(
        bob_hits[0].note.discovery_metadata.as_ref().unwrap()[16..32],
        bob_hint
    );

    // Non-PIR trial decryption of Carol's 32-byte random filler 1,120-byte action succeeds!
    let carol_hits = carol_non_pir.trial_decrypt_bundle(&TEST_GENESIS, &mixed_bundle);
    assert_eq!(carol_hits.len(), 1);
    assert_eq!(carol_hits[0].action_index, 1);
    assert_eq!(carol_hits[0].note.plaintext, plaintext_carol);
    assert_eq!(carol_hits[0].note.kem_shared_secret, ss_carol);
    assert_eq!(carol_hits[0].note.note_key, key_carol);
    assert_eq!(carol_hits[0].note.discovery_metadata, Some(carol_filler));

    // Unrelated recipient Dave gets zero hits (dummy & others fail closed).
    assert!(
        dave_other
            .trial_decrypt_bundle(&TEST_GENESIS, &mixed_bundle)
            .is_empty()
    );

    // 3. Tampered trailing bytes (`tag`, `hint`, or filler) MUST fail closed because KDF binds
    //    the full `vOpaquePayloads[i]` bytes (`len(payload) || payload`).
    for &offset in &[0usize, 1_087, 1_088, 1_103, 1_104, 1_119] {
        let mut tampered_bob = payload_bob;
        tampered_bob[offset] ^= 0x01;
        let tampered_action = crate::wallet::OpaqueActionCiphertext {
            opaque_payload: &tampered_bob,
            ephemeral_key: epk_bob,
            cmx: cmx_bob,
            ecdh_shared_secret: ecdh_bob,
            enc_ciphertext: &enc_bob,
        };
        assert!(
            bob_pir
                .trial_decrypt_opaque_payload(&TEST_GENESIS, &tampered_action)
                .is_none(),
            "bit flip at offset {offset} must fail closed"
        );
    }

    // Truncating a 1,120-byte payload down to its 1,088-byte kem_ct MUST also fail closed because
    // the bound KDF commits to `len(payload) || payload`.
    let truncated_action = crate::wallet::OpaqueActionCiphertext {
        opaque_payload: &payload_bob[0..1_088],
        ephemeral_key: epk_bob,
        cmx: cmx_bob,
        ecdh_shared_secret: ecdh_bob,
        enc_ciphertext: &enc_bob,
    };
    assert!(
        bob_pir
            .trial_decrypt_opaque_payload(&TEST_GENESIS, &truncated_action)
            .is_none()
    );

    // Unsupported lengths (0, 1087, 1119, 1188 ZKR1, 2048), truncated encCiphertext, and
    // mixed-length bundles all fail closed cleanly without panicking.
    let reg_payload = encode_registration_action(bob_pir.ek());
    for bad_payload in [
        &[][..],
        &payload_bob[..1_087],
        &payload_bob[..1_119],
        &reg_payload[..],
        &[0x42u8; 2_048][..],
    ] {
        let bad_action = crate::wallet::OpaqueActionCiphertext {
            opaque_payload: bad_payload,
            ephemeral_key: epk_bob,
            cmx: cmx_bob,
            ecdh_shared_secret: ecdh_bob,
            enc_ciphertext: &enc_bob,
        };
        assert!(
            bob_pir
                .trial_decrypt_opaque_payload(&TEST_GENESIS, &bad_action)
                .is_none()
        );
    }
    let short_ct_action = crate::wallet::OpaqueActionCiphertext {
        opaque_payload: &ct_base,
        ephemeral_key: epk_base,
        cmx: cmx_base,
        ecdh_shared_secret: ecdh_base,
        enc_ciphertext: &[0u8; 15],
    };
    assert!(
        carol_non_pir
            .trial_decrypt_opaque_payload(&TEST_GENESIS, &short_ct_action)
            .is_none()
    );
    assert!(
        carol_non_pir
            .trial_decrypt_bundle(&TEST_GENESIS, &[action_base, mixed_bundle[0]])
            .is_empty()
    );
    assert!(carol_non_pir.trial_decrypt_bundle(&TEST_GENESIS, &[]).is_empty());
}
