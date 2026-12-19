//! Exhaustive positive-space and negative-space unit tests for `ironwood-pki-state`.

use ironwood_pki_protocol::{
    BLOCK_OPAQUE_BYTES_MAX, DATA_TABLE_ENTRIES_COUNT_MAX, DEDUP_PROBE_STEPS_MAX,
    DISCOVERY_ACTION_BYTES, EncapsulationKey, FINALITY_DEPTH_BLOCKS, KEY_BYTES,
    KeyDigest, MUTABLE_TABLES_DIFF_MAX, REGISTRATION_ACTION_BYTES, REGISTRATION_MAGIC,
    REPLAY_BLOCKS_PER_TICK_MAX, ROW_BYTES, SlotAddress, TableState, decode_row_entry,
    encode_registration_action, running_hash_initial, running_hash_update, u32_to_usize,
    verify_table_zero_padding,
};

use crate::config::{BLOCK_VALID_KEYS_MAX, DATA_TABLES_CAPACITY_UPPER_BOUND, RegistryConfig};
use crate::dedup::DedupIndex;
use crate::error::StateError;
use crate::machine::{BlockAction, RegistryStateMachine, ReplayBlock};

const TEST_GENESIS: [u8; 32] = [0x42; 32];
const TEST_SEED: (u64, u64) = (0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210);

/// Builds a deterministic FIPS-203-valid ML-KEM-768 encapsulation key from `id`.
///
/// Leaves all 768 12-bit polynomial coefficients at `0 < 3,329` and encodes `id` in the
/// unconstrained 32-byte trailing seed `rho` (`bytes[1152..1184]`).
fn make_valid_key(id: u32) -> EncapsulationKey {
    let mut raw = [0u8; KEY_BYTES as usize];
    raw[1_152..1_156].copy_from_slice(&id.to_le_bytes());
    raw[1_156..1_160].copy_from_slice(&(id.wrapping_mul(0x9e37_79b9)).to_le_bytes());
    let key = EncapsulationKey::from_bytes(raw).expect("synthetic key must satisfy FIPS 203");
    assert!(key.as_bytes()[1_152..1_156] == id.to_le_bytes());
    key
}

fn make_invalid_modulus_action(id: u32) -> [u8; REGISTRATION_ACTION_BYTES as usize] {
    let mut payload = [0u8; REGISTRATION_ACTION_BYTES as usize];
    payload[0..4].copy_from_slice(&REGISTRATION_MAGIC);
    // Encode coefficient 0 = 3,329 (0x0d01) >= ML_KEM_MODULUS_Q.
    payload[4] = 0x01;
    payload[5] = 0x0d;
    payload[1_156..1_160].copy_from_slice(&id.to_le_bytes());
    assert!(payload[0..4] == REGISTRATION_MAGIC);
    payload
}

fn make_block_hash(height: u32, fork: u8) -> [u8; 32] {
    let mut hash = [fork; 32];
    hash[0..4].copy_from_slice(&height.to_le_bytes());
    assert!(hash[0..4] == height.to_le_bytes());
    hash
}

fn make_config(activation_height: u32, tables_max: u32) -> RegistryConfig {
    let config = RegistryConfig::new("regtest", TEST_GENESIS, activation_height, tables_max)
        .with_dedup_seed(TEST_SEED);
    assert!(config.activation_height == activation_height);
    assert!(config.data_tables_capacity_max == tables_max);
    config
}

fn ingest_key_batch(
    sm: &mut RegistryStateMachine,
    height: u32,
    fork: u8,
    key_ids: &[u32],
) -> u32 {
    assert!(key_ids.len() <= u32_to_usize(BLOCK_VALID_KEYS_MAX));
    let payloads: Vec<[u8; REGISTRATION_ACTION_BYTES as usize]> = key_ids
        .iter()
        .map(|&id| encode_registration_action(&make_valid_key(id)))
        .collect();
    let actions: Vec<BlockAction<'_>> = payloads
        .iter()
        .enumerate()
        .map(|(idx, bytes)| BlockAction {
            tx_index: idx as u32,
            action_index: 0,
            opaque_bytes: bytes.as_slice(),
        })
        .collect();
    let outcome = sm
        .ingest_block(height, make_block_hash(height, fork), &actions)
        .expect("batch ingest must succeed");
    assert!(outcome.height == height);
    outcome.accepted_entries_count
}

#[test]
fn config_validation_rejects_invalid_bounds_and_generates_random_seed() {
    let empty_net = RegistryConfig::new("", TEST_GENESIS, 100, 1);
    assert!(matches!(
        RegistryStateMachine::new(empty_net),
        Err(StateError::InvalidConfig { .. })
    ));

    let zero_tables = RegistryConfig::new("mainnet", TEST_GENESIS, 100, 0);
    assert!(matches!(
        RegistryStateMachine::new(zero_tables),
        Err(StateError::InvalidConfig { .. })
    ));

    let huge_tables = RegistryConfig::new(
        "mainnet",
        TEST_GENESIS,
        100,
        DATA_TABLES_CAPACITY_UPPER_BOUND + 1,
    );
    assert!(matches!(
        RegistryStateMachine::new(huge_tables),
        Err(StateError::InvalidConfig { .. })
    ));

    let dedup_a = DedupIndex::new(64, None).expect("random seed A");
    let dedup_b = DedupIndex::new(64, None).expect("random seed B");
    assert!(dedup_a.seed() != dedup_b.seed());
}

#[test]
fn ingest_filters_mixed_actions_and_enforces_block_bounds() {
    let mut sm = RegistryStateMachine::new(make_config(100, 1)).expect("init");

    // First block strictly above activation_height must fail closed.
    assert!(matches!(
        sm.ingest_block(101, make_block_hash(101, 0), &[]),
        Err(StateError::FirstBlockAboveActivation { .. })
    ));

    // Pre-activation block 99 ignores ZKR1 actions silently while recording BlockState.
    let pre_act_payload = encode_registration_action(&make_valid_key(1));
    let pre_outcome = sm
        .ingest_block(
            99,
            make_block_hash(99, 0),
            &[BlockAction {
                tx_index: 0,
                action_index: 0,
                opaque_bytes: &pre_act_payload,
            }],
        )
        .expect("pre-activation block");
    assert!(pre_outcome.accepted_entries_count == 0);
    assert!(pre_outcome.ignored_actions_count == 1);
    assert!(sm.block_state(99).is_some());

    // Mixed activation block 100: valid, duplicate, discovery ignored, malformed len, invalid mod.
    let k1 = encode_registration_action(&make_valid_key(10));
    let k2 = encode_registration_action(&make_valid_key(20));
    let bad_mod = make_invalid_modulus_action(30);
    let short_zkr = *b"ZKR1short";
    let zkd = [0xAAu8; DISCOVERY_ACTION_BYTES as usize];

    let actions = [
        BlockAction { tx_index: 0, action_index: 0, opaque_bytes: &k1 },
        BlockAction { tx_index: 0, action_index: 1, opaque_bytes: &k1 },
        BlockAction { tx_index: 1, action_index: 0, opaque_bytes: &zkd },
        BlockAction { tx_index: 1, action_index: 1, opaque_bytes: &short_zkr },
        BlockAction { tx_index: 2, action_index: 0, opaque_bytes: &bad_mod },
        BlockAction { tx_index: 2, action_index: 1, opaque_bytes: &k2 },
    ];
    let out = sm
        .ingest_block(100, make_block_hash(100, 0), &actions)
        .expect("block 100");
    assert!(out.accepted_entries_count == 2);
    assert!(out.duplicate_entries_count == 1);
    assert!(out.ignored_actions_count == 1);
    assert!(out.malformed_actions_count == 2);

    let expected_d1 = make_valid_key(10).digest(&TEST_GENESIS);
    let expected_d2 = make_valid_key(20).digest(&TEST_GENESIS);
    let mut expected_hash = running_hash_initial();
    expected_hash = running_hash_update(&expected_hash, &expected_d1);
    expected_hash = running_hash_update(&expected_hash, &expected_d2);
    assert!(sm.running_hash() == expected_hash);
    assert!(sm.lookup_rank(&expected_d1) == Some(0));
    assert!(sm.lookup_rank(&expected_d2) == Some(1));
}

#[test]
fn ingest_rejects_oversized_block_and_non_canonical_action_order_atomically() {
    let mut sm = RegistryStateMachine::new(make_config(0, 1)).expect("init");
    let k0 = encode_registration_action(&make_valid_key(0));

    // Out-of-order (tx_index, action_index) rejected with zero mutation.
    let unordered = [
        BlockAction { tx_index: 1, action_index: 0, opaque_bytes: &k0 },
        BlockAction { tx_index: 0, action_index: 5, opaque_bytes: &k0 },
    ];
    assert!(matches!(
        sm.ingest_block(0, make_block_hash(0, 0), &unordered),
        Err(StateError::NonCanonicalActionOrder { .. })
    ));
    assert!(sm.current_height().is_none());
    assert!(sm.total_entries_count() == 0);

    // Exact BLOCK_OPAQUE_BYTES_MAX (32,768 B) succeeds; 32,769 B fails atomically.
    let payloads: Vec<[u8; REGISTRATION_ACTION_BYTES as usize]> = (0..BLOCK_VALID_KEYS_MAX)
        .map(|i| encode_registration_action(&make_valid_key(i)))
        .collect();
    let pad_bytes = u32_to_usize(
        BLOCK_OPAQUE_BYTES_MAX - BLOCK_VALID_KEYS_MAX * REGISTRATION_ACTION_BYTES,
    );
    let exact_pad = vec![0xAAu8; pad_bytes];
    let over_pad = vec![0xAAu8; pad_bytes + 1];

    let mut over_actions: Vec<BlockAction<'_>> = payloads
        .iter()
        .enumerate()
        .map(|(i, p)| BlockAction {
            tx_index: i as u32,
            action_index: 0,
            opaque_bytes: p.as_slice(),
        })
        .collect();
    over_actions.push(BlockAction {
        tx_index: BLOCK_VALID_KEYS_MAX,
        action_index: 0,
        opaque_bytes: &over_pad,
    });
    assert!(matches!(
        sm.ingest_block(0, make_block_hash(0, 0), &over_actions),
        Err(StateError::BlockOpaqueBytesExceeded { .. })
    ));
    assert!(sm.total_entries_count() == 0);

    over_actions.pop();
    over_actions.push(BlockAction {
        tx_index: BLOCK_VALID_KEYS_MAX,
        action_index: 0,
        opaque_bytes: &exact_pad,
    });
    let out = sm
        .ingest_block(0, make_block_hash(0, 0), &over_actions)
        .expect("exact 32 KiB block must succeed");
    assert!(out.accepted_entries_count == BLOCK_VALID_KEYS_MAX);
    assert!(out.ignored_actions_count == 1);

    // Non-contiguous height (skipping 1 -> 2) rejected.
    assert!(matches!(
        sm.ingest_block(2, make_block_hash(2, 0), &[]),
        Err(StateError::NonContiguousBlockHeight {
            expected_height: 1,
            actual_height: 2,
        })
    ));
}

#[test]
fn dedup_index_probe_limit_and_backward_shift_eviction_reinsertion() {
    let mut dedup = DedupIndex::new(64, Some(TEST_SEED)).expect("init dedup");
    assert!(dedup.slots_count() == 128);

    // Find 65 digests that all hash to the exact same home slot (bucket 0).
    let mut colliding = Vec::with_capacity(65);
    let mut probe_nonce: u32 = 0;
    while colliding.len() < 65 {
        let mut raw = [0u8; 32];
        raw[0..4].copy_from_slice(&probe_nonce.to_le_bytes());
        let digest = KeyDigest::from_bytes(raw);
        let mut probe_table = DedupIndex::new(64, Some(TEST_SEED)).expect("probe");
        let _ = probe_table.insert(digest, 0);
        // Check if this digest collides with the first collected digest via insertion chain.
        if colliding.is_empty() {
            colliding.push(digest);
        } else {
            // Use SipHash directly via a small check: bucket match tested by inserting all.
            let mut hasher = siphasher::sip::SipHasher24::new_with_keys(TEST_SEED.0, TEST_SEED.1);
            std::hash::Hasher::write(&mut hasher, digest.as_bytes());
            let slot = (std::hash::Hasher::finish(&hasher) as u32) & 127;
            let mut h0 = siphasher::sip::SipHasher24::new_with_keys(TEST_SEED.0, TEST_SEED.1);
            std::hash::Hasher::write(&mut h0, colliding[0].as_bytes());
            let target_slot = (std::hash::Hasher::finish(&h0) as u32) & 127;
            if slot == target_slot {
                colliding.push(digest);
            }
        }
        probe_nonce += 1;
    }

    for (rank, &digest) in colliding[0..64].iter().enumerate() {
        assert!(dedup.insert(digest, rank as u32) == Ok(true));
    }
    assert!(dedup.len() == DEDUP_PROBE_STEPS_MAX);

    // 65th colliding digest hits DEDUP_PROBE_STEPS_MAX = 64 cleanly.
    assert!(matches!(
        dedup.insert(colliding[64], 63),
        Err(StateError::DedupProbeLimitExceeded {
            probe_steps_max: DEDUP_PROBE_STEPS_MAX,
        })
    ));

    // Delete an entry from the middle of the cluster; backward shift preserves every neighbor.
    dedup.remove(&colliding[17], 17);
    assert!(dedup.len() == 63);
    assert!(dedup.get(&colliding[17]).is_none());
    for (rank, &digest) in colliding[0..64].iter().enumerate() {
        if rank != 17 {
            assert!(dedup.get(&digest) == Some(rank as u32));
        }
    }

    // Re-inserting colliding[64] now succeeds with zero tombstone accumulation!
    assert!(dedup.insert(colliding[64], 17) == Ok(true));
    assert!(dedup.get(&colliding[64]) == Some(17));
}

fn replay_fork_range(sm: &mut RegistryStateMachine, start_height: u32, end_height: u32) {
    assert!(start_height <= end_height);
    let mut next_h = start_height;
    while next_h <= end_height {
        let chunk_end = (next_h + REPLAY_BLOCKS_PER_TICK_MAX - 1).min(end_height);
        let payloads: Vec<[u8; REGISTRATION_ACTION_BYTES as usize]> = (next_h..=chunk_end)
            .map(|h| {
                let key_id = if h == 5 { 5 } else { 50_000 + h };
                encode_registration_action(&make_valid_key(key_id))
            })
            .collect();
        let actions: Vec<[BlockAction<'_>; 1]> = payloads
            .iter()
            .map(|p| {
                [BlockAction {
                    tx_index: 0,
                    action_index: 0,
                    opaque_bytes: p.as_slice(),
                }]
            })
            .collect();
        let replay_blocks: Vec<ReplayBlock<'_>> = (next_h..=chunk_end)
            .enumerate()
            .map(|(i, h)| ReplayBlock {
                height: h,
                block_hash: make_block_hash(h, 1),
                actions: &actions[i],
            })
            .collect();
        let tick = sm.replay_blocks_tick(&replay_blocks).expect("replay tick");
        assert!(tick.blocks_ingested_count == chunk_end - next_h + 1);
        next_h = chunk_end + 1;
    }
}

#[test]
fn reorg_inclusive_h_common_depth_1000_and_off_by_one_rejection() {
    let mut sm = RegistryStateMachine::new(make_config(0, 1)).expect("init");
    assert!(matches!(sm.reorg_to(0), Err(StateError::NoBlocksIngested)));

    // Ingest heights 0..=1_004 (1 key per block).
    for height in 0..=1_004u32 {
        ingest_key_batch(&mut sm, height, 0, &[height]);
    }
    assert!(sm.total_entries_count() == 1_005);

    // Off-by-one: depth 1,001 (1_004 -> 3) exceeds FINALITY_DEPTH_BLOCKS (1,000).
    assert!(matches!(
        sm.reorg_to(3),
        Err(StateError::ReorgExceedsFinalityDepth {
            reorg_depth_blocks: 1_001,
            finality_depth_blocks: FINALITY_DEPTH_BLOCKS,
        })
    ));
    assert!(sm.current_height() == Some(1_004));
    assert!(sm.total_entries_count() == 1_005);
    assert!(matches!(
        sm.reorg_to(1_005),
        Err(StateError::CommonAncestorAboveTip { .. })
    ));

    // Exact depth 1,000 (1_004 -> 4): keeps h_common = 4 INCLUSIVELY.
    let expected_at_4 = sm.block_state(4).expect("height 4 in ring");
    let reorg = sm.reorg_to(4).expect("exact depth-1000 reorg");
    assert!(reorg.reorg_depth_blocks == FINALITY_DEPTH_BLOCKS);
    assert!(reorg.total_entries_count == 5);
    assert!(reorg.evicted_entries_count == 1_000);
    assert!(reorg.running_hash == expected_at_4.running_hash);
    assert!(reorg.is_catching_up);

    // Inclusive check: key 4 survives, key 5 is evicted, ring slot 4 intact, slot 5 cleared.
    assert!(sm.lookup_rank(&make_valid_key(4).digest(&TEST_GENESIS)) == Some(4));
    assert!(sm.lookup_rank(&make_valid_key(5).digest(&TEST_GENESIS)).is_none());
    assert!(sm.block_state(4) == Some(expected_at_4));
    assert!(sm.block_state(5).is_none());
    assert!(sm.block_state(1_004).is_none());
    assert!(matches!(sm.publish_tick(), Err(StateError::CatchingUp { .. })));

    replay_fork_range(&mut sm, 5, 1_004);
    assert!(!sm.is_catching_up());
    assert!(sm.lookup_rank(&make_valid_key(5).digest(&TEST_GENESIS)) == Some(5));
    let snap = sm.publish_tick().expect("publish after catch-up");
    assert!(snap.anchor_height == 1_004);
    assert!(snap.total_entries_count == 1_005);
}

#[test]
fn replay_tick_limit_and_startup_catch_up_enforce_503_until_caught_up() {
    let mut sm = RegistryStateMachine::new(make_config(0, 1)).expect("init");
    sm.begin_catch_up(4);
    assert!(sm.is_catching_up());
    assert!(matches!(sm.publish_tick(), Err(StateError::CatchingUp { .. })));

    // Passing 257 blocks (> REPLAY_BLOCKS_PER_TICK_MAX = 256) fails closed.
    let too_many: Vec<ReplayBlock<'_>> = (0..=(REPLAY_BLOCKS_PER_TICK_MAX))
        .map(|h| ReplayBlock {
            height: h,
            block_hash: make_block_hash(h, 0),
            actions: &[],
        })
        .collect();
    assert!(matches!(
        sm.replay_blocks_tick(&too_many),
        Err(StateError::ReplayTickLimitExceeded {
            requested_blocks_count: 257,
            max_blocks_per_tick: REPLAY_BLOCKS_PER_TICK_MAX,
        })
    ));

    for h in 0..=3u32 {
        sm.ingest_block(h, make_block_hash(h, 0), &[]).expect("ingest");
        assert!(sm.is_catching_up());
    }
    sm.ingest_block(4, make_block_hash(4, 0), &[]).expect("ingest target");
    assert!(!sm.is_catching_up());
    let snap = sm.publish_tick().expect("publish empty tick at 4");
    assert!(snap.anchor_height == 4);
    assert!(snap.total_entries_count == 0);
    assert!(snap.tables().is_empty());
}

fn assert_table_entry_decodes(
    table_bytes: &[u8],
    table_entries_count: u32,
    rank_index: u32,
    expected_key_id: u32,
) {
    let addr = SlotAddress::from_rank(rank_index);
    let row_start = u32_to_usize(addr.row_index * ROW_BYTES);
    let row: &[u8; ROW_BYTES as usize] = table_bytes
        [row_start..(row_start + u32_to_usize(ROW_BYTES))]
        .try_into()
        .expect("row");
    let expected_digest = make_valid_key(expected_key_id).digest(&TEST_GENESIS);
    let decoded = decode_row_entry(row, &TEST_GENESIS, table_entries_count, addr, &expected_digest)
        .expect("decode entry");
    assert!(decoded.rank_index == rank_index);
    assert!(decoded.digest == expected_digest);
}

#[test]
fn table_boundary_crossing_24575_to_24576_and_reorg_reopen() {
    let mut sm = RegistryStateMachine::new(make_config(0, 2)).expect("init");

    // Fill 24,575 entries (910 * 27 = 24,570 + 5 at height 910).
    let mut next_key: u32 = 0;
    for height in 0..910u32 {
        let ids: Vec<u32> = (next_key..(next_key + 27)).collect();
        next_key += 27;
        assert!(ingest_key_batch(&mut sm, height, 0, &ids) == 27);
    }
    let five: Vec<u32> = (next_key..(next_key + 5)).collect();
    next_key += 5;
    ingest_key_batch(&mut sm, 910, 0, &five);
    sm.ingest_block(911, make_block_hash(911, 0), &[]).expect("911");
    sm.ingest_block(912, make_block_hash(912, 0), &[]).expect("912");
    assert!(sm.total_entries_count() == DATA_TABLE_ENTRIES_COUNT_MAX - 1);

    let snap_912 = sm.publish_tick().expect("tick 912").clone();
    assert!(snap_912.tables().len() == 1);
    assert!(snap_912.tables()[0].entries_count == 24_575);
    assert!(snap_912.tables()[0].state == TableState::Open);
    assert!(snap_912.dirty_tables_count == 1);

    // Block 913 crosses 24,575 -> 24,576 (closes table 0) -> 24,577 (opens table 1).
    let cross_ids = [next_key, next_key + 1];
    ingest_key_batch(&mut sm, 913, 0, &cross_ids);
    for h in 914..=916u32 {
        sm.ingest_block(h, make_block_hash(h, 0), &[]).expect("advance");
    }
    assert!(sm.table_close_height(0) == Some(913));
    assert!(sm.table_close_height(1).is_none());

    let snap_916 = sm.publish_tick().expect("tick 916").clone();
    assert!(snap_916.dirty_tables_count == MUTABLE_TABLES_DIFF_MAX);
    assert!(snap_916.tables().len() == 2);
    assert!(snap_916.tables()[0].state == TableState::Closed);
    assert!(snap_916.tables()[0].close_height == Some(913));
    assert!(snap_916.tables()[1].entries_count == 1);
    assert!(snap_916.tables()[1].state == TableState::Open);

    let prev_bytes = sm.snapshot_table_bytes(&snap_912, 0).expect("prev table 0");
    let curr_t0 = sm.snapshot_table_bytes(&snap_916, 0).expect("active table 0");
    let curr_t1 = sm.snapshot_table_bytes(&snap_916, 1).expect("active table 1");
    assert!(verify_table_zero_padding(prev_bytes, 24_575).is_ok());
    assert!(verify_table_zero_padding(curr_t0, 24_576).is_ok());
    assert!(verify_table_zero_padding(curr_t1, 1).is_ok());
    assert_table_entry_decodes(curr_t0, 24_576, 24_575, cross_ids[0]);
    assert_table_entry_decodes(curr_t1, 1, 24_576, cross_ids[1]);

    // Reorg back to 912 reopens unfinalized closed table 0 and drops table 1.
    sm.reorg_to(912).expect("reorg across table boundary");
    assert!(sm.total_entries_count() == 24_575);
    assert!(sm.table_close_height(0).is_none());
    assert!(sm.table_state(0) == Some(TableState::Open));
    assert!(sm.table_state(1).is_none());
}

#[test]
fn finality_immutability_at_1000_blocks_and_quiet_tick_reuse() {
    let mut sm = RegistryStateMachine::new(make_config(0, 2)).expect("init");

    // Fill table 0 across heights 0..=910 (910 * 27 = 24,570 + 6 at height 910 = 24,576).
    let mut next_key: u32 = 0;
    for height in 0..910u32 {
        let ids: Vec<u32> = (next_key..(next_key + 27)).collect();
        next_key += 27;
        ingest_key_batch(&mut sm, height, 0, &ids);
    }
    let last_six: Vec<u32> = (next_key..(next_key + 6)).collect();
    ingest_key_batch(&mut sm, 910, 0, &last_six);
    assert!(sm.total_entries_count() == DATA_TABLE_ENTRIES_COUNT_MAX);
    assert!(sm.table_close_height(0) == Some(910));

    // Advance to tick 912 (Closed) and publish.
    sm.ingest_block(911, make_block_hash(911, 0), &[]).expect("911");
    sm.ingest_block(912, make_block_hash(912, 0), &[]).expect("912");
    let snap_closed = sm.publish_tick().expect("tick 912").clone();
    assert!(snap_closed.tables()[0].state == TableState::Closed);
    let closed_sha = snap_closed.tables()[0].rows_sha256;
    let closed_slot = snap_closed.tables()[0].buffer_slot();

    // Advance to height 1,908 (910 + 998 < 1,910): still Closed, quiet tick reuses buffer.
    for h in 913..=1_908u32 {
        sm.ingest_block(h, make_block_hash(h, 0), &[]).expect("advance");
    }
    let snap_pre_final = sm.publish_tick().expect("tick 1908").clone();
    assert!(snap_pre_final.tables()[0].state == TableState::Closed);
    assert!(!snap_pre_final.tables()[0].rebuilt_on_tick);
    assert!(snap_pre_final.tables()[0].rows_sha256 == closed_sha);
    assert!(snap_pre_final.tables()[0].buffer_slot() == closed_slot);

    // Advance to tick 1,912 (910 + 1,000 = 1,910 <= 1,912): transitions to Final with zero rebuild!
    for h in 1_909..=1_912u32 {
        sm.ingest_block(h, make_block_hash(h, 0), &[]).expect("advance");
    }
    let snap_final = sm.publish_tick().expect("tick 1912").clone();
    assert!(snap_final.tables()[0].state == TableState::Final);
    assert!(!snap_final.tables()[0].rebuilt_on_tick);
    assert!(snap_final.tables()[0].rows_sha256 == closed_sha);
    assert!(snap_final.dirty_tables_count == 0);

    // Chained reorg attempt (1,912 -> 1,400 -> 909) MUST reject violating finalized table 0!
    sm.reorg_to(1_400).expect("valid depth-512 reorg above close_height 910");
    assert!(matches!(
        sm.reorg_to(909),
        Err(StateError::ReorgViolatesFinality {
            common_ancestor_height: 909,
            finalized_table_index: 0,
            close_height: 910,
        })
    ));
    assert!(sm.current_height() == Some(1_400));
    assert!(sm.table_close_height(0) == Some(910));
}

#[test]
fn capacity_exceeded_is_atomic_and_non_tick_heights_rejected() {
    let mut sm = RegistryStateMachine::new(make_config(0, 1)).expect("init");
    let mut next_key: u32 = 0;
    for height in 0..910u32 {
        let ids: Vec<u32> = (next_key..(next_key + 27)).collect();
        next_key += 27;
        ingest_key_batch(&mut sm, height, 0, &ids);
    }
    let last_six: Vec<u32> = (next_key..(next_key + 6)).collect();
    next_key += 6;
    ingest_key_batch(&mut sm, 910, 0, &last_six);
    assert!(sm.total_entries_count() == sm.entries_capacity_max());

    // Height 910 is not a 4-block publish tick (910 % 4 == 2).
    assert!(!sm.can_publish_tick());
    assert!(matches!(
        sm.publish_tick(),
        Err(StateError::NotAtPublishTick {
            current_height: Some(910),
            activation_height: 0,
        })
    ));

    // One more unique key exceeds capacity (24,576) and fails atomically.
    let overflow_payload = encode_registration_action(&make_valid_key(next_key));
    let res = sm.ingest_block(
        911,
        make_block_hash(911, 0),
        &[BlockAction {
            tx_index: 0,
            action_index: 0,
            opaque_bytes: &overflow_payload,
        }],
    );
    assert!(matches!(
        res,
        Err(StateError::CapacityExceeded {
            required_entries_count: 24_577,
            capacity_entries_max: 24_576,
        })
    ));
    assert!(sm.current_height() == Some(910));
    assert!(sm.total_entries_count() == DATA_TABLE_ENTRIES_COUNT_MAX);
}

#[test]
fn incremental_append_and_reorg_replay_match_fresh_genesis_build_byte_for_byte() {
    let mut sm_inc = RegistryStateMachine::new(make_config(0, 1)).expect("init inc");
    let mut sm_fresh = RegistryStateMachine::new(make_config(0, 1)).expect("init fresh");

    // Incremental publisher ingests blocks 0..=8 with ticks at 0, 4, 8, then reorgs to 2.
    for h in 0..=8u32 {
        ingest_key_batch(&mut sm_inc, h, 0, &[h * 10, h * 10 + 1]);
        if h % 4 == 0 {
            let _ = sm_inc.publish_tick().expect("tick");
        }
    }
    sm_inc.reorg_to(2).expect("reorg to 2");

    // Replacement fork on heights 3..=8 reuses one evicted key (30) plus fresh keys.
    for h in 3..=8u32 {
        ingest_key_batch(&mut sm_inc, h, 1, &[30 + h, 1_000 + h]);
    }
    let snap_inc = sm_inc.publish_tick().expect("inc tick 8").clone();

    // Fresh publisher replays only the final canonical chain 0..=2 (fork 0) + 3..=8 (fork 1).
    for h in 0..=2u32 {
        ingest_key_batch(&mut sm_fresh, h, 0, &[h * 10, h * 10 + 1]);
    }
    for h in 3..=8u32 {
        ingest_key_batch(&mut sm_fresh, h, 1, &[30 + h, 1_000 + h]);
    }
    let snap_fresh = sm_fresh.publish_tick().expect("fresh tick 8").clone();

    assert!(snap_inc.total_entries_count == snap_fresh.total_entries_count);
    assert!(snap_inc.running_hash == snap_fresh.running_hash);
    assert!(snap_inc.anchor_hash == snap_fresh.anchor_hash);
    assert!(snap_inc.tables().len() == 1);
    assert!(snap_inc.tables()[0].rows_sha256 == snap_fresh.tables()[0].rows_sha256);
    assert!(
        sm_inc.snapshot_table_bytes(&snap_inc, 0) == sm_fresh.snapshot_table_bytes(&snap_fresh, 0)
    );
}

#[test]
fn begin_catch_up_is_monotonic_and_never_lowers_reorg_or_active_target() {
    let mut sm = RegistryStateMachine::new(make_config(0, 1)).expect("init");
    for h in 0..=8u32 {
        ingest_key_batch(&mut sm, h, 0, &[h]);
    }
    let snap_8 = sm.publish_tick().expect("tick 8").clone();
    assert!(snap_8.anchor_height == 8);

    // Reorg from 8 down to 4 sets catch_up_target_height = Some(8).
    sm.reorg_to(4).expect("reorg to 4");
    assert!(sm.is_catching_up());
    assert!(sm.catch_up_target_height() == Some(8));

    // Attempting to lower the catch-up target to 4 or 6 MUST keep target at 8.
    sm.begin_catch_up(4);
    assert!(sm.is_catching_up());
    assert!(sm.catch_up_target_height() == Some(8));
    sm.begin_catch_up(6);
    assert!(sm.catch_up_target_height() == Some(8));
    assert!(matches!(sm.publish_tick(), Err(StateError::CatchingUp { .. })));

    // Raising the target to 12 succeeds and cannot be lowered back to 8.
    sm.begin_catch_up(12);
    assert!(sm.catch_up_target_height() == Some(12));
    sm.begin_catch_up(8);
    assert!(sm.catch_up_target_height() == Some(12));

    for h in 5..=11u32 {
        ingest_key_batch(&mut sm, h, 1, &[1_000 + h]);
        assert!(sm.is_catching_up());
    }
    ingest_key_batch(&mut sm, 12, 1, &[1_012]);
    assert!(!sm.is_catching_up());
    assert!(sm.publish_tick().expect("tick 12").anchor_height == 12);
}

#[test]
fn nu9_registration_block_uses_zip218_budget_atomically() {
    let mut sm = RegistryStateMachine::new(make_config(256, 1)).unwrap();
    let data: Vec<_> = (0..331)
        .map(|id| encode_registration_action(&make_valid_key(id)))
        .collect();
    let actions: Vec<_> = data
        .iter()
        .enumerate()
        .map(|(i, entry)| BlockAction {
            tx_index: 1 + i as u32 / 8,
            action_index: i as u32 % 8,
            opaque_bytes: entry,
        })
        .collect();
    for bytes in [&[][..], &[0; 2049]] {
        let invalid = BlockAction {
            tx_index: 1,
            action_index: 0,
            opaque_bytes: bytes,
        };
        assert!(matches!(
            sm.ingest_nu9_block(256, [1; 32], &[invalid]),
            Err(StateError::InvalidDeliveryBounds)
        ));
    }
    assert!(sm.ingest_nu9_block(256, [1; 32], &actions).is_err());
    assert_eq!(sm.current_height(), None);
    let outcome = sm.ingest_nu9_block(256, [1; 32], &actions[..330]).unwrap();
    assert_eq!(outcome.accepted_entries_count, 330);
    assert_eq!(sm.publish_tick().unwrap().total_entries_count, 330);
}
