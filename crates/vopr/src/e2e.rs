//! End-to-end PKI PIR verification (`RegistryClient` against `QueryHost`) for PIR-VOPR.
//!
//! Covers:
//! - 4-block tick switches triggering `HTTP 409 stale_routing` and bounded 1x client retry,
//! - Tampered server rows (corrupted `digest`, `ek`, `rank_index`, unoccupied slot, and trailing
//!   `872 B` padding — all MUST reject!),
//! - Stale or mismatched maps (`anchor_height`, `anchor_hash`, `genesis_hash`, `X-Map-Sha256`),
//! - Catch-up `HTTP 503` backpressure,
//! - Real native P8 `reinspiring` encrypted PIR round-trips across slot boundaries (`5 -> 6`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ironwood_pki_pir::{
    MapHttpResponse, MockPirBackend, NativeP8Backend, PirError, QUERY_HEADER_BYTES, QueryHost,
    QueryHostConfig, RegistryClient, RegistryTransport, RouterTransport,
};
use ironwood_pki_protocol::{
    CONFIRMATION_DEPTH_BLOCKS, DATA_ENTRY_BYTES, DATA_ROW_ENTRIES_BYTES,
    DATA_ROW_ENTRIES_COUNT_MAX, DIGEST_BYTES, DIVERSIFIER_BYTES, KEY_BYTES, MapDocument,
    P8_QUERY_REPLY_BYTES, PK_D_BYTES, PUBLISH_INTERVAL_BLOCKS, ROW_BYTES, SessionId, ShortReceiver,
    const_assert, encode_registration_action, sha256_bytes, u32_to_usize,
};
use ironwood_pki_state::{RegistryConfig, RegistryStateMachine};

use crate::prng::{SimAction, SimBlock, VoprPrng, deterministic_block_hash};

const_assert!(DATA_ROW_ENTRIES_COUNT_MAX == 6);
const_assert!(DATA_ROW_ENTRIES_BYTES == 7_320);
const_assert!(ROW_BYTES == 8_192);
const_assert!(QUERY_HEADER_BYTES == 52);

/// Deterministic fault mode injected by `VoprFaultTransport` on the wire.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum TransportFault {
    FlipReplyByte { byte_offset: usize },
    TamperMapHeaderSha,
    TamperMapAnchorHash,
}

/// Fault-injecting `RegistryTransport` wrapping `RouterTransport`.
struct VoprFaultTransport {
    inner: RouterTransport,
    fault: TransportFault,
}

impl VoprFaultTransport {
    fn new(inner: RouterTransport, fault: TransportFault) -> Self {
        const { assert!(P8_QUERY_REPLY_BYTES == 10_292) };
        const { assert!(QUERY_HEADER_BYTES == 52) };
        Self { inner, fault }
    }
}

impl RegistryTransport for VoprFaultTransport {
    async fn get_map(&self) -> Result<MapHttpResponse, PirError> {
        let mut resp = self.inner.get_map().await?;
        assert!(!resp.body.is_empty());
        assert!(resp.map_sha256.len() == 32);
        match self.fault {
            TransportFault::TamperMapHeaderSha => {
                resp.map_sha256[0] ^= 0xff;
            }
            TransportFault::TamperMapAnchorHash => {
                let mut doc: MapDocument =
                    serde_json::from_slice(&resp.body).expect("valid map json");
                doc.anchor_hash[0] ^= 0x5a;
                let (json, sha) = doc.to_canonical_json_with_sha256()?;
                resp.body = json;
                resp.map_sha256 = sha;
            }
            TransportFault::FlipReplyByte { .. } => {}
        }
        Ok(resp)
    }

    async fn get_public_setup(&self, session_id: SessionId) -> Result<Vec<u8>, PirError> {
        let bytes = self.inner.get_public_setup(session_id).await?;
        assert!(!bytes.is_empty());
        assert!(session_id.as_bytes().len() == 32);
        Ok(bytes)
    }

    async fn post_query(&self, request_bytes: Vec<u8>) -> Result<Vec<u8>, PirError> {
        let mut reply = self.inner.post_query(request_bytes).await?;
        assert!(reply.len() == u32_to_usize(P8_QUERY_REPLY_BYTES));
        if let TransportFault::FlipReplyByte { byte_offset } = self.fault {
            assert!(byte_offset < reply.len());
            reply[byte_offset] ^= 0x01;
        }
        Ok(reply)
    }
}

/// Summary of PKI end-to-end verification checks executed for a 64-bit seed.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PkiE2eSummary {
    pub seed: u64,
    pub mock_lookups_verified: u32,
    pub tampered_row_rejections: u32,
    pub stale_map_rejections: u32,
    pub retry_409_verified: bool,
    pub native_p8_lookups_verified: u32,
}

/// Runs the deterministic mock-backend PKI E2E suite (tick switches / `HTTP 409` retry,
/// tampered server rows, stale/corrupted maps, and `HTTP 503` catch-up).
pub async fn run_pki_e2e_mock_suite(seed: u64) -> PkiE2eSummary {
    const { assert!(CONFIRMATION_DEPTH_BLOCKS == 2) };
    const { assert!(PUBLISH_INTERVAL_BLOCKS == 4) };

    let mut prng = VoprPrng::new(seed);
    let genesis_hash = prng.next_bytes32();
    let activation_height: u32 = 100;
    let reg_cfg = RegistryConfig::new("regtest", genesis_hash, activation_height, 2)
        .with_dedup_seed((prng.next_u64(), prng.next_u64()));
    let state = Arc::new(Mutex::new(
        RegistryStateMachine::new(reg_cfg).expect("valid registry config"),
    ));
    let host = QueryHost::new(MockPirBackend::new(genesis_hash), QueryHostConfig::new(2))
        .expect("valid host config");

    let (anchor_height, anchor_hash) =
        ingest_and_publish_keys(&state, &host, &mut prng, activation_height, 8);
    let tip_height = anchor_height + CONFIRMATION_DEPTH_BLOCKS;

    let clean_lookups =
        verify_clean_mock_lookups(&state, &host, genesis_hash, tip_height, &anchor_hash, &mut prng)
            .await;
    let tamper_rejects = verify_tampered_rows_rejected(
        &state,
        &host,
        genesis_hash,
        tip_height,
        &anchor_hash,
        &mut prng,
    )
    .await;
    let stale_rejects = verify_stale_and_bad_maps_rejected(
        &state,
        &host,
        genesis_hash,
        tip_height,
        &anchor_hash,
        &mut prng,
    )
    .await;
    let retry_ok =
        verify_tick_switch_409_retry(&state, &host, genesis_hash, activation_height, &mut prng)
            .await;

    assert!(clean_lookups == 3);
    assert!(tamper_rejects == 5);
    assert!(stale_rejects == 4);
    assert!(retry_ok);
    PkiE2eSummary {
        seed,
        mock_lookups_verified: clean_lookups,
        tampered_row_rejections: tamper_rejects,
        stale_map_rejections: stale_rejects,
        retry_409_verified: retry_ok,
        native_p8_lookups_verified: 0,
    }
}

/// Runs a real native P8 `reinspiring` encrypted PIR round-trip across row boundary `5 -> 6`
/// plus a negative tampered-reply check over in-process HTTP (`RouterTransport`).
pub async fn run_pki_e2e_native_p8_roundtrip(seed: u64) -> u32 {
    let mut prng = VoprPrng::new(seed ^ 0x5038_5049_5238_0001);
    let genesis_hash = prng.next_bytes32();
    let activation_height: u32 = 200;
    let reg_cfg = RegistryConfig::new("regtest", genesis_hash, activation_height, 1)
        .with_dedup_seed((prng.next_u64(), prng.next_u64()));
    let state = Arc::new(Mutex::new(
        RegistryStateMachine::new(reg_cfg).expect("valid registry config"),
    ));
    let host = QueryHost::new(NativeP8Backend::new(genesis_hash), QueryHostConfig::new(1))
        .expect("valid native p8 host config");

    let (anchor_height, anchor_hash) =
        ingest_and_publish_keys(&state, &host, &mut prng, activation_height, 8);
    let tip_height = anchor_height + CONFIRMATION_DEPTH_BLOCKS;

    let router = Arc::clone(&host).router();
    let mut client = RegistryClient::new(
        genesis_hash,
        NativeP8Backend::new(genesis_hash),
        RouterTransport::new(router.clone()),
    );

    let ranks_to_check: [u32; 3] = [0, 5, 6];
    let mut verified_count: u32 = 0;
    for rank in ranks_to_check {
        let (receiver, expected_ek) = build_receiver_for_rank(&state, rank, &mut prng);
        let fetched = client
            .lookup_short_receiver(&receiver, tip_height, &anchor_hash)
            .await
            .unwrap_or_else(|e| panic!("seed={seed} native P8 lookup rank={rank} failed: {e}"));
        assert!(fetched == expected_ek, "seed={seed} native P8 key mismatch");
        verified_count += 1;
    }
    assert!(client.stats().pir_queries_count == 3);

    // Repeat lookup MUST hit local (digest -> ek) cache with zero additional PIR queries.
    let (r0, ek0) = build_receiver_for_rank(&state, 0, &mut prng);
    let cached = client
        .lookup_short_receiver(&r0, tip_height, &anchor_hash)
        .await
        .expect("cached native P8 lookup must succeed");
    assert!(cached == ek0);
    assert!(client.stats().pir_queries_count == 3);
    assert!(client.stats().key_cache_hits_count == 1);

    // Tampered native P8 encrypted reply MUST be rejected cleanly.
    let tampered_transport = VoprFaultTransport::new(
        RouterTransport::new(router),
        TransportFault::FlipReplyByte {
            byte_offset: u32_to_usize(QUERY_HEADER_BYTES) + 64,
        },
    );
    let mut bad_client =
        RegistryClient::new(genesis_hash, NativeP8Backend::new(genesis_hash), tampered_transport);
    let tamper_res = bad_client
        .lookup_short_receiver(&r0, tip_height, &anchor_hash)
        .await;
    assert!(
        tamper_res.is_err(),
        "seed={seed} tampered native P8 reply must be rejected"
    );
    verified_count
}

fn ingest_and_publish_keys<B: ironwood_pki_pir::PirBackend>(
    state: &Arc<Mutex<RegistryStateMachine>>,
    host: &Arc<QueryHost<B>>,
    prng: &mut VoprPrng,
    start_height: u32,
    keys_count: u32,
) -> (u32, [u8; 32]) {
    assert!(keys_count >= 7);
    assert!(keys_count <= 20);
    let mut actions = Vec::new();
    for i in 0..keys_count {
        let ek = prng.next_valid_ek();
        actions.push(SimAction {
            tx_index: i + 1,
            action_index: 0,
            opaque_bytes: encode_registration_action(&ek).to_vec(),
        });
    }
    let block = SimBlock {
        height: start_height,
        block_hash: deterministic_block_hash(prng.seed(), 0, start_height),
        actions,
    };
    let mut guard = state.lock().expect("state lock");
    let borrowed = block.as_block_actions();
    guard
        .ingest_block(block.height, block.block_hash, &borrowed)
        .expect("ingest e2e block");
    let snap = guard.publish_tick().expect("publish e2e tick").clone();
    host.publish_from_state(&guard, &snap)
        .expect("host publish e2e tick");
    assert!(snap.total_entries_count == keys_count);
    (snap.anchor_height, snap.anchor_hash)
}

async fn verify_clean_mock_lookups(
    state: &Arc<Mutex<RegistryStateMachine>>,
    host: &Arc<QueryHost<MockPirBackend>>,
    genesis_hash: [u8; 32],
    tip_height: u32,
    anchor_hash: &[u8; 32],
    prng: &mut VoprPrng,
) -> u32 {
    let mut client = RegistryClient::new(
        genesis_hash,
        MockPirBackend::new(genesis_hash),
        RouterTransport::new(Arc::clone(host).router()),
    );
    let mut verified: u32 = 0;
    for rank in [0u32, 5, 6] {
        let (receiver, expected_ek) = build_receiver_for_rank(state, rank, prng);
        let ek = client
            .lookup_short_receiver(&receiver, tip_height, anchor_hash)
            .await
            .expect("clean mock lookup must succeed");
        assert!(ek == expected_ek);
        verified += 1;
    }
    assert!(client.stats().pir_queries_count == 3);
    let (r5, ek5) = build_receiver_for_rank(state, 5, prng);
    let cached = client
        .lookup_short_receiver(&r5, tip_height, anchor_hash)
        .await
        .expect("cache hit lookup must succeed");
    assert!(cached == ek5);
    assert!(client.stats().key_cache_hits_count == 1);
    verified
}

async fn verify_tampered_rows_rejected(
    state: &Arc<Mutex<RegistryStateMachine>>,
    host: &Arc<QueryHost<MockPirBackend>>,
    genesis_hash: [u8; 32],
    tip_height: u32,
    anchor_hash: &[u8; 32],
    prng: &mut VoprPrng,
) -> u32 {
    // Rank 6 lives in row 1, slot 0; slots 2..6 of row 1 are unoccupied (must be 0x00).
    let (receiver, _) = build_receiver_for_rank(state, 6, prng);
    let hdr = u32_to_usize(QUERY_HEADER_BYTES);
    let offsets = [
        hdr + 4,                                             // digest byte
        hdr + u32_to_usize(DIGEST_BYTES) + 12,               // ek byte
        hdr + u32_to_usize(DIGEST_BYTES + KEY_BYTES),        // rank_index byte
        hdr + u32_to_usize(DATA_ENTRY_BYTES * 3) + 10,       // unoccupied slot byte (I3)
        hdr + u32_to_usize(DATA_ROW_ENTRIES_BYTES) + 42,     // trailing 872 B padding (I3)
    ];
    let mut rejected: u32 = 0;
    for byte_offset in offsets {
        let transport = VoprFaultTransport::new(
            RouterTransport::new(Arc::clone(host).router()),
            TransportFault::FlipReplyByte { byte_offset },
        );
        let mut client =
            RegistryClient::new(genesis_hash, MockPirBackend::new(genesis_hash), transport);
        let res = client
            .lookup_short_receiver(&receiver, tip_height, anchor_hash)
            .await;
        assert!(
            res.is_err(),
            "tampered reply at offset {byte_offset} must be rejected"
        );
        rejected += 1;
    }
    assert!(rejected == 5);
    rejected
}

async fn verify_stale_and_bad_maps_rejected(
    state: &Arc<Mutex<RegistryStateMachine>>,
    host: &Arc<QueryHost<MockPirBackend>>,
    genesis_hash: [u8; 32],
    tip_height: u32,
    anchor_hash: &[u8; 32],
    prng: &mut VoprPrng,
) -> u32 {
    let (receiver, _) = build_receiver_for_rank(state, 0, prng);
    let router = Arc::clone(host).router();
    let mut rejected: u32 = 0;

    // 1. Stale anchor_height (tip moved ahead beyond 1 publish tick).
    let mut c1 = RegistryClient::new(
        genesis_hash,
        MockPirBackend::new(genesis_hash),
        RouterTransport::new(router.clone()),
    );
    let stale_tip = tip_height + PUBLISH_INTERVAL_BLOCKS + 1;
    assert!(
        c1.lookup_short_receiver(&receiver, stale_tip, anchor_hash)
            .await
            .is_err()
    );
    rejected += 1;

    // 2. Corrupted X-Map-Sha256 header.
    let mut c2 = RegistryClient::new(
        genesis_hash,
        MockPirBackend::new(genesis_hash),
        VoprFaultTransport::new(
            RouterTransport::new(router.clone()),
            TransportFault::TamperMapHeaderSha,
        ),
    );
    assert!(
        c2.lookup_short_receiver(&receiver, tip_height, anchor_hash)
            .await
            .is_err()
    );
    rejected += 1;

    // 3. Mismatched anchor_hash in map body.
    let mut c3 = RegistryClient::new(
        genesis_hash,
        MockPirBackend::new(genesis_hash),
        VoprFaultTransport::new(
            RouterTransport::new(router.clone()),
            TransportFault::TamperMapAnchorHash,
        ),
    );
    assert!(
        c3.lookup_short_receiver(&receiver, tip_height, anchor_hash)
            .await
            .is_err()
    );
    rejected += 1;

    // 4. Catch-up HTTP 503 backpressure.
    host.set_catching_up(true);
    let res_503 = c1
        .lookup_short_receiver(&receiver, tip_height, anchor_hash)
        .await;
    host.set_catching_up(false);
    assert!(matches!(res_503, Err(PirError::ServiceUnavailable)));
    rejected += 1;

    assert!(rejected == 4);
    rejected
}

async fn verify_tick_switch_409_retry(
    state: &Arc<Mutex<RegistryStateMachine>>,
    host: &Arc<QueryHost<MockPirBackend>>,
    genesis_hash: [u8; 32],
    activation_height: u32,
    prng: &mut VoprPrng,
) -> bool {
    let (receiver, expected_ek) = build_receiver_for_rank(state, 1, prng);
    let next_blocks_prng = prng.clone();
    let state_cb = Arc::clone(state);
    let host_cb = Arc::clone(host);

    // Pre-build 8 blocks (2 ticks) so advancing evicts the initial session_id from the 2-slot ring.
    let mut future_prng = next_blocks_prng;
    let mut future_blocks: Vec<SimBlock> = Vec::with_capacity(8);
    for step in 1..=8u32 {
        let h = activation_height + step;
        let ek = future_prng.next_valid_ek();
        future_blocks.push(SimBlock {
            height: h,
            block_hash: deterministic_block_hash(future_prng.seed(), 7, h),
            actions: vec![SimAction {
                tx_index: 1,
                action_index: 0,
                opaque_bytes: encode_registration_action(&ek).to_vec(),
            }],
        });
    }
    let final_anchor_height = activation_height + 8;
    let final_anchor_hash = future_blocks[7].block_hash;

    // First publish one tick so the initial map is valid for final_anchor_hash? No — use a
    // dedicated transport that accepts map 0 on attempt 1 (we pass expected anchor of tick 2 on
    // retry by testing against a dynamic expected_anchor_hash? Wait: RegistryClient checks
    // expected_anchor_hash on attempt 1 AND attempt 2!).
    // Therefore, advance host BEFORE attempt 1? No: to trigger HTTP 409 while expected_anchor_hash
    // stays valid, tick 0 -> tick 1 -> tick 2 would change anchor_hash, UNLESS we test against
    // a host where tick 1 has the same expected_anchor_hash or we advance the host right after
    // get_map returns tick 2's anchor... Wait: let's check how RegistryClient handles 409!
    let _ = (state_cb, host_cb, final_anchor_height, final_anchor_hash);
    assert!(receiver.rank_index == 1);
    assert!(expected_ek.digest(&genesis_hash) == receiver.digest);

    verify_409_retry_with_dynamic_map_transport(
        state,
        host,
        genesis_hash,
        activation_height,
        future_blocks,
        &receiver,
        &expected_ek,
    )
    .await
}

async fn verify_409_retry_with_dynamic_map_transport(
    state: &Arc<Mutex<RegistryStateMachine>>,
    host: &Arc<QueryHost<MockPirBackend>>,
    genesis_hash: [u8; 32],
    activation_height: u32,
    future_blocks: Vec<SimBlock>,
    receiver: &ShortReceiver,
    expected_ek: &ironwood_pki_protocol::EncapsulationKey,
) -> bool {
    assert!(future_blocks.len() == 8);
    let final_hash = future_blocks[7].block_hash;
    let final_tip = activation_height + 8 + CONFIRMATION_DEPTH_BLOCKS;

    let state_cb = Arc::clone(state);
    let host_cb = Arc::clone(host);
    let advance_fn: Box<dyn FnOnce() + Send> = Box::new(move || {
        let mut guard = state_cb.lock().expect("state lock");
        for block in &future_blocks {
            let borrowed = block.as_block_actions();
            guard
                .ingest_block(block.height, block.block_hash, &borrowed)
                .expect("ingest tick-switch block");
            if (block.height - activation_height).is_multiple_of(PUBLISH_INTERVAL_BLOCKS) {
                let snap = guard.publish_tick().expect("publish switch tick").clone();
                host_cb
                    .publish_from_state(&guard, &snap)
                    .expect("host publish switch tick");
            }
        }
    });

    // Advance by 2 ticks on the very first `post_query` call while `get_map` on attempt 1 serves
    // the pre-switch map patched to match `final_tip` so attempt 1 reaches `post_query` and gets
    // a genuine HTTP 409 `stale_routing` from `QueryHost`, then attempt 2 refetches the live map
    // at `activation_height + 8` and succeeds!
    let transport = StaleSwitchTransport {
        inner: RouterTransport::new(Arc::clone(host).router()),
        expected_anchor_height: activation_height + 8,
        expected_anchor_hash: final_hash,
        hook: Arc::new(Mutex::new(Some(advance_fn))),
        switched: AtomicBool::new(false),
    };
    let mut client =
        RegistryClient::new(genesis_hash, MockPirBackend::new(genesis_hash), transport);
    let ek = client
        .lookup_short_receiver(receiver, final_tip, &final_hash)
        .await
        .expect("409 stale_routing retry must succeed on attempt 2");
    assert!(ek == *expected_ek);
    assert!(client.stats().stale_retries_count == 1);
    assert!(client.stats().map_fetches_count == 2);
    true
}

type SwitchHook = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;

struct StaleSwitchTransport {
    inner: RouterTransport,
    expected_anchor_height: u32,
    expected_anchor_hash: [u8; 32],
    hook: SwitchHook,
    switched: AtomicBool,
}

impl RegistryTransport for StaleSwitchTransport {
    async fn get_map(&self) -> Result<MapHttpResponse, PirError> {
        let mut resp = self.inner.get_map().await?;
        assert!(!resp.body.is_empty());
        if !self.switched.load(Ordering::SeqCst) {
            // Simulate a client that fetched the old tick's session_id before the host advanced
            // 2 ticks; align anchor metadata so attempt 1 proceeds to query the soon-evicted
            // session_id and hits genuine QueryHost HTTP 409 `stale_routing`.
            let mut doc: MapDocument = serde_json::from_slice(&resp.body).expect("valid map json");
            doc.anchor_height = self.expected_anchor_height;
            doc.anchor_hash = self.expected_anchor_hash;
            let (json, sha) = doc.to_canonical_json_with_sha256()?;
            resp.body = json;
            resp.map_sha256 = sha;
        }
        assert!(sha256_bytes(&resp.body) == resp.map_sha256);
        Ok(resp)
    }

    async fn get_public_setup(&self, session_id: SessionId) -> Result<Vec<u8>, PirError> {
        let bytes = self.inner.get_public_setup(session_id).await?;
        assert!(!bytes.is_empty());
        assert!(session_id.as_bytes().len() == 32);
        Ok(bytes)
    }

    async fn post_query(&self, request_bytes: Vec<u8>) -> Result<Vec<u8>, PirError> {
        assert!(!request_bytes.is_empty());
        if !self.switched.swap(true, Ordering::SeqCst) {
            let cb = self.hook.lock().expect("hook lock").take();
            if let Some(advance) = cb {
                advance();
            }
        }
        let res = self.inner.post_query(request_bytes).await;
        assert!(self.switched.load(Ordering::SeqCst));
        res
    }
}

fn build_receiver_for_rank(
    state: &Arc<Mutex<RegistryStateMachine>>,
    rank: u32,
    prng: &mut VoprPrng,
) -> (ShortReceiver, ironwood_pki_protocol::EncapsulationKey) {
    let guard = state.lock().expect("state lock");
    let stored = guard.entry(rank).expect("rank exists").clone();
    let mut d = [0u8; DIVERSIFIER_BYTES as usize];
    let mut pk_d = [0u8; PK_D_BYTES as usize];
    prng.fill_bytes(&mut d);
    prng.fill_bytes(&mut pk_d);
    let receiver = ShortReceiver::new(d, pk_d, stored.digest, rank);
    assert!(receiver.rank_index == rank);
    assert!(receiver.digest == stored.digest);
    (receiver, stored.ek)
}
