//! Comprehensive positive and negative-space unit + real native P8 HTTP integration tests.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Barrier};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use ironwood_pki_protocol::{
    DATA_ROW_ENTRIES_BYTES, DATA_TABLE_ENTRIES_COUNT_MAX, EncapsulationKey, KEY_BYTES, KeyDigest,
    ML_KEM_768_POLY_BYTES, P8_PUBLIC_SETUP_BYTES, P8_QUERY_REPLY_BYTES, P8_QUERY_REQUEST_BYTES,
    PUBLISH_INTERVAL_BLOCKS, ProtocolError, QUERY_CONCURRENCY_MAX, ROW_BYTES, SessionId,
    ShortReceiver, SlotAddress, TABLE_BYTES, TableState, encode_registration_action, sha256_bytes,
    u32_to_usize, write_data_entry_slot,
};
use ironwood_pki_state::{BlockAction, RegistryConfig, RegistryStateMachine};
use tokio::net::TcpListener;
use tower::ServiceExt as _;

use crate::client::{
    HttpTransport, MapHttpResponse, RegistryClient, RegistryTransport, RouterTransport,
};
use crate::error::PirError;
use crate::framing::{
    P8_RAW_QUERY_PAYLOAD_BYTES, P8_RAW_REPLY_PAYLOAD_BYTES, QueryHeader, encode_query_request,
    encode_query_response, parse_query_request, parse_query_response,
};
use crate::server::{
    CACHE_CONTROL_IMMUTABLE, CACHE_CONTROL_NO_STORE, HEADER_MAP_SHA256, QueryHost,
    QueryHostConfig, RawPublicationInput, RawTableInput,
};
use crate::table::{MockPirBackend, NativeP8Backend, PirBackend, QueryScratchPool};

const TEST_GENESIS: [u8; 32] = [0x42; 32];
const TEST_ACTIVATION: u32 = 100;

fn deterministic_valid_ek(seed: u32) -> EncapsulationKey {
    let mut bytes = [0u8; KEY_BYTES as usize];
    for chunk_idx in 0..(ML_KEM_768_POLY_BYTES / 3) {
        let offset = u32_to_usize(chunk_idx * 3);
        let c0 = ((seed.wrapping_mul(31).wrapping_add(chunk_idx * 2)) % 3_329) as u16;
        let c1 = ((seed.wrapping_mul(37).wrapping_add(chunk_idx * 2 + 1)) % 3_329) as u16;
        bytes[offset] = (c0 & 0xff) as u8;
        bytes[offset + 1] = (((c0 >> 8) & 0x0f) | ((c1 & 0x0f) << 4)) as u8;
        bytes[offset + 2] = ((c1 >> 4) & 0xff) as u8;
    }
    let seed_tail = sha256_bytes(&seed.to_le_bytes());
    bytes[u32_to_usize(ML_KEM_768_POLY_BYTES)..].copy_from_slice(&seed_tail);
    EncapsulationKey::from_bytes(bytes).expect("valid FIPS 203 test key")
}

fn block_hash_for(height: u32) -> [u8; 32] {
    sha256_bytes(&height.to_le_bytes())
}

fn build_state_with_keys(keys: &[EncapsulationKey]) -> (RegistryStateMachine, u32, [u8; 32]) {
    let config = RegistryConfig::new("regtest", TEST_GENESIS, TEST_ACTIVATION, 2)
        .with_dedup_seed((0x1111_2222_3333_4444, 0x5555_6666_7777_8888));
    let mut sm = RegistryStateMachine::new(config).expect("valid state machine");
    let payloads: Vec<[u8; 1_188]> = keys.iter().map(encode_registration_action).collect();
    let actions: Vec<BlockAction<'_>> = payloads
        .iter()
        .enumerate()
        .map(|(i, p)| BlockAction {
            tx_index: 1,
            action_index: i as u32,
            opaque_bytes: p,
        })
        .collect();
    let anchor_height = TEST_ACTIVATION;
    let anchor_hash = block_hash_for(anchor_height);
    sm.ingest_block(anchor_height, anchor_hash, &actions)
        .expect("ingest activation block");
    let tip_height = anchor_height + 2;
    (sm, tip_height, anchor_hash)
}

fn advance_tick_with_key(
    sm: &mut RegistryStateMachine,
    start_height: u32,
    ek: &EncapsulationKey,
) {
    let payload = encode_registration_action(ek);
    for offset in 0..PUBLISH_INTERVAL_BLOCKS {
        let h = start_height + offset;
        let acts = if offset + 1 == PUBLISH_INTERVAL_BLOCKS {
            vec![BlockAction {
                tx_index: 1,
                action_index: 0,
                opaque_bytes: &payload,
            }]
        } else {
            vec![]
        };
        sm.ingest_block(h, block_hash_for(h), &acts).expect("ingest");
    }
}

async fn send_get(app: &Router, uri: &str) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

fn raw_pub_input<'a>(
    anchor_height: u32,
    total_entries_count: u32,
    running_hash: [u8; 32],
    tables: &'a [RawTableInput<'a>],
) -> RawPublicationInput<'a> {
    RawPublicationInput {
        network: "regtest",
        genesis_hash: TEST_GENESIS,
        activation_height: TEST_ACTIVATION,
        anchor_height,
        anchor_hash: block_hash_for(anchor_height),
        total_entries_count,
        running_hash,
        tables,
    }
}

#[test]
fn framing_roundtrip_and_negative_space() {
    let session = SessionId::from_bytes([0xaa; 32]);
    let header = QueryHeader::new(session, [0xbb; 16]);
    let payload = vec![0x55; u32_to_usize(P8_RAW_QUERY_PAYLOAD_BYTES)];
    let req = encode_query_request(&header, &payload);
    assert_eq!(req.len(), u32_to_usize(P8_QUERY_REQUEST_BYTES));
    let (parsed_hdr, parsed_payload) = parse_query_request(&req).expect("valid request");
    assert_eq!(parsed_hdr, header);
    assert_eq!(parsed_payload, payload.as_slice());

    assert!(matches!(
        parse_query_request(&req[..10]),
        Err(PirError::InvalidQueryFrame { .. })
    ));
    let mut bad_magic = req.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        parse_query_request(&bad_magic),
        Err(PirError::InvalidQueryFrame { .. })
    ));
    assert!(matches!(
        parse_query_request(&req[..req.len() - 1]),
        Err(PirError::InvalidQueryFrame { .. })
    ));
    let mut oversized = req.clone();
    oversized.push(0);
    assert!(matches!(
        parse_query_request(&oversized),
        Err(PirError::PayloadTooLarge { .. })
    ));

    let reply = vec![0x77; u32_to_usize(P8_RAW_REPLY_PAYLOAD_BYTES)];
    let resp = encode_query_response(&header, &reply);
    assert_eq!(resp.len(), u32_to_usize(P8_QUERY_REPLY_BYTES));
    assert_eq!(
        parse_query_response(&header, &resp).expect("valid reply"),
        reply.as_slice()
    );
    let wrong_hdr = QueryHeader::new(session, [0xcc; 16]);
    assert!(matches!(
        parse_query_response(&wrong_hdr, &resp),
        Err(PirError::InvalidQueryFrame { .. })
    ));
    assert!(matches!(
        parse_query_response(&header, &resp[..resp.len() - 1]),
        Err(PirError::InvalidQueryFrame { .. })
    ));
}

#[test]
fn table_padding_rejected_on_load_invariant_i3() {
    let backend = MockPirBackend::new(TEST_GENESIS);
    assert!(matches!(
        backend.prepare_table(&[0u8; 1024], 1),
        Err(PirError::InvalidRowsLength { .. })
    ));

    let mut rows = vec![0u8; u32_to_usize(TABLE_BYTES)];
    assert!(backend.prepare_table(&rows, 1).is_ok());

    rows[u32_to_usize(DATA_ROW_ENTRIES_BYTES)] = 0x01;
    assert!(matches!(
        backend.prepare_table(&rows, 1),
        Err(PirError::Protocol(ProtocolError::NonZeroPadding { .. }))
    ));

    rows[u32_to_usize(DATA_ROW_ENTRIES_BYTES)] = 0x00;
    rows[1_220] = 0xff;
    assert!(matches!(
        backend.prepare_table(&rows, 1),
        Err(PirError::Protocol(ProtocolError::NonZeroPadding { .. }))
    ));
}

#[test]
fn final_table_mutation_rejected_invariant_i5() {
    let host = QueryHost::new(MockPirBackend::new(TEST_GENESIS), QueryHostConfig::new(2))
        .expect("host init");
    let rows_a = vec![0u8; u32_to_usize(TABLE_BYTES)];
    let sha_a = sha256_bytes(&rows_a);
    let mut rows_b = vec![0u8; u32_to_usize(TABLE_BYTES)];
    rows_b[0] = 0x01;
    let sha_b = sha256_bytes(&rows_b);

    let full = DATA_TABLE_ENTRIES_COUNT_MAX;
    let final_a = [RawTableInput {
        table_index: 0,
        entries_count: full,
        state: TableState::Final,
        rows_sha256: sha_a,
        rows: &rows_a,
    }];
    assert!(
        host.publish_raw_tables(raw_pub_input(TEST_ACTIVATION + 1_000, full, [0x11; 32], &final_a))
            .is_ok()
    );

    let mutated = [RawTableInput {
        table_index: 0,
        entries_count: full,
        state: TableState::Final,
        rows_sha256: sha_b,
        rows: &rows_b,
    }];
    let err = host.publish_raw_tables(raw_pub_input(
        TEST_ACTIVATION + 1_004,
        full,
        [0x22; 32],
        &mutated,
    ));
    assert_eq!(err, Err(PirError::FinalTableMutation { table_index: 0 }));

    let downgraded = [RawTableInput {
        table_index: 0,
        entries_count: full,
        state: TableState::Closed,
        rows_sha256: sha_a,
        rows: &rows_a,
    }];
    let err2 = host.publish_raw_tables(raw_pub_input(
        TEST_ACTIVATION + 1_004,
        full,
        [0x11; 32],
        &downgraded,
    ));
    assert_eq!(err2, Err(PirError::FinalTableMutation { table_index: 0 }));
    assert_eq!(
        host.active_map().expect("active preserved").anchor_height,
        TEST_ACTIVATION + 1_000
    );
}

#[tokio::test]
async fn http_503_before_ready_and_during_catch_up() {
    let host = QueryHost::new(MockPirBackend::new(TEST_GENESIS), QueryHostConfig::new(2))
        .expect("host init");
    let app = Arc::clone(&host).router();

    let resp = send_get(&app, "/registry/v1/map").await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let ek = deterministic_valid_ek(1);
    let (mut sm, _, _) = build_state_with_keys(std::slice::from_ref(&ek));
    let snap = sm.publish_tick().expect("publish tick").clone();
    host.publish_from_state(&sm, &snap).expect("host publish");

    let ok_resp = send_get(&app, "/registry/v1/map").await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(ok_resp.headers()[header::CACHE_CONTROL], CACHE_CONTROL_NO_STORE);
    assert!(ok_resp.headers().contains_key(HEADER_MAP_SHA256));

    host.set_catching_up(true);
    let catchup_resp = send_get(&app, "/registry/v1/map").await;
    assert_eq!(catchup_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    host.set_catching_up(false);
    assert!(host.is_ready());
}

#[tokio::test]
async fn http_413_and_400_query_framing_errors() {
    let ek = deterministic_valid_ek(5);
    let (mut sm, _, _) = build_state_with_keys(std::slice::from_ref(&ek));
    let host = QueryHost::new(MockPirBackend::new(TEST_GENESIS), QueryHostConfig::new(2))
        .expect("host init");
    let snap = sm.publish_tick().expect("tick").clone();
    host.publish_from_state(&sm, &snap).expect("pub");
    let app = Arc::clone(&host).router();

    let bad_pub = send_get(&app, "/registry/v1/public/not-valid-hex").await;
    assert_eq!(bad_pub.status(), StatusCode::BAD_REQUEST);

    let huge = vec![0u8; u32_to_usize(P8_QUERY_REQUEST_BYTES) + 1];
    let resp_413 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/registry/v1/query")
                .body(Body::from(huge))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let bad_magic = vec![0u8; u32_to_usize(P8_QUERY_REQUEST_BYTES)];
    let resp_400 = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/registry/v1/query")
                .body(Body::from(bad_magic))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_400.status(), StatusCode::BAD_REQUEST);
}

struct StaleOnceTransport {
    inner: RouterTransport,
    stale_remaining: AtomicU32,
}

impl RegistryTransport for StaleOnceTransport {
    async fn get_map(&self) -> Result<MapHttpResponse, PirError> {
        self.inner.get_map().await
    }

    async fn get_public_setup(&self, session_id: SessionId) -> Result<Vec<u8>, PirError> {
        self.inner.get_public_setup(session_id).await
    }

    async fn post_query(&self, request_bytes: Vec<u8>) -> Result<Vec<u8>, PirError> {
        if self.stale_remaining.load(Ordering::SeqCst) > 0 {
            self.stale_remaining.fetch_sub(1, Ordering::SeqCst);
            return Err(PirError::StaleRouting { map_sha256: None });
        }
        self.inner.post_query(request_bytes).await
    }
}

#[tokio::test]
async fn http_409_ring_eviction_and_client_retry() {
    let (ek0, ek1, ek2) = (
        deterministic_valid_ek(10),
        deterministic_valid_ek(11),
        deterministic_valid_ek(12),
    );
    let (mut sm, _, _) = build_state_with_keys(std::slice::from_ref(&ek0));
    let host = QueryHost::new(MockPirBackend::new(TEST_GENESIS), QueryHostConfig::new(2))
        .expect("host init");

    let snap0 = sm.publish_tick().expect("tick 0").clone();
    let sess0 = host.publish_from_state(&sm, &snap0).expect("pub 0").tables[0].session_id;

    advance_tick_with_key(&mut sm, 101, &ek1);
    let snap1 = sm.publish_tick().expect("tick 1").clone();
    host.publish_from_state(&sm, &snap1).expect("pub 1");

    let app = Arc::clone(&host).router();
    let prev_resp = send_get(&app, &format!("/registry/v1/public/{sess0}")).await;
    assert_eq!(prev_resp.status(), StatusCode::OK);
    assert_eq!(prev_resp.headers()[header::CACHE_CONTROL], CACHE_CONTROL_IMMUTABLE);

    advance_tick_with_key(&mut sm, 105, &ek2);
    let snap2 = sm.publish_tick().expect("tick 2").clone();
    host.publish_from_state(&sm, &snap2).expect("pub 2");

    let stale_resp = send_get(&app, &format!("/registry/v1/public/{sess0}")).await;
    assert_eq!(stale_resp.status(), StatusCode::CONFLICT);

    let receiver = ShortReceiver::new([1u8; 11], [2u8; 32], ek2.digest(&TEST_GENESIS), 2);
    let transport = StaleOnceTransport {
        inner: RouterTransport::new(app),
        stale_remaining: AtomicU32::new(1),
    };
    let mut client =
        RegistryClient::new(TEST_GENESIS, MockPirBackend::new(TEST_GENESIS), transport);
    let resolved = client
        .lookup_short_receiver(&receiver, 110, &block_hash_for(108))
        .await
        .expect("retry succeeds");
    assert_eq!(resolved, ek2);
    assert_eq!(client.stats().stale_retries_count, 1);
    assert_eq!(client.stats().map_fetches_count, 2);

    let before = client.stats();
    let cached = client
        .lookup_short_receiver(&receiver, 110, &block_hash_for(108))
        .await
        .expect("cached lookup");
    assert_eq!(cached, ek2);
    assert_eq!(client.stats().key_cache_hits_count, before.key_cache_hits_count + 1);
    assert_eq!(client.stats().pir_queries_count, before.pir_queries_count);
}

struct BlockingMockBackend {
    inner: MockPirBackend,
    entered: Arc<Barrier>,
    release: Arc<Barrier>,
}

impl PirBackend for BlockingMockBackend {
    type PreparedTableData = <MockPirBackend as PirBackend>::PreparedTableData;
    type ClientSecret = <MockPirBackend as PirBackend>::ClientSecret;

    fn prepare_table(
        &self,
        rows: &[u8],
        entries_count: u32,
    ) -> Result<crate::table::PreparedPirTable<Self::PreparedTableData>, PirError> {
        self.inner.prepare_table(rows, entries_count)
    }

    fn evaluate_query(
        &self,
        table: &Self::PreparedTableData,
        query_payload: &[u8],
        scratch: &mut [u64],
    ) -> Result<Vec<u8>, PirError> {
        self.entered.wait();
        self.release.wait();
        self.inner.evaluate_query(table, query_payload, scratch)
    }

    fn prepare_client_query(
        &self,
        row_index: u32,
    ) -> Result<(Self::ClientSecret, Vec<u8>), PirError> {
        self.inner.prepare_client_query(row_index)
    }

    fn decode_client_reply(
        &self,
        secret: &Self::ClientSecret,
        public_setup: &[u8],
        reply_payload: &[u8],
    ) -> Result<[u8; ROW_BYTES as usize], PirError> {
        self.inner
            .decode_client_reply(secret, public_setup, reply_payload)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_429_concurrency_backpressure_and_scratch_bounds() {
    assert!(QueryScratchPool::new(0).is_err());
    assert!(QueryScratchPool::new(QUERY_CONCURRENCY_MAX + 1).is_err());

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let backend = BlockingMockBackend {
        inner: MockPirBackend::new(TEST_GENESIS),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    };
    let config = QueryHostConfig::new(1).with_concurrency_max(1);
    let host = QueryHost::new(backend, config).expect("host init");
    let ek = deterministic_valid_ek(20);
    let (mut sm, _, _) = build_state_with_keys(std::slice::from_ref(&ek));
    let snap = sm.publish_tick().expect("tick").clone();
    let map = host.publish_from_state(&sm, &snap).expect("pub");
    let app = Arc::clone(&host).router();

    let (_, raw_q) = MockPirBackend::new(TEST_GENESIS)
        .prepare_client_query(0)
        .expect("query");
    let header = QueryHeader::new(map.tables[0].session_id, [9u8; 16]);
    let framed = encode_query_request(&header, &raw_q);

    let app_first = app.clone();
    let body_first = framed.clone();
    let first = tokio::spawn(async move {
        app_first
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/registry/v1/query")
                    .body(Body::from(body_first))
                    .unwrap(),
            )
            .await
            .unwrap()
    });
    entered.wait();

    let second = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/registry/v1/query")
                .body(Body::from(framed))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(second.headers()[header::RETRY_AFTER], "1");

    release.wait();
    assert_eq!(first.await.unwrap().status(), StatusCode::OK);
}

struct TamperingTransport {
    inner: RouterTransport,
    flip_reply_byte_offset: u32,
}

impl RegistryTransport for TamperingTransport {
    async fn get_map(&self) -> Result<MapHttpResponse, PirError> {
        self.inner.get_map().await
    }

    async fn get_public_setup(&self, session_id: SessionId) -> Result<Vec<u8>, PirError> {
        self.inner.get_public_setup(session_id).await
    }

    async fn post_query(&self, request_bytes: Vec<u8>) -> Result<Vec<u8>, PirError> {
        let mut resp = self.inner.post_query(request_bytes).await?;
        let idx = u32_to_usize(crate::framing::QUERY_HEADER_BYTES + self.flip_reply_byte_offset);
        resp[idx] ^= 0x01;
        Ok(resp)
    }
}

#[tokio::test]
async fn client_rejects_stale_maps_and_unconfirmed_rank() {
    let ek = deterministic_valid_ek(30);
    let (mut sm, tip_height, anchor_hash) = build_state_with_keys(std::slice::from_ref(&ek));
    let host = QueryHost::new(MockPirBackend::new(TEST_GENESIS), QueryHostConfig::new(2))
        .expect("host init");
    let snap = sm.publish_tick().expect("tick").clone();
    host.publish_from_state(&sm, &snap).expect("pub");
    let app = Arc::clone(&host).router();

    let receiver = ShortReceiver::new([3u8; 11], [4u8; 32], ek.digest(&TEST_GENESIS), 0);
    let mut client = RegistryClient::new(
        TEST_GENESIS,
        MockPirBackend::new(TEST_GENESIS),
        RouterTransport::new(app),
    );
    let stale_err = client
        .lookup_short_receiver(
            &receiver,
            tip_height + PUBLISH_INTERVAL_BLOCKS + 1,
            &anchor_hash,
        )
        .await;
    assert!(matches!(
        stale_err,
        Err(PirError::Protocol(ProtocolError::MapFreshnessError { .. }))
    ));

    let unconfirmed = ShortReceiver::new([3u8; 11], [4u8; 32], KeyDigest::from_bytes([0u8; 32]), 1);
    let rank_err = client
        .lookup_short_receiver(&unconfirmed, tip_height, &anchor_hash)
        .await;
    assert!(matches!(
        rank_err,
        Err(PirError::RankNotConfirmed {
            rank_index: 1,
            total_entries_count: 1
        })
    ));
}

#[tokio::test]
async fn client_rejects_tampered_padding_and_tampered_ek() {
    let ek = deterministic_valid_ek(31);
    let (mut sm, tip_height, anchor_hash) = build_state_with_keys(std::slice::from_ref(&ek));
    let host = QueryHost::new(MockPirBackend::new(TEST_GENESIS), QueryHostConfig::new(2))
        .expect("host init");
    let snap = sm.publish_tick().expect("tick").clone();
    host.publish_from_state(&sm, &snap).expect("pub");
    let app = Arc::clone(&host).router();
    let receiver = ShortReceiver::new([3u8; 11], [4u8; 32], ek.digest(&TEST_GENESIS), 0);

    let mut pad_client = RegistryClient::new(
        TEST_GENESIS,
        MockPirBackend::new(TEST_GENESIS),
        TamperingTransport {
            inner: RouterTransport::new(app.clone()),
            flip_reply_byte_offset: DATA_ROW_ENTRIES_BYTES,
        },
    );
    assert!(matches!(
        pad_client
            .lookup_short_receiver(&receiver, tip_height, &anchor_hash)
            .await,
        Err(PirError::Protocol(ProtocolError::NonZeroPadding { .. }))
    ));

    let mut ek_client = RegistryClient::new(
        TEST_GENESIS,
        MockPirBackend::new(TEST_GENESIS),
        TamperingTransport {
            inner: RouterTransport::new(app),
            flip_reply_byte_offset: 32 + ML_KEM_768_POLY_BYTES,
        },
    );
    assert!(matches!(
        ek_client
            .lookup_short_receiver(&receiver, tip_height, &anchor_hash)
            .await,
        Err(PirError::Protocol(ProtocolError::DigestMismatch { .. }))
    ));
}

fn place_entry_in_table(rows: &mut [u8], rank_index: u32, ek: &EncapsulationKey) -> KeyDigest {
    let addr = SlotAddress::from_rank(rank_index);
    let digest = ek.digest(&TEST_GENESIS);
    let start = u32_to_usize(addr.row_index) * u32_to_usize(ROW_BYTES);
    let row: &mut [u8; ROW_BYTES as usize] = (&mut rows[start..(start + u32_to_usize(ROW_BYTES))])
        .try_into()
        .expect("row slice");
    write_data_entry_slot(
        row,
        addr.table_index,
        addr.row_index,
        addr.slot_index,
        &digest,
        ek,
        &TEST_GENESIS,
    );
    digest
}

#[tokio::test]
async fn client_caches_final_table_public_setup_permanently() {
    let mut rows = vec![0u8; u32_to_usize(TABLE_BYTES)];
    let ek_first = deterministic_valid_ek(100);
    let ek_last = deterministic_valid_ek(200);
    let last_rank = DATA_TABLE_ENTRIES_COUNT_MAX - 1;
    let dig_first = place_entry_in_table(&mut rows, 0, &ek_first);
    let dig_last = place_entry_in_table(&mut rows, last_rank, &ek_last);

    let host = QueryHost::new(MockPirBackend::new(TEST_GENESIS), QueryHostConfig::new(2))
        .expect("host init");
    let anchor_h = TEST_ACTIVATION + 1_000;
    let final_tbl = [RawTableInput {
        table_index: 0,
        entries_count: DATA_TABLE_ENTRIES_COUNT_MAX,
        state: TableState::Final,
        rows_sha256: sha256_bytes(&rows),
        rows: &rows,
    }];
    host.publish_raw_tables(raw_pub_input(
        anchor_h,
        DATA_TABLE_ENTRIES_COUNT_MAX,
        [0x77; 32],
        &final_tbl,
    ))
    .expect("publish final");

    let mut client = RegistryClient::new(
        TEST_GENESIS,
        MockPirBackend::new(TEST_GENESIS),
        RouterTransport::new(Arc::clone(&host).router()),
    );
    let rx0 = ShortReceiver::new([1u8; 11], [2u8; 32], dig_first, 0);
    let rx_last = ShortReceiver::new([3u8; 11], [4u8; 32], dig_last, last_rank);
    let got0 = client
        .lookup_short_receiver(&rx0, anchor_h + 2, &block_hash_for(anchor_h))
        .await
        .expect("lookup 0");
    let got_last = client
        .lookup_short_receiver(&rx_last, anchor_h + 2, &block_hash_for(anchor_h))
        .await
        .expect("lookup last");
    assert_eq!(got0, ek_first);
    assert_eq!(got_last, ek_last);
    assert_eq!(client.cached_final_public_count(), 1);
    assert_eq!(client.stats().public_fetches_count, 1);
    assert_eq!(client.stats().public_cache_hits_count, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_native_p8_encrypted_http_roundtrip() {
    let keys: Vec<EncapsulationKey> = (0..12).map(deterministic_valid_ek).collect();
    let (mut sm, tip_height, anchor_hash) = build_state_with_keys(&keys);
    let snap = sm.publish_tick().expect("publish tick").clone();

    let host = QueryHost::new(NativeP8Backend::new(TEST_GENESIS), QueryHostConfig::new(2))
        .expect("native P8 host init");
    let map = host.publish_from_state(&sm, &snap).expect("native P8 prepare");
    assert_eq!(map.tables.len(), 1);
    assert_eq!(map.total_entries_count, 12);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let router = Arc::clone(&host).router();
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    });

    let base_url = format!("http://{addr}");
    let pub_resp = reqwest::get(format!(
        "{base_url}/registry/v1/public/{}",
        map.tables[0].session_id
    ))
    .await
    .expect("public GET");
    assert_eq!(pub_resp.status(), StatusCode::OK);
    assert_eq!(pub_resp.headers()[header::CACHE_CONTROL], CACHE_CONTROL_IMMUTABLE);
    let pub_bytes = pub_resp.bytes().await.expect("public body");
    assert_eq!(pub_bytes.len(), u32_to_usize(P8_PUBLIC_SETUP_BYTES));
    assert_eq!(sha256_bytes(&pub_bytes), map.tables[0].public_sha256);

    let transport = HttpTransport::new(&base_url).expect("http transport");
    let mut client =
        RegistryClient::new(TEST_GENESIS, NativeP8Backend::new(TEST_GENESIS), transport);
    for rank in [0u32, 5, 6, 11] {
        let expected_ek = &keys[u32_to_usize(rank)];
        let rx = ShortReceiver::new(
            [rank as u8; 11],
            [0x55; 32],
            expected_ek.digest(&TEST_GENESIS),
            rank,
        );
        let recovered = client
            .lookup_short_receiver(&rx, tip_height, &anchor_hash)
            .await
            .expect("real native P8 lookup");
        assert_eq!(&recovered, expected_ek);
    }
    assert_eq!(client.stats().pir_queries_count, 4);

    let repeat_rx = ShortReceiver::new([0u8; 11], [0x55; 32], keys[0].digest(&TEST_GENESIS), 0);
    let cached = client
        .lookup_short_receiver(&repeat_rx, tip_height, &anchor_hash)
        .await
        .expect("cached native P8 lookup");
    assert_eq!(cached, keys[0]);
    assert_eq!(client.stats().pir_queries_count, 4);
    assert_eq!(client.stats().key_cache_hits_count, 1);

    server_handle.abort();
}

#[tokio::test]
async fn transport_rejects_malformed_2xx_empty_and_oversized_responses_without_panicking() {
    use axum::routing::{get, post};

    let malformed_router = axum::Router::new()
        .route("/registry/v1/map", get(|| async { StatusCode::NO_CONTENT }))
        .route(
            "/registry/v1/public/:session_id",
            get(|| async { StatusCode::NO_CONTENT }),
        )
        .route("/registry/v1/query", post(|| async { StatusCode::CREATED }));

    let router_tx = RouterTransport::new(malformed_router.clone());
    assert!(matches!(
        router_tx.get_map().await,
        Err(PirError::HttpStatus { status: 204, .. })
    ));
    assert!(matches!(
        router_tx.get_public_setup(SessionId::from_bytes([1u8; 32])).await,
        Err(PirError::HttpStatus { status: 204, .. })
    ));
    let dummy_req = vec![0u8; u32_to_usize(P8_QUERY_REQUEST_BYTES)];
    assert!(matches!(
        router_tx.post_query(dummy_req.clone()).await,
        Err(PirError::HttpStatus { status: 201, .. })
    ));

    let empty_and_oversized = axum::Router::new()
        .route("/registry/v1/map", get(|| async { (StatusCode::OK, "") }))
        .route(
            "/registry/v1/public/:session_id",
            get(|| async { (StatusCode::OK, vec![0xAAu8; 45_057]) }),
        )
        .route(
            "/registry/v1/query",
            post(|| async { (StatusCode::OK, vec![0xBBu8; 10_293]) }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(async move {
        axum::serve(listener, empty_and_oversized)
            .await
            .expect("serve");
    });

    let http_tx = HttpTransport::new(format!("http://{addr}")).expect("http transport");
    assert!(matches!(http_tx.get_map().await, Err(PirError::Transport { .. })));
    assert!(matches!(
        http_tx.get_public_setup(SessionId::from_bytes([2u8; 32])).await,
        Err(PirError::Transport { .. })
    ));
    assert!(matches!(
        http_tx.post_query(dummy_req).await,
        Err(PirError::Transport { .. })
    ));
    server.abort();
}
