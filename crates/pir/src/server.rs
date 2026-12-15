//! ZIP-XXXX §5 Query Host HTTP service with a static 2-slot publication ring
//! (`[active, previous]`), finalized-table immutability (Invariant I5), and concurrency (`<= 16`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use axum::body::{Body, Bytes};
use axum::extract::{Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use ironwood_pki_protocol::{
    DATA_TABLE_ENTRIES_COUNT_MAX, MapDocument, MapDocumentParams, P8_PUBLIC_SETUP_BYTES,
    P8_QUERY_REQUEST_BYTES, PUBLICATIONS_RETAINED_COUNT, QUERY_CONCURRENCY_MAX, SessionId,
    TABLE_BYTES, TableDescriptor, TableState, const_assert, sha256_bytes, u32_to_usize,
};
use ironwood_pki_state::{PublishedSnapshot, RegistryStateMachine};
use serde::{Deserialize, Serialize};

use crate::error::PirError;
use crate::framing::{encode_query_response, parse_query_request};
use crate::table::{PirBackend, PreparedPirTable, QueryScratchPool};

/// HTTP `Cache-Control` for dynamic responses (`/map`, `/query`, errors).
pub const CACHE_CONTROL_NO_STORE: &str = "no-store";

/// HTTP `Cache-Control` for immutable content-addressed objects (`/public/{session_id}`).
pub const CACHE_CONTROL_IMMUTABLE: &str = "public, max-age=31536000, immutable";

/// HTTP response header carrying the canonical SHA-256 of `/registry/v1/map`.
pub const HEADER_MAP_SHA256: &str = "x-map-sha256";

const_assert!(PUBLICATIONS_RETAINED_COUNT == 2);
const_assert!(QUERY_CONCURRENCY_MAX == 16);

/// Structured JSON error payload returned by `/registry/v1/*` error responses.
#[derive(Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub map_sha256: Option<String>,
}

/// Startup configuration for `QueryHost` (static capacities allocated once at init).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct QueryHostConfig {
    /// Maximum number of 32 MiB PIR data tables supported by this host.
    pub data_tables_capacity_max: u32,
    /// Maximum concurrent in-flight PIR evaluations (`1..=QUERY_CONCURRENCY_MAX`).
    pub query_concurrency_max: u32,
}

impl QueryHostConfig {
    /// Creates a configuration using the protocol default `QUERY_CONCURRENCY_MAX = 16`.
    pub fn new(data_tables_capacity_max: u32) -> Self {
        const { assert!(QUERY_CONCURRENCY_MAX == 16) };
        assert!(data_tables_capacity_max >= 1);
        Self {
            data_tables_capacity_max,
            query_concurrency_max: QUERY_CONCURRENCY_MAX,
        }
    }

    /// Overrides the concurrency bound (must remain within `1..=QUERY_CONCURRENCY_MAX`).
    pub fn with_concurrency_max(mut self, concurrency_max: u32) -> Self {
        assert!(concurrency_max >= 1);
        assert!(concurrency_max <= QUERY_CONCURRENCY_MAX);
        self.query_concurrency_max = concurrency_max;
        self
    }

    /// Validates startup configuration invariants.
    pub fn validate(&self) -> Result<(), PirError> {
        if self.data_tables_capacity_max == 0 {
            return Err(PirError::InvalidConfig {
                reason: "data_tables_capacity_max must be at least 1",
            });
        }
        if self.query_concurrency_max == 0 || self.query_concurrency_max > QUERY_CONCURRENCY_MAX {
            return Err(PirError::InvalidConfig {
                reason: "query_concurrency_max must be within 1..=QUERY_CONCURRENCY_MAX",
            });
        }
        assert!(self.data_tables_capacity_max >= 1);
        assert!(self.query_concurrency_max <= QUERY_CONCURRENCY_MAX);
        Ok(())
    }
}

/// One raw 32 MiB table input passed into `QueryHost::publish_raw_tables`.
pub struct RawTableInput<'a> {
    pub table_index: u32,
    pub entries_count: u32,
    pub state: TableState,
    pub rows_sha256: [u8; 32],
    pub rows: &'a [u8],
}

/// Full publication input for `QueryHost::publish_raw_tables`.
pub struct RawPublicationInput<'a> {
    pub network: &'a str,
    pub genesis_hash: [u8; 32],
    pub activation_height: u32,
    pub anchor_height: u32,
    pub anchor_hash: [u8; 32],
    pub total_entries_count: u32,
    pub running_hash: [u8; 32],
    pub tables: &'a [RawTableInput<'a>],
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct FinalTableAnchor {
    entries_count: u32,
    rows_sha256: [u8; 32],
    public_sha256: [u8; 32],
    session_id: SessionId,
}

struct HostedTable<B: PirBackend> {
    descriptor: TableDescriptor,
    prepared: PreparedPirTable<B::PreparedTableData>,
}

struct HostedPublication<B: PirBackend> {
    map: MapDocument,
    map_json: Bytes,
    map_sha256: [u8; 32],
    map_sha256_hex: String,
    tables: Vec<HostedTable<B>>,
}

struct HostRingState<B: PirBackend> {
    slots: [Option<Arc<HostedPublication<B>>>; PUBLICATIONS_RETAINED_COUNT as usize],
    active_slot_index: Option<u32>,
    final_tables: Box<[Option<FinalTableAnchor>]>,
}

impl<B: PirBackend> HostRingState<B> {
    fn new(data_tables_capacity_max: u32) -> Self {
        assert!(data_tables_capacity_max >= 1);
        let final_tables = vec![None; u32_to_usize(data_tables_capacity_max)].into_boxed_slice();
        assert!(final_tables.len() == u32_to_usize(data_tables_capacity_max));
        Self {
            slots: [None, None],
            active_slot_index: None,
            final_tables,
        }
    }

    fn active(&self) -> Option<Arc<HostedPublication<B>>> {
        let idx = self.active_slot_index?;
        assert!(idx < PUBLICATIONS_RETAINED_COUNT);
        let pub_arc = self.slots[u32_to_usize(idx)].as_ref()?;
        assert!(pub_arc.map_sha256 == sha256_bytes(&pub_arc.map_json));
        Some(Arc::clone(pub_arc))
    }

    fn previous(&self) -> Option<Arc<HostedPublication<B>>> {
        let idx = self.active_slot_index?;
        assert!(idx < PUBLICATIONS_RETAINED_COUNT);
        let prev_idx = 1 - idx;
        assert!(prev_idx != idx);
        self.slots[u32_to_usize(prev_idx)].as_ref().map(Arc::clone)
    }

    fn find_reusable_table(
        &self,
        table_index: u32,
        rows_sha256: &[u8; 32],
    ) -> Option<PreparedPirTable<B::PreparedTableData>> {
        assert!(self.slots.len() == u32_to_usize(PUBLICATIONS_RETAINED_COUNT));
        assert!(rows_sha256.len() == 32);
        for slot in self.slots.iter().flatten() {
            let idx = u32_to_usize(table_index);
            if idx < slot.tables.len() {
                let existing = &slot.tables[idx];
                if existing.descriptor.table_index == table_index
                    && existing.prepared.rows_sha256 == *rows_sha256
                {
                    return Some(existing.prepared.clone());
                }
            }
        }
        None
    }

    fn find_session(
        &self,
        session_id: SessionId,
    ) -> Option<(PreparedPirTable<B::PreparedTableData>, TableDescriptor)> {
        let active_idx = self.active_slot_index?;
        assert!(active_idx < PUBLICATIONS_RETAINED_COUNT);
        let order = [active_idx, 1 - active_idx];
        assert!(order[0] != order[1]);
        for slot_idx in order {
            if let Some(publication) = &self.slots[u32_to_usize(slot_idx)] {
                for hosted in &publication.tables {
                    if hosted.descriptor.session_id == session_id {
                        return Some((hosted.prepared.clone(), hosted.descriptor.clone()));
                    }
                }
            }
        }
        None
    }

    fn verify_finality_immutability(
        &self,
        descriptors: &[TableDescriptor],
    ) -> Result<(), PirError> {
        let cap = self.final_tables.len();
        assert!(descriptors.len() <= cap);
        for (idx_usize, anchor_opt) in self.final_tables.iter().enumerate() {
            let Some(anchor) = anchor_opt else {
                continue;
            };
            let table_index = idx_usize as u32;
            if idx_usize >= descriptors.len() {
                return Err(PirError::FinalTableMutation { table_index });
            }
            let desc = &descriptors[idx_usize];
            if desc.state != TableState::Final
                || desc.entries_count != anchor.entries_count
                || desc.rows_sha256 != anchor.rows_sha256
                || desc.public_sha256 != anchor.public_sha256
                || desc.session_id != anchor.session_id
            {
                return Err(PirError::FinalTableMutation { table_index });
            }
        }
        assert!(cap >= descriptors.len());
        Ok(())
    }

    fn commit(&mut self, publication: Arc<HostedPublication<B>>) -> Result<(), PirError> {
        let descriptors: Vec<TableDescriptor> = publication
            .tables
            .iter()
            .map(|t| t.descriptor.clone())
            .collect();
        self.verify_finality_immutability(&descriptors)?;

        for desc in &descriptors {
            if desc.state.is_final() {
                let idx = u32_to_usize(desc.table_index);
                self.final_tables[idx] = Some(FinalTableAnchor {
                    entries_count: desc.entries_count,
                    rows_sha256: desc.rows_sha256,
                    public_sha256: desc.public_sha256,
                    session_id: desc.session_id,
                });
            }
        }
        let write_slot = match self.active_slot_index {
            None => 0,
            Some(active_idx) => 1 - active_idx,
        };
        assert!(write_slot < PUBLICATIONS_RETAINED_COUNT);
        self.slots[u32_to_usize(write_slot)] = Some(publication);
        self.active_slot_index = Some(write_slot);
        assert!(self.active().is_some());
        Ok(())
    }
}

/// Thread-safe ZIP-XXXX §5 Query Host serving `/registry/v1/{map,public,query}`.
pub struct QueryHost<B: PirBackend> {
    backend: Arc<B>,
    config: QueryHostConfig,
    ring: RwLock<HostRingState<B>>,
    scratch_pool: QueryScratchPool,
    catching_up: AtomicBool,
}

impl<B: PirBackend> QueryHost<B> {
    /// Creates a new `QueryHost` with statically pre-allocated concurrency scratch buffers.
    pub fn new(backend: B, config: QueryHostConfig) -> Result<Arc<Self>, PirError> {
        config.validate()?;
        let scratch_pool = QueryScratchPool::new(config.query_concurrency_max)?;
        let ring = HostRingState::new(config.data_tables_capacity_max);
        assert!(scratch_pool.concurrency_max() == config.query_concurrency_max);
        assert!(ring.active().is_none());
        Ok(Arc::new(Self {
            backend: Arc::new(backend),
            config,
            ring: RwLock::new(ring),
            scratch_pool,
            catching_up: AtomicBool::new(false),
        }))
    }

    /// Sets whether the host is currently catching up (forces `HTTP 503` while `true`).
    pub fn set_catching_up(&self, catching_up: bool) {
        const { assert!(std::mem::size_of::<AtomicBool>() == 1) };
        assert!(self.config.data_tables_capacity_max >= 1);
        self.catching_up.store(catching_up, Ordering::SeqCst);
    }

    /// Returns `true` iff the host is not catching up and holds an active publication.
    pub fn is_ready(&self) -> bool {
        assert!(self.config.data_tables_capacity_max >= 1);
        if self.catching_up.load(Ordering::SeqCst) {
            return false;
        }
        let guard = self.ring.read().expect("ring lock poisoned");
        let has_active = guard.active().is_some();
        assert!(guard.slots.len() == u32_to_usize(PUBLICATIONS_RETAINED_COUNT));
        has_active
    }

    /// Returns the currently active `MapDocument`, if any publication has been committed.
    pub fn active_map(&self) -> Option<MapDocument> {
        let guard = self.ring.read().expect("ring lock poisoned");
        let active = guard.active()?;
        assert!(active.map.validate_invariants().is_ok());
        assert!(!active.map_json.is_empty());
        Some(active.map.clone())
    }

    /// Returns the previous `MapDocument` retained in the 2-slot publication ring, if any.
    pub fn previous_map(&self) -> Option<MapDocument> {
        let guard = self.ring.read().expect("ring lock poisoned");
        let prev = guard.previous()?;
        assert!(prev.map.validate_invariants().is_ok());
        assert!(!prev.map_json.is_empty());
        Some(prev.map.clone())
    }

    /// Publishes a deterministic `PublishedSnapshot` directly from `RegistryStateMachine`.
    pub fn publish_from_state(
        &self,
        state: &RegistryStateMachine,
        snapshot: &PublishedSnapshot,
    ) -> Result<MapDocument, PirError> {
        if state.is_catching_up() {
            self.set_catching_up(true);
            return Err(PirError::ServiceUnavailable);
        }
        assert!(snapshot.tables().len() <= u32_to_usize(self.config.data_tables_capacity_max));
        let mut raw_tables = Vec::with_capacity(snapshot.tables().len());
        for meta in snapshot.tables() {
            let rows = state.table_rows_bytes(meta);
            assert!(rows.len() == u32_to_usize(TABLE_BYTES));
            raw_tables.push(RawTableInput {
                table_index: meta.table_index,
                entries_count: meta.entries_count,
                state: meta.state,
                rows_sha256: meta.rows_sha256,
                rows,
            });
        }
        let input = RawPublicationInput {
            network: &snapshot.network,
            genesis_hash: snapshot.genesis_hash,
            activation_height: snapshot.activation_height,
            anchor_height: snapshot.anchor_height,
            anchor_hash: snapshot.anchor_hash,
            total_entries_count: snapshot.total_entries_count,
            running_hash: snapshot.running_hash,
            tables: &raw_tables,
        };
        let map = self.publish_raw_tables(input)?;
        self.set_catching_up(false);
        Ok(map)
    }

    /// Prepares dirty tables incrementally, checks Invariants I1–I5, and commits to the 2-slot
    /// publication ring (`[active, previous]`).
    pub fn publish_raw_tables(
        &self,
        input: RawPublicationInput<'_>,
    ) -> Result<MapDocument, PirError> {
        let required = input.tables.len() as u32;
        if required > self.config.data_tables_capacity_max {
            return Err(PirError::CapacityExceeded {
                capacity_tables_max: self.config.data_tables_capacity_max,
                required_tables_count: required,
            });
        }
        let hosted_tables = self.prepare_hosted_tables(&input)?;
        let descriptors: Vec<TableDescriptor> = hosted_tables
            .iter()
            .map(|t| t.descriptor.clone())
            .collect();
        let map = MapDocument::new(MapDocumentParams {
            network: input.network.to_owned(),
            genesis_hash: input.genesis_hash,
            activation_height: input.activation_height,
            anchor_height: input.anchor_height,
            anchor_hash: input.anchor_hash,
            total_entries_count: input.total_entries_count,
            running_hash: input.running_hash,
            tables: descriptors,
        })?;
        let (json_vec, map_sha256) = map.to_canonical_json_with_sha256()?;
        let publication = Arc::new(HostedPublication {
            map: map.clone(),
            map_json: Bytes::from(json_vec),
            map_sha256,
            map_sha256_hex: hex::encode(map_sha256),
            tables: hosted_tables,
        });

        let mut guard = self.ring.write().expect("ring lock poisoned");
        guard.commit(publication)?;
        assert!(guard.active().is_some());
        assert!(map.tables.len() == input.tables.len());
        Ok(map)
    }

    fn prepare_hosted_tables(
        &self,
        input: &RawPublicationInput<'_>,
    ) -> Result<Vec<HostedTable<B>>, PirError> {
        assert!(input.tables.len() <= u32_to_usize(self.config.data_tables_capacity_max));
        let mut hosted_tables = Vec::with_capacity(input.tables.len());
        for table_in in input.tables {
            if table_in.entries_count == 0 || table_in.entries_count > DATA_TABLE_ENTRIES_COUNT_MAX
            {
                return Err(PirError::InvalidConfig {
                    reason: "table entries_count must be in 1..=24576",
                });
            }
            let existing = {
                let guard = self.ring.read().expect("ring lock poisoned");
                guard.find_reusable_table(table_in.table_index, &table_in.rows_sha256)
            };
            let prepared = match existing {
                Some(reused) => reused,
                None => self.prepare_fresh_table(table_in)?,
            };
            let descriptor = TableDescriptor::new(
                &input.genesis_hash,
                table_in.table_index,
                table_in.entries_count,
                table_in.state,
                prepared.rows_sha256,
                prepared.public_sha256,
            );
            hosted_tables.push(HostedTable {
                descriptor,
                prepared,
            });
        }
        assert!(hosted_tables.len() == input.tables.len());
        Ok(hosted_tables)
    }

    fn prepare_fresh_table(
        &self,
        table_in: &RawTableInput<'_>,
    ) -> Result<PreparedPirTable<B::PreparedTableData>, PirError> {
        let prepared = self
            .backend
            .prepare_table(table_in.rows, table_in.entries_count)?;
        if prepared.rows_sha256 != table_in.rows_sha256 {
            return Err(PirError::RowsDigestMismatch {
                table_index: table_in.table_index,
            });
        }
        assert!(prepared.public_setup.len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
        assert!(prepared.public_sha256 == sha256_bytes(&prepared.public_setup));
        Ok(prepared)
    }

    /// Builds the `axum::Router` exposing `/registry/v1/{map,public/:session_id,query}`.
    pub fn router(self: Arc<Self>) -> Router {
        assert!(self.config.data_tables_capacity_max >= 1);
        assert!(self.config.query_concurrency_max <= QUERY_CONCURRENCY_MAX);
        Router::new()
            .route("/registry/v1/map", get(handle_map::<B>))
            .route("/registry/v1/public/:session_id", get(handle_public::<B>))
            .route("/registry/v1/query", post(handle_query::<B>))
            .with_state(self)
    }
}

fn json_error_response(
    status: StatusCode,
    code: &str,
    message: &str,
    map_sha256: Option<String>,
    retry_after_seconds: Option<u32>,
) -> Response {
    assert!(!code.is_empty());
    assert!(!message.is_empty());
    let body = ApiErrorBody {
        code: code.to_owned(),
        message: message.to_owned(),
        map_sha256,
    };
    let bytes = serde_json::to_vec(&body).expect("ApiErrorBody serialization is infallible");
    let mut response = (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, CACHE_CONTROL_NO_STORE),
        ],
        bytes,
    )
        .into_response();
    if let Some(seconds) = retry_after_seconds {
        let val = HeaderValue::from_str(&seconds.to_string()).expect("valid retry-after");
        response.headers_mut().insert(header::RETRY_AFTER, val);
    }
    response
}

fn unavailable_response() -> Response {
    let response = json_error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "service_unavailable",
        "registry query host is catching up or not yet ready",
        None,
        Some(1),
    );
    assert!(response.status() == StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().contains_key(header::RETRY_AFTER));
    response
}

fn stale_routing_response(active_map_sha256_hex: String) -> Response {
    assert!(active_map_sha256_hex.len() == 64);
    assert!(active_map_sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()));
    json_error_response(
        StatusCode::CONFLICT,
        "stale_routing",
        "session_id is not present in the active or previous publication; refetch /registry/v1/map",
        Some(active_map_sha256_hex),
        None,
    )
}

fn overloaded_response() -> Response {
    let response = json_error_response(
        StatusCode::TOO_MANY_REQUESTS,
        "overloaded",
        "query concurrency limit reached; retry later",
        None,
        Some(1),
    );
    assert!(response.status() == StatusCode::TOO_MANY_REQUESTS);
    assert!(response.headers().contains_key(header::RETRY_AFTER));
    response
}

async fn handle_map<B: PirBackend>(State(host): State<Arc<QueryHost<B>>>) -> Response {
    if host.catching_up.load(Ordering::SeqCst) {
        return unavailable_response();
    }
    let active = {
        let guard = host.ring.read().expect("ring lock poisoned");
        guard.active()
    };
    let Some(publication) = active else {
        return unavailable_response();
    };
    assert!(!publication.map_json.is_empty());
    assert!(publication.map_sha256_hex.len() == 64);
    let mut response = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, CACHE_CONTROL_NO_STORE),
        ],
        Body::from(publication.map_json.clone()),
    )
        .into_response();
    let sha_header = HeaderValue::from_str(&publication.map_sha256_hex)
        .expect("64-char hex is a valid HTTP header value");
    response.headers_mut().insert(HEADER_MAP_SHA256, sha_header);
    response
}

async fn handle_public<B: PirBackend>(
    State(host): State<Arc<QueryHost<B>>>,
    Path(session_hex): Path<String>,
) -> Response {
    if host.catching_up.load(Ordering::SeqCst) {
        return unavailable_response();
    }
    let Ok(session_id) = SessionId::from_hex(&session_hex) else {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "malformed 64-character lowercase hex session_id",
            None,
            None,
        );
    };
    let lookup = {
        let guard = host.ring.read().expect("ring lock poisoned");
        let active_sha = guard.active().map(|p| p.map_sha256_hex.clone());
        let found = guard.find_session(session_id);
        (active_sha, found)
    };
    let (Some(active_sha), found) = lookup else {
        return unavailable_response();
    };
    match found {
        Some((prepared, _)) => {
            assert!(prepared.public_setup.len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
            assert!(prepared.public_sha256 == sha256_bytes(&prepared.public_setup));
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/octet-stream"),
                    (header::CACHE_CONTROL, CACHE_CONTROL_IMMUTABLE),
                ],
                Body::from((*prepared.public_setup).clone()),
            )
                .into_response()
        }
        None => stale_routing_response(active_sha),
    }
}

async fn read_bounded_query_body(request: Request) -> Result<Bytes, Response> {
    let limit = u32_to_usize(P8_QUERY_REQUEST_BYTES);
    assert!(limit == 28_212);
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if let Some(len) = declared
        && len > u64::from(P8_QUERY_REQUEST_BYTES)
    {
        return Err(json_error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "query body exceeds P8_QUERY_REQUEST_BYTES (28,212 B)",
            None,
            None,
        ));
    }
    let bytes = axum::body::to_bytes(request.into_body(), limit).await.map_err(|_| {
        json_error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "query body exceeds P8_QUERY_REQUEST_BYTES (28,212 B)",
            None,
            None,
        )
    })?;
    assert!(bytes.len() <= limit);
    Ok(bytes)
}

async fn handle_query<B: PirBackend>(
    State(host): State<Arc<QueryHost<B>>>,
    request: Request,
) -> Response {
    assert!(host.config.query_concurrency_max <= QUERY_CONCURRENCY_MAX);
    if !host.is_ready() {
        return unavailable_response();
    }
    let body = match read_bounded_query_body(request).await {
        Ok(bytes) => bytes,
        Err(resp) => return resp,
    };
    let (header, _) = match parse_query_request(&body) {
        Ok(parsed) => parsed,
        Err(PirError::PayloadTooLarge { .. }) => {
            return json_error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "query body exceeds P8_QUERY_REQUEST_BYTES",
                None,
                None,
            );
        }
        Err(_) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "malformed query frame (magic or exact length mismatch)",
                None,
                None,
            );
        }
    };
    assert!(body.len() == u32_to_usize(P8_QUERY_REQUEST_BYTES));
    evaluate_admitted_query(host, header, body).await
}

async fn evaluate_admitted_query<B: PirBackend>(
    host: Arc<QueryHost<B>>,
    header: crate::framing::QueryHeader,
    body: Bytes,
) -> Response {
    assert!(body.len() == u32_to_usize(P8_QUERY_REQUEST_BYTES));
    let lookup = {
        let guard = host.ring.read().expect("ring lock poisoned");
        let active_sha = guard.active().map(|p| p.map_sha256_hex.clone());
        let found = guard.find_session(header.session_id);
        (active_sha, found)
    };
    let (Some(active_sha), found) = lookup else {
        return unavailable_response();
    };
    let Some((prepared, _)) = found else {
        return stale_routing_response(active_sha);
    };
    let mut scratch_guard = match host.scratch_pool.try_acquire() {
        Ok(guard) => guard,
        Err(_) => return overloaded_response(),
    };
    let backend = Arc::clone(&host.backend);
    let table_data = Arc::clone(&prepared.data);
    let eval_result = tokio::task::spawn_blocking(move || {
        let (_, payload) = parse_query_request(&body).expect("already validated query frame");
        backend.evaluate_query(&table_data, payload, scratch_guard.as_mut_slice())
    })
    .await;

    match eval_result {
        Ok(Ok(reply_payload)) => {
            let framed = encode_query_response(&header, &reply_payload);
            assert!(framed.len() == u32_to_usize(ironwood_pki_protocol::P8_QUERY_REPLY_BYTES));
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/octet-stream"),
                    (header::CACHE_CONTROL, CACHE_CONTROL_NO_STORE),
                ],
                Body::from(framed),
            )
                .into_response()
        }
        Ok(Err(PirError::InvalidQueryFrame { .. } | PirError::Engine { .. })) => {
            json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "encrypted PIR query payload could not be evaluated",
                None,
                None,
            )
        }
        _ => unavailable_response(),
    }
}
