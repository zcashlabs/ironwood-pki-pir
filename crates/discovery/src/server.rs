//! Discovery PIR HTTP query host (`DiscoveryPirHost`) serving `/discovery/v1/map`,
//! `/discovery/v1/setup/{session_id}`, and `/discovery/v1/query/{session_id}` over a static
//! 2-slot publication ring (`[active, previous]`) with bounded concurrency and finality checks.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use ironwood_pki_pir::QueryScratchPool;
use ironwood_pki_protocol::{
    DISCOVERY_PROTOCOL_ID, DISCOVERY_SPAN_BLOCKS_MAX, DISCOVERY_SPAN_ENTRIES_TARGET,
    P8_QUERY_REQUEST_BYTES, PROFILE_ID, PUBLICATIONS_RETAINED_COUNT, QUERY_CONCURRENCY_MAX,
    SessionId, TABLE_BYTES, const_assert, hex32, u32_to_usize,
};

use crate::error::DiscoveryError;
use crate::map::{DiscoveryEpochDescriptor, DiscoveryMapDocument};
use crate::pir::{
    DiscoveryPirEngine, PreparedDiscoveryTable, encode_reply_frame, parse_query_frame,
};
use crate::state::DiscoveryStateMachine;

const_assert!(PUBLICATIONS_RETAINED_COUNT == 2);
const_assert!(QUERY_CONCURRENCY_MAX >= 1);

/// Header carrying the canonical SHA-256 of `/discovery/v1/map`.
pub const MAP_SHA256_HEADER: &str = "x-map-sha256";
/// Maximum accepted HTTP request body size for `/discovery/v1/query/{session_id}`.
const QUERY_BODY_LIMIT_BYTES: usize = (P8_QUERY_REQUEST_BYTES as usize) + 1_024;

/// Prepared span retained inside a published snapshot (P8 runtime + lossless overflow bytes).
pub struct PublishedEpoch {
    pub descriptor: DiscoveryEpochDescriptor,
    pub runtime: Arc<PreparedDiscoveryTable>,
    pub overflow_bytes: Bytes,
}

/// Immutable snapshot stored in one slot of the static 2-slot publication ring.
pub struct PublishedDiscoverySnapshot {
    pub map: DiscoveryMapDocument,
    pub map_json: Bytes,
    pub map_sha256: [u8; 32],
    pub epochs_by_id: Vec<Arc<PublishedEpoch>>,
    pub sessions: HashMap<SessionId, Arc<PublishedEpoch>>,
}

impl PublishedDiscoverySnapshot {
    /// Constructs a validated published snapshot from `map` and prepared `epochs`.
    pub fn new(
        map: DiscoveryMapDocument,
        epochs: Vec<Arc<PublishedEpoch>>,
    ) -> Result<Self, DiscoveryError> {
        let (json, map_sha256) = map.to_canonical_json_with_sha256()?;
        if map.epochs.len() != epochs.len() {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "snapshot epoch count mismatch",
            });
        }
        let mut sessions = HashMap::with_capacity(epochs.len());
        for (desc, epoch) in map.epochs.iter().zip(epochs.iter()) {
            if epoch.descriptor != *desc {
                return Err(DiscoveryError::IntegrityMismatch {
                    context: "snapshot epoch descriptor mismatch",
                });
            }
            sessions.insert(desc.session_id, epoch.clone());
        }
        assert!(sessions.len() <= epochs.len());
        assert!(map_sha256.len() == 32);
        Ok(Self {
            map,
            map_json: Bytes::from(json),
            map_sha256,
            epochs_by_id: epochs,
            sessions,
        })
    }
}

/// Static 2-slot publication ring (`[active, previous]`) matching ZIP-XXXX.
struct PublicationRing {
    slots: [Option<Arc<PublishedDiscoverySnapshot>>; PUBLICATIONS_RETAINED_COUNT as usize],
    active_index: usize,
}

impl PublicationRing {
    fn new() -> Self {
        let ring = Self {
            slots: [None, None],
            active_index: 0,
        };
        assert!(ring.slots.len() == u32_to_usize(PUBLICATIONS_RETAINED_COUNT));
        assert!(ring.active_index == 0);
        ring
    }

    fn active(&self) -> Option<Arc<PublishedDiscoverySnapshot>> {
        assert!(self.active_index < self.slots.len());
        assert!(self.slots.len() == 2);
        self.slots[self.active_index].clone()
    }

    fn find_session(&self, session_id: SessionId) -> Option<Arc<PublishedEpoch>> {
        assert!(self.active_index < self.slots.len());
        let previous_index = 1 - self.active_index;
        assert!(previous_index < self.slots.len());
        if let Some(active) = &self.slots[self.active_index]
            && let Some(found) = active.sessions.get(&session_id)
        {
            return Some(found.clone());
        }
        if let Some(previous) = &self.slots[previous_index]
            && let Some(found) = previous.sessions.get(&session_id)
        {
            return Some(found.clone());
        }
        None
    }

    fn push(&mut self, snapshot: Arc<PublishedDiscoverySnapshot>) -> Result<(), DiscoveryError> {
        if let Some(current) = &self.slots[self.active_index] {
            verify_final_epochs_immutable(current, &snapshot)?;
        }
        let next_index = 1 - self.active_index;
        assert!(next_index < self.slots.len());
        self.slots[next_index] = Some(snapshot);
        self.active_index = next_index;
        assert!(self.slots[self.active_index].is_some());
        Ok(())
    }
}

/// Enforces invariant I5: no finalized epoch's `rows_sha256` or `session_id` may mutate.
fn verify_final_epochs_immutable(
    previous: &PublishedDiscoverySnapshot,
    next: &PublishedDiscoverySnapshot,
) -> Result<(), DiscoveryError> {
    assert!(previous.map.genesis_hash == next.map.genesis_hash);
    for prev_desc in &previous.map.epochs {
        if !prev_desc.state.is_final() {
            continue;
        }
        let Some(next_desc) = next.map.epoch(prev_desc.epoch_id) else {
            return Err(DiscoveryError::FinalEpochMutation {
                epoch_id: prev_desc.epoch_id,
            });
        };
        if next_desc.rows_sha256 != prev_desc.rows_sha256
            || next_desc.session_id != prev_desc.session_id
            || next_desc.overflow_sha256 != prev_desc.overflow_sha256
            || next_desc.start_height != prev_desc.start_height
            || next_desc.end_height != prev_desc.end_height
            || !next_desc.state.is_final()
        {
            return Err(DiscoveryError::FinalEpochMutation {
                epoch_id: prev_desc.epoch_id,
            });
        }
    }
    assert!(next.map.protocol == DISCOVERY_PROTOCOL_ID);
    Ok(())
}

/// Discovery PIR query host owning the 2-slot publication ring and pre-allocated scratch pool.
pub struct DiscoveryPirHost {
    engine: DiscoveryPirEngine,
    ring: RwLock<PublicationRing>,
    scratch_pool: QueryScratchPool,
    catching_up: AtomicBool,
}

impl DiscoveryPirHost {
    /// Creates an empty Discovery PIR host backed by `engine` (`NativeP8` or `Mock`).
    pub fn new(engine: DiscoveryPirEngine) -> Self {
        let scratch_pool = QueryScratchPool::new(QUERY_CONCURRENCY_MAX)
            .expect("QUERY_CONCURRENCY_MAX is valid");
        let host = Self {
            engine,
            ring: RwLock::new(PublicationRing::new()),
            scratch_pool,
            catching_up: AtomicBool::new(false),
        };
        assert!(host.scratch_pool.concurrency_max() == QUERY_CONCURRENCY_MAX);
        assert!(!host.is_catching_up());
        host
    }

    /// Returns a reference to the host's PIR engine.
    pub fn engine(&self) -> &DiscoveryPirEngine {
        assert!(self.engine.genesis_hash().len() == 32);
        assert!(self.scratch_pool.concurrency_max() == QUERY_CONCURRENCY_MAX);
        &self.engine
    }

    /// Marks whether the host is currently catching up (causing endpoints to return `HTTP 503`).
    pub fn set_catching_up(&self, catching_up: bool) {
        const { assert!(std::mem::size_of::<AtomicBool>() == 1) };
        assert!(self.scratch_pool.concurrency_max() == QUERY_CONCURRENCY_MAX);
        self.catching_up.store(catching_up, Ordering::SeqCst);
    }

    /// Returns `true` iff the host is currently marked as catching up.
    pub fn is_catching_up(&self) -> bool {
        const { assert!(std::mem::size_of::<AtomicBool>() == 1) };
        assert!(self.scratch_pool.concurrency_max() == QUERY_CONCURRENCY_MAX);
        self.catching_up.load(Ordering::SeqCst)
    }

    /// Publishes an already-prepared snapshot into the static 2-slot ring.
    pub fn publish_snapshot(
        &self,
        snapshot: Arc<PublishedDiscoverySnapshot>,
    ) -> Result<(), DiscoveryError> {
        assert!(snapshot.map.genesis_hash == self.engine.genesis_hash());
        let mut ring = self.ring.write().expect("publication ring lock");
        ring.push(snapshot)?;
        assert!(ring.active().is_some());
        Ok(())
    }

    /// Builds dirty epochs from `state`, reuses unchanged prepared epochs, and publishes the
    /// resulting snapshot atomically into the 2-slot publication ring.
    pub fn publish_from_state(
        &self,
        state: &mut DiscoveryStateMachine,
    ) -> Result<DiscoveryMapDocument, DiscoveryError> {
        if state.is_catching_up() {
            self.set_catching_up(true);
            return Err(DiscoveryError::ServiceUnavailable);
        }
        let anchor_height = state.last_height().ok_or(DiscoveryError::ServiceUnavailable)?;
        let config = state.config();
        assert!(config.genesis_hash == self.engine.genesis_hash());

        let prev_active = self.ring.read().expect("publication ring lock").active();
        let active_epochs = state.active_epochs_count();
        let mut descriptors = Vec::with_capacity(u32_to_usize(active_epochs));
        let mut prepared_epochs = Vec::with_capacity(u32_to_usize(active_epochs));
        let mut table_scratch: Option<Vec<u8>> = None;

        for epoch_id in 0..active_epochs {
            let published = self.prepare_or_reuse_epoch(
                state,
                prev_active.as_deref(),
                epoch_id,
                anchor_height,
                &mut table_scratch,
            )?;
            descriptors.push(published.descriptor.clone());
            prepared_epochs.push(published);
        }

        let map = DiscoveryMapDocument {
            protocol: DISCOVERY_PROTOCOL_ID.to_string(),
            profile: PROFILE_ID.to_string(),
            genesis_hash: config.genesis_hash,
            activation_height: config.activation_height,
            span_blocks_max: DISCOVERY_SPAN_BLOCKS_MAX,
            span_entries_target: DISCOVERY_SPAN_ENTRIES_TARGET,
            anchor_height,
            anchor_hash: state.last_block_hash(),
            total_entries_count: state.total_entries_count(),
            total_overflow_count: state.total_overflow_count(),
            running_hash: state.running_hash(),
            epochs: descriptors,
        };
        let snapshot = Arc::new(PublishedDiscoverySnapshot::new(map.clone(), prepared_epochs)?);
        self.publish_snapshot(snapshot)?;
        self.set_catching_up(false);
        assert!(map.epochs.len() == u32_to_usize(active_epochs));
        Ok(map)
    }

    /// Reuses an unchanged prepared epoch from `prev_active`, or materializes and prepares it.
    fn prepare_or_reuse_epoch(
        &self,
        state: &mut DiscoveryStateMachine,
        prev_active: Option<&PublishedDiscoverySnapshot>,
        epoch_id: u32,
        anchor_height: u32,
        table_scratch: &mut Option<Vec<u8>>,
    ) -> Result<Arc<PublishedEpoch>, DiscoveryError> {
        let config = state.config();
        let (entries_count, overflow_count) = state.epoch_counts(epoch_id)?;
        let (start_height, end_height, _closed) = state.epoch_bounds(epoch_id)?;
        let dirty = state.is_epoch_dirty(epoch_id)?;

        if !dirty
            && let Some(prev_snap) = prev_active
            && let Some(prev_epoch) = prev_snap.epochs_by_id.get(u32_to_usize(epoch_id))
            && prev_epoch.descriptor.start_height == start_height
            && prev_epoch.descriptor.entries_count == entries_count
            && prev_epoch.descriptor.overflow_count == overflow_count
        {
            let descriptor = DiscoveryEpochDescriptor::new(
                &config.genesis_hash,
                epoch_id,
                start_height,
                end_height,
                anchor_height,
                entries_count,
                overflow_count,
                prev_epoch.descriptor.rows_sha256,
                prev_epoch.descriptor.public_sha256,
                prev_epoch.descriptor.overflow_sha256,
            );
            assert!(descriptor.epoch_id == epoch_id);
            return Ok(Arc::new(PublishedEpoch {
                descriptor,
                runtime: prev_epoch.runtime.clone(),
                overflow_bytes: prev_epoch.overflow_bytes.clone(),
            }));
        }

        let scratch = table_scratch.get_or_insert_with(|| vec![0u8; u32_to_usize(TABLE_BYTES)]);
        let built = state.build_epoch_table_into(epoch_id, scratch)?;
        let (overflow_vec, overflow_sha256) = state.build_epoch_overflow(epoch_id)?;
        let runtime = Arc::new(self.engine.prepare_table(scratch, &built.row_counts)?);
        let descriptor = DiscoveryEpochDescriptor::new(
            &config.genesis_hash,
            epoch_id,
            built.start_height,
            built.end_height,
            anchor_height,
            built.entries_count,
            built.overflow_count,
            built.rows_sha256,
            runtime.public_sha256(),
            overflow_sha256,
        );
        state.mark_epoch_clean(epoch_id)?;
        assert!(descriptor.epoch_id == epoch_id);
        Ok(Arc::new(PublishedEpoch {
            descriptor,
            runtime,
            overflow_bytes: Bytes::from(overflow_vec),
        }))
    }

    /// Builds the Axum router serving `/discovery/v1/{map,setup,overflow,query}`.
    pub fn router(self: Arc<Self>) -> Router {
        assert!(self.scratch_pool.concurrency_max() == QUERY_CONCURRENCY_MAX);
        assert!(QUERY_BODY_LIMIT_BYTES >= u32_to_usize(P8_QUERY_REQUEST_BYTES));
        Router::new()
            .route("/discovery/v1/map", get(handle_get_map))
            .route("/discovery/v1/setup/:session_id", get(handle_get_setup))
            .route("/discovery/v1/overflow/:session_id", get(handle_get_overflow))
            .route(
                "/discovery/v1/query/:session_id",
                post(handle_post_query).layer(DefaultBodyLimit::max(QUERY_BODY_LIMIT_BYTES)),
            )
            .with_state(self)
    }
}

/// `GET /discovery/v1/map`
async fn handle_get_map(State(host): State<Arc<DiscoveryPirHost>>) -> Response {
    if host.is_catching_up() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let snapshot_opt = host.ring.read().expect("publication ring lock").active();
    let Some(snapshot) = snapshot_opt else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let sha_hex = hex32::encode_hex32(&snapshot.map_sha256);
    assert!(sha_hex.len() == 64);
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        MAP_SHA256_HEADER,
        HeaderValue::from_str(&sha_hex).expect("valid hex header"),
    );
    assert!(!snapshot.map_json.is_empty());
    (StatusCode::OK, headers, snapshot.map_json.clone()).into_response()
}

/// `GET /discovery/v1/setup/{session_id}`
async fn handle_get_setup(
    State(host): State<Arc<DiscoveryPirHost>>,
    Path(session_hex): Path<String>,
) -> Response {
    if host.is_catching_up() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let Ok(session_id) = SessionId::from_hex(&session_hex) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let epoch_opt = host
        .ring
        .read()
        .expect("publication ring lock")
        .find_session(session_id);
    let Some(epoch) = epoch_opt else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let setup_bytes = Bytes::copy_from_slice(epoch.runtime.public_setup_bytes());
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    assert!(setup_bytes.len() == epoch.runtime.public_setup_bytes().len());
    assert!(setup_bytes.len() == u32_to_usize(ironwood_pki_protocol::P8_PUBLIC_SETUP_BYTES));
    (StatusCode::OK, headers, setup_bytes).into_response()
}

/// `GET /discovery/v1/overflow/{session_id}`
async fn handle_get_overflow(
    State(host): State<Arc<DiscoveryPirHost>>,
    Path(session_hex): Path<String>,
) -> Response {
    if host.is_catching_up() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let Ok(session_id) = SessionId::from_hex(&session_hex) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let epoch_opt = host
        .ring
        .read()
        .expect("publication ring lock")
        .find_session(session_id);
    let Some(epoch) = epoch_opt else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let expected_len = u32_to_usize(
        epoch.descriptor.overflow_count * ironwood_pki_protocol::DISCOVERY_ENTRY_BYTES,
    );
    assert!(epoch.overflow_bytes.len() == expected_len);
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    assert!(epoch.descriptor.session_id == session_id);
    (StatusCode::OK, headers, epoch.overflow_bytes.clone()).into_response()
}

/// `POST /discovery/v1/query/{session_id}`
async fn handle_post_query(
    State(host): State<Arc<DiscoveryPirHost>>,
    Path(session_hex): Path<String>,
    body: Bytes,
) -> Response {
    if host.is_catching_up() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let Ok(session_id) = SessionId::from_hex(&session_hex) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(mut scratch_guard) = host.scratch_pool.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let Ok((header, raw_payload)) = parse_query_frame(&body, session_id) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let epoch_opt = host
        .ring
        .read()
        .expect("publication ring lock")
        .find_session(session_id);
    let Some(epoch) = epoch_opt else {
        return (
            StatusCode::CONFLICT,
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"error":"stale_routing"}"#,
        )
            .into_response();
    };

    let payload_owned = raw_payload.to_vec();
    let runtime = epoch.runtime.clone();
    let eval_result = tokio::task::spawn_blocking(move || {
        runtime.answer_raw(&payload_owned, scratch_guard.as_mut_slice())
    })
    .await;
    let raw_reply = match eval_result {
        Ok(Ok(reply)) => reply,
        _ => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let framed = encode_reply_frame(&header, &raw_reply);
    assert!(header.session_id == session_id);
    assert!(framed.len() == u32_to_usize(ironwood_pki_protocol::P8_QUERY_REPLY_BYTES));
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::OK, headers, Bytes::from(framed)).into_response()
}
