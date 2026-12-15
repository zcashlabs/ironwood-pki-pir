//! Optional Axum HTTP intake router for the non-custodial benefactor relay (ZIP-XXXY §3).
//!
//! Exposes strictly two endpoints:
//! - `GET /relay/v1/challenge?digest=<64-char-hex>` — issues a stateless HMAC-SHA256 PoW challenge.
//! - `POST /relay/v1/submit` — accepts ONLY `{ ek, challenge, nonce }` (`deny_unknown_fields`),
//!   rejecting any payload carrying receivers, decapsulation keys, or funds.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ironwood_pki_protocol::{DIGEST_BYTES, KeyDigest, u32_to_usize};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::admission::{AdmissionProof, PowChallenge, StatelessPowPolicy};
use crate::constants::{HTTP_CLIENT_ID_DOMAIN, HTTP_SUBMIT_BODY_BYTES_MAX};
use crate::relay::{BenefactorRelay, ChainDuplicateChecker, ClientId};
use crate::uri::decode_ek_base64url;

/// HTTP header inspected for client rate-limit bucketing (e.g. set by reverse proxy/Tor front).
pub const CLIENT_ID_HEADER_NAME: &str = "x-relay-client-id";

/// Time source abstraction enabling deterministic clock control in tests and simulations.
pub trait RelayClock: Send + Sync {
    /// Returns the current Unix timestamp in seconds.
    fn now_unix(&self) -> u64;
}

/// Production wall-clock implementation backed by `SystemTime::now()`.
#[derive(Copy, Clone, Debug, Default)]
pub struct SystemRelayClock;

impl RelayClock for SystemRelayClock {
    fn now_unix(&self) -> u64 {
        let now = SystemTime::now();
        let seconds = now
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        assert!(now >= UNIX_EPOCH || seconds == 0);
        assert!(seconds < u64::MAX);
        seconds
    }
}

/// Deterministic atomic clock for unit tests and simulations.
#[derive(Debug)]
pub struct FixedRelayClock {
    now_unix: AtomicU64,
}

impl FixedRelayClock {
    /// Creates a deterministic clock initialized to `initial_unix`.
    pub fn new(initial_unix: u64) -> Self {
        let clock = Self {
            now_unix: AtomicU64::new(initial_unix),
        };
        assert!(clock.now_unix.load(Ordering::SeqCst) == initial_unix);
        assert!(clock.now_unix() == initial_unix);
        clock
    }

    /// Sets the deterministic clock to `next_unix`.
    pub fn set_unix(&self, next_unix: u64) {
        const { assert!(std::mem::size_of::<AtomicU64>() == 8) };
        self.now_unix.store(next_unix, Ordering::SeqCst);
    }
}

impl RelayClock for FixedRelayClock {
    fn now_unix(&self) -> u64 {
        const { assert!(std::mem::size_of::<AtomicU64>() == 8) };
        self.now_unix.load(Ordering::SeqCst)
    }
}

/// Query parameters for `GET /relay/v1/challenge`.
#[derive(Clone, Eq, PartialEq, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeQuery {
    pub digest: String,
}

/// Strictly bounded submission body for `POST /relay/v1/submit`.
///
/// `#[serde(deny_unknown_fields)]` guarantees that any accidental inclusion of Ironwood receivers,
/// decapsulation keys, or funds is rejected fail-closed with `HTTP 400`.
#[derive(Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpSubmitRequest {
    pub ek: String,
    pub challenge: PowChallenge,
    pub nonce: u64,
}

/// JSON body returned with `HTTP 202 Accepted` when a key is queued.
#[derive(Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
pub struct HttpSubmitResponse {
    pub status: String,
    pub digest: KeyDigest,
    pub queued_entries_count: u32,
    pub hold_seconds_max: u32,
}

/// Structured JSON error response returned on intake rejection.
#[derive(Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
pub struct HttpErrorResponse {
    pub error: String,
}

/// Shared state mounted into the Axum relay intake router.
pub struct HttpRelayState<D: ChainDuplicateChecker> {
    pub relay: Arc<Mutex<BenefactorRelay<StatelessPowPolicy, D>>>,
    pub client_salt: [u8; 32],
    pub clock: Arc<dyn RelayClock>,
}

impl<D: ChainDuplicateChecker> Clone for HttpRelayState<D> {
    fn clone(&self) -> Self {
        assert!(self.client_salt.len() == u32_to_usize(DIGEST_BYTES));
        assert!(Arc::strong_count(&self.relay) >= 1);
        Self {
            relay: Arc::clone(&self.relay),
            client_salt: self.client_salt,
            clock: Arc::clone(&self.clock),
        }
    }
}

impl<D: ChainDuplicateChecker> HttpRelayState<D> {
    /// Creates a new `HttpRelayState` wrapping a `BenefactorRelay` and clock.
    pub fn new(
        relay: BenefactorRelay<StatelessPowPolicy, D>,
        client_salt: [u8; 32],
        clock: Arc<dyn RelayClock>,
    ) -> Self {
        assert!(client_salt.len() == u32_to_usize(DIGEST_BYTES));
        let shared = Arc::new(Mutex::new(relay));
        assert!(Arc::strong_count(&shared) == 1);
        Self {
            relay: shared,
            client_salt,
            clock,
        }
    }
}

/// Builds the Axum router serving `GET /relay/v1/challenge` and `POST /relay/v1/submit`.
pub fn relay_router<D: ChainDuplicateChecker + 'static>(state: HttpRelayState<D>) -> Router {
    let body_limit = u32_to_usize(HTTP_SUBMIT_BODY_BYTES_MAX);
    assert!(body_limit == 4_096);
    assert!(state.client_salt.len() == u32_to_usize(DIGEST_BYTES));

    Router::new()
        .route("/relay/v1/challenge", get(handle_challenge::<D>))
        .route(
            "/relay/v1/submit",
            post(handle_submit::<D>).layer(DefaultBodyLimit::max(body_limit)),
        )
        .with_state(state)
}

async fn handle_challenge<D: ChainDuplicateChecker + 'static>(
    State(state): State<HttpRelayState<D>>,
    query_result: Result<Query<ChallengeQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query_result {
        Ok(parsed) => parsed,
        Err(rejection) => {
            return error_response(StatusCode::BAD_REQUEST, rejection.body_text());
        }
    };

    let digest = match KeyDigest::from_hex(&query.digest) {
        Ok(digest) => digest,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, err.to_string()),
    };

    let now_unix = state.clock.now_unix();
    let challenge = {
        let guard = state.relay.lock().expect("relay mutex poisoned");
        guard.policy().issue_challenge(digest, now_unix)
    };
    assert!(challenge.digest == digest);
    assert!(challenge.expires_unix >= now_unix);
    (StatusCode::OK, Json(challenge)).into_response()
}

async fn handle_submit<D: ChainDuplicateChecker + 'static>(
    State(state): State<HttpRelayState<D>>,
    headers: HeaderMap,
    json_result: Result<Json<HttpSubmitRequest>, JsonRejection>,
) -> Response {
    let Json(request) = match json_result {
        Ok(parsed) => parsed,
        Err(rejection) => {
            return error_response(StatusCode::BAD_REQUEST, rejection.body_text());
        }
    };

    let ek = match decode_ek_base64url(&request.ek) {
        Ok(ek) => ek,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, err.to_string()),
    };

    let client_id = derive_salted_client_id(&state.client_salt, &headers);
    let now_unix = state.clock.now_unix();
    let proof = AdmissionProof::Pow {
        challenge: request.challenge,
        nonce: request.nonce,
    };

    let submit_result = {
        let mut guard = state.relay.lock().expect("relay mutex poisoned");
        guard.submit(ek, client_id, &proof, now_unix)
    };

    match submit_result {
        Ok(receipt) => {
            assert!(receipt.queued_entries_count >= 1);
            let body = HttpSubmitResponse {
                status: "queued".to_owned(),
                digest: receipt.digest,
                queued_entries_count: receipt.queued_entries_count,
                hold_seconds_max: receipt.hold_seconds_max,
            };
            (StatusCode::ACCEPTED, Json(body)).into_response()
        }
        Err(err) => {
            let status = err.http_status();
            assert!(status != StatusCode::OK);
            error_response(status, err.to_string())
        }
    }
}

fn derive_salted_client_id(salt: &[u8; 32], headers: &HeaderMap) -> ClientId {
    assert!(HTTP_CLIENT_ID_DOMAIN.ends_with(b"\0"));
    assert!(salt.len() == u32_to_usize(DIGEST_BYTES));

    let raw_client = headers
        .get(CLIENT_ID_HEADER_NAME)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("anonymous");

    let mut hasher = Sha256::new();
    hasher.update(HTTP_CLIENT_ID_DOMAIN);
    hasher.update(salt);
    hasher.update(raw_client.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    ClientId::from_bytes(digest)
}

fn error_response(status: StatusCode, message: String) -> Response {
    assert!(status.is_client_error() || status.is_server_error());
    assert!(!message.is_empty());
    (status, Json(HttpErrorResponse { error: message })).into_response()
}
