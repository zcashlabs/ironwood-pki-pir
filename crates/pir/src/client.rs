//! ZIP-XXXX §6 O(1) Wallet Registry Client with permanent `"final"` setup caching,
//! local `(digest -> ek)` caching, paired verification (I1–I6), and bounded `HTTP 409` retry.

use std::collections::HashMap;
use std::future::Future;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use ironwood_pki_protocol::{
    EncapsulationKey, KeyDigest, MapDocument, P8_PUBLIC_SETUP_BYTES, P8_QUERY_REPLY_BYTES,
    P8_QUERY_REQUEST_BYTES, SessionId, ShortReceiver, TableDescriptor, const_assert,
    decode_row_entry, sha256_bytes, u32_to_usize,
};
use tower::ServiceExt as _;

use crate::error::PirError;
use crate::framing::{
    QUERY_NONCE_BYTES, QueryHeader, encode_query_request, parse_query_response,
};
use crate::server::{ApiErrorBody, HEADER_MAP_SHA256};
use crate::table::PirBackend;

/// Bounded lookup attempts: 1 initial attempt + at most 1 retry on `HTTP 409 stale_routing`.
pub const LOOKUP_ATTEMPTS_MAX: u32 = 2;
/// Maximum HTTP response size accepted for `GET /registry/v1/map` (`4 MiB`).
pub const HTTP_MAP_BODY_BYTES_MAX: u32 = 4 * 1024 * 1024;
/// Maximum HTTP response size accepted for error responses (`64 KiB`).
pub const HTTP_ERROR_BODY_BYTES_MAX: u32 = 64 * 1024;

const_assert!(LOOKUP_ATTEMPTS_MAX == 2);
const_assert!(HTTP_MAP_BODY_BYTES_MAX >= P8_PUBLIC_SETUP_BYTES);
const_assert!(HTTP_ERROR_BODY_BYTES_MAX >= P8_QUERY_REPLY_BYTES);

/// Raw `/registry/v1/map` response payload paired with its `X-Map-Sha256` header digest.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct MapHttpResponse {
    pub body: Vec<u8>,
    pub map_sha256: [u8; 32],
}

/// Transport abstraction allowing `RegistryClient` to talk over real HTTP (`HttpTransport`),
/// directly to an in-process `axum::Router` (`RouterTransport`), or to a fault-injecting VOPR
/// transport.
pub trait RegistryTransport: Send + Sync {
    /// Executes `GET /registry/v1/map`.
    fn get_map(&self) -> impl Future<Output = Result<MapHttpResponse, PirError>> + Send;

    /// Executes `GET /registry/v1/public/{session_id}`.
    fn get_public_setup(
        &self,
        session_id: SessionId,
    ) -> impl Future<Output = Result<Vec<u8>, PirError>> + Send;

    /// Executes `POST /registry/v1/query` with a framed `28,212 B` request body.
    fn post_query(
        &self,
        request_bytes: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, PirError>> + Send;
}

/// Real HTTP transport backed by `reqwest::Client`.
#[derive(Clone, Debug)]
pub struct HttpTransport {
    base_url: String,
    client: reqwest::Client,
}

impl HttpTransport {
    /// Creates an HTTP transport targeting `base_url` (e.g., `"http://127.0.0.1:8080"`).
    pub fn new(base_url: impl Into<String>) -> Result<Self, PirError> {
        let trimmed = base_url.into().trim_end_matches('/').to_owned();
        if trimmed.is_empty() {
            return Err(PirError::InvalidConfig {
                reason: "base_url must not be empty",
            });
        }
        let client = reqwest::Client::builder()
            .build()
            .map_err(|err| PirError::Transport {
                reason: err.to_string(),
            })?;
        assert!(!trimmed.is_empty());
        assert!(!trimmed.ends_with('/'));
        Ok(Self {
            base_url: trimmed,
            client,
        })
    }
}

fn parse_map_sha256_header(value: Option<&str>) -> Result<[u8; 32], PirError> {
    let hex_str = value.ok_or_else(|| PirError::Transport {
        reason: "missing X-Map-Sha256 response header".to_owned(),
    })?;
    let mut out = [0u8; 32];
    if hex_str.len() != 64 {
        return Err(PirError::Transport {
            reason: "malformed X-Map-Sha256 response header length".to_owned(),
        });
    }
    hex::decode_to_slice(hex_str, &mut out).map_err(|_| PirError::Transport {
        reason: "malformed hex in X-Map-Sha256 response header".to_owned(),
    })?;
    assert!(out.len() == 32);
    assert!(hex_str.len() == 64);
    Ok(out)
}

async fn read_bounded_reqwest_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, PirError> {
    assert!(max_bytes > 0);
    assert!(max_bytes <= u32_to_usize(HTTP_MAP_BODY_BYTES_MAX));
    if let Some(declared) = resp.content_length()
        && declared > max_bytes as u64
    {
        return Err(PirError::Transport {
            reason: format!("response content-length {declared} exceeds limit {max_bytes}"),
        });
    }
    let initial_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(max_bytes));
    let mut out = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp.chunk().await.map_err(|err| PirError::Transport {
        reason: err.to_string(),
    })? {
        if chunk.len() > max_bytes.saturating_sub(out.len()) {
            return Err(PirError::Transport {
                reason: format!("response body exceeds limit {max_bytes} bytes"),
            });
        }
        out.extend_from_slice(&chunk);
    }
    assert!(out.len() <= max_bytes);
    Ok(out)
}

fn check_ok_status(status: StatusCode, body: &[u8]) -> Result<(), PirError> {
    assert!(status.as_u16() >= 100);
    if status == StatusCode::OK {
        assert!(status.is_success());
        return Ok(());
    }
    if status.is_client_error() || status.is_server_error() {
        return Err(map_error_status(status, body));
    }
    Err(PirError::HttpStatus {
        status: status.as_u16(),
        message: format!("expected HTTP 200 OK, got {}", status.as_u16()),
    })
}

fn map_error_status(status: StatusCode, body: &[u8]) -> PirError {
    assert!(status.is_client_error() || status.is_server_error());
    let parsed_error: Option<ApiErrorBody> = serde_json::from_slice(body).ok();
    match status {
        StatusCode::CONFLICT => {
            let map_sha256 = parsed_error
                .and_then(|err| err.map_sha256)
                .and_then(|h| parse_map_sha256_header(Some(&h)).ok());
            PirError::StaleRouting { map_sha256 }
        }
        StatusCode::SERVICE_UNAVAILABLE => PirError::ServiceUnavailable,
        StatusCode::TOO_MANY_REQUESTS => PirError::TooManyRequests,
        other => {
            let message = parsed_error
                .map(|e| e.message)
                .unwrap_or_else(|| String::from_utf8_lossy(body).into_owned());
            assert!(other.as_u16() >= 400);
            PirError::HttpStatus {
                status: other.as_u16(),
                message,
            }
        }
    }
}

impl RegistryTransport for HttpTransport {
    async fn get_map(&self) -> Result<MapHttpResponse, PirError> {
        let url = format!("{}/registry/v1/map", self.base_url);
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|err| PirError::Transport {
                reason: err.to_string(),
            })?;
        let status = resp.status();
        let header_str = resp
            .headers()
            .get(HEADER_MAP_SHA256)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let limit = if status == StatusCode::OK {
            u32_to_usize(HTTP_MAP_BODY_BYTES_MAX)
        } else {
            u32_to_usize(HTTP_ERROR_BODY_BYTES_MAX)
        };
        let body = read_bounded_reqwest_body(resp, limit).await?;
        check_ok_status(status, &body)?;
        if body.is_empty() {
            return Err(PirError::Transport {
                reason: "empty /registry/v1/map response body".to_owned(),
            });
        }
        let map_sha256 = parse_map_sha256_header(header_str.as_deref())?;
        assert!(!body.is_empty());
        assert!(map_sha256.len() == 32);
        Ok(MapHttpResponse { body, map_sha256 })
    }

    async fn get_public_setup(&self, session_id: SessionId) -> Result<Vec<u8>, PirError> {
        let url = format!("{}/registry/v1/public/{}", self.base_url, session_id);
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|err| PirError::Transport {
                reason: err.to_string(),
            })?;
        let status = resp.status();
        let limit = if status == StatusCode::OK {
            u32_to_usize(P8_PUBLIC_SETUP_BYTES)
        } else {
            u32_to_usize(HTTP_ERROR_BODY_BYTES_MAX)
        };
        let body = read_bounded_reqwest_body(resp, limit).await?;
        check_ok_status(status, &body)?;
        if body.is_empty() {
            return Err(PirError::InvalidPublicSetupLength {
                expected_bytes: P8_PUBLIC_SETUP_BYTES,
                actual_bytes: 0,
            });
        }
        assert!(status == StatusCode::OK);
        assert!(body.len() <= u32_to_usize(P8_PUBLIC_SETUP_BYTES));
        Ok(body)
    }

    async fn post_query(&self, request_bytes: Vec<u8>) -> Result<Vec<u8>, PirError> {
        assert!(request_bytes.len() == u32_to_usize(P8_QUERY_REQUEST_BYTES));
        let url = format!("{}/registry/v1/query", self.base_url);
        let resp = self
            .client
            .post(&url)
            .header("content-type", "application/octet-stream")
            .body(request_bytes)
            .send()
            .await
            .map_err(|err| PirError::Transport {
                reason: err.to_string(),
            })?;
        let status = resp.status();
        let limit = if status == StatusCode::OK {
            u32_to_usize(P8_QUERY_REPLY_BYTES)
        } else {
            u32_to_usize(HTTP_ERROR_BODY_BYTES_MAX)
        };
        let body = read_bounded_reqwest_body(resp, limit).await?;
        check_ok_status(status, &body)?;
        assert!(status == StatusCode::OK);
        assert!(body.len() <= u32_to_usize(P8_QUERY_REPLY_BYTES));
        Ok(body)
    }
}

/// Deterministic in-process HTTP transport dispatching directly to an `axum::Router`.
#[derive(Clone)]
pub struct RouterTransport {
    router: Router,
}

impl RouterTransport {
    /// Wraps an `axum::Router` produced by `QueryHost::router`.
    pub fn new(router: Router) -> Self {
        const { assert!(P8_QUERY_REQUEST_BYTES == 28_212) };
        const { assert!(P8_QUERY_REPLY_BYTES == 10_292) };
        Self { router }
    }

    async fn execute(
        &self,
        request: Request<Body>,
        max_body: usize,
    ) -> Result<(StatusCode, Option<String>, Vec<u8>), PirError> {
        assert!(max_body > 0);
        assert!(max_body <= u32_to_usize(HTTP_MAP_BODY_BYTES_MAX));
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .map_err(|err| PirError::Transport {
                reason: err.to_string(),
            })?;
        let status = response.status();
        let header_sha = response
            .headers()
            .get(HEADER_MAP_SHA256)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let effective_limit = if status == StatusCode::OK {
            max_body
        } else {
            u32_to_usize(HTTP_ERROR_BODY_BYTES_MAX)
        };
        let bytes = axum::body::to_bytes(response.into_body(), effective_limit)
            .await
            .map_err(|err| PirError::Transport {
                reason: err.to_string(),
            })?
            .to_vec();
        assert!(bytes.len() <= effective_limit);
        Ok((status, header_sha, bytes))
    }
}

impl RegistryTransport for RouterTransport {
    async fn get_map(&self) -> Result<MapHttpResponse, PirError> {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/registry/v1/map")
            .body(Body::empty())
            .expect("valid map request");
        let (status, header_sha, body) = self
            .execute(req, u32_to_usize(HTTP_MAP_BODY_BYTES_MAX))
            .await?;
        check_ok_status(status, &body)?;
        if body.is_empty() {
            return Err(PirError::Transport {
                reason: "empty /registry/v1/map response body".to_owned(),
            });
        }
        let map_sha256 = parse_map_sha256_header(header_sha.as_deref())?;
        assert!(!body.is_empty());
        assert!(map_sha256.len() == 32);
        Ok(MapHttpResponse { body, map_sha256 })
    }

    async fn get_public_setup(&self, session_id: SessionId) -> Result<Vec<u8>, PirError> {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/registry/v1/public/{session_id}"))
            .body(Body::empty())
            .expect("valid public setup request");
        let (status, _, body) = self
            .execute(req, u32_to_usize(P8_PUBLIC_SETUP_BYTES))
            .await?;
        check_ok_status(status, &body)?;
        if body.is_empty() {
            return Err(PirError::InvalidPublicSetupLength {
                expected_bytes: P8_PUBLIC_SETUP_BYTES,
                actual_bytes: 0,
            });
        }
        assert!(status == StatusCode::OK);
        assert!(body.len() <= u32_to_usize(P8_PUBLIC_SETUP_BYTES));
        Ok(body)
    }

    async fn post_query(&self, request_bytes: Vec<u8>) -> Result<Vec<u8>, PirError> {
        assert!(request_bytes.len() == u32_to_usize(P8_QUERY_REQUEST_BYTES));
        let req = Request::builder()
            .method(Method::POST)
            .uri("/registry/v1/query")
            .header("content-type", "application/octet-stream")
            .body(Body::from(request_bytes))
            .expect("valid query request");
        let (status, _, body) = self
            .execute(req, u32_to_usize(P8_QUERY_REPLY_BYTES))
            .await?;
        check_ok_status(status, &body)?;
        assert!(status == StatusCode::OK);
        assert!(body.len() <= u32_to_usize(P8_QUERY_REPLY_BYTES));
        Ok(body)
    }
}

/// Monotonic client counters useful for wallet telemetry, tests, and VOPR assertions.
#[derive(Copy, Clone, Eq, PartialEq, Default, Debug)]
pub struct ClientStats {
    pub map_fetches_count: u64,
    pub public_fetches_count: u64,
    pub pir_queries_count: u64,
    pub key_cache_hits_count: u64,
    pub public_cache_hits_count: u64,
    pub stale_retries_count: u64,
}

/// O(1) Wallet Registry Client implementing ZIP-XXXX §6.1.
pub struct RegistryClient<B: PirBackend, T: RegistryTransport> {
    genesis_hash: [u8; 32],
    backend: B,
    transport: T,
    final_public_cache: HashMap<SessionId, Vec<u8>>,
    key_cache: HashMap<KeyDigest, EncapsulationKey>,
    stats: ClientStats,
}

/// Ergonomic alias for `RegistryClient` used by downstream wallet / discovery integration.
pub type PkiPirClient<B, T> = RegistryClient<B, T>;

impl<B: PirBackend, T: RegistryTransport> RegistryClient<B, T> {
    /// Creates a new `RegistryClient` scoped to `genesis_hash`.
    pub fn new(genesis_hash: [u8; 32], backend: B, transport: T) -> Self {
        assert!(genesis_hash.len() == 32);
        const { assert!(LOOKUP_ATTEMPTS_MAX == 2) };
        Self {
            genesis_hash,
            backend,
            transport,
            final_public_cache: HashMap::new(),
            key_cache: HashMap::new(),
            stats: ClientStats::default(),
        }
    }

    /// Returns monotonic client request and cache counters.
    #[inline]
    pub fn stats(&self) -> ClientStats {
        assert!(self.stats.stale_retries_count <= self.stats.map_fetches_count);
        assert!(self.genesis_hash.len() == 32);
        self.stats
    }

    /// Returns the number of cached `"final"` table public setups held locally.
    #[inline]
    pub fn cached_final_public_count(&self) -> u32 {
        let count = self.final_public_cache.len() as u32;
        assert!(u32_to_usize(count) == self.final_public_cache.len());
        assert!(self.genesis_hash.len() == 32);
        count
    }

    /// Returns the number of verified `(digest -> ek)` entries cached locally.
    #[inline]
    pub fn cached_keys_count(&self) -> u32 {
        let count = self.key_cache.len() as u32;
        assert!(u32_to_usize(count) == self.key_cache.len());
        assert!(self.genesis_hash.len() == 32);
        count
    }

    /// Fetches `/registry/v1/map` and validates canonical JSON, `X-Map-Sha256`, invariants, and
    /// freshness against the wallet's trusted chain tip `(tip_height, expected_anchor_hash)`.
    pub async fn fetch_verified_map(
        &mut self,
        tip_height: u32,
        expected_anchor_hash: &[u8; 32],
    ) -> Result<MapDocument, PirError> {
        let response = self.transport.get_map().await?;
        self.stats.map_fetches_count += 1;
        let map = MapDocument::from_canonical_json(&response.body, Some(&response.map_sha256))?;
        map.validate_freshness(tip_height, &self.genesis_hash, expected_anchor_hash)?;
        assert!(map.genesis_hash == self.genesis_hash);
        assert!(map.anchor_hash == *expected_anchor_hash);
        Ok(map)
    }

    /// Resolves `receiver` (`d || pk_d || digest || rank_index`) to its authenticated ML-KEM-768
    /// `EncapsulationKey` in O(1) (at most 1 encrypted PIR query, or 0 if cached locally),
    /// retrying once on `HTTP 409 stale_routing` across a 4-block tick boundary.
    pub async fn lookup_short_receiver(
        &mut self,
        receiver: &ShortReceiver,
        tip_height: u32,
        expected_anchor_hash: &[u8; 32],
    ) -> Result<EncapsulationKey, PirError> {
        if let Some(cached_ek) = self.key_cache.get(&receiver.digest) {
            assert!(cached_ek.digest(&self.genesis_hash) == receiver.digest);
            self.stats.key_cache_hits_count += 1;
            return Ok(cached_ek.clone());
        }
        const { assert!(LOOKUP_ATTEMPTS_MAX == 2) };
        for attempt in 0..LOOKUP_ATTEMPTS_MAX {
            match self
                .lookup_once(receiver, tip_height, expected_anchor_hash)
                .await
            {
                Ok(ek) => {
                    assert!(ek.digest(&self.genesis_hash) == receiver.digest);
                    self.key_cache.insert(receiver.digest, ek.clone());
                    return Ok(ek);
                }
                Err(PirError::StaleRouting { .. }) if attempt + 1 < LOOKUP_ATTEMPTS_MAX => {
                    self.stats.stale_retries_count += 1;
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!("bounded lookup retry loop always returns inside loop")
    }

    async fn lookup_once(
        &mut self,
        receiver: &ShortReceiver,
        tip_height: u32,
        expected_anchor_hash: &[u8; 32],
    ) -> Result<EncapsulationKey, PirError> {
        let map = self
            .fetch_verified_map(tip_height, expected_anchor_hash)
            .await?;
        if receiver.rank_index >= map.total_entries_count {
            return Err(PirError::RankNotConfirmed {
                rank_index: receiver.rank_index,
                total_entries_count: map.total_entries_count,
            });
        }
        let address = receiver.slot_address();
        let table = map
            .table(address.table_index)
            .ok_or(PirError::TableNotFound {
                table_index: address.table_index,
            })?
            .clone();
        let public_setup = self.get_or_fetch_public_setup(&table).await?;
        let (secret, raw_query) = self.backend.prepare_client_query(address.row_index)?;
        let mut nonce = [0u8; QUERY_NONCE_BYTES as usize];
        getrandom::getrandom(&mut nonce).map_err(|err| PirError::Transport {
            reason: err.to_string(),
        })?;
        let header = QueryHeader::new(table.session_id, nonce);
        let request_bytes = encode_query_request(&header, &raw_query);
        let response_bytes = self.transport.post_query(request_bytes).await?;
        self.stats.pir_queries_count += 1;
        let reply_payload = parse_query_response(&header, &response_bytes)?;
        let row = self
            .backend
            .decode_client_reply(&secret, &public_setup, reply_payload)?;
        let entry = decode_row_entry(
            &row,
            &self.genesis_hash,
            table.entries_count,
            address,
            &receiver.digest,
        )?;
        assert!(entry.rank_index == receiver.rank_index);
        assert!(entry.digest == receiver.digest);
        Ok(entry.ek)
    }

    async fn get_or_fetch_public_setup(
        &mut self,
        table: &TableDescriptor,
    ) -> Result<Vec<u8>, PirError> {
        if let Some(cached) = self.final_public_cache.get(&table.session_id) {
            assert!(cached.len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
            assert!(sha256_bytes(cached) == table.public_sha256);
            self.stats.public_cache_hits_count += 1;
            return Ok(cached.clone());
        }
        let bytes = self.transport.get_public_setup(table.session_id).await?;
        self.stats.public_fetches_count += 1;
        if bytes.len() != u32_to_usize(P8_PUBLIC_SETUP_BYTES) {
            return Err(PirError::InvalidPublicSetupLength {
                expected_bytes: P8_PUBLIC_SETUP_BYTES,
                actual_bytes: bytes.len() as u64,
            });
        }
        if sha256_bytes(&bytes) != table.public_sha256 {
            return Err(PirError::PublicSetupDigestMismatch);
        }
        if table.state.is_final() {
            self.final_public_cache
                .insert(table.session_id, bytes.clone());
        }
        assert!(bytes.len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
        assert!(sha256_bytes(&bytes) == table.public_sha256);
        Ok(bytes)
    }
}
