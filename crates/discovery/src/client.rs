//! Private O(1) Payment Discovery PIR client (`DiscoveryPirClient`) supporting both live HTTP
//! (`reqwest`) and in-process Axum `Router` transports, with `HTTP 409` stale-routing retry,
//! bounded setup caching, and strict `0x00` row padding + tag/epoch verification.

use std::collections::HashMap;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use ironwood_pki_protocol::{
    DISCOVERY_ENTRY_BYTES, DISCOVERY_OVERFLOW_BYTES_MAX, DiscoveryEntry, DiscoveryTag,
    P8_PUBLIC_SETUP_BYTES, P8_QUERY_REPLY_BYTES, SessionId, decode_discovery_overflow,
    decode_discovery_row, discovery_row_index, hex32, sha256_bytes, u32_to_usize,
};
use tower::ServiceExt as _;

use crate::error::DiscoveryError;
use crate::map::{DiscoveryEpochDescriptor, DiscoveryMapDocument};
use crate::pir::{
    DISCOVERY_QUERY_NONCE_BYTES, DiscoveryPirEngine, DiscoveryQueryHeader, encode_query_frame,
    parse_reply_frame,
};
use crate::server::MAP_SHA256_HEADER;

/// Upper bound on cached `45,056 B` public setups held by one client (~2.8 MiB max).
pub const CLIENT_SETUP_CACHE_MAX: u32 = 64;
/// Maximum attempts for a single discovery query (initial attempt + 1x retry on HTTP 409).
pub const CLIENT_STALE_RETRY_MAX: u32 = 2;
/// Maximum HTTP response size accepted for `GET /discovery/v1/map` (`4 MiB`).
pub const CLIENT_MAP_BODY_BYTES_MAX: u32 = 4 * 1024 * 1024;
/// Maximum HTTP response size accepted for non-200 error bodies (`64 KiB`).
pub const CLIENT_ERROR_BODY_BYTES_MAX: u32 = 64 * 1024;

/// Raw HTTP response returned by either live `reqwest` or in-process `Router` transport.
struct RawHttpResponse {
    status: StatusCode,
    map_sha256_header: Option<String>,
    body: Vec<u8>,
}

/// Transport abstraction allowing identical client logic over TCP HTTP or in-process `Router`.
enum ClientTransport {
    Http {
        base_url: String,
        client: reqwest::Client,
    },
    Router(Router),
}

impl ClientTransport {
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        max_response_bytes: usize,
    ) -> Result<RawHttpResponse, DiscoveryError> {
        assert!(path.starts_with('/'));
        assert!(max_response_bytes > 0);
        match self {
            Self::Http { base_url, client } => {
                send_http(base_url, client, method, path, body, max_response_bytes).await
            }
            Self::Router(router) => {
                send_router(router, method, path, body, max_response_bytes).await
            }
        }
    }
}

/// Streams a `reqwest::Response` body up to `max_bytes`, failing before allocating unboundedly.
async fn read_bounded_reqwest_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, DiscoveryError> {
    assert!(max_bytes > 0);
    assert!(max_bytes <= u32_to_usize(DISCOVERY_OVERFLOW_BYTES_MAX));
    if let Some(declared) = resp.content_length()
        && declared > max_bytes as u64
    {
        return Err(DiscoveryError::HttpClient(format!(
            "response content-length {declared} exceeds limit {max_bytes}"
        )));
    }
    let initial_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(max_bytes));
    let mut out = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| DiscoveryError::HttpClient(err.to_string()))?
    {
        if chunk.len() > max_bytes.saturating_sub(out.len()) {
            return Err(DiscoveryError::HttpClient(format!(
                "response body exceeds limit {max_bytes} bytes"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    assert!(out.len() <= max_bytes);
    Ok(out)
}

/// Sends one HTTP request over `reqwest::Client`.
async fn send_http(
    base_url: &str,
    client: &reqwest::Client,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
    max_response_bytes: usize,
) -> Result<RawHttpResponse, DiscoveryError> {
    assert!(!base_url.is_empty());
    assert!(path.starts_with('/'));
    let url = format!("{base_url}{path}");
    let req_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
        .map_err(|err| DiscoveryError::HttpClient(err.to_string()))?;
    let mut builder = client.request(req_method, &url);
    if let Some(payload) = body {
        builder = builder
            .header("content-type", "application/octet-stream")
            .body(payload);
    }
    let resp = builder
        .send()
        .await
        .map_err(|err| DiscoveryError::HttpClient(err.to_string()))?;
    let status = StatusCode::from_u16(resp.status().as_u16())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let map_sha256_header = resp
        .headers()
        .get(MAP_SHA256_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let limit = if status == StatusCode::OK {
        max_response_bytes
    } else {
        u32_to_usize(CLIENT_ERROR_BODY_BYTES_MAX)
    };
    let bytes = read_bounded_reqwest_body(resp, limit).await?;
    Ok(RawHttpResponse {
        status,
        map_sha256_header,
        body: bytes,
    })
}

/// Sends one HTTP request directly to an in-process Axum `Router`.
async fn send_router(
    router: &Router,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
    max_response_bytes: usize,
) -> Result<RawHttpResponse, DiscoveryError> {
    assert!(path.starts_with('/'));
    assert!(max_response_bytes > 0);
    let req_body = match body {
        Some(bytes) => Body::from(bytes),
        None => Body::empty(),
    };
    let request = Request::builder()
        .method(method)
        .uri(path)
        .body(req_body)
        .map_err(|err| DiscoveryError::HttpClient(err.to_string()))?;
    let resp = router
        .clone()
        .oneshot(request)
        .await
        .map_err(|err| DiscoveryError::HttpClient(err.to_string()))?;
    let status = resp.status();
    let map_sha256_header = resp
        .headers()
        .get(MAP_SHA256_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let limit = if status == StatusCode::OK {
        max_response_bytes
    } else {
        u32_to_usize(CLIENT_ERROR_BODY_BYTES_MAX)
    };
    let bytes = axum::body::to_bytes(resp.into_body(), limit)
        .await
        .map_err(|err| DiscoveryError::HttpClient(err.to_string()))?;
    Ok(RawHttpResponse {
        status,
        map_sha256_header,
        body: bytes.to_vec(),
    })
}

/// Private Payment Discovery PIR client with lossless overflow recovery.
pub struct DiscoveryPirClient {
    transport: ClientTransport,
    engine: DiscoveryPirEngine,
    setup_cache: HashMap<SessionId, Vec<u8>>,
    overflow_cache: HashMap<SessionId, Vec<DiscoveryEntry>>,
}

impl DiscoveryPirClient {
    /// Creates a Discovery PIR client talking to a live HTTP host at `base_url`.
    pub fn new_http(
        base_url: impl Into<String>,
        engine: DiscoveryPirEngine,
    ) -> Result<Self, DiscoveryError> {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        if base_url.is_empty() {
            return Err(DiscoveryError::HttpClient(
                "base_url must not be empty".to_string(),
            ));
        }
        let client = reqwest::Client::builder()
            .build()
            .map_err(|err| DiscoveryError::HttpClient(err.to_string()))?;
        const { assert!(CLIENT_SETUP_CACHE_MAX >= 1) };
        assert!(!base_url.is_empty());
        Ok(Self {
            transport: ClientTransport::Http { base_url, client },
            engine,
            setup_cache: HashMap::new(),
            overflow_cache: HashMap::new(),
        })
    }

    /// Creates a Discovery PIR client wired directly to an in-process Axum `Router`.
    pub fn new_router(router: Router, engine: DiscoveryPirEngine) -> Self {
        const { assert!(CLIENT_SETUP_CACHE_MAX >= 1) };
        const { assert!(CLIENT_STALE_RETRY_MAX == 2) };
        Self {
            transport: ClientTransport::Router(router),
            engine,
            setup_cache: HashMap::new(),
            overflow_cache: HashMap::new(),
        }
    }

    /// Fetches `/discovery/v1/map` and validates freshness against an independently trusted chain
    /// view `(trusted_tip_height, trusted_anchor_hash)`.
    pub async fn fetch_verified_map(
        &self,
        trusted_tip_height: u32,
        trusted_anchor_hash: &[u8; 32],
    ) -> Result<DiscoveryMapDocument, DiscoveryError> {
        let doc = self.fetch_map().await?;
        let genesis = self.engine.genesis_hash();
        doc.validate_freshness(trusted_tip_height, &genesis, trusted_anchor_hash)?;
        assert!(doc.anchor_hash == *trusted_anchor_hash);
        assert!(doc.anchor_height <= trusted_tip_height);
        Ok(doc)
    }

    /// Fetches and validates `/discovery/v1/map`, verifying `X-Map-Sha256` and `genesis_hash`.
    pub async fn fetch_map(&self) -> Result<DiscoveryMapDocument, DiscoveryError> {
        let resp = self
            .transport
            .send(
                Method::GET,
                "/discovery/v1/map",
                None,
                u32_to_usize(CLIENT_MAP_BODY_BYTES_MAX),
            )
            .await?;
        if resp.status == StatusCode::SERVICE_UNAVAILABLE {
            return Err(DiscoveryError::ServiceUnavailable);
        }
        if resp.status != StatusCode::OK {
            return Err(DiscoveryError::HttpClient(format!(
                "GET /discovery/v1/map returned HTTP {}",
                resp.status
            )));
        }
        let header_hex = resp.map_sha256_header.ok_or(DiscoveryError::IntegrityMismatch {
            context: "missing X-Map-Sha256 header",
        })?;
        let header_sha = hex32::decode_hex32(&header_hex, "X-Map-Sha256")?;
        let computed_sha = sha256_bytes(&resp.body);
        if header_sha != computed_sha {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "X-Map-Sha256 mismatch",
            });
        }
        let json = std::str::from_utf8(&resp.body).map_err(|_| {
            DiscoveryError::IntegrityMismatch {
                context: "non-utf8 discovery map",
            }
        })?;
        let doc = DiscoveryMapDocument::from_canonical_json(json)?;
        if doc.genesis_hash != self.engine.genesis_hash() {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "discovery map genesis_hash mismatch",
            });
        }
        assert!(doc.genesis_hash == self.engine.genesis_hash());
        assert!(header_sha == computed_sha);
        Ok(doc)
    }

    /// Fetches and verifies the `45,056`-byte public setup for `session_id`, using the bounded
    /// in-memory cache when already verified.
    pub async fn fetch_setup(
        &mut self,
        session_id: SessionId,
        expected_public_sha256: [u8; 32],
    ) -> Result<Vec<u8>, DiscoveryError> {
        if let Some(cached) = self.setup_cache.get(&session_id) {
            if cached.len() != u32_to_usize(P8_PUBLIC_SETUP_BYTES)
                || sha256_bytes(cached) != expected_public_sha256
            {
                return Err(DiscoveryError::IntegrityMismatch {
                    context: "cached public setup sha256 mismatch",
                });
            }
            assert!(cached.len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
            assert!(sha256_bytes(cached) == expected_public_sha256);
            return Ok(cached.clone());
        }

        let path = format!("/discovery/v1/setup/{session_id}");
        let resp = self
            .transport
            .send(
                Method::GET,
                &path,
                None,
                u32_to_usize(P8_PUBLIC_SETUP_BYTES),
            )
            .await?;
        if resp.status == StatusCode::SERVICE_UNAVAILABLE {
            return Err(DiscoveryError::ServiceUnavailable);
        }
        if resp.status == StatusCode::NOT_FOUND {
            return Err(DiscoveryError::StaleRouting { session_id });
        }
        if resp.status != StatusCode::OK {
            return Err(DiscoveryError::HttpClient(format!(
                "GET {path} returned HTTP {}",
                resp.status
            )));
        }
        if resp.body.len() != u32_to_usize(P8_PUBLIC_SETUP_BYTES) {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "public setup byte length",
            });
        }
        let actual_sha = sha256_bytes(&resp.body);
        if actual_sha != expected_public_sha256 {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "public setup sha256 mismatch",
            });
        }
        if self.setup_cache.len() >= u32_to_usize(CLIENT_SETUP_CACHE_MAX) {
            self.setup_cache.clear();
        }
        self.setup_cache.insert(session_id, resp.body.clone());
        assert!(actual_sha == expected_public_sha256);
        assert!(resp.body.len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
        Ok(resp.body)
    }

    /// Fetches and verifies a span's lossless public overflow list when `overflow_count > 0`,
    /// using the bounded in-memory cache keyed by `session_id`.
    pub async fn fetch_overflow(
        &mut self,
        desc: &DiscoveryEpochDescriptor,
    ) -> Result<Vec<DiscoveryEntry>, DiscoveryError> {
        if desc.overflow_count == 0 {
            if desc.overflow_sha256 != sha256_bytes(&[]) {
                return Err(DiscoveryError::IntegrityMismatch {
                    context: "non-empty overflow_sha256 for zero overflow_count",
                });
            }
            return Ok(Vec::new());
        }
        if let Some(cached) = self.overflow_cache.get(&desc.session_id) {
            assert!(cached.len() == u32_to_usize(desc.overflow_count));
            return Ok(cached.clone());
        }
        let expected_bytes = u32_to_usize(desc.overflow_count * DISCOVERY_ENTRY_BYTES);
        assert!(expected_bytes <= u32_to_usize(DISCOVERY_OVERFLOW_BYTES_MAX));
        let path = format!("/discovery/v1/overflow/{}", desc.session_id);
        let resp = self
            .transport
            .send(Method::GET, &path, None, expected_bytes)
            .await?;
        if resp.status == StatusCode::SERVICE_UNAVAILABLE {
            return Err(DiscoveryError::ServiceUnavailable);
        }
        if resp.status == StatusCode::NOT_FOUND {
            return Err(DiscoveryError::StaleRouting {
                session_id: desc.session_id,
            });
        }
        if resp.status != StatusCode::OK {
            return Err(DiscoveryError::HttpClient(format!(
                "GET {path} returned HTTP {}",
                resp.status
            )));
        }
        if sha256_bytes(&resp.body) != desc.overflow_sha256 {
            return Err(DiscoveryError::IntegrityMismatch {
                context: "overflow payload sha256 mismatch",
            });
        }
        let decoded = decode_discovery_overflow(
            &resp.body,
            desc.overflow_count,
            desc.start_height,
            desc.end_height,
        )?;
        if self.overflow_cache.len() >= u32_to_usize(CLIENT_SETUP_CACHE_MAX) {
            self.overflow_cache.clear();
        }
        self.overflow_cache.insert(desc.session_id, decoded.clone());
        assert!(decoded.len() == u32_to_usize(desc.overflow_count));
        Ok(decoded)
    }

    /// Privately fetches `epoch_id`'s row for `tag` via PIR (with 1x retry on `HTTP 409`),
    /// merges any lossless overflow entries matching `tag`, verifies strict `0x00` row padding,
    /// and returns all matching `DiscoveryEntry` items.
    pub async fn query_tag(
        &mut self,
        epoch_id: u32,
        tag: DiscoveryTag,
    ) -> Result<Vec<DiscoveryEntry>, DiscoveryError> {
        self.query_with_view(epoch_id, tag, None).await
    }

    /// Authenticate the exact map used for routing, including after a stale-session retry.
    pub async fn query_verified_tag(
        &mut self,
        epoch_id: u32,
        tag: DiscoveryTag,
        tip: u32,
        anchor: &[u8; 32],
    ) -> Result<Vec<DiscoveryEntry>, DiscoveryError> {
        self.query_with_view(epoch_id, tag, Some((tip, anchor)))
            .await
    }

    async fn query_with_view(
        &mut self,
        epoch_id: u32,
        tag: DiscoveryTag,
        trusted: Option<(u32, &[u8; 32])>,
    ) -> Result<Vec<DiscoveryEntry>, DiscoveryError> {
        const { assert!(CLIENT_STALE_RETRY_MAX == 2) };
        let mut last_err: Option<DiscoveryError> = None;

        for attempt in 0..CLIENT_STALE_RETRY_MAX {
            match self.query_tag_once(epoch_id, tag, trusted).await {
                Ok(entries) => {
                    assert!(entries.iter().all(|e| e.tag == tag));
                    return Ok(entries);
                }
                Err(DiscoveryError::StaleRouting { session_id }) => {
                    self.setup_cache.remove(&session_id);
                    self.overflow_cache.remove(&session_id);
                    last_err = Some(DiscoveryError::StaleRouting { session_id });
                    if attempt + 1 == CLIENT_STALE_RETRY_MAX {
                        break;
                    }
                }
                Err(other) => return Err(other),
            }
        }
        Err(last_err.expect("stale routing error recorded"))
    }

    /// Executes a single map + setup + encrypted PIR query attempt for `(epoch_id, tag)`.
    async fn query_tag_once(
        &mut self,
        epoch_id: u32,
        tag: DiscoveryTag,
        trusted: Option<(u32, &[u8; 32])>,
    ) -> Result<Vec<DiscoveryEntry>, DiscoveryError> {
        let map = match trusted {
            Some((tip, anchor)) => self.fetch_verified_map(tip, anchor).await?,
            None => self.fetch_map().await?,
        };
        let epoch_desc = map
            .epoch(epoch_id)
            .ok_or(DiscoveryError::EpochNotFound { epoch_id })?
            .clone();
        let row_index = discovery_row_index(&map.genesis_hash, epoch_id, tag);
        let public_setup = self
            .fetch_setup(epoch_desc.session_id, epoch_desc.public_sha256)
            .await?;

        let (secret, raw_payload) = self.engine.prepare_client_query(row_index)?;
        let mut nonce = [0u8; DISCOVERY_QUERY_NONCE_BYTES as usize];
        getrandom::getrandom(&mut nonce)
            .map_err(|err| DiscoveryError::HttpClient(err.to_string()))?;
        let header = DiscoveryQueryHeader::new(epoch_desc.session_id, nonce);
        let framed_req = encode_query_frame(&header, &raw_payload);

        let path = format!("/discovery/v1/query/{}", epoch_desc.session_id);
        let resp = self
            .transport
            .send(
                Method::POST,
                &path,
                Some(framed_req),
                u32_to_usize(P8_QUERY_REPLY_BYTES),
            )
            .await?;
        let raw_reply = parse_query_http_response(resp, epoch_desc.session_id, &header)?;

        let row_bytes = self
            .engine
            .decode_client_reply(&secret, &public_setup, &raw_reply)?;
        let decoded_row = decode_discovery_row(&row_bytes)?;

        let mut matches = Vec::new();
        for entry in decoded_row.matching_entries(tag) {
            if entry.height < epoch_desc.start_height || entry.height > epoch_desc.end_height {
                return Err(DiscoveryError::IntegrityMismatch {
                    context: "discovery entry height outside epoch bounds",
                });
            }
            matches.push(entry.clone());
        }
        if epoch_desc.overflow_count > 0 {
            let overflow_entries = self.fetch_overflow(&epoch_desc).await?;
            for entry in overflow_entries {
                if entry.tag == tag {
                    matches.push(entry);
                }
            }
        }
        assert!(matches.iter().all(|e| e.tag == tag));
        Ok(matches)
    }
}

/// Maps HTTP status codes from `POST /discovery/v1/query/{session_id}` and validates the echoed
/// 52-byte header.
fn parse_query_http_response(
    resp: RawHttpResponse,
    session_id: SessionId,
    expected_header: &DiscoveryQueryHeader,
) -> Result<Vec<u8>, DiscoveryError> {
    if resp.status == StatusCode::CONFLICT {
        return Err(DiscoveryError::StaleRouting { session_id });
    }
    if resp.status == StatusCode::SERVICE_UNAVAILABLE {
        return Err(DiscoveryError::ServiceUnavailable);
    }
    if resp.status == StatusCode::TOO_MANY_REQUESTS {
        return Err(DiscoveryError::RateLimited);
    }
    if resp.status != StatusCode::OK {
        return Err(DiscoveryError::HttpClient(format!(
            "POST /discovery/v1/query returned HTTP {}",
            resp.status
        )));
    }
    let raw_reply = parse_reply_frame(&resp.body, expected_header)?;
    assert!(raw_reply.len() == u32_to_usize(crate::pir::P8_RAW_REPLY_BYTES));
    assert!(expected_header.session_id == session_id);
    Ok(raw_reply.to_vec())
}
