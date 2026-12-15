//! Bounded wire framing for `/registry/v1/query` requests (`28,212 B`) and replies (`10,292 B`).
//!
//! Layout matching ZIP-XXXX §5.1 and native P8 (`4,096 × 8,192 B`):
//! - Request:  `magic(4) || session_id(32) || nonce(16) || encrypted_query(28,160)` = `28,212 B`
//! - Response: `magic(4) || session_id(32) || nonce(16) || encrypted_reply(10,240)` = `10,292 B`

use ironwood_pki_protocol::{
    DIGEST_BYTES, P8_PUBLIC_SETUP_BYTES, P8_QUERY_REPLY_BYTES, P8_QUERY_REQUEST_BYTES, SessionId,
    const_assert, u32_to_usize,
};

use crate::error::PirError;

/// Four-byte wire magic identifying Ironwood PKI PIR v1 query frames.
pub const QUERY_MAGIC_BYTES: [u8; 4] = *b"ZKP1";

/// Random client nonce length echoed in query responses to bind reply to request.
pub const QUERY_NONCE_BYTES: u32 = 16;

/// Fixed query/response header length: `magic(4) || session_id(32) || nonce(16) = 52 B`.
pub const QUERY_HEADER_BYTES: u32 = 52;

/// Unframed native P8 encrypted query payload size (`28,212 - 52 = 28,160 B`).
pub const P8_RAW_QUERY_PAYLOAD_BYTES: u32 = 28_160;

/// Unframed native P8 encrypted reply payload size (`10,292 - 52 = 10,240 B`).
pub const P8_RAW_REPLY_PAYLOAD_BYTES: u32 = 10_240;

const_assert!(QUERY_HEADER_BYTES == 4 + DIGEST_BYTES + QUERY_NONCE_BYTES);
const_assert!(QUERY_HEADER_BYTES + P8_RAW_QUERY_PAYLOAD_BYTES == P8_QUERY_REQUEST_BYTES);
const_assert!(QUERY_HEADER_BYTES + P8_RAW_REPLY_PAYLOAD_BYTES == P8_QUERY_REPLY_BYTES);
const_assert!(P8_QUERY_REQUEST_BYTES == 28_212);
const_assert!(P8_QUERY_REPLY_BYTES == 10_292);
const_assert!(P8_PUBLIC_SETUP_BYTES == 45_056);

/// 52-byte header prefixed to every `/registry/v1/query` request and echoed in its response.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct QueryHeader {
    pub magic: [u8; 4],
    pub session_id: SessionId,
    pub nonce: [u8; QUERY_NONCE_BYTES as usize],
}

impl QueryHeader {
    /// Constructs a canonical v1 query header for `session_id` and a fresh client `nonce`.
    pub fn new(session_id: SessionId, nonce: [u8; QUERY_NONCE_BYTES as usize]) -> Self {
        assert!(nonce.len() == u32_to_usize(QUERY_NONCE_BYTES));
        assert!(QUERY_MAGIC_BYTES == *b"ZKP1");
        Self {
            magic: QUERY_MAGIC_BYTES,
            session_id,
            nonce,
        }
    }

    /// Encodes the header into its exact 52-byte wire layout.
    pub fn encode(&self) -> [u8; QUERY_HEADER_BYTES as usize] {
        let mut out = [0u8; QUERY_HEADER_BYTES as usize];
        out[0..4].copy_from_slice(&self.magic);
        out[4..36].copy_from_slice(self.session_id.as_bytes());
        out[36..52].copy_from_slice(&self.nonce);
        assert!(out[0..4] == self.magic);
        assert!(out[4..36] == *self.session_id.as_bytes());
        out
    }

    /// Parses a 52-byte query header from an untrusted byte slice and verifies magic.
    pub fn parse(bytes: &[u8]) -> Result<Self, PirError> {
        let header_len = u32_to_usize(QUERY_HEADER_BYTES);
        if bytes.len() < header_len {
            return Err(PirError::InvalidQueryFrame {
                reason: "frame shorter than 52-byte header",
            });
        }
        let magic: [u8; 4] = bytes[0..4].try_into().expect("4-byte magic slice");
        if magic != QUERY_MAGIC_BYTES {
            return Err(PirError::InvalidQueryFrame {
                reason: "unrecognized query magic",
            });
        }
        let session_bytes: [u8; 32] = bytes[4..36].try_into().expect("32-byte session slice");
        let nonce: [u8; 16] = bytes[36..52].try_into().expect("16-byte nonce slice");
        assert!(magic == QUERY_MAGIC_BYTES);
        assert!(nonce.len() == u32_to_usize(QUERY_NONCE_BYTES));
        Ok(Self {
            magic,
            session_id: SessionId::from_bytes(session_bytes),
            nonce,
        })
    }
}

/// Frames a `28,160 B` native P8 query payload into a `28,212 B` `/registry/v1/query` request.
pub fn encode_query_request(header: &QueryHeader, payload: &[u8]) -> Vec<u8> {
    assert!(header.magic == QUERY_MAGIC_BYTES);
    assert!(payload.len() == u32_to_usize(P8_RAW_QUERY_PAYLOAD_BYTES));
    let total_len = u32_to_usize(P8_QUERY_REQUEST_BYTES);
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(payload);
    assert!(out.len() == total_len);
    out
}

/// Validates and splits an untrusted `/registry/v1/query` request body (`28,212 B` exact).
pub fn parse_query_request(body: &[u8]) -> Result<(QueryHeader, &[u8]), PirError> {
    let max_len = u32_to_usize(P8_QUERY_REQUEST_BYTES);
    if body.len() > max_len {
        return Err(PirError::PayloadTooLarge {
            max_bytes: P8_QUERY_REQUEST_BYTES,
            actual_bytes: body.len() as u64,
        });
    }
    let header = QueryHeader::parse(body)?;
    if body.len() != max_len {
        return Err(PirError::InvalidQueryFrame {
            reason: "request length does not equal P8_QUERY_REQUEST_BYTES (28,212 B)",
        });
    }
    let payload = &body[u32_to_usize(QUERY_HEADER_BYTES)..];
    assert!(payload.len() == u32_to_usize(P8_RAW_QUERY_PAYLOAD_BYTES));
    assert!(header.magic == QUERY_MAGIC_BYTES);
    Ok((header, payload))
}

/// Frames a `10,240 B` native P8 reply payload with the echoed 52-byte header (`10,292 B`).
pub fn encode_query_response(header: &QueryHeader, reply: &[u8]) -> Vec<u8> {
    assert!(header.magic == QUERY_MAGIC_BYTES);
    assert!(reply.len() == u32_to_usize(P8_RAW_REPLY_PAYLOAD_BYTES));
    let total_len = u32_to_usize(P8_QUERY_REPLY_BYTES);
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(reply);
    assert!(out.len() == total_len);
    out
}

/// Validates a `/registry/v1/query` response body (`10,292 B` exact) and echoed 52-byte header.
pub fn parse_query_response<'a>(
    expected_header: &QueryHeader,
    body: &'a [u8],
) -> Result<&'a [u8], PirError> {
    assert!(expected_header.magic == QUERY_MAGIC_BYTES);
    let expected_len = u32_to_usize(P8_QUERY_REPLY_BYTES);
    if body.len() != expected_len {
        return Err(PirError::InvalidQueryFrame {
            reason: "response length does not equal P8_QUERY_REPLY_BYTES (10,292 B)",
        });
    }
    let header_len = u32_to_usize(QUERY_HEADER_BYTES);
    if body[..header_len] != expected_header.encode() {
        return Err(PirError::InvalidQueryFrame {
            reason: "response header does not echo request header",
        });
    }
    let reply = &body[header_len..];
    assert!(reply.len() == u32_to_usize(P8_RAW_REPLY_PAYLOAD_BYTES));
    Ok(reply)
}
