//! Native P8 (`4,096 x 8,192 B`) PIR engine, query/reply wire framing, and deterministic mock
//! backend for NU9 Payment Discovery PIR.

use std::sync::Arc;

use ironwood_pki_protocol::{
    DISCOVERY_PROTOCOL_ID, P8_PUBLIC_SETUP_BYTES, P8_QUERY_REPLY_BYTES, P8_QUERY_REQUEST_BYTES,
    ROW_BYTES, SessionId, TABLE_BYTES, TABLE_ROWS_COUNT, const_assert, sha256_bytes, u32_to_usize,
    verify_discovery_table_zero_padding,
};
use rayon::prelude::*;
use reinspiring::native_kernel::PreparedU16Query;
use sha2::{Digest, Sha256};
use zakura_pir_client::native::{NativeSecret, ProfileClientExt as _};
use zakura_pir_protocol::native::{D, NativeSetup, P8, Q};
use zakura_pir_query_server::native::ProfileQueryExt as _;
use zakura_pir_server_core::native::{
    NativePreprocessed, ProfilePublicationExt as _, hint, preprocess,
};

use crate::error::DiscoveryError;

/// Wire magic prefix for framed Discovery PIR queries and echoed replies.
pub const DISCOVERY_QUERY_MAGIC: [u8; 4] = *b"ZDQ1";
/// Length of the 16-byte per-query client nonce in the framed header.
pub const DISCOVERY_QUERY_NONCE_BYTES: u32 = 16;
/// Fixed header length (`magic(4) || session_id(32) || nonce(16) = 52 B`).
pub const DISCOVERY_QUERY_HEADER_BYTES: u32 = 52;
/// Raw native P8 query payload bytes excluding the 52-byte header.
pub const P8_RAW_PAYLOAD_BYTES: u32 = 28_160;
/// Raw native P8 reply payload bytes excluding the 52-byte echoed header.
pub const P8_RAW_REPLY_BYTES: u32 = 10_240;
/// Columns per interleaved scan band in `reinspiring`'s native kernel.
const P8_BAND_COLUMNS: usize = 16;
/// Domain separator for deterministic P8 parameter seed derivation.
const DISCOVERY_P8_SEED_DOMAIN: &[u8] = b"zcash/ironwood/discovery/v1/native-p8\0";

const_assert!(DISCOVERY_QUERY_HEADER_BYTES == 4 + 32 + DISCOVERY_QUERY_NONCE_BYTES);
const_assert!(P8_QUERY_REQUEST_BYTES == DISCOVERY_QUERY_HEADER_BYTES + P8_RAW_PAYLOAD_BYTES);
const_assert!(P8_QUERY_REPLY_BYTES == DISCOVERY_QUERY_HEADER_BYTES + P8_RAW_REPLY_BYTES);
const_assert!(P8_PUBLIC_SETUP_BYTES == 45_056);
const_assert!(ROW_BYTES <= P8_RAW_REPLY_BYTES);

/// 52-byte query header echoed verbatim by the Discovery PIR server.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DiscoveryQueryHeader {
    pub magic: [u8; 4],
    pub session_id: SessionId,
    pub nonce: [u8; DISCOVERY_QUERY_NONCE_BYTES as usize],
}

impl DiscoveryQueryHeader {
    /// Creates a new framed discovery query header.
    pub fn new(
        session_id: SessionId,
        nonce: [u8; DISCOVERY_QUERY_NONCE_BYTES as usize],
    ) -> Self {
        assert!(session_id.as_bytes().len() == 32);
        assert!(nonce.len() == u32_to_usize(DISCOVERY_QUERY_NONCE_BYTES));
        Self {
            magic: DISCOVERY_QUERY_MAGIC,
            session_id,
            nonce,
        }
    }

    /// Encodes the 52-byte header.
    pub fn encode(&self) -> [u8; DISCOVERY_QUERY_HEADER_BYTES as usize] {
        let mut out = [0u8; DISCOVERY_QUERY_HEADER_BYTES as usize];
        out[0..4].copy_from_slice(&self.magic);
        out[4..36].copy_from_slice(self.session_id.as_bytes());
        out[36..52].copy_from_slice(&self.nonce);
        assert!(out[0..4] == self.magic);
        assert!(out.len() == u32_to_usize(DISCOVERY_QUERY_HEADER_BYTES));
        out
    }

    /// Parses a 52-byte header from the prefix of `bytes`.
    pub fn parse(bytes: &[u8]) -> Result<Self, DiscoveryError> {
        let header_len = u32_to_usize(DISCOVERY_QUERY_HEADER_BYTES);
        if bytes.len() < header_len {
            return Err(DiscoveryError::InvalidFrame(format!(
                "frame length {} shorter than header {header_len}",
                bytes.len()
            )));
        }
        let magic: [u8; 4] = bytes[0..4].try_into().expect("magic bytes");
        if magic != DISCOVERY_QUERY_MAGIC {
            return Err(DiscoveryError::InvalidFrame(
                "invalid discovery query magic".to_string(),
            ));
        }
        let mut sid = [0u8; 32];
        sid.copy_from_slice(&bytes[4..36]);
        let mut nonce = [0u8; DISCOVERY_QUERY_NONCE_BYTES as usize];
        nonce.copy_from_slice(&bytes[36..52]);
        assert!(magic == DISCOVERY_QUERY_MAGIC);
        assert!(bytes.len() >= header_len);
        Ok(Self {
            magic,
            session_id: SessionId::from_bytes(sid),
            nonce,
        })
    }
}

/// Frames `header || raw_payload` into an exact `28,212`-byte query request body.
pub fn encode_query_frame(header: &DiscoveryQueryHeader, raw_payload: &[u8]) -> Vec<u8> {
    assert!(raw_payload.len() == u32_to_usize(P8_RAW_PAYLOAD_BYTES));
    let mut frame = Vec::with_capacity(u32_to_usize(P8_QUERY_REQUEST_BYTES));
    frame.extend_from_slice(&header.encode());
    frame.extend_from_slice(raw_payload);
    assert!(frame.len() == u32_to_usize(P8_QUERY_REQUEST_BYTES));
    frame
}

/// Validates and splits a `28,212`-byte query frame against the URL path `expected_session_id`.
pub fn parse_query_frame(
    frame: &[u8],
    expected_session_id: SessionId,
) -> Result<(DiscoveryQueryHeader, &[u8]), DiscoveryError> {
    if frame.len() != u32_to_usize(P8_QUERY_REQUEST_BYTES) {
        return Err(DiscoveryError::InvalidFrame(format!(
            "query frame length {} != expected {}",
            frame.len(),
            P8_QUERY_REQUEST_BYTES
        )));
    }
    let header = DiscoveryQueryHeader::parse(frame)?;
    if header.session_id != expected_session_id {
        return Err(DiscoveryError::InvalidFrame(
            "query header session_id does not match URL path session_id".to_string(),
        ));
    }
    let payload = &frame[u32_to_usize(DISCOVERY_QUERY_HEADER_BYTES)..];
    assert!(payload.len() == u32_to_usize(P8_RAW_PAYLOAD_BYTES));
    assert!(header.session_id == expected_session_id);
    Ok((header, payload))
}

/// Frames `header || raw_reply` into an exact `10,292`-byte query reply body.
pub fn encode_reply_frame(header: &DiscoveryQueryHeader, raw_reply: &[u8]) -> Vec<u8> {
    assert!(raw_reply.len() == u32_to_usize(P8_RAW_REPLY_BYTES));
    let mut frame = Vec::with_capacity(u32_to_usize(P8_QUERY_REPLY_BYTES));
    frame.extend_from_slice(&header.encode());
    frame.extend_from_slice(raw_reply);
    assert!(frame.len() == u32_to_usize(P8_QUERY_REPLY_BYTES));
    frame
}

/// Validates a `10,292`-byte reply frame against the client's sent `expected_header`.
pub fn parse_reply_frame<'a>(
    frame: &'a [u8],
    expected_header: &DiscoveryQueryHeader,
) -> Result<&'a [u8], DiscoveryError> {
    if frame.len() != u32_to_usize(P8_QUERY_REPLY_BYTES) {
        return Err(DiscoveryError::InvalidFrame(format!(
            "reply frame length {} != expected {}",
            frame.len(),
            P8_QUERY_REPLY_BYTES
        )));
    }
    let echoed = DiscoveryQueryHeader::parse(frame)?;
    if echoed != *expected_header {
        return Err(DiscoveryError::IntegrityMismatch {
            context: "reply echoed query header",
        });
    }
    let reply = &frame[u32_to_usize(DISCOVERY_QUERY_HEADER_BYTES)..];
    assert!(reply.len() == u32_to_usize(P8_RAW_REPLY_BYTES));
    assert!(echoed == *expected_header);
    Ok(reply)
}

/// Derives a deterministic 32-byte P8 parameter seed scoped to `(genesis_hash, purpose)`.
fn derive_p8_seed(genesis_hash: &[u8; 32], purpose: &str) -> [u8; 32] {
    assert!(DISCOVERY_P8_SEED_DOMAIN.ends_with(b"\0"));
    assert!(!purpose.is_empty());
    let mut hasher = Sha256::new();
    hasher.update(DISCOVERY_P8_SEED_DOMAIN);
    hasher.update(DISCOVERY_PROTOCOL_ID.as_bytes());
    hasher.update([0u8]);
    hasher.update(genesis_hash);
    hasher.update(purpose.as_bytes());
    hasher.finalize().into()
}

/// Data-independent native P8 parameters shared by Discovery PIR server and client.
pub struct DiscoveryPirParams {
    genesis_hash: [u8; 32],
    masks: Vec<Vec<u64>>,
    setup: NativeSetup,
}

impl DiscoveryPirParams {
    /// Derives deterministic P8 query masks and packing setup for `genesis_hash`.
    pub fn new(genesis_hash: [u8; 32]) -> Self {
        let rows = u32_to_usize(TABLE_ROWS_COUNT);
        let cols = u32_to_usize(ROW_BYTES);
        let masks_seed = derive_p8_seed(&genesis_hash, "query-masks");
        let setup_seed = derive_p8_seed(&genesis_hash, "packing-setup");
        let masks = P8
            .public_query_masks(masks_seed, rows, cols)
            .expect("4,096 x 8,192 is a valid native P8 shape");
        let setup = NativeSetup::new(P8.params(), setup_seed);
        assert!(masks.len() * D == rows);
        assert!(P8.public_len(cols) == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
        Self {
            genesis_hash,
            masks,
            setup,
        }
    }

    /// Returns the genesis hash bound into these P8 parameters.
    #[inline]
    pub fn genesis_hash(&self) -> [u8; 32] {
        assert!(self.masks.len() * D == u32_to_usize(TABLE_ROWS_COUNT));
        assert!(self.genesis_hash.len() == 32);
        self.genesis_hash
    }
}

/// Native P8 prepared runtime for one Discovery PIR epoch table (`4,096 x 8,192 B`).
pub struct NativeP8Runtime {
    params: Arc<DiscoveryPirParams>,
    preprocessed: Vec<NativePreprocessed>,
    db: Vec<u8>,
    public: Vec<u8>,
    public_sha256: [u8; 32],
}

impl NativeP8Runtime {
    /// Builds a native P8 runtime from a validated `32 MiB` row-major Discovery table.
    pub fn build(
        params: Arc<DiscoveryPirParams>,
        rows_bytes: &[u8],
        row_counts: &[u8; TABLE_ROWS_COUNT as usize],
    ) -> Result<Self, DiscoveryError> {
        verify_discovery_table_zero_padding(rows_bytes, row_counts)?;
        let rows = u32_to_usize(TABLE_ROWS_COUNT);
        let cols = u32_to_usize(ROW_BYTES);
        assert!(rows_bytes.len() == rows * cols);

        let mut db = vec![0u8; rows * cols];
        db.par_chunks_mut(rows).enumerate().for_each(|(col, column)| {
            for (row, cell) in column.iter_mut().enumerate() {
                *cell = rows_bytes[row * cols + col];
            }
        });

        let hint_data = hint(&params.masks, rows, cols, |col| {
            &db[col * rows..(col + 1) * rows]
        })
        .map_err(DiscoveryError::PirEngine)?;
        let preprocessed =
            preprocess(&params.setup, &hint_data).map_err(DiscoveryError::PirEngine)?;
        drop(hint_data);

        db.par_chunks_mut(rows * P8_BAND_COLUMNS)
            .for_each(|band| PreparedU16Query::interleave_u8_columns(band, rows));
        let public = P8
            .publish(&preprocessed)
            .map_err(DiscoveryError::PirEngine)?;
        assert!(public.len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
        let public_sha256 = sha256_bytes(&public);

        Ok(Self {
            params,
            preprocessed,
            db,
            public,
            public_sha256,
        })
    }

    /// Evaluates one raw `28,160`-byte native P8 query using caller-provided `scratch`
    /// (`>= 8,192` `u64` words) for zero hot-scan heap allocation, returning the `10,240`-byte
    /// packed reply.
    pub fn answer(
        &self,
        raw_payload: &[u8],
        scratch: &mut [u64],
    ) -> Result<Vec<u8>, DiscoveryError> {
        let rows = u32_to_usize(TABLE_ROWS_COUNT);
        if raw_payload.len() != u32_to_usize(P8_RAW_PAYLOAD_BYTES) {
            return Err(DiscoveryError::InvalidFrame(format!(
                "raw P8 payload length {} != {}",
                raw_payload.len(),
                P8_RAW_PAYLOAD_BYTES
            )));
        }
        let words = self.preprocessed.len() * D;
        assert!(scratch.len() >= words);
        let intermediate = &mut scratch[0..words];
        assert!(self.db.len() == rows * intermediate.len());

        let (keys, query) = P8
            .parse_accepted(&self.params.setup, raw_payload, rows)
            .map_err(DiscoveryError::PirEngine)?;
        let prepared = PreparedU16Query::new(&query, Q)
            .map_err(|err| DiscoveryError::PirEngine(err.to_string()))?;
        intermediate
            .par_chunks_mut(P8_BAND_COLUMNS)
            .zip(self.db.par_chunks(rows * P8_BAND_COLUMNS))
            .for_each(|(out, band)| prepared.multiply_interleaved_u8(band, out));
        let reply = P8
            .pack(&self.preprocessed, &keys, intermediate)
            .map_err(DiscoveryError::PirEngine)?;
        assert!(reply.len() == u32_to_usize(P8_RAW_REPLY_BYTES));
        Ok(reply)
    }
}

/// Fast deterministic mock runtime preserving exact `45,056 B` / `28,160 B` / `10,240 B` wire
/// sizes and strict `0x00` padding verification for rapid unit/reorg tests.
pub struct MockDiscoveryRuntime {
    rows: Vec<u8>,
    public: Vec<u8>,
    public_sha256: [u8; 32],
}

impl MockDiscoveryRuntime {
    /// Builds a mock runtime from a validated `32 MiB` Discovery table.
    pub fn build(
        rows_bytes: &[u8],
        row_counts: &[u8; TABLE_ROWS_COUNT as usize],
    ) -> Result<Self, DiscoveryError> {
        verify_discovery_table_zero_padding(rows_bytes, row_counts)?;
        assert!(rows_bytes.len() == u32_to_usize(TABLE_BYTES));
        let rows_digest = sha256_bytes(rows_bytes);
        let mut public = vec![0u8; u32_to_usize(P8_PUBLIC_SETUP_BYTES)];
        for (chunk_idx, chunk) in public.chunks_mut(32).enumerate() {
            let mut hasher = Sha256::new();
            hasher.update(b"ironwood-discovery-mock-setup\0");
            hasher.update(rows_digest);
            hasher.update((chunk_idx as u32).to_le_bytes());
            let hash: [u8; 32] = hasher.finalize().into();
            chunk.copy_from_slice(&hash[0..chunk.len()]);
        }
        let public_sha256 = sha256_bytes(&public);
        assert!(public.len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
        Ok(Self {
            rows: rows_bytes.to_vec(),
            public,
            public_sha256,
        })
    }

    /// Evaluates one `28,160`-byte mock query payload and returns a `10,240`-byte reply.
    pub fn answer(&self, raw_payload: &[u8]) -> Result<Vec<u8>, DiscoveryError> {
        if raw_payload.len() != u32_to_usize(P8_RAW_PAYLOAD_BYTES) {
            return Err(DiscoveryError::InvalidFrame(
                "invalid mock payload length".to_string(),
            ));
        }
        let row_index = u32::from_le_bytes(
            raw_payload[0..4].try_into().expect("row_index bytes"),
        );
        if row_index >= TABLE_ROWS_COUNT {
            return Err(DiscoveryError::InvalidFrame(
                "mock row_index out of range".to_string(),
            ));
        }
        let row_len = u32_to_usize(ROW_BYTES);
        let start = u32_to_usize(row_index) * row_len;
        let mut reply = vec![0u8; u32_to_usize(P8_RAW_REPLY_BYTES)];
        reply[0..row_len].copy_from_slice(&self.rows[start..(start + row_len)]);
        assert!(reply.len() == u32_to_usize(P8_RAW_REPLY_BYTES));
        assert!(row_index < TABLE_ROWS_COUNT);
        Ok(reply)
    }
}

/// Prepared Discovery PIR table runtime (either real native P8 or fast mock).
pub enum PreparedDiscoveryTable {
    NativeP8(Box<NativeP8Runtime>),
    Mock(Box<MockDiscoveryRuntime>),
}

impl PreparedDiscoveryTable {
    /// Returns the immutable `45,056`-byte public setup payload.
    pub fn public_setup_bytes(&self) -> &[u8] {
        let bytes = match self {
            Self::NativeP8(rt) => rt.public.as_slice(),
            Self::Mock(rt) => rt.public.as_slice(),
        };
        assert!(bytes.len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
        assert!(sha256_bytes(bytes) == self.public_sha256());
        bytes
    }

    /// Returns the SHA-256 digest of `public_setup_bytes()`.
    pub fn public_sha256(&self) -> [u8; 32] {
        let digest = match self {
            Self::NativeP8(rt) => rt.public_sha256,
            Self::Mock(rt) => rt.public_sha256,
        };
        assert!(digest.len() == 32);
        digest
    }

    /// Evaluates one raw `28,160`-byte query payload using pre-allocated `scratch` (`>= 8,192`
    /// `u64` words) and returns the `10,240`-byte reply.
    pub fn answer_raw(
        &self,
        raw_payload: &[u8],
        scratch: &mut [u64],
    ) -> Result<Vec<u8>, DiscoveryError> {
        assert!(raw_payload.len() == u32_to_usize(P8_RAW_PAYLOAD_BYTES));
        assert!(scratch.len() >= u32_to_usize(ROW_BYTES));
        let reply = match self {
            Self::NativeP8(rt) => rt.answer(raw_payload, scratch)?,
            Self::Mock(rt) => rt.answer(raw_payload)?,
        };
        assert!(reply.len() == u32_to_usize(P8_RAW_REPLY_BYTES));
        Ok(reply)
    }
}

/// Client-side query secret held across a single Discovery PIR round-trip.
pub enum DiscoveryClientSecret {
    NativeP8(Box<NativeSecret>),
    Mock { row_index: u32 },
}

/// Selectable PIR engine mode (`NativeP8` for production/E2E, `Mock` for fast unit/VOPR tests).
#[derive(Clone)]
pub enum DiscoveryPirEngine {
    NativeP8(Arc<DiscoveryPirParams>),
    Mock { genesis_hash: [u8; 32] },
}

impl DiscoveryPirEngine {
    /// Creates a real native P8 engine bound to `genesis_hash`.
    pub fn native_p8(genesis_hash: [u8; 32]) -> Self {
        let params = Arc::new(DiscoveryPirParams::new(genesis_hash));
        assert!(params.genesis_hash() == genesis_hash);
        assert!(params.masks.len() * D == u32_to_usize(TABLE_ROWS_COUNT));
        Self::NativeP8(params)
    }

    /// Creates a fast deterministic mock engine bound to `genesis_hash`.
    pub fn mock(genesis_hash: [u8; 32]) -> Self {
        assert!(genesis_hash.len() == 32);
        const { assert!(TABLE_ROWS_COUNT == 4_096) };
        Self::Mock { genesis_hash }
    }

    /// Returns the genesis hash bound into this engine.
    pub fn genesis_hash(&self) -> [u8; 32] {
        let hash = match self {
            Self::NativeP8(params) => params.genesis_hash(),
            Self::Mock { genesis_hash } => *genesis_hash,
        };
        assert!(hash.len() == 32);
        hash
    }

    /// Prepares one `32 MiB` epoch table for PIR serving after paired `0x00` padding verification.
    pub fn prepare_table(
        &self,
        rows_bytes: &[u8],
        row_counts: &[u8; TABLE_ROWS_COUNT as usize],
    ) -> Result<PreparedDiscoveryTable, DiscoveryError> {
        assert!(rows_bytes.len() == u32_to_usize(TABLE_BYTES));
        let prepared = match self {
            Self::NativeP8(params) => PreparedDiscoveryTable::NativeP8(Box::new(
                NativeP8Runtime::build(params.clone(), rows_bytes, row_counts)?,
            )),
            Self::Mock { .. } => PreparedDiscoveryTable::Mock(Box::new(
                MockDiscoveryRuntime::build(rows_bytes, row_counts)?,
            )),
        };
        assert!(prepared.public_setup_bytes().len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
        Ok(prepared)
    }

    /// Builds a client query for `row_index` in `0..4,096`.
    pub fn prepare_client_query(
        &self,
        row_index: u32,
    ) -> Result<(DiscoveryClientSecret, Vec<u8>), DiscoveryError> {
        assert!(row_index < TABLE_ROWS_COUNT);
        match self {
            Self::NativeP8(params) => {
                let (secret, upload) = P8
                    .prepare(
                        &params.setup,
                        &params.masks,
                        u32_to_usize(TABLE_ROWS_COUNT),
                        u32_to_usize(row_index),
                    )
                    .map_err(DiscoveryError::PirEngine)?;
                assert!(upload.len() == u32_to_usize(P8_RAW_PAYLOAD_BYTES));
                Ok((DiscoveryClientSecret::NativeP8(Box::new(secret)), upload))
            }
            Self::Mock { .. } => {
                let mut upload = vec![0u8; u32_to_usize(P8_RAW_PAYLOAD_BYTES)];
                upload[0..4].copy_from_slice(&row_index.to_le_bytes());
                assert!(upload.len() == u32_to_usize(P8_RAW_PAYLOAD_BYTES));
                Ok((DiscoveryClientSecret::Mock { row_index }, upload))
            }
        }
    }

    /// Decrypts a raw `10,240`-byte PIR reply into the exact `8,192`-byte discovery row.
    pub fn decode_client_reply(
        &self,
        secret: &DiscoveryClientSecret,
        public_setup: &[u8],
        raw_reply: &[u8],
    ) -> Result<[u8; ROW_BYTES as usize], DiscoveryError> {
        if public_setup.len() != u32_to_usize(P8_PUBLIC_SETUP_BYTES) {
            return Err(DiscoveryError::InvalidFrame(
                "public setup length mismatch".to_string(),
            ));
        }
        if raw_reply.len() != u32_to_usize(P8_RAW_REPLY_BYTES) {
            return Err(DiscoveryError::InvalidFrame(
                "raw reply length mismatch".to_string(),
            ));
        }
        let row_len = u32_to_usize(ROW_BYTES);
        match (self, secret) {
            (Self::NativeP8(_), DiscoveryClientSecret::NativeP8(sec)) => {
                let decoded = P8
                    .decode_cols(sec, public_setup, raw_reply, row_len)
                    .map_err(DiscoveryError::PirEngine)?;
                assert!(decoded.len() == row_len);
                let row: [u8; ROW_BYTES as usize] = decoded
                    .try_into()
                    .expect("decoded row equals ROW_BYTES");
                Ok(row)
            }
            (Self::Mock { .. }, DiscoveryClientSecret::Mock { row_index }) => {
                assert!(*row_index < TABLE_ROWS_COUNT);
                let mut row = [0u8; ROW_BYTES as usize];
                row.copy_from_slice(&raw_reply[0..row_len]);
                Ok(row)
            }
            _ => Err(DiscoveryError::PirEngine(
                "client secret does not match discovery PIR engine mode".to_string(),
            )),
        }
    }
}
