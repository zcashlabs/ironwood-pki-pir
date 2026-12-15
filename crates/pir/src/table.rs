//! Native P8 `reinspiring` PIR backend (`4,096 × 8,192 B`), pre-allocated scratch pool,
//! and fast deterministic mock backend for unit/VOPR testing (ZIP-XXXX §5.1).

use std::fmt;
use std::sync::{Arc, Mutex};

use ironwood_pki_protocol::{
    DATA_TABLE_ENTRIES_COUNT_MAX, P8_PUBLIC_SETUP_BYTES, QUERY_CONCURRENCY_MAX, ROW_BYTES,
    TABLE_BYTES, TABLE_ROWS_COUNT, const_assert, div_exact_u32, sha256_bytes, u32_to_usize,
    verify_table_zero_padding,
};
use rayon::prelude::*;
use reinspiring::native_kernel::PreparedU16Query;
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zakura_pir_client::native::{NativeSecret, ProfileClientExt as _};
use zakura_pir_protocol::native::{D, NativeSetup, P8, PREPARED_HEADER_BYTES, Q};
use zakura_pir_query_server::native::ProfileQueryExt as _;
use zakura_pir_server_core::native::{
    NativePreprocessed, ProfilePublicationExt as _, hint, preprocess,
};

use crate::error::PirError;
use crate::framing::{P8_RAW_QUERY_PAYLOAD_BYTES, P8_RAW_REPLY_PAYLOAD_BYTES};

/// Columns per interleaved SIMD band of the native P8 scan kernel.
const BAND_COLUMNS: u32 = 16;

/// Domain prefix for deterministic native P8 query mask seed derivation.
const NATIVE_P8_QUERY_MASKS_DOMAIN: &[u8] = b"zcash/ironwood/registry/v1/native-p8/query-masks\0";

/// Domain prefix for deterministic native P8 packing setup seed derivation.
const NATIVE_P8_PACKING_SETUP_DOMAIN: &[u8] =
    b"zcash/ironwood/registry/v1/native-p8/packing-setup\0";

/// Magic header for `MockPirBackend` public setup blobs (test/VOPR only).
const MOCK_PUBLIC_MAGIC: &[u8; 8] = b"MOCKP8V1";

/// Magic header for `MockPirBackend` encrypted query payloads (test/VOPR only).
const MOCK_QUERY_MAGIC: &[u8; 4] = b"MQRY";

const_assert!(TABLE_ROWS_COUNT == 4_096);
const_assert!(ROW_BYTES == 8_192);
const_assert!(TABLE_BYTES == TABLE_ROWS_COUNT * ROW_BYTES);
const_assert!(ROW_BYTES.is_multiple_of(BAND_COLUMNS));
const_assert!(QUERY_CONCURRENCY_MAX == 16);

/// Prepared table artifact produced by a `PirBackend` after verifying strict `0x00` padding (I3).
pub struct PreparedPirTable<T> {
    pub data: Arc<T>,
    pub public_setup: Arc<Vec<u8>>,
    pub public_sha256: [u8; 32],
    pub rows_sha256: [u8; 32],
}

impl<T> Clone for PreparedPirTable<T> {
    fn clone(&self) -> Self {
        assert!(self.public_setup.len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
        assert!(self.public_sha256 == sha256_bytes(&self.public_setup));
        Self {
            data: Arc::clone(&self.data),
            public_setup: Arc::clone(&self.public_setup),
            public_sha256: self.public_sha256,
            rows_sha256: self.rows_sha256,
        }
    }
}

/// Cryptographic PIR backend abstraction allowing production native P8 and fast VOPR mock testing
/// to share identical framing (`45,056 B` setup, `28,212 B` request, `10,292 B` reply) and checks.
pub trait PirBackend: Send + Sync + 'static {
    /// Prepared server-side table representation shared across concurrent query evaluations.
    type PreparedTableData: Send + Sync + 'static;

    /// Client-side ephemeral secret state held while awaiting a single query reply.
    type ClientSecret: Send + Sync + 'static;

    /// Prepares one 32 MiB raw data table after verifying length and strict `0x00` padding (I3).
    fn prepare_table(
        &self,
        rows: &[u8],
        entries_count: u32,
    ) -> Result<PreparedPirTable<Self::PreparedTableData>, PirError>;

    /// Evaluates one `28,160 B` query payload against `table` using caller-provided `scratch`
    /// (`ROW_BYTES` `u64` words), returning the `10,240 B` reply payload.
    fn evaluate_query(
        &self,
        table: &Self::PreparedTableData,
        query_payload: &[u8],
        scratch: &mut [u64],
    ) -> Result<Vec<u8>, PirError>;

    /// Generates an ephemeral client secret and `28,160 B` encrypted query for `row_index`.
    fn prepare_client_query(
        &self,
        row_index: u32,
    ) -> Result<(Self::ClientSecret, Vec<u8>), PirError>;

    /// Decrypts a `10,240 B` reply payload into the exact `8,192 B` target row.
    fn decode_client_reply(
        &self,
        secret: &Self::ClientSecret,
        public_setup: &[u8],
        reply_payload: &[u8],
    ) -> Result<[u8; ROW_BYTES as usize], PirError>;
}

/// Pre-allocated bounded concurrency semaphore and `u64` scan scratch pool (`<= 16` slots).
///
/// Guarantees zero steady-state heap allocation for the hot PIR scan accumulation buffer and
/// enforces `QUERY_CONCURRENCY_MAX = 16` with non-blocking `HTTP 429` backpressure.
pub struct QueryScratchPool {
    concurrency_max: u32,
    semaphore: Arc<Semaphore>,
    buffers: Arc<Mutex<Vec<Box<[u64]>>>>,
}

impl QueryScratchPool {
    /// Allocates `concurrency_max` scan scratch buffers (`8,192 × u64 = 64 KiB` each) at startup.
    pub fn new(concurrency_max: u32) -> Result<Self, PirError> {
        if concurrency_max == 0 || concurrency_max > QUERY_CONCURRENCY_MAX {
            return Err(PirError::InvalidConfig {
                reason: "concurrency_max must be within 1..=QUERY_CONCURRENCY_MAX",
            });
        }
        let count = u32_to_usize(concurrency_max);
        let words = u32_to_usize(ROW_BYTES);
        let mut buffers = Vec::with_capacity(count);
        for _ in 0..count {
            buffers.push(vec![0u64; words].into_boxed_slice());
        }
        assert!(buffers.len() == count);
        assert!(buffers[0].len() == words);
        Ok(Self {
            concurrency_max,
            semaphore: Arc::new(Semaphore::new(count)),
            buffers: Arc::new(Mutex::new(buffers)),
        })
    }

    /// Returns the configured maximum number of concurrent in-flight PIR evaluations.
    #[inline]
    pub fn concurrency_max(&self) -> u32 {
        assert!(self.concurrency_max >= 1);
        assert!(self.concurrency_max <= QUERY_CONCURRENCY_MAX);
        self.concurrency_max
    }

    /// Attempts to acquire one concurrency permit and pre-allocated scan scratch buffer without
    /// blocking; returns `Err(PirError::TooManyRequests)` when all slots are busy.
    pub fn try_acquire(&self) -> Result<QueryScratchGuard, PirError> {
        let permit = Arc::clone(&self.semaphore)
            .try_acquire_owned()
            .map_err(|_| PirError::TooManyRequests)?;
        let mut stack = self.buffers.lock().expect("scratch pool mutex poisoned");
        let buffer = stack
            .pop()
            .expect("semaphore permits match pre-allocated scratch buffer count");
        assert!(buffer.len() == u32_to_usize(ROW_BYTES));
        assert!(stack.len() < u32_to_usize(self.concurrency_max));
        Ok(QueryScratchGuard {
            buffer: Some(buffer),
            buffers: Arc::clone(&self.buffers),
            _permit: permit,
        })
    }
}

/// RAII guard owning one pre-allocated scan scratch buffer and its concurrency permit.
pub struct QueryScratchGuard {
    buffer: Option<Box<[u64]>>,
    buffers: Arc<Mutex<Vec<Box<[u64]>>>>,
    _permit: OwnedSemaphorePermit,
}

impl QueryScratchGuard {
    /// Returns mutable access to the pre-allocated `ROW_BYTES`-word scan scratch buffer.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u64] {
        let slice = self.buffer.as_deref_mut().expect("buffer held until Drop");
        assert!(slice.len() == u32_to_usize(ROW_BYTES));
        assert!(slice.len() == 8_192);
        slice
    }
}

impl Drop for QueryScratchGuard {
    fn drop(&mut self) {
        if let Some(mut buffer) = self.buffer.take() {
            assert!(buffer.len() == u32_to_usize(ROW_BYTES));
            buffer.fill(0u64);
            let mut stack = self.buffers.lock().expect("scratch pool mutex poisoned");
            stack.push(buffer);
            assert!(!stack.is_empty());
        }
        // `_permit` drops after `Drop::drop`, so the buffer is always returned before the permit.
    }
}

/// Derives a deterministic 32-byte seed scoped to `domain` and `genesis_hash`.
fn derive_native_p8_seed(domain: &[u8], genesis_hash: &[u8; 32]) -> [u8; 32] {
    assert!(domain.ends_with(b"\0"));
    assert!(genesis_hash.len() == 32);
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(genesis_hash);
    hasher.finalize().into()
}

/// Validates raw 32 MiB table bytes and strict `0x00` padding (paired Invariant I3 on load).
fn validate_raw_table_for_load(rows: &[u8], entries_count: u32) -> Result<[u8; 32], PirError> {
    let expected = u32_to_usize(TABLE_BYTES);
    if rows.len() != expected {
        return Err(PirError::InvalidRowsLength {
            expected_bytes: TABLE_BYTES,
            actual_bytes: rows.len() as u64,
        });
    }
    verify_table_zero_padding(rows, entries_count)?;
    let digest = sha256_bytes(rows);
    assert!(rows.len() == expected);
    assert!(entries_count <= DATA_TABLE_ENTRIES_COUNT_MAX);
    Ok(digest)
}

/// Prepared server-side native P8 table (`4,096 × 8,192 B` -> ~160.17 MiB resident).
pub struct NativeP8TableData {
    preprocessed: Vec<NativePreprocessed>,
    db_interleaved: Vec<u8>,
}

impl NativeP8TableData {
    /// Returns approximate resident byte size of this prepared native P8 table.
    pub fn held_bytes(&self) -> u64 {
        const BLOCK_HEADER_BYTES: u64 = 40;
        let expected_blocks = u32_to_usize(div_exact_u32(ROW_BYTES, D as u32));
        assert!(self.preprocessed.len() == expected_blocks);
        assert!(self.db_interleaved.len() == u32_to_usize(TABLE_BYTES));
        let coeff_bytes: u64 = self
            .preprocessed
            .iter()
            .map(|block| BLOCK_HEADER_BYTES + block.coefficient_bytes() as u64)
            .sum();
        self.db_interleaved.len() as u64
            + u64::from(P8_PUBLIC_SETUP_BYTES)
            + PREPARED_HEADER_BYTES
            + coeff_bytes
    }
}

impl fmt::Debug for NativeP8TableData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeP8TableData")
            .field("blocks", &self.preprocessed.len())
            .field("held_bytes", &self.held_bytes())
            .finish()
    }
}

/// Production native P8 `reinspiring` PIR backend (`4,096 × 8,192 B`, ZIP-XXXX §5.1).
pub struct NativeP8Backend {
    genesis_hash: [u8; 32],
    masks: Vec<Vec<u64>>,
    setup: NativeSetup,
}

impl NativeP8Backend {
    /// Derives deterministic data-independent native P8 parameters for `genesis_hash`.
    pub fn new(genesis_hash: [u8; 32]) -> Self {
        let rows = u32_to_usize(TABLE_ROWS_COUNT);
        let cols = u32_to_usize(ROW_BYTES);
        assert!(P8.public_len(cols) == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
        assert!(
            P8.request_len_bits(rows, P8.dithered_bits)
                == u32_to_usize(P8_RAW_QUERY_PAYLOAD_BYTES)
        );
        let masks_seed = derive_native_p8_seed(NATIVE_P8_QUERY_MASKS_DOMAIN, &genesis_hash);
        let setup_seed = derive_native_p8_seed(NATIVE_P8_PACKING_SETUP_DOMAIN, &genesis_hash);
        let masks = P8
            .public_query_masks(masks_seed, rows, cols)
            .expect("4096 x 8192 is a valid native P8 geometry");
        let setup = NativeSetup::new(P8.params(), setup_seed);
        assert!(masks.len() == u32_to_usize(div_exact_u32(TABLE_ROWS_COUNT, D as u32)));
        Self {
            genesis_hash,
            masks,
            setup,
        }
    }

    /// Returns the 32-byte `genesis_hash` scoping these native P8 parameters.
    #[inline]
    pub fn genesis_hash(&self) -> &[u8; 32] {
        assert!(!self.masks.is_empty());
        assert!(self.genesis_hash.len() == 32);
        &self.genesis_hash
    }
}

impl PirBackend for NativeP8Backend {
    type PreparedTableData = NativeP8TableData;
    type ClientSecret = NativeSecret;

    fn prepare_table(
        &self,
        rows: &[u8],
        entries_count: u32,
    ) -> Result<PreparedPirTable<Self::PreparedTableData>, PirError> {
        let rows_sha256 = validate_raw_table_for_load(rows, entries_count)?;
        let rows_count = u32_to_usize(TABLE_ROWS_COUNT);
        let cols_count = u32_to_usize(ROW_BYTES);
        let band_cols = u32_to_usize(BAND_COLUMNS);

        let mut db = vec![0u8; u32_to_usize(TABLE_BYTES)];
        db.par_chunks_mut(rows_count).enumerate().for_each(|(col, column)| {
            for (row, cell) in column.iter_mut().enumerate() {
                *cell = rows[row * cols_count + col];
            }
        });
        let raw_hint = hint(&self.masks, rows_count, cols_count, |col| {
            &db[col * rows_count..(col + 1) * rows_count]
        })
        .map_err(|reason| PirError::Engine { reason })?;
        let preprocessed =
            preprocess(&self.setup, &raw_hint).map_err(|reason| PirError::Engine { reason })?;
        drop(raw_hint);

        db.par_chunks_mut(rows_count * band_cols)
            .for_each(|band| PreparedU16Query::interleave_u8_columns(band, rows_count));
        let public = P8
            .publish(&preprocessed)
            .map_err(|reason| PirError::Engine { reason })?;
        if public.len() != u32_to_usize(P8_PUBLIC_SETUP_BYTES) {
            return Err(PirError::InvalidPublicSetupLength {
                expected_bytes: P8_PUBLIC_SETUP_BYTES,
                actual_bytes: public.len() as u64,
            });
        }
        let public_sha256 = sha256_bytes(&public);
        assert!(preprocessed.len() * D == cols_count);
        assert!(db.len() == u32_to_usize(TABLE_BYTES));
        Ok(PreparedPirTable {
            data: Arc::new(NativeP8TableData {
                preprocessed,
                db_interleaved: db,
            }),
            public_setup: Arc::new(public),
            public_sha256,
            rows_sha256,
        })
    }

    fn evaluate_query(
        &self,
        table: &Self::PreparedTableData,
        query_payload: &[u8],
        scratch: &mut [u64],
    ) -> Result<Vec<u8>, PirError> {
        let rows_count = u32_to_usize(TABLE_ROWS_COUNT);
        let cols_count = u32_to_usize(ROW_BYTES);
        let band_cols = u32_to_usize(BAND_COLUMNS);
        assert!(scratch.len() == cols_count);
        assert!(table.preprocessed.len() * D == cols_count);
        assert!(table.db_interleaved.len() == rows_count * cols_count);

        if query_payload.len() != u32_to_usize(P8_RAW_QUERY_PAYLOAD_BYTES) {
            return Err(PirError::InvalidQueryFrame {
                reason: "native P8 query payload length mismatch",
            });
        }
        let (keys, query) = P8
            .parse_accepted(&self.setup, query_payload, rows_count)
            .map_err(|reason| PirError::Engine { reason })?;
        let prepared = PreparedU16Query::new(&query, Q).map_err(|err| PirError::Engine {
            reason: err.to_string(),
        })?;
        scratch.fill(0u64);
        scratch
            .par_chunks_mut(band_cols)
            .zip(table.db_interleaved.par_chunks(rows_count * band_cols))
            .for_each(|(out, band)| prepared.multiply_interleaved_u8(band, out));
        let reply = P8
            .pack(&table.preprocessed, &keys, scratch)
            .map_err(|reason| PirError::Engine { reason })?;
        if reply.len() != u32_to_usize(P8_RAW_REPLY_PAYLOAD_BYTES) {
            return Err(PirError::Engine {
                reason: format!("unexpected native P8 reply length: {}", reply.len()),
            });
        }
        Ok(reply)
    }

    fn prepare_client_query(
        &self,
        row_index: u32,
    ) -> Result<(Self::ClientSecret, Vec<u8>), PirError> {
        assert!(row_index < TABLE_ROWS_COUNT);
        let (secret, upload) = P8
            .prepare(
                &self.setup,
                &self.masks,
                u32_to_usize(TABLE_ROWS_COUNT),
                u32_to_usize(row_index),
            )
            .map_err(|reason| PirError::Engine { reason })?;
        assert!(upload.len() == u32_to_usize(P8_RAW_QUERY_PAYLOAD_BYTES));
        assert!(self.masks.len() == u32_to_usize(div_exact_u32(TABLE_ROWS_COUNT, D as u32)));
        Ok((secret, upload))
    }

    fn decode_client_reply(
        &self,
        secret: &Self::ClientSecret,
        public_setup: &[u8],
        reply_payload: &[u8],
    ) -> Result<[u8; ROW_BYTES as usize], PirError> {
        if public_setup.len() != u32_to_usize(P8_PUBLIC_SETUP_BYTES) {
            return Err(PirError::InvalidPublicSetupLength {
                expected_bytes: P8_PUBLIC_SETUP_BYTES,
                actual_bytes: public_setup.len() as u64,
            });
        }
        if reply_payload.len() != u32_to_usize(P8_RAW_REPLY_PAYLOAD_BYTES) {
            return Err(PirError::InvalidQueryFrame {
                reason: "native P8 reply payload length mismatch",
            });
        }
        let decoded = P8
            .decode_cols(secret, public_setup, reply_payload, u32_to_usize(ROW_BYTES))
            .map_err(|reason| PirError::Engine { reason })?;
        assert!(decoded.len() == u32_to_usize(ROW_BYTES));
        let mut row = [0u8; ROW_BYTES as usize];
        row.copy_from_slice(&decoded);
        assert!(row.len() == u32_to_usize(ROW_BYTES));
        Ok(row)
    }
}

/// Fast deterministic mock PIR backend for unit and VOPR simulation tests ONLY.
///
/// Preserves exact native P8 wire sizes (`45,056 B` setup, `28,160 B` query, `10,240 B` reply)
/// and strict `0x00` padding checks without ~1 s lattice preprocessing overhead. Provides ZERO
/// cryptographic privacy — never use in production.
#[derive(Clone, Default, Debug)]
pub struct MockPirBackend {
    genesis_hash: [u8; 32],
}

impl MockPirBackend {
    /// Creates a deterministic mock PIR backend bound to `genesis_hash`.
    pub fn new(genesis_hash: [u8; 32]) -> Self {
        assert!(genesis_hash.len() == 32);
        assert!(MOCK_PUBLIC_MAGIC.len() == 8);
        Self { genesis_hash }
    }
}

/// Server-side table state stored by `MockPirBackend`.
#[derive(Debug)]
pub struct MockTableData {
    rows: Box<[u8]>,
}

/// Ephemeral client secret used by `MockPirBackend` to unmask a row reply.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct MockClientSecret {
    pub row_index: u32,
    pub mask_seed: [u8; 16],
}

/// Deterministic XOR mask stream for `MockPirBackend` (not cryptographic PIR).
fn apply_mock_mask(buf: &mut [u8], mask_seed: &[u8; 16], genesis_hash: &[u8; 32]) {
    assert!(buf.len() == u32_to_usize(ROW_BYTES));
    assert!(mask_seed.len() == 16);
    let mut counter: u32 = 0;
    for chunk in buf.chunks_exact_mut(32) {
        let mut hasher = Sha256::new();
        hasher.update(b"mock-pir-mask\0");
        hasher.update(genesis_hash);
        hasher.update(mask_seed);
        hasher.update(counter.to_le_bytes());
        let block: [u8; 32] = hasher.finalize().into();
        for i in 0..32 {
            chunk[i] ^= block[i];
        }
        counter += 1;
    }
    assert!(counter == div_exact_u32(ROW_BYTES, 32));
}

impl PirBackend for MockPirBackend {
    type PreparedTableData = MockTableData;
    type ClientSecret = MockClientSecret;

    fn prepare_table(
        &self,
        rows: &[u8],
        entries_count: u32,
    ) -> Result<PreparedPirTable<Self::PreparedTableData>, PirError> {
        let rows_sha256 = validate_raw_table_for_load(rows, entries_count)?;
        let mut public = vec![0u8; u32_to_usize(P8_PUBLIC_SETUP_BYTES)];
        public[0..8].copy_from_slice(MOCK_PUBLIC_MAGIC);
        public[8..40].copy_from_slice(&rows_sha256);
        public[40..72].copy_from_slice(&self.genesis_hash);
        let public_sha256 = sha256_bytes(&public);
        assert!(public.len() == u32_to_usize(P8_PUBLIC_SETUP_BYTES));
        assert!(rows.len() == u32_to_usize(TABLE_BYTES));
        Ok(PreparedPirTable {
            data: Arc::new(MockTableData {
                rows: rows.to_vec().into_boxed_slice(),
            }),
            public_setup: Arc::new(public),
            public_sha256,
            rows_sha256,
        })
    }

    fn evaluate_query(
        &self,
        table: &Self::PreparedTableData,
        query_payload: &[u8],
        scratch: &mut [u64],
    ) -> Result<Vec<u8>, PirError> {
        assert!(scratch.len() == u32_to_usize(ROW_BYTES));
        assert!(table.rows.len() == u32_to_usize(TABLE_BYTES));
        if query_payload.len() != u32_to_usize(P8_RAW_QUERY_PAYLOAD_BYTES) {
            return Err(PirError::InvalidQueryFrame {
                reason: "mock query payload length mismatch",
            });
        }
        if &query_payload[0..4] != MOCK_QUERY_MAGIC {
            return Err(PirError::InvalidQueryFrame {
                reason: "mock query magic mismatch",
            });
        }
        let row_index = u32::from_le_bytes(query_payload[4..8].try_into().expect("4 B row_index"));
        if row_index >= TABLE_ROWS_COUNT {
            return Err(PirError::InvalidQueryFrame {
                reason: "mock query row_index out of bounds",
            });
        }
        let mask_seed: [u8; 16] = query_payload[8..24].try_into().expect("16 B mask_seed");
        let start = u32_to_usize(row_index) * u32_to_usize(ROW_BYTES);
        let end = start + u32_to_usize(ROW_BYTES);
        let mut reply = vec![0u8; u32_to_usize(P8_RAW_REPLY_PAYLOAD_BYTES)];
        reply[..u32_to_usize(ROW_BYTES)].copy_from_slice(&table.rows[start..end]);
        apply_mock_mask(
            &mut reply[..u32_to_usize(ROW_BYTES)],
            &mask_seed,
            &self.genesis_hash,
        );
        Ok(reply)
    }

    fn prepare_client_query(
        &self,
        row_index: u32,
    ) -> Result<(Self::ClientSecret, Vec<u8>), PirError> {
        assert!(row_index < TABLE_ROWS_COUNT);
        let mut mask_seed = [0u8; 16];
        getrandom::getrandom(&mut mask_seed).map_err(|err| PirError::Transport {
            reason: err.to_string(),
        })?;
        let mut payload = vec![0u8; u32_to_usize(P8_RAW_QUERY_PAYLOAD_BYTES)];
        payload[0..4].copy_from_slice(MOCK_QUERY_MAGIC);
        payload[4..8].copy_from_slice(&row_index.to_le_bytes());
        payload[8..24].copy_from_slice(&mask_seed);
        assert!(payload.len() == u32_to_usize(P8_RAW_QUERY_PAYLOAD_BYTES));
        assert!(&payload[0..4] == MOCK_QUERY_MAGIC);
        Ok((
            MockClientSecret {
                row_index,
                mask_seed,
            },
            payload,
        ))
    }

    fn decode_client_reply(
        &self,
        secret: &Self::ClientSecret,
        public_setup: &[u8],
        reply_payload: &[u8],
    ) -> Result<[u8; ROW_BYTES as usize], PirError> {
        if public_setup.len() != u32_to_usize(P8_PUBLIC_SETUP_BYTES) {
            return Err(PirError::InvalidPublicSetupLength {
                expected_bytes: P8_PUBLIC_SETUP_BYTES,
                actual_bytes: public_setup.len() as u64,
            });
        }
        if reply_payload.len() != u32_to_usize(P8_RAW_REPLY_PAYLOAD_BYTES) {
            return Err(PirError::InvalidQueryFrame {
                reason: "mock reply payload length mismatch",
            });
        }
        assert!(secret.row_index < TABLE_ROWS_COUNT);
        let mut row = [0u8; ROW_BYTES as usize];
        row.copy_from_slice(&reply_payload[..u32_to_usize(ROW_BYTES)]);
        apply_mock_mask(&mut row, &secret.mask_seed, &self.genesis_hash);
        assert!(row.len() == u32_to_usize(ROW_BYTES));
        Ok(row)
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<NativeP8Backend>();
    assert_send_sync::<NativeP8TableData>();
    assert_send_sync::<MockPirBackend>();
    assert_send_sync::<QueryScratchPool>();
};
