//! Real `tonic` gRPC `CompactTxStreamer` client for zero-PIR Hybrid ML-KEM-768 wallets.
//!
//! Compiles upstream `lightwallet-protocol` (`lwp-ironwood-opaque` @ `500449b048`) protos
//! from `proto/{compact_formats,service}.proto` and speaks directly to `ztreamerd`
//! (`--remote-rpc ... --ironwood-payload-support`) with zero HTTP shim and zero PIR deps.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use blake2b_simd::Params;
use orchard::note::ExtractedNoteCommitment;
use orchard::note_encryption::CompactAction;
use prost::Message;
use thiserror::Error;
use tonic::transport::{Channel, Endpoint};
use zcash_note_encryption::EphemeralKeyBytes;

use crate::constants::{
    COMPACT_ACTION_BYTES, PERSONAL_ENTRY_HASH, PERSONAL_OPAQUE_PAYLOAD_LIST,
};
use crate::decrypt::{CompactScanOutcome, ScanMode, scan_compact_action};
use crate::keys::HybridViewingKey;

/// Generated protobuf types and `CompactTxStreamerClient` from `lightwallet-protocol`.
#[allow(missing_docs, clippy::all)]
pub mod rpc {
    tonic::include_proto!("cash.z.wallet.sdk.rpc");
}

pub use rpc::{
    BlockId, BlockRange, ChainSpec, CompactBlock, CompactOrchardAction, CompactTx, Empty,
    GetMempoolTxRequest, LightdInfo, PoolType, RawTransaction, SendResponse, TxFilter,
    compact_tx_streamer_client::CompactTxStreamerClient,
};

/// Maximum `opaquePayloadLen` permitted by NU9 consensus.
pub const MAX_OPAQUE_PAYLOAD_LEN: usize = 2_048;

/// Errors returned by [`GrpcCompactClient`] or compact action decoding / digest verification.
#[derive(Debug, Error)]
pub enum StreamError {
    /// Invalid gRPC endpoint URI.
    #[error("invalid gRPC URI: {0}")]
    InvalidUri(String),
    /// gRPC transport/connection error.
    #[error("gRPC transport error: {0}")]
    Transport(#[from] tonic::transport::Error),
    /// gRPC RPC status error (e.g. `UNIMPLEMENTED`, `INVALID_ARGUMENT`).
    #[error("gRPC status error: {0}")]
    Status(#[from] tonic::Status),
    /// Opaque payload digest proof verification failed.
    #[error("opaque payload digest verification failed: {0}")]
    DigestMismatch(String),
    /// Failed to convert a protobuf `CompactOrchardAction` into `orchard::note_encryption::CompactAction`.
    #[error("invalid compact action encoding: {0}")]
    InvalidAction(String),
    /// Reorg or chain-continuity break detected during sync.
    #[error("reorg detected at height {height}")]
    ReorgDetected {
        /// First height where chain continuity broke.
        height: u64,
    },
    /// Server reported missing block or transaction.
    #[error("not found: {0}")]
    NotFound(String),
}

/// Snapshot of exact protobuf wire bytes transferred by [`GrpcCompactClient`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WireByteStats {
    /// Total encoded protobuf bytes received across all decoded messages.
    pub wire_bytes: u64,
    /// Total RPC calls initiated.
    pub requests_count: u64,
    /// Total `CompactBlock` messages received.
    pub blocks_received: u64,
    /// Total `CompactTx` messages received.
    pub txs_received: u64,
    /// Total `CompactOrchardAction` entries received in `ironwoodActions`.
    pub ironwood_actions_received: u64,
    /// Total raw opaque payload bytes received in `ironwoodOpaquePayloads`.
    pub opaque_payload_bytes_received: u64,
}

/// Real `tonic` gRPC client speaking `cash.z.wallet.sdk.rpc.CompactTxStreamer`.
#[derive(Clone, Debug)]
pub struct GrpcCompactClient {
    inner: CompactTxStreamerClient<Channel>,
    wire_bytes: Arc<AtomicU64>,
    requests_count: Arc<AtomicU64>,
    blocks_received: Arc<AtomicU64>,
    txs_received: Arc<AtomicU64>,
    ironwood_actions_received: Arc<AtomicU64>,
    opaque_payload_bytes_received: Arc<AtomicU64>,
}

impl GrpcCompactClient {
    /// Connects to a `ztreamerd` gRPC endpoint (e.g. `http://127.0.0.1:9067`).
    pub async fn connect(uri: impl Into<String>) -> Result<Self, StreamError> {
        let uri_str = uri.into();
        let endpoint =
            Endpoint::from_shared(uri_str.clone()).map_err(|e| StreamError::InvalidUri(e.to_string()))?;
        let channel = endpoint.connect().await?;
        Ok(Self::from_channel(channel))
    }

    /// Wraps an already-established `tonic::transport::Channel`.
    #[must_use]
    pub fn from_channel(channel: Channel) -> Self {
        // Allow large ranges/transactions comfortably in benchmarks.
        let inner = CompactTxStreamerClient::new(channel)
            .max_decoding_message_size(64 * 1024 * 1024)
            .max_encoding_message_size(16 * 1024 * 1024);
        Self {
            inner,
            wire_bytes: Arc::new(AtomicU64::new(0)),
            requests_count: Arc::new(AtomicU64::new(0)),
            blocks_received: Arc::new(AtomicU64::new(0)),
            txs_received: Arc::new(AtomicU64::new(0)),
            ironwood_actions_received: Arc::new(AtomicU64::new(0)),
            opaque_payload_bytes_received: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Returns cumulative wire-byte and message counts.
    #[must_use]
    pub fn stats(&self) -> WireByteStats {
        WireByteStats {
            wire_bytes: self.wire_bytes.load(Ordering::Relaxed),
            requests_count: self.requests_count.load(Ordering::Relaxed),
            blocks_received: self.blocks_received.load(Ordering::Relaxed),
            txs_received: self.txs_received.load(Ordering::Relaxed),
            ironwood_actions_received: self.ironwood_actions_received.load(Ordering::Relaxed),
            opaque_payload_bytes_received: self
                .opaque_payload_bytes_received
                .load(Ordering::Relaxed),
        }
    }

    /// Resets all wire-byte and message counters to zero.
    pub fn reset_stats(&self) {
        self.wire_bytes.store(0, Ordering::Relaxed);
        self.requests_count.store(0, Ordering::Relaxed);
        self.blocks_received.store(0, Ordering::Relaxed);
        self.txs_received.store(0, Ordering::Relaxed);
        self.ironwood_actions_received.store(0, Ordering::Relaxed);
        self.opaque_payload_bytes_received
            .store(0, Ordering::Relaxed);
    }

    fn record_block(&self, block: &CompactBlock) {
        self.wire_bytes
            .fetch_add(block.encoded_len() as u64, Ordering::Relaxed);
        self.blocks_received.fetch_add(1, Ordering::Relaxed);
        self.txs_received
            .fetch_add(block.vtx.len() as u64, Ordering::Relaxed);
        let mut actions = 0u64;
        let mut payload_bytes = 0u64;
        for tx in &block.vtx {
            actions += tx.ironwood_actions.len() as u64;
            for p in &tx.ironwood_opaque_payloads {
                payload_bytes += p.len() as u64;
            }
        }
        self.ironwood_actions_received
            .fetch_add(actions, Ordering::Relaxed);
        self.opaque_payload_bytes_received
            .fetch_add(payload_bytes, Ordering::Relaxed);
    }

    /// Calls `CompactTxStreamer::GetLightdInfo`.
    pub async fn get_lightd_info(&mut self) -> Result<LightdInfo, StreamError> {
        self.requests_count.fetch_add(1, Ordering::Relaxed);
        let resp = self.inner.get_lightd_info(Empty {}).await?.into_inner();
        self.wire_bytes
            .fetch_add(resp.encoded_len() as u64, Ordering::Relaxed);
        Ok(resp)
    }

    /// Calls `CompactTxStreamer::GetLatestBlock`.
    pub async fn get_latest_block(&mut self) -> Result<BlockId, StreamError> {
        self.requests_count.fetch_add(1, Ordering::Relaxed);
        let resp = self.inner.get_latest_block(ChainSpec {}).await?.into_inner();
        self.wire_bytes
            .fetch_add(resp.encoded_len() as u64, Ordering::Relaxed);
        Ok(resp)
    }

    /// Calls unary `CompactTxStreamer::GetBlock` (by height).
    ///
    /// Per `lightwallet-protocol`, unary `GetBlock` omits `ironwoodOpaquePayloads`.
    pub async fn get_block(&mut self, height: u64) -> Result<CompactBlock, StreamError> {
        self.requests_count.fetch_add(1, Ordering::Relaxed);
        let resp = self
            .inner
            .get_block(BlockId {
                height,
                hash: Vec::new(),
            })
            .await?
            .into_inner();
        self.record_block(&resp);
        Ok(resp)
    }

    /// Calls `CompactTxStreamer::GetBlockRange` with explicit `pool_types`.
    pub async fn get_block_range(
        &mut self,
        start: u64,
        end: u64,
        pool_types: &[PoolType],
    ) -> Result<Vec<CompactBlock>, StreamError> {
        self.requests_count.fetch_add(1, Ordering::Relaxed);
        let req = BlockRange {
            start: Some(BlockId {
                height: start,
                hash: Vec::new(),
            }),
            end: Some(BlockId {
                height: end,
                hash: Vec::new(),
            }),
            pool_types: pool_types.iter().map(|p| *p as i32).collect(),
        };
        let mut stream = self.inner.get_block_range(req).await?.into_inner();
        let mut out = Vec::new();
        while let Some(block) = stream.message().await? {
            self.record_block(&block);
            out.push(block);
        }
        Ok(out)
    }

    /// Calls `CompactTxStreamer::GetBlockRange([IRONWOOD])` (Mode 0 classical baseline).
    pub async fn get_block_range_ironwood(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<Vec<CompactBlock>, StreamError> {
        self.get_block_range(start, end, &[PoolType::Ironwood]).await
    }

    /// Calls `CompactTxStreamer::GetBlockRange([IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS])`
    /// (Mode 1 primary zero-PIR compact `1,268 B/action` path).
    pub async fn get_block_range_ironwood_with_payloads(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<Vec<CompactBlock>, StreamError> {
        self.get_block_range(
            start,
            end,
            &[PoolType::Ironwood, PoolType::IronwoodOpaquePayloads],
        )
        .await
    }

    /// Calls `CompactTxStreamer::GetBlockRangeNullifiers`.
    ///
    /// Per `lightwallet-protocol`, `IRONWOOD_OPAQUE_PAYLOADS` MUST be ignored even when
    /// `LightdInfo.ironwoodOpaquePayloadSupport` is `false`.
    #[allow(deprecated)]
    pub async fn get_block_range_nullifiers(
        &mut self,
        start: u64,
        end: u64,
        pool_types: &[PoolType],
    ) -> Result<Vec<CompactBlock>, StreamError> {
        self.requests_count.fetch_add(1, Ordering::Relaxed);
        let req = BlockRange {
            start: Some(BlockId {
                height: start,
                hash: Vec::new(),
            }),
            end: Some(BlockId {
                height: end,
                hash: Vec::new(),
            }),
            pool_types: pool_types.iter().map(|p| *p as i32).collect(),
        };
        let mut stream = self.inner.get_block_range_nullifiers(req).await?.into_inner();
        let mut out = Vec::new();
        while let Some(block) = stream.message().await? {
            self.record_block(&block);
            out.push(block);
        }
        Ok(out)
    }

    /// Calls `CompactTxStreamer::GetTransaction` with protocol-order (internal LE) 32-byte `txid`.
    pub async fn get_transaction(&mut self, txid_internal: &[u8; 32]) -> Result<RawTransaction, StreamError> {
        self.requests_count.fetch_add(1, Ordering::Relaxed);
        let resp = self
            .inner
            .get_transaction(TxFilter {
                block: None,
                index: 0,
                hash: txid_internal.to_vec(),
            })
            .await?
            .into_inner();
        self.wire_bytes
            .fetch_add(resp.encoded_len() as u64, Ordering::Relaxed);
        Ok(resp)
    }

    /// Calls `CompactTxStreamer::SendTransaction` with raw serialized transaction bytes.
    pub async fn send_transaction(&mut self, raw_tx: Vec<u8>) -> Result<SendResponse, StreamError> {
        self.requests_count.fetch_add(1, Ordering::Relaxed);
        let resp = self
            .inner
            .send_transaction(RawTransaction {
                data: raw_tx,
                height: 0,
            })
            .await?
            .into_inner();
        self.wire_bytes
            .fetch_add(resp.encoded_len() as u64, Ordering::Relaxed);
        Ok(resp)
    }

    /// Calls `CompactTxStreamer::GetMempoolTx`.
    pub async fn get_mempool_tx(
        &mut self,
        exclude_txid_suffixes: Vec<Vec<u8>>,
        pool_types: &[PoolType],
    ) -> Result<Vec<CompactTx>, StreamError> {
        self.requests_count.fetch_add(1, Ordering::Relaxed);
        let req = GetMempoolTxRequest {
            exclude_txid_suffixes,
            pool_types: pool_types.iter().map(|p| *p as i32).collect(),
        };
        let mut stream = self.inner.get_mempool_tx(req).await?.into_inner();
        let mut out = Vec::new();
        while let Some(tx) = stream.message().await? {
            self.wire_bytes
                .fetch_add(tx.encoded_len() as u64, Ordering::Relaxed);
            self.txs_received.fetch_add(1, Ordering::Relaxed);
            self.ironwood_actions_received
                .fetch_add(tx.ironwood_actions.len() as u64, Ordering::Relaxed);
            for p in &tx.ironwood_opaque_payloads {
                self.opaque_payload_bytes_received
                    .fetch_add(p.len() as u64, Ordering::Relaxed);
            }
            out.push(tx);
        }
        Ok(out)
    }

    /// Syncs compact blocks with `[IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS]` into `state`,
    /// unwinding automatically if a chain reorg invalidated any previously synced block.
    ///
    /// Returns `Some(common_ancestor_height)` if a rollback occurred.
    pub async fn sync_compact_reorg_safe(
        &mut self,
        state: &mut CompactSyncState,
        start_height: u64,
    ) -> Result<Option<u64>, StreamError> {
        let tip = self.get_latest_block().await?;
        if tip.height < start_height {
            return Ok(None);
        }

        let mut rollback_ancestor: Option<u64> = None;
        if let Some(local_tip) = state.tip_height() {
            let mut h = local_tip.min(tip.height);
            loop {
                let Some(local_hash) = state.block_hashes.get(&h) else {
                    if h <= start_height {
                        break;
                    }
                    h -= 1;
                    continue;
                };
                let remote = self.get_block(h).await?;
                if remote.hash == *local_hash {
                    break;
                }
                rollback_ancestor = Some(h.saturating_sub(1));
                if h <= start_height {
                    break;
                }
                h -= 1;
            }
            if let Some(ancestor) = rollback_ancestor {
                state.rollback_to(ancestor);
            } else if local_tip > tip.height {
                rollback_ancestor = Some(tip.height);
                state.rollback_to(tip.height);
            }
        }

        let next = state.tip_height().map(|h| h + 1).unwrap_or(start_height);
        if next <= tip.height {
            let blocks = self
                .get_block_range_ironwood_with_payloads(next, tip.height)
                .await?;
            for block in blocks {
                state.apply_block(block)?;
            }
        }
        Ok(rollback_ancestor)
    }
}

/// Reorg-tracking sync state holding compact blocks from `CompactTxStreamer`.
#[derive(Clone, Debug, Default)]
pub struct CompactSyncState {
    /// Map of synced height -> protocol-order block hash bytes.
    pub block_hashes: BTreeMap<u64, Vec<u8>>,
    /// Map of synced height -> `CompactBlock`.
    pub blocks: BTreeMap<u64, CompactBlock>,
}

impl CompactSyncState {
    /// Highest synced block height, if any.
    #[must_use]
    pub fn tip_height(&self) -> Option<u64> {
        self.block_hashes.keys().next_back().copied()
    }

    /// Truncates all synced blocks strictly above `common_ancestor_height`.
    pub fn rollback_to(&mut self, common_ancestor_height: u64) {
        self.block_hashes.retain(|h, _| *h <= common_ancestor_height);
        self.blocks.retain(|h, _| *h <= common_ancestor_height);
    }

    /// Applies a `CompactBlock`, verifying `prev_hash` continuity against the prior height.
    pub fn apply_block(&mut self, block: CompactBlock) -> Result<(), StreamError> {
        if block.height > 0
            && let Some(prev_stored) = self.block_hashes.get(&(block.height - 1))
            && !block.prev_hash.is_empty()
            && block.prev_hash != *prev_stored
        {
            return Err(StreamError::ReorgDetected {
                height: block.height - 1,
            });
        }
        self.block_hashes.insert(block.height, block.hash.clone());
        self.blocks.insert(block.height, block);
        Ok(())
    }
}

/// One hit discovered while scanning compact `148 B` Ironwood actions + optional opaque payload.
#[derive(Clone, Debug)]
pub struct CompactHit {
    /// Block height containing the action.
    pub height: u64,
    /// Transaction index within the block (`0` = coinbase).
    pub tx_index: u64,
    /// Protocol-order 32-byte txid (ready for `CompactTxStreamer::GetTransaction`).
    pub txid_internal: [u8; 32],
    /// Action index within the Ironwood bundle.
    pub action_index: usize,
    /// Raw opaque payload bytes, if the tx was variant 2 (`None` = variant 0, `Some([])` = variant 2 `0 B`).
    pub opaque_payload: Option<Vec<u8>>,
    /// Compact scan outcome (single-ECDH reuse).
    pub outcome: CompactScanOutcome,
}

/// Converts a protobuf `CompactOrchardAction` into an `orchard::note_encryption::CompactAction`.
///
/// Exact 148-byte layout: `nullifier(32) || cmx(32) || ephemeralKey(32) || ciphertext(52)`.
pub fn compact_action_from_proto(proto: &CompactOrchardAction) -> Result<CompactAction, StreamError> {
    let nf: [u8; 32] = proto
        .nullifier
        .as_slice()
        .try_into()
        .map_err(|_| StreamError::InvalidAction(format!("nullifier len {} != 32", proto.nullifier.len())))?;
    let cmx_bytes: [u8; 32] = proto
        .cmx
        .as_slice()
        .try_into()
        .map_err(|_| StreamError::InvalidAction(format!("cmx len {} != 32", proto.cmx.len())))?;
    let epk_bytes: [u8; 32] = proto
        .ephemeral_key
        .as_slice()
        .try_into()
        .map_err(|_| {
            StreamError::InvalidAction(format!(
                "ephemeralKey len {} != 32",
                proto.ephemeral_key.len()
            ))
        })?;
    let ct_52: [u8; 52] = proto.ciphertext.as_slice().try_into().map_err(|_| {
        StreamError::InvalidAction(format!(
            "compact ciphertext len {} != 52",
            proto.ciphertext.len()
        ))
    })?;

    let nullifier = Option::from(orchard::note::Nullifier::from_bytes(&nf))
        .ok_or_else(|| StreamError::InvalidAction("invalid nullifier scalar".to_string()))?;
    let cmx = Option::from(ExtractedNoteCommitment::from_bytes(&cmx_bytes))
        .ok_or_else(|| StreamError::InvalidAction("invalid cmx field element".to_string()))?;
    let ephemeral_key = EphemeralKeyBytes(epk_bytes);

    Ok(CompactAction::from_parts(nullifier, cmx, ephemeral_key, ct_52))
}

/// Packs a `CompactOrchardAction` into its canonical 148-byte representation.
pub fn pack_compact_action_148(
    proto: &CompactOrchardAction,
) -> Result<[u8; COMPACT_ACTION_BYTES], StreamError> {
    if proto.nullifier.len() != 32
        || proto.cmx.len() != 32
        || proto.ephemeral_key.len() != 32
        || proto.ciphertext.len() != 52
    {
        return Err(StreamError::InvalidAction(
            "CompactOrchardAction field lengths do not match 32/32/32/52".to_string(),
        ));
    }
    let mut out = [0u8; COMPACT_ACTION_BYTES];
    out[0..32].copy_from_slice(&proto.nullifier);
    out[32..64].copy_from_slice(&proto.cmx);
    out[64..96].copy_from_slice(&proto.ephemeral_key);
    out[96..148].copy_from_slice(&proto.ciphertext);
    Ok(out)
}

/// Scans every Ironwood action in `blocks` using compact `52 B` single-ECDH trial decryption.
///
/// Properly distinguishes variant 0 (`ironwood_opaque_payloads.is_empty()` -> `None`) from
/// variant 2 empty `0 B` payloads (`ironwood_opaque_payloads.len() == nActions` -> `Some(&[])`).
pub fn scan_compact_blocks(
    hvk: &HybridViewingKey,
    blocks: &[CompactBlock],
    mode: ScanMode,
) -> Result<Vec<CompactHit>, StreamError> {
    let mut hits = Vec::new();
    for block in blocks {
        for tx in &block.vtx {
            if tx.ironwood_actions.is_empty() {
                continue;
            }
            let has_payloads = !tx.ironwood_opaque_payloads.is_empty();
            if has_payloads && tx.ironwood_opaque_payloads.len() != tx.ironwood_actions.len() {
                return Err(StreamError::InvalidAction(format!(
                    "height {} tx {}: ironwoodOpaquePayloads len {} != ironwoodActions len {}",
                    block.height,
                    tx.index,
                    tx.ironwood_opaque_payloads.len(),
                    tx.ironwood_actions.len()
                )));
            }
            let txid_internal: [u8; 32] = tx
                .txid
                .as_slice()
                .try_into()
                .map_err(|_| StreamError::InvalidAction(format!("txid len {} != 32", tx.txid.len())))?;
            let is_coinbase = tx.index == 0;

            for (act_idx, proto_act) in tx.ironwood_actions.iter().enumerate() {
                let compact_act = compact_action_from_proto(proto_act)?;
                let payload = has_payloads.then(|| tx.ironwood_opaque_payloads[act_idx].as_slice());
                let outcome = scan_compact_action(hvk, &compact_act, payload, is_coinbase, mode);
                if !matches!(outcome, CompactScanOutcome::NotForAccount) {
                    hits.push(CompactHit {
                        height: block.height,
                        tx_index: tx.index,
                        txid_internal,
                        action_index: act_idx,
                        opaque_payload: payload.map(|p| p.to_vec()),
                        outcome,
                    });
                }
            }
        }
    }
    Ok(hits)
}

/// Computes `payload_leaf_hash = BLAKE2b-256("ZTxIdIrnPaylLeaf", payload)` (supports `0..=2048 B`).
#[must_use]
pub fn compute_payload_leaf_hash(payload: &[u8]) -> [u8; 32] {
    Params::new()
        .hash_length(32)
        .personal(PERSONAL_ENTRY_HASH)
        .hash(payload)
        .as_bytes()
        .try_into()
        .expect("BLAKE2b-256 yields 32 bytes")
}

/// Encodes `payload_len` (`0..=2048`) as canonical ZIP 248 `compactSize`.
pub fn encode_compact_size(len: u32) -> Result<Vec<u8>, StreamError> {
    if len as usize > MAX_OPAQUE_PAYLOAD_LEN {
        return Err(StreamError::DigestMismatch(format!(
            "invalid opaquePayloadLen {len} (> {MAX_OPAQUE_PAYLOAD_LEN})"
        )));
    }
    if len <= 252 {
        Ok(vec![len as u8])
    } else {
        let le = (len as u16).to_le_bytes();
        Ok(vec![0xfd, le[0], le[1]])
    }
}

/// Computes `ironwood_opaque_payloads_digest = BLAKE2b-256("ZTxIdIrnPaylList", compactSize(len) || leaves...)`.
pub fn compute_opaque_payloads_digest(
    payload_len: u32,
    leaf_hashes: &[[u8; 32]],
) -> Result<[u8; 32], StreamError> {
    if leaf_hashes.is_empty() {
        return Err(StreamError::DigestMismatch(
            "opaque payload bundle must have >= 1 action".to_string(),
        ));
    }
    let cs = encode_compact_size(payload_len)?;
    let mut state = Params::new()
        .hash_length(32)
        .personal(PERSONAL_OPAQUE_PAYLOAD_LIST)
        .to_state();
    state.update(&cs);
    for h in leaf_hashes {
        state.update(h);
    }
    Ok(state
        .finalize()
        .as_bytes()
        .try_into()
        .expect("BLAKE2b-256 yields 32 bytes"))
}

/// Authenticates one opaque payload at `action_index` against `expected_digest`
/// (`ZTxIdIrnPaylList`) using the `n - 1` sibling `ZTxIdIrnPaylLeaf` hashes in action order.
pub fn verify_opaque_payload_proof(
    payload_len: u32,
    action_index: u32,
    payload: &[u8],
    sibling_hashes: &[[u8; 32]],
    expected_digest: &[u8; 32],
) -> Result<(), StreamError> {
    if payload.len() != payload_len as usize {
        return Err(StreamError::DigestMismatch(format!(
            "payload length {} != opaquePayloadLen {payload_len}",
            payload.len()
        )));
    }
    let idx = action_index as usize;
    if idx > sibling_hashes.len() {
        return Err(StreamError::DigestMismatch(format!(
            "action_index {idx} exceeds bundle size {}",
            sibling_hashes.len() + 1
        )));
    }
    let target = compute_payload_leaf_hash(payload);
    let cs = encode_compact_size(payload_len)?;
    let mut state = Params::new()
        .hash_length(32)
        .personal(PERSONAL_OPAQUE_PAYLOAD_LIST)
        .to_state();
    state.update(&cs);
    for h in &sibling_hashes[..idx] {
        state.update(h);
    }
    state.update(&target);
    for h in &sibling_hashes[idx..] {
        state.update(h);
    }
    let computed: [u8; 32] = state
        .finalize()
        .as_bytes()
        .try_into()
        .expect("BLAKE2b-256 yields 32 bytes");
    if computed != *expected_digest {
        return Err(StreamError::DigestMismatch(
            "computed ZTxIdIrnPaylList digest does not match expected".to_string(),
        ));
    }
    Ok(())
}
