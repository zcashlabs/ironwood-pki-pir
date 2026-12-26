//! Zakura PR #3029 (`27181c097c`) `getblock(hash, 2)` JSON parser, raw `GetTransaction`
//! decoder, and `ChainBlockSource` adapter bridging live `zakurad` nodes into
//! `ironwood-pki-discovery`.
//!
//! Uses `ironwood.actions[].opaquePayload` (hex), `ZTxIdIrnPaylLeaf`, and `ZTxIdIrnPaylList`.

use anyhow::{Context, Result, anyhow, bail};
use hybrid_direct::stream::{
    MAX_OPAQUE_PAYLOAD_LEN, compute_opaque_payloads_digest, compute_payload_leaf_hash,
    verify_opaque_payload_proof,
};
use ironwood_pki_discovery::chain::{
    BlockAction, BlockActions, ChainBlockSource, rpc_display_hash, validate_block_actions,
};
use ironwood_pki_discovery::error::DiscoveryError;
use ironwood_pki_protocol::{
    DISCOVERY_ACTION_BYTES, DISCOVERY_HINT_BYTES, DISCOVERY_TAG_BYTES, KEM_CIPHERTEXT_BYTES,
};
use orchard::Action;
use reqwest::Client;
use serde_json::{Value, json};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::BranchId;

/// ZIP 248 bundle type for Ironwood.
pub const IRONWOOD_BUNDLE_TYPE: u64 = 4;

/// ZIP 248 bundle variant for Ironwood with opaque payloads (`(4, 2)`).
pub const IRONWOOD_DELIVERY_VARIANT: u64 = 2;

/// Parsed `1,120 B` discovery opaque payload layout:
/// `kem_ct(0..1088) || tag(1088..1104) || hint(1104..1120)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryPayload1120 {
    pub kem_ct: [u8; KEM_CIPHERTEXT_BYTES as usize],
    pub tag: [u8; DISCOVERY_TAG_BYTES as usize],
    pub hint: [u8; DISCOVERY_HINT_BYTES as usize],
}

impl DiscoveryPayload1120 {
    /// Parses a `1,120 B` discovery payload.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != DISCOVERY_ACTION_BYTES as usize {
            bail!(
                "expected {} bytes for 1120 B discovery payload, got {}",
                DISCOVERY_ACTION_BYTES,
                bytes.len()
            );
        }
        let mut kem_ct = [0u8; KEM_CIPHERTEXT_BYTES as usize];
        let mut tag = [0u8; DISCOVERY_TAG_BYTES as usize];
        let mut hint = [0u8; DISCOVERY_HINT_BYTES as usize];
        kem_ct.copy_from_slice(&bytes[0..1088]);
        tag.copy_from_slice(&bytes[1088..1104]);
        hint.copy_from_slice(&bytes[1104..1120]);
        Ok(Self { kem_ct, tag, hint })
    }

    /// Serializes back to canonical `1,120 B` bytes.
    pub fn to_bytes(&self) -> [u8; DISCOVERY_ACTION_BYTES as usize] {
        let mut out = [0u8; DISCOVERY_ACTION_BYTES as usize];
        out[0..1088].copy_from_slice(&self.kem_ct);
        out[1088..1104].copy_from_slice(&self.tag);
        out[1104..1120].copy_from_slice(&self.hint);
        out
    }

    /// Returns the 32-byte auxiliary trailer `tag(16) || hint(16)`.
    pub fn aux_32(&self) -> [u8; 32] {
        let mut aux = [0u8; 32];
        aux[0..16].copy_from_slice(&self.tag);
        aux[16..32].copy_from_slice(&self.hint);
        aux
    }
}

/// One parsed Ironwood action from a Zakura PR #3029 verbose transaction JSON object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedZakuraAction {
    pub action_index: u32,
    pub nullifier: [u8; 32],
    pub cmx: [u8; 32],
    pub cv_net: [u8; 32],
    pub ephemeral_key: [u8; 32],
    pub enc_ciphertext: Vec<u8>,
    pub out_ciphertext: Vec<u8>,
    pub opaque_payload: Option<Vec<u8>>,
    pub payload_leaf_hash: Option<[u8; 32]>,
}

/// One parsed Ironwood `(4, 2)` opaque-payload bundle extracted from a Zakura PR #3029 transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDeliveryBundle {
    pub tx_index: u32,
    pub txid_display: String,
    pub txid_internal: [u8; 32],
    pub bundle_variant: u64,
    pub payload_len: u32,
    pub payloads_digest: [u8; 32],
    pub actions: Vec<ParsedZakuraAction>,
}

impl ParsedDeliveryBundle {
    /// Returns the `n - 1` sibling `ZTxIdIrnPaylLeaf` hashes in action order for authenticating
    /// `action_index` against `self.payloads_digest`.
    pub fn sibling_leaf_hashes(&self, action_index: usize) -> Result<Vec<[u8; 32]>> {
        if action_index >= self.actions.len() {
            bail!(
                "action_index {action_index} out of bounds (bundle has {} actions)",
                self.actions.len()
            );
        }
        let mut siblings = Vec::with_capacity(self.actions.len() - 1);
        for (i, action) in self.actions.iter().enumerate() {
            if i == action_index {
                continue;
            }
            let h = action
                .payload_leaf_hash
                .ok_or_else(|| anyhow!("action {i} missing opaque payload leaf hash"))?;
            siblings.push(h);
        }
        Ok(siblings)
    }

    /// Authenticates one action's opaque payload against `self.payloads_digest` (`ZTxIdIrnPaylList`).
    pub fn verify_payload(&self, action_index: usize, payload: &[u8]) -> Result<()> {
        let siblings = self.sibling_leaf_hashes(action_index)?;
        verify_opaque_payload_proof(
            self.payload_len,
            u32::try_from(action_index)?,
            payload,
            &siblings,
            &self.payloads_digest,
        )
        .map_err(|e| anyhow!("opaque payload digest verification failed: {e}"))
    }
}

/// Extracted Ironwood bundle from a raw serialized transaction returned by
/// `CompactTxStreamer::GetTransaction`.
#[derive(Clone, Debug)]
pub struct DecodedRawIronwoodBundle {
    /// Actions with dummy authorizations stripped (`Action<()>`).
    pub actions: Vec<Action<()>>,
    /// Per-action opaque payloads if variant 2 (`None` if variant 0; `Some(vec![])` if `0 B` variant 2).
    pub opaque_payloads: Option<Vec<Vec<u8>>>,
    /// Per-action `ZTxIdIrnPaylLeaf` hashes if variant 2.
    pub leaf_hashes: Option<Vec<[u8; 32]>>,
    /// Bundle `ZTxIdIrnPaylList` digest if variant 2.
    pub payloads_digest: Option<[u8; 32]>,
}

/// Decodes a raw v7 transaction (from `CompactTxStreamer::GetTransaction`) and extracts its
/// Ironwood actions, opaque payloads, `ZTxIdIrnPaylLeaf` hashes, and `ZTxIdIrnPaylList` digest.
pub fn decode_raw_tx_ironwood(raw_tx: &[u8]) -> Result<DecodedRawIronwoodBundle> {
    let tx = Transaction::read(raw_tx, BranchId::Nu9)
        .context("decode raw v7 transaction from GetTransaction")?;
    let bundle = tx
        .ironwood_bundle()
        .ok_or_else(|| anyhow!("transaction contains no Ironwood bundle"))?;
    let actions: Vec<Action<()>> = bundle
        .actions()
        .iter()
        .map(|a| a.clone().map(|_| ()))
        .collect();
    let (opaque_payloads, leaf_hashes, payloads_digest) = match bundle.opaque_payloads() {
        Some(op) => {
            let list: Vec<Vec<u8>> = op.payloads().map(|p| p.to_vec()).collect();
            let leaves: Vec<[u8; 32]> = list.iter().map(|p| compute_payload_leaf_hash(p)).collect();
            let digest = compute_opaque_payloads_digest(op.payload_len().get() as u32, &leaves)?;
            (Some(list), Some(leaves), Some(digest))
        }
        None => (None, None, None),
    };
    Ok(DecodedRawIronwoodBundle {
        actions,
        opaque_payloads,
        leaf_hashes,
        payloads_digest,
    })
}

/// Checks whether a Zakura PR #3029 verbose transaction JSON carries a `(4, 2)` opaque-payload bundle.
pub fn is_ironwood_delivery_tx(tx_json: &Value) -> bool {
    let delta_is_4_2 = tx_json["valuePoolDeltas"]
        .as_array()
        .is_some_and(|deltas| {
            deltas.iter().any(|d| {
                d["bundleType"].as_u64() == Some(IRONWOOD_BUNDLE_TYPE)
                    && d["bundleVariant"].as_u64() == Some(IRONWOOD_DELIVERY_VARIANT)
            })
        });
    let action_has_payload = tx_json["ironwood"]["actions"]
        .as_array()
        .is_some_and(|actions| actions.iter().any(|a| a.get("opaquePayload").is_some()));
    delta_is_4_2 || action_has_payload
}

/// Parses the `bundleVariant` for `bundleType == 4` from `valuePoolDeltas`, if present.
pub fn ironwood_bundle_variant(tx_json: &Value) -> Option<u64> {
    tx_json["valuePoolDeltas"].as_array().and_then(|deltas| {
        deltas.iter().find_map(|d| {
            (d["bundleType"].as_u64() == Some(IRONWOOD_BUNDLE_TYPE))
                .then(|| d["bundleVariant"].as_u64())
                .flatten()
        })
    })
}

/// Parses one Zakura PR #3029 verbose transaction JSON into a [`ParsedDeliveryBundle`]
/// if it contains an Ironwood `(4, 2)` opaque-payload bundle (including `0 B` payloads).
pub fn parse_zakura_delivery_bundle(
    tx_index: u32,
    tx_json: &Value,
) -> Result<Option<ParsedDeliveryBundle>> {
    if !is_ironwood_delivery_tx(tx_json) {
        return Ok(None);
    }
    let txid_display = tx_json["txid"]
        .as_str()
        .ok_or_else(|| anyhow!("tx[{tx_index}] missing txid"))?
        .to_owned();
    let txid_internal = rpc_display_hash(&txid_display)
        .map_err(|e| anyhow!("tx[{tx_index}] invalid txid: {e}"))?;

    let variant = ironwood_bundle_variant(tx_json).unwrap_or(IRONWOOD_DELIVERY_VARIANT);
    if variant != IRONWOOD_DELIVERY_VARIANT {
        bail!(
            "tx {txid_display} has opaquePayload field(s) but valuePoolDeltas reports bundleVariant={variant}"
        );
    }

    let raw_actions = tx_json["ironwood"]["actions"]
        .as_array()
        .ok_or_else(|| anyhow!("tx {txid_display} missing ironwood.actions array"))?;
    if raw_actions.is_empty() {
        bail!("tx {txid_display} has empty ironwood.actions");
    }

    let mut parsed_actions = Vec::with_capacity(raw_actions.len());
    let mut leaf_hashes = Vec::with_capacity(raw_actions.len());
    let mut expected_len: Option<usize> = None;

    for (i, a) in raw_actions.iter().enumerate() {
        let payload_hex = a["opaquePayload"]
            .as_str()
            .ok_or_else(|| anyhow!("tx {txid_display} action {i} missing opaquePayload hex"))?;
        let payload = hex::decode(payload_hex)
            .with_context(|| format!("tx {txid_display} action {i} invalid opaquePayload hex"))?;
        if payload.len() > MAX_OPAQUE_PAYLOAD_LEN {
            bail!(
                "tx {txid_display} action {i} invalid opaquePayload len {}",
                payload.len()
            );
        }
        match expected_len {
            None => expected_len = Some(payload.len()),
            Some(len) if len != payload.len() => {
                bail!(
                    "tx {txid_display} action {i} mismatched opaquePayload len {} != {len}",
                    payload.len()
                );
            }
            Some(_) => {}
        }
        let lhash = compute_payload_leaf_hash(&payload);
        leaf_hashes.push(lhash);

        parsed_actions.push(ParsedZakuraAction {
            action_index: u32::try_from(i)?,
            nullifier: decode_hex32_field(a, "nullifier", &txid_display, i)?,
            cmx: decode_hex32_field(a, "cmx", &txid_display, i)?,
            cv_net: decode_hex32_field(a, "cv", &txid_display, i)?,
            ephemeral_key: decode_hex32_field(a, "ephemeralKey", &txid_display, i)?,
            enc_ciphertext: decode_hex_field(a, "encCiphertext", &txid_display, i)?,
            out_ciphertext: decode_hex_field(a, "outCiphertext", &txid_display, i)?,
            opaque_payload: Some(payload),
            payload_leaf_hash: Some(lhash),
        });
    }

    let payload_len = u32::try_from(expected_len.expect("non-empty actions"))?;
    let payloads_digest = compute_opaque_payloads_digest(payload_len, &leaf_hashes)
        .map_err(|e| anyhow!("compute_opaque_payloads_digest failed: {e}"))?;

    Ok(Some(ParsedDeliveryBundle {
        tx_index,
        txid_display,
        txid_internal,
        bundle_variant: variant,
        payload_len,
        payloads_digest,
        actions: parsed_actions,
    }))
}

/// Parses a Zakura PR #3029 `getblock(hash, 2)` JSON object into canonical `BlockActions`
/// compatible with `ironwood_pki_discovery::state::DiscoveryStateMachine`.
pub fn parse_zakura_block_v2_to_actions(block_json: &Value) -> Result<BlockActions, DiscoveryError> {
    let height_raw = block_json["height"].as_u64().ok_or_else(|| {
        DiscoveryError::ChainSource("zakura block JSON missing integer height".to_string())
    })?;
    let height = u32::try_from(height_raw)
        .map_err(|_| DiscoveryError::ChainSource("zakura block height exceeds u32::MAX".into()))?;
    let block_hash_hex = block_json["hash"].as_str().ok_or_else(|| {
        DiscoveryError::ChainSource("zakura block JSON missing hash".to_string())
    })?;
    let block_hash = rpc_display_hash(block_hash_hex)?;
    let prev_block_hash = match block_json["previousblockhash"].as_str() {
        Some(raw) => rpc_display_hash(raw)?,
        None if height == 0 => [0u8; 32],
        None => {
            return Err(DiscoveryError::ChainSource(
                "zakura block JSON missing previousblockhash".to_string(),
            ));
        }
    };

    let txs = block_json["tx"].as_array().ok_or_else(|| {
        DiscoveryError::ChainSource("zakura block JSON missing tx array".to_string())
    })?;
    if txs.is_empty() {
        return Err(DiscoveryError::ChainSource(
            "zakura block JSON has empty tx array".to_string(),
        ));
    }

    let mut actions = Vec::new();
    for (tx_idx, tx_json) in txs.iter().enumerate() {
        if tx_idx == 0 {
            if is_ironwood_delivery_tx(tx_json) {
                return Err(DiscoveryError::ChainSource(
                    "coinbase unexpectedly carries Ironwood opaque payload".to_string(),
                ));
            }
            continue;
        }
        let Some(bundle) = parse_zakura_delivery_bundle(tx_idx as u32, tx_json)
            .map_err(|e| DiscoveryError::ChainSource(e.to_string()))?
        else {
            continue;
        };
        for act in bundle.actions {
            let opaque_bytes = act.opaque_payload.ok_or_else(|| {
                DiscoveryError::ChainSource("parsed opaque payload action missing bytes".to_string())
            })?;
            // Discovery PIR only indexes 1,120 B discovery payloads; ignore 0 B / other lengths.
            if opaque_bytes.len() == DISCOVERY_ACTION_BYTES as usize {
                actions.push(BlockAction {
                    tx_index: tx_idx as u32,
                    action_index: act.action_index,
                    opaque_bytes,
                });
            }
        }
    }

    let _ = validate_block_actions(height, &actions)?;
    Ok(BlockActions {
        height,
        block_hash,
        prev_block_hash,
        actions,
    })
}

/// Live `ChainBlockSource` backed by a Zakura PR #3029 node's JSON-RPC endpoint.
#[derive(Clone, Debug)]
pub struct ZakuraChainSource {
    rpc_url: String,
    genesis_hash: [u8; 32],
    client: Client,
}

impl ZakuraChainSource {
    /// Creates a new `ZakuraChainSource` connected to `rpc_url`.
    pub fn new(rpc_url: String, genesis_hash: [u8; 32]) -> Result<Self, DiscoveryError> {
        if rpc_url.is_empty() {
            return Err(DiscoveryError::ChainSource(
                "zakura rpc_url must not be empty".to_string(),
            ));
        }
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| DiscoveryError::ChainSource(e.to_string()))?;
        Ok(Self {
            rpc_url,
            genesis_hash,
            client,
        })
    }

    /// Executes a single JSON-RPC call against `zakurad`.
    pub async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, DiscoveryError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": "zakura-pir-adapter",
            "method": method,
            "params": params,
        });
        let resp = self
            .client
            .post(&self.rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| DiscoveryError::ChainSource(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(DiscoveryError::ChainSource(format!(
                "RPC {method} returned HTTP {}",
                resp.status()
            )));
        }
        let mut parsed: Value = resp
            .json()
            .await
            .map_err(|e| DiscoveryError::ChainSource(e.to_string()))?;
        if !parsed["error"].is_null() {
            return Err(DiscoveryError::ChainSource(format!(
                "RPC {method} error: {}",
                parsed["error"]
            )));
        }
        parsed
            .get_mut("result")
            .map(Value::take)
            .ok_or_else(|| DiscoveryError::ChainSource(format!("RPC {method} missing result")))
    }

    /// Fetches current tip height via `getblockcount`.
    pub async fn fetch_tip_height(&self) -> Result<u32, DiscoveryError> {
        let val = self.rpc_call("getblockcount", json!([])).await?;
        let raw = val.as_u64().ok_or_else(|| {
            DiscoveryError::ChainSource("getblockcount did not return integer".to_string())
        })?;
        u32::try_from(raw)
            .map_err(|_| DiscoveryError::ChainSource("getblockcount exceeded u32::MAX".to_string()))
    }

    /// Fetches `getblockhash(height)` + `getblock(hash, 2)` and parses into canonical `BlockActions`.
    pub async fn fetch_block_actions(&self, height: u32) -> Result<BlockActions, DiscoveryError> {
        let hash_val = self.rpc_call("getblockhash", json!([height])).await?;
        let block_hash_hex = hash_val.as_str().ok_or_else(|| {
            DiscoveryError::ChainSource("getblockhash did not return string".to_string())
        })?;
        let block_json = self
            .rpc_call("getblock", json!([block_hash_hex, 2]))
            .await?;
        let parsed = parse_zakura_block_v2_to_actions(&block_json)?;
        if parsed.height != height {
            return Err(DiscoveryError::InvalidHeight {
                expected_height: height,
                actual_height: parsed.height,
            });
        }
        Ok(parsed)
    }
}

impl ChainBlockSource for ZakuraChainSource {
    fn genesis_hash(&self) -> [u8; 32] {
        self.genesis_hash
    }

    fn tip_height(&self) -> Result<u32, DiscoveryError> {
        let handle = tokio::runtime::Handle::try_current().map_err(|_| {
            DiscoveryError::ChainSource(
                "ZakuraChainSource sync trait requires an active tokio runtime".to_string(),
            )
        })?;
        tokio::task::block_in_place(|| handle.block_on(self.fetch_tip_height()))
    }

    fn block_actions(&self, height: u32) -> Result<BlockActions, DiscoveryError> {
        let handle = tokio::runtime::Handle::try_current().map_err(|_| {
            DiscoveryError::ChainSource(
                "ZakuraChainSource sync trait requires an active tokio runtime".to_string(),
            )
        })?;
        tokio::task::block_in_place(|| handle.block_on(self.fetch_block_actions(height)))
    }
}

fn decode_hex_field(
    obj: &Value,
    field: &str,
    txid: &str,
    action_idx: usize,
) -> Result<Vec<u8>> {
    let raw = obj[field]
        .as_str()
        .ok_or_else(|| anyhow!("tx {txid} action {action_idx} missing field {field}"))?;
    hex::decode(raw).with_context(|| format!("tx {txid} action {action_idx} bad hex in {field}"))
}

fn decode_hex32_field(
    obj: &Value,
    field: &str,
    txid: &str,
    action_idx: usize,
) -> Result<[u8; 32]> {
    let bytes = decode_hex_field(obj, field, txid, action_idx)?;
    if bytes.len() != 32 {
        bail!(
            "tx {txid} action {action_idx} field {field}: expected 32 bytes, got {}",
            bytes.len()
        );
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}
