//! Regtest node ingestion adapter (`ChainBlockSource`), `InMemoryRegtestChain` for local E2E
//! runs, and `RegtestJsonRpcSource` for verbose NU9 blocks with Ironwood delivery vectors.

use ironwood_pki_protocol::{
    ACTION_OPAQUE_BYTES_MAX, ZIP218_BLOCK_ACTIONS_MAX, ZIP218_BLOCK_DELIVERY_BYTES_MAX, hex32,
    sha256_bytes, u32_to_usize,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::error::DiscoveryError;

/// Maximum JSON-RPC request/response actions scanned per transaction as a safety bound.
pub const RPC_TX_ACTIONS_MAX: u32 = 1_024;
/// Maximum transactions scanned per block in JSON-RPC parsing.
pub const RPC_BLOCK_TXS_MAX: u32 = 16_384;

/// One non-coinbase NU9 Ironwood action's `opaque_bytes` with canonical chain coordinates.
#[derive(Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
pub struct BlockAction {
    pub tx_index: u32,
    pub action_index: u32,
    pub opaque_bytes: Vec<u8>,
}

/// Canonical per-block bundle of non-coinbase Ironwood actions and chain header metadata.
#[derive(Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
pub struct BlockActions {
    pub height: u32,
    #[serde(with = "hex32")]
    pub block_hash: [u8; 32],
    #[serde(with = "hex32")]
    pub prev_block_hash: [u8; 32],
    pub actions: Vec<BlockAction>,
}

/// Minimal chain block source trait designed to plug straight into NU9 regtest nodes or
/// in-memory simulated chains.
pub trait ChainBlockSource {
    /// Returns the network genesis block hash.
    fn genesis_hash(&self) -> [u8; 32];

    /// Returns the current best chain tip height.
    fn tip_height(&self) -> Result<u32, DiscoveryError>;

    /// Returns canonical non-coinbase Ironwood actions for block `height`.
    fn block_actions(&self, height: u32) -> Result<BlockActions, DiscoveryError>;
}

/// Validates canonical ascending `(tx_index, action_index)` order and NU9 / ZIP 218 delivery caps.
pub fn validate_block_actions(height: u32, actions: &[BlockAction]) -> Result<u32, DiscoveryError> {
    if actions.len() > u32_to_usize(ZIP218_BLOCK_ACTIONS_MAX) {
        return Err(DiscoveryError::BlockOpaqueBytesExceeded {
            block_opaque_bytes: actions.len() as u64,
            limit_bytes: ZIP218_BLOCK_ACTIONS_MAX,
        });
    }
    let mut prev_coord: Option<(u32, u32)> = None;
    let mut block_opaque_bytes: u64 = 0;

    for action in actions {
        let action_len = action.opaque_bytes.len() as u64;
        if action_len > u64::from(ACTION_OPAQUE_BYTES_MAX) {
            return Err(DiscoveryError::ActionOpaqueBytesExceeded {
                action_opaque_bytes: action_len,
                limit_bytes: ACTION_OPAQUE_BYTES_MAX,
            });
        }
        let coord = (action.tx_index, action.action_index);
        if let Some(prev) = prev_coord
            && coord <= prev
        {
            return Err(DiscoveryError::NonCanonicalActionOrder { height });
        }
        prev_coord = Some(coord);
        block_opaque_bytes = block_opaque_bytes.saturating_add(action_len);
        if block_opaque_bytes > u64::from(ZIP218_BLOCK_DELIVERY_BYTES_MAX) {
            return Err(DiscoveryError::BlockOpaqueBytesExceeded {
                block_opaque_bytes,
                limit_bytes: ZIP218_BLOCK_DELIVERY_BYTES_MAX,
            });
        }
    }

    assert!(block_opaque_bytes <= u64::from(ZIP218_BLOCK_DELIVERY_BYTES_MAX));
    assert!(actions.len() <= u32_to_usize(ZIP218_BLOCK_ACTIONS_MAX));
    Ok(block_opaque_bytes as u32)
}

/// Computes a deterministic simulated block hash from `(genesis, height, prev_hash, actions)`.
pub fn compute_simulated_block_hash(
    genesis_hash: &[u8; 32],
    height: u32,
    prev_block_hash: &[u8; 32],
    actions: &[BlockAction],
) -> [u8; 32] {
    assert!(genesis_hash.len() == 32);
    assert!(prev_block_hash.len() == 32);

    let mut hasher = Sha256::new();
    hasher.update(b"zcash/ironwood/regtest/v1/block\0");
    hasher.update(genesis_hash);
    hasher.update(height.to_le_bytes());
    hasher.update(prev_block_hash);
    hasher.update((actions.len() as u32).to_le_bytes());
    for action in actions {
        hasher.update(action.tx_index.to_le_bytes());
        hasher.update(action.action_index.to_le_bytes());
        hasher.update((action.opaque_bytes.len() as u32).to_le_bytes());
        hasher.update(&action.opaque_bytes);
    }
    hasher.finalize().into()
}

/// Deterministic in-memory simulated NU9 regtest chain for local E2E runs and reorg testing.
#[derive(Clone, Debug)]
pub struct InMemoryRegtestChain {
    genesis_hash: [u8; 32],
    blocks: Vec<BlockActions>,
    fork_nonce: u64,
}

impl InMemoryRegtestChain {
    /// Creates a new in-memory regtest chain initialized with genesis block `0`.
    pub fn new(genesis_hash: [u8; 32]) -> Self {
        let genesis_block = BlockActions {
            height: 0,
            block_hash: genesis_hash,
            prev_block_hash: [0u8; 32],
            actions: Vec::new(),
        };
        let chain = Self {
            genesis_hash,
            blocks: vec![genesis_block],
            fork_nonce: 0,
        };
        assert!(chain.blocks.len() == 1);
        assert!(chain.blocks[0].height == 0);
        chain
    }

    /// Mines one new block on top of the current tip containing `actions`.
    pub fn mine_block(
        &mut self,
        actions: Vec<BlockAction>,
    ) -> Result<BlockActions, DiscoveryError> {
        let prev = self.blocks.last().expect("chain always contains genesis");
        let height = prev.height.checked_add(1).ok_or_else(|| {
            DiscoveryError::ChainSource("block height overflow".to_string())
        })?;
        let _opaque_bytes = validate_block_actions(height, &actions)?;
        let prev_block_hash = prev.block_hash;
        let block_hash =
            compute_simulated_block_hash(&self.genesis_hash, height, &prev_block_hash, &actions);
        let block = BlockActions {
            height,
            block_hash,
            prev_block_hash,
            actions,
        };
        self.blocks.push(block.clone());
        assert!(self.blocks.len() == u32_to_usize(height) + 1);
        assert!(self.blocks[u32_to_usize(height)].block_hash == block_hash);
        Ok(block)
    }

    /// Mines `count` empty blocks on top of the current tip.
    pub fn mine_empty_blocks(&mut self, count: u32) -> Result<u32, DiscoveryError> {
        let start_tip = self.tip_height()?;
        for _ in 0..count {
            let _ = self.mine_block(Vec::new())?;
        }
        let end_tip = self.tip_height()?;
        assert!(end_tip == start_tip + count);
        assert!(self.blocks.len() == u32_to_usize(end_tip) + 1);
        Ok(end_tip)
    }

    /// Truncates the simulated chain to `common_ancestor_height` (inclusive) and mines a distinct
    /// fork from `fork_blocks`.
    pub fn reorg_and_mine(
        &mut self,
        common_ancestor_height: u32,
        fork_blocks: Vec<Vec<BlockAction>>,
    ) -> Result<u32, DiscoveryError> {
        let current_tip = self.tip_height()?;
        if common_ancestor_height > current_tip {
            return Err(DiscoveryError::InvalidReorgAncestor {
                common_ancestor_height,
                tip_height: current_tip,
            });
        }
        self.blocks.truncate(u32_to_usize(common_ancestor_height) + 1);
        self.fork_nonce = self.fork_nonce.wrapping_add(1);

        let mut salt_buf = [0u8; 40];
        salt_buf[0..32].copy_from_slice(&self.genesis_hash);
        salt_buf[32..40].copy_from_slice(&self.fork_nonce.to_le_bytes());
        let fork_salt = sha256_bytes(&salt_buf);

        for actions in fork_blocks {
            let prev = self.blocks.last().expect("chain always contains genesis");
            let height = prev.height + 1;
            let _opaque_bytes = validate_block_actions(height, &actions)?;
            let prev_block_hash = prev.block_hash;
            let block_hash =
                compute_simulated_block_hash(&fork_salt, height, &prev_block_hash, &actions);
            self.blocks.push(BlockActions {
                height,
                block_hash,
                prev_block_hash,
                actions,
            });
        }

        let new_tip = self.tip_height()?;
        assert!(new_tip >= common_ancestor_height);
        assert!(self.blocks[u32_to_usize(common_ancestor_height)].height == common_ancestor_height);
        Ok(new_tip)
    }
}

impl ChainBlockSource for InMemoryRegtestChain {
    fn genesis_hash(&self) -> [u8; 32] {
        assert!(!self.blocks.is_empty());
        assert!(self.blocks[0].block_hash == self.genesis_hash);
        self.genesis_hash
    }

    fn tip_height(&self) -> Result<u32, DiscoveryError> {
        assert!(!self.blocks.is_empty());
        let tip = self.blocks.last().expect("chain always contains genesis").height;
        assert!(u32_to_usize(tip) + 1 == self.blocks.len());
        Ok(tip)
    }

    fn block_actions(&self, height: u32) -> Result<BlockActions, DiscoveryError> {
        let index = u32_to_usize(height);
        let block = self.blocks.get(index).ok_or_else(|| {
            DiscoveryError::ChainSource(format!("block height {height} not found"))
        })?;
        assert!(block.height == height);
        assert!(index < self.blocks.len());
        Ok(block.clone())
    }
}

/// Reads NU9 Ironwood delivery vectors or legacy per-action fields from a regtest node.
#[derive(Clone)]
pub struct RegtestJsonRpcSource {
    endpoint_url: String,
    basic_auth: Option<(String, String)>,
    genesis_hash: [u8; 32],
    client: reqwest::Client,
}

impl std::fmt::Debug for RegtestJsonRpcSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        assert!(!self.endpoint_url.is_empty());
        let redacted_url = redact_url_userinfo(&self.endpoint_url);
        let auth_marker = self.basic_auth.as_ref().map(|_| "<redacted>");
        assert!(!redacted_url.is_empty());
        f.debug_struct("RegtestJsonRpcSource")
            .field("endpoint_url", &redacted_url)
            .field("basic_auth", &auth_marker)
            .field("genesis_hash", &hex::encode(self.genesis_hash))
            .finish()
    }
}

/// Strips any `user:pass@` authority prefix from a URL before formatting in logs or `Debug`.
fn redact_url_userinfo(url: &str) -> String {
    assert!(!url.is_empty());
    let Some(scheme_end) = url.find("://") else {
        return url.to_owned();
    };
    let authority_start = scheme_end + 3;
    let rest = &url[authority_start..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(at_pos) = authority.rfind('@') else {
        return url.to_owned();
    };
    let mut out = String::with_capacity(url.len());
    out.push_str(&url[..authority_start]);
    out.push_str("<redacted>@");
    out.push_str(&rest[at_pos + 1..]);
    assert!(out.contains("<redacted>@"));
    out
}

impl RegtestJsonRpcSource {
    /// Creates a JSON-RPC chain block source for a NU9 regtest node.
    pub fn new(
        endpoint_url: String,
        basic_auth: Option<(String, String)>,
        genesis_hash: [u8; 32],
    ) -> Result<Self, DiscoveryError> {
        if endpoint_url.is_empty() {
            return Err(DiscoveryError::ChainSource(
                "JSON-RPC endpoint_url must not be empty".to_string(),
            ));
        }
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| DiscoveryError::ChainSource(err.to_string()))?;
        assert!(!endpoint_url.is_empty());
        assert!(genesis_hash.len() == 32);
        Ok(Self {
            endpoint_url,
            basic_auth,
            genesis_hash,
            client,
        })
    }

    /// Executes a single JSON-RPC call and returns its `result` value.
    pub async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, DiscoveryError> {
        if method.is_empty() {
            return Err(DiscoveryError::ChainSource("empty RPC method".into()));
        }
        assert!(!self.endpoint_url.is_empty());
        let body = json!({
            "jsonrpc": "2.0",
            "id": "ironwood-discovery",
            "method": method,
            "params": params,
        });
        let mut req = self.client.post(&self.endpoint_url).json(&body);
        if let Some((user, pass)) = &self.basic_auth {
            req = req.basic_auth(user, Some(pass));
        }
        let mut resp = req
            .send()
            .await
            .map_err(|err| DiscoveryError::ChainSource(err.to_string()))?;
        if !resp.status().is_success() {
            return Err(DiscoveryError::ChainSource(format!(
                "RPC {method} returned HTTP {}",
                resp.status()
            )));
        }
        // Verbose blocks include both transaction hex and expanded action fields.
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|err| DiscoveryError::ChainSource(err.to_string()))?
        {
            if bytes.len() + chunk.len() > 32 * 1024 * 1024 {
                return Err(DiscoveryError::ChainSource("oversize RPC reply".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        let mut parsed: Value = serde_json::from_slice(&bytes)
            .map_err(|err| DiscoveryError::ChainSource(err.to_string()))?;
        if parsed["id"] != body["id"] {
            return Err(DiscoveryError::ChainSource("unexpected RPC id".into()));
        }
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

    /// Async version of `tip_height()` calling `getblockcount`.
    pub async fn fetch_tip_height(&self) -> Result<u32, DiscoveryError> {
        let result = self.rpc_call("getblockcount", json!([])).await?;
        let raw = result.as_u64().ok_or_else(|| {
            DiscoveryError::ChainSource("getblockcount did not return integer".to_string())
        })?;
        let height = u32::try_from(raw).map_err(|_| {
            DiscoveryError::ChainSource("getblockcount exceeded u32::MAX".to_string())
        })?;
        assert!(u64::from(height) == raw);
        assert!(!self.endpoint_url.is_empty());
        Ok(height)
    }

    /// Async version of `block_actions(height)` calling `getblockhash` + `getblock(hash, 2)`.
    pub async fn fetch_block_actions(&self, height: u32) -> Result<BlockActions, DiscoveryError> {
        let hash_val = self.rpc_call("getblockhash", json!([height])).await?;
        let block_hash_hex = hash_val.as_str().ok_or_else(|| {
            DiscoveryError::ChainSource("getblockhash did not return string".to_string())
        })?;
        let block_val = self
            .rpc_call("getblock", json!([block_hash_hex, 2]))
            .await?;
        let parsed = parse_rpc_block_json(&block_val)?;
        if parsed.block_hash != rpc_display_hash(block_hash_hex)? {
            return Err(DiscoveryError::ChainSource("RPC block hash changed".into()));
        }
        if parsed.height != height {
            return Err(DiscoveryError::InvalidHeight {
                expected_height: height,
                actual_height: parsed.height,
            });
        }
        assert!(parsed.height == height);
        assert!(!block_hash_hex.is_empty());
        Ok(parsed)
    }
}

impl ChainBlockSource for RegtestJsonRpcSource {
    fn genesis_hash(&self) -> [u8; 32] {
        assert!(!self.endpoint_url.is_empty());
        assert!(self.genesis_hash.len() == 32);
        self.genesis_hash
    }

    fn tip_height(&self) -> Result<u32, DiscoveryError> {
        assert!(!self.endpoint_url.is_empty());
        let handle = tokio::runtime::Handle::try_current().map_err(|_| {
            DiscoveryError::ChainSource(
                "RegtestJsonRpcSource sync trait requires an active tokio runtime".to_string(),
            )
        })?;
        let height = tokio::task::block_in_place(|| handle.block_on(self.fetch_tip_height()))?;
        assert!(self.genesis_hash.len() == 32);
        Ok(height)
    }

    fn block_actions(&self, height: u32) -> Result<BlockActions, DiscoveryError> {
        assert!(!self.endpoint_url.is_empty());
        let handle = tokio::runtime::Handle::try_current().map_err(|_| {
            DiscoveryError::ChainSource(
                "RegtestJsonRpcSource sync trait requires an active tokio runtime".to_string(),
            )
        })?;
        let block =
            tokio::task::block_in_place(|| handle.block_on(self.fetch_block_actions(height)))?;
        assert!(block.height == height);
        Ok(block)
    }
}

/// Parses a `getblock(hash, 2)` JSON object into canonical non-coinbase `BlockActions`.
///
/// Reject a delivery-bearing coinbase and check each delivery vector against its digest.
/// Legacy nodes can also supply per-action `opaque_bytes` without a bundle variant.
pub fn parse_rpc_block_json(block_json: &Value) -> Result<BlockActions, DiscoveryError> {
    let height_raw = block_json["height"].as_u64().ok_or_else(|| {
        DiscoveryError::ChainSource("block JSON missing integer height".to_string())
    })?;
    let height = u32::try_from(height_raw)
        .map_err(|_| DiscoveryError::ChainSource("block height exceeds u32::MAX".to_string()))?;
    let block_hash = parse_rpc_hash_field(block_json, "hash", false)?;
    let prev_block_hash = parse_rpc_hash_field(block_json, "previousblockhash", height == 0)?;
    let txs = block_json["tx"]
        .as_array()
        .ok_or_else(|| DiscoveryError::ChainSource("block JSON missing tx array".to_string()))?;
    if txs.is_empty() || !txs.iter().all(Value::is_object) {
        return Err(DiscoveryError::ChainSource(
            "expected verbose transactions".into(),
        ));
    }
    if txs.len() > u32_to_usize(RPC_BLOCK_TXS_MAX) {
        return Err(DiscoveryError::ChainSource(
            "block tx count exceeds RPC_BLOCK_TXS_MAX".to_string(),
        ));
    }

    let mut actions = Vec::new();
    for (tx_idx_usize, tx) in txs.iter().enumerate() {
        // NU9 consensus forbids opaque_bytes in coinbase (tx_index == 0).
        if tx_idx_usize == 0 {
            if has_opaque_payload_fields(&tx["ironwood"]) {
                return Err(DiscoveryError::ChainSource(
                    "coinbase opaque payload".into(),
                ));
            }
            continue;
        }
        parse_rpc_tx_actions(tx_idx_usize as u32, tx, &mut actions)?;
    }

    let _opaque_bytes = validate_block_actions(height, &actions)?;
    assert!(u64::from(height) == height_raw);
    assert!(txs.len() <= u32_to_usize(RPC_BLOCK_TXS_MAX));
    Ok(BlockActions {
        height,
        block_hash,
        prev_block_hash,
        actions,
    })
}

/// Extracts a 32-byte lowercase hex hash field from a block JSON object.
fn parse_rpc_hash_field(
    block_json: &Value,
    field: &'static str,
    allow_missing_zero: bool,
) -> Result<[u8; 32], DiscoveryError> {
    assert!(!field.is_empty());
    let Some(raw) = block_json[field].as_str() else {
        if allow_missing_zero {
            return Ok([0u8; 32]);
        }
        return Err(DiscoveryError::ChainSource(format!(
            "block JSON missing {field}"
        )));
    };
    rpc_display_hash(raw)
}

/// RPC displays block hashes and txids in reverse of protocol byte order.
pub fn rpc_display_hash(raw: &str) -> Result<[u8; 32], DiscoveryError> {
    let mut hash = hex32::decode_hex32(&raw.to_ascii_lowercase(), "RPC hash")?;
    hash.reverse();
    Ok(hash)
}

fn has_opaque_payload_fields(iw: &Value) -> bool {
    [
        "vOpaquePayloads",
        "opaquePayloadLen",
        "ironwood_opaque_payloads_digest",
        "ironwood_opaque_payload_digest",
        "vDelivery",
        "deliveryLen",
        "ironwood_delivery_digest",
    ]
    .iter()
    .any(|key| iw.get(key).is_some())
        || iw.get("bundleVariant").is_some_and(|variant| variant != 0)
}

/// Selects a required JSON field accepting both *Opaque Action Payloads for Ironwood* field names
/// (`primary`) and legacy Ziggura regtest delivery field names (`legacy`), rejecting conflicting
/// values if both are present.
fn select_rpc_field<'a>(
    iw: &'a Value,
    primary: &str,
    legacy: &str,
) -> Result<Option<&'a Value>, DiscoveryError> {
    assert!(!primary.is_empty());
    assert!(!legacy.is_empty());
    match (iw.get(primary), iw.get(legacy)) {
        (Some(a), Some(b)) if a != b => Err(DiscoveryError::ChainSource(
            "conflicting opaque payload and legacy delivery RPC fields".into(),
        )),
        (Some(a), _) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

/// Selects the bundle opaque payload digest from any supported JSON-RPC field name, rejecting
/// conflicting digest values if multiple field names are present.
fn select_rpc_digest<'a>(iw: &'a Value) -> Result<Option<&'a Value>, DiscoveryError> {
    let mut selected: Option<&'a Value> = None;
    for key in [
        "ironwood_opaque_payloads_digest",
        "ironwood_opaque_payload_digest",
        "ironwood_delivery_digest",
    ] {
        if let Some(val) = iw.get(key) {
            if let Some(prev) = selected
                && prev != val
            {
                return Err(DiscoveryError::ChainSource(
                    "conflicting opaque payload digest RPC fields".into(),
                ));
            }
            selected = Some(val);
        }
    }
    Ok(selected)
}

/// Extracts non-empty opaque action payloads from one non-coinbase transaction.
fn parse_rpc_tx_actions(
    tx_index: u32,
    tx_json: &Value,
    out: &mut Vec<BlockAction>,
) -> Result<(), DiscoveryError> {
    assert!(tx_index >= 1);
    if let Some(iw) = tx_json.get("ironwood")
        && has_opaque_payload_fields(iw)
    {
        for (index, opaque_bytes) in rpc_delivery(iw)?.into_iter().enumerate() {
            out.push(BlockAction {
                tx_index,
                action_index: index as u32,
                opaque_bytes,
            });
        }
        return Ok(());
    }
    let actions_opt = tx_json
        .get("ironwood")
        .and_then(|iw| iw.get("actions"))
        .and_then(Value::as_array)
        .or_else(|| tx_json.get("actions").and_then(Value::as_array));
    let Some(actions_arr) = actions_opt else {
        return Ok(());
    };
    if actions_arr.len() > u32_to_usize(RPC_TX_ACTIONS_MAX) {
        return Err(DiscoveryError::ChainSource(
            "tx action count exceeds RPC_TX_ACTIONS_MAX".to_string(),
        ));
    }

    for (act_idx_usize, action_val) in actions_arr.iter().enumerate() {
        let hex_opt = action_val
            .get("opaque_bytes")
            .or_else(|| action_val.get("opaqueBytes"))
            .and_then(Value::as_str);
        let Some(hex_str) = hex_opt else {
            continue;
        };
        if hex_str.is_empty() {
            continue;
        }
        let opaque_bytes = hex::decode(hex_str).map_err(|err| {
            DiscoveryError::ChainSource(format!("invalid opaque_bytes hex: {err}"))
        })?;
        out.push(BlockAction {
            tx_index,
            action_index: act_idx_usize as u32,
            opaque_bytes,
        });
    }
    assert!(actions_arr.len() <= u32_to_usize(RPC_TX_ACTIONS_MAX));
    Ok(())
}

/// Validates and extracts `vOpaquePayloads` (or legacy `vDelivery`) from an Ironwood bundle JSON
/// object, checking `bundleVariant == 2`, length bounds, action cardinality, and the consensus
/// opaque payload digest before indexing.
pub fn rpc_opaque_payloads(iw: &Value) -> Result<Vec<Vec<u8>>, DiscoveryError> {
    let invalid = || DiscoveryError::ChainSource("invalid Ironwood opaque payload bundle".into());
    let len = select_rpc_field(iw, "opaquePayloadLen", "deliveryLen")?
        .and_then(Value::as_u64)
        .ok_or_else(invalid)?;
    let entries = select_rpc_field(iw, "vOpaquePayloads", "vDelivery")?
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    let count = iw["actions"].as_array().ok_or_else(invalid)?.len();
    if iw["bundleVariant"] != 2
        || !(1..=u64::from(ACTION_OPAQUE_BYTES_MAX)).contains(&len)
        || entries.len() != count
        || count == 0
        || count > ZIP218_BLOCK_ACTIONS_MAX as usize
    {
        return Err(invalid());
    }
    let entries = entries
        .iter()
        .map(|value| {
            let raw = value
                .as_str()
                .filter(|s| s.len() == 2 * len as usize)
                .ok_or_else(invalid)?;
            hex::decode(raw).map_err(|_| invalid())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let slices = entries.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let digest = ironwood_pki_protocol::ironwood_delivery_digest_from_entries(len as u32, &slices)?;
    let expected_digest = select_rpc_digest(iw)?
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    if expected_digest != hex::encode(digest) {
        return Err(invalid());
    }
    Ok(entries)
}

/// Backwards-compatible alias for [`rpc_opaque_payloads`] (accepts both `vOpaquePayloads` and
/// legacy Ziggura `vDelivery` JSON-RPC fields).
#[inline]
pub fn rpc_delivery(iw: &Value) -> Result<Vec<Vec<u8>>, DiscoveryError> {
    rpc_opaque_payloads(iw)
}
