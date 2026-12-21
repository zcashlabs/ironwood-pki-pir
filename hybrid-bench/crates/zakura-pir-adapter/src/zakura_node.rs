//! Isolated `zakurad` PR #3029 (`27181c097c`) and `ztreamerd` (`7f09bbd561`) regtest harnesses
//! with deterministic startup, LMDB/RocksDB persistence across restarts, fork/reorg helpers,
//! and guaranteed `Drop` cleanup.

use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use hybrid_direct::stream::GrpcCompactClient;
use reqwest::Client;
use secp256k1::{PublicKey, SecretKey};
use serde_json::{Value, json};
use tempfile::TempDir;
use zcash_protocol::consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters};
use zcash_transparent::address::{Script, TransparentAddress};
use zcash_transparent::bundle::OutPoint;

/// Default path to the pre-built `zakurad` PR #3029 (`27181c097c`) release binary.
pub const DEFAULT_ZAKURAD_BIN: &str =
    "zakurad";

/// Default path to the pre-built `ztreamerd` (`7f09bbd561`) release binary.
pub const DEFAULT_ZTREAMERD_BIN: &str =
    "ztreamerd";

/// Log line emitted by `zakurad` once its JSON-RPC HTTP listener is bound.
pub const OPENED_RPC_ENDPOINT_MSG: &str = "Opened RPC endpoint at ";

/// Log line emitted by `zakurad` once the mempool service is ready.
pub const MEMPOOL_ACTIVATED_MSG: &str = "mempool activated";

/// Coinbase maturity on Regtest (blocks after mining before coinbase outputs are spendable).
pub const COINBASE_MATURITY: u32 = 100;

/// Zakura PR #3029 (`27181c097c`) / `common-hybrid-mlkem` opaque payload chunk size (bytes per
/// extra ZIP 317 logical action). Both `1,088 B` and `1,120 B` add `3` LA per action.
pub const ZAKURA_PR3029_DELIVERY_CHUNK_SIZE: usize = 500;

/// ZIP 317 marginal fee in zatoshis per logical action.
pub const ZIP317_MARGINAL_FEE_ZAT: u64 = 1_000;

/// Computes extra logical actions for an opaque-payload bundle under Zakura PR #3029's `500 B` quantum.
#[must_use]
pub fn pr3029_extra_delivery_logical_actions(action_count: usize, payload_len: usize) -> usize {
    if payload_len == 0 {
        return 0;
    }
    action_count * payload_len.div_ceil(ZAKURA_PR3029_DELIVERY_CHUNK_SIZE)
}

/// Computes total Ironwood logical actions under Zakura PR #3029 (`1 + ceil(payload_len / 500)` per action).
#[must_use]
pub fn pr3029_ironwood_logical_actions(action_count: usize, payload_len: Option<usize>) -> usize {
    action_count
        + payload_len
            .map(|len| pr3029_extra_delivery_logical_actions(action_count, len))
            .unwrap_or(0)
}

/// Picks an available loopback TCP port and releases it immediately for child binding.
fn pick_free_loopback_addr() -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").context("bind ephemeral loopback port")?;
    let addr = listener.local_addr()?;
    drop(listener);
    Ok(addr)
}

/// Computes recursive on-disk size in bytes of `dir`.
pub fn dir_size_bytes(dir: &Path) -> Result<u64> {
    let mut total = 0u64;
    if !dir.exists() {
        return Ok(0);
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_dir() {
            total += dir_size_bytes(&entry.path())?;
        } else {
            total += meta.len();
        }
    }
    Ok(total)
}

/// Consensus parameters matching Zakura PR #3029's regtest activation heights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalRegtestParams {
    pub nu8_height: u32,
    pub nu9_height: u32,
}

impl Parameters for LocalRegtestParams {
    fn network_type(&self) -> NetworkType {
        NetworkType::Regtest
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        let h = match nu {
            NetworkUpgrade::Nu8 => self.nu8_height,
            NetworkUpgrade::Nu9 => self.nu9_height,
            _ => 1,
        };
        Some(BlockHeight::from_u32(h))
    }
}

/// Returns the [`LocalRegtestParams`] matching Zakura PR #3029's regtest activation heights.
pub fn local_regtest_network(nu8_height: u32, nu9_height: u32) -> LocalRegtestParams {
    LocalRegtestParams {
        nu8_height,
        nu9_height,
    }
}

/// Deterministic P2PKH transparent miner key matching Zakura PR #3029's regtest `TestKey`.
#[derive(Clone, Debug)]
pub struct TestMinerKey {
    pub secret: SecretKey,
    pub pubkey: PublicKey,
}

impl Default for TestMinerKey {
    fn default() -> Self {
        Self::from_secret_bytes([0xcd; 32]).expect("default test miner secret is valid")
    }
}

impl TestMinerKey {
    pub fn from_secret_bytes(bytes: [u8; 32]) -> Result<Self> {
        let secret = SecretKey::from_secret_bytes(bytes)
            .map_err(|e| anyhow!("invalid secp256k1 secret: {e}"))?;
        let pubkey = PublicKey::from_secret_key(&secret);
        Ok(Self { secret, pubkey })
    }

    pub fn transparent_address(&self) -> TransparentAddress {
        TransparentAddress::from_pubkey(&self.pubkey)
    }

    /// Returns the regtest P2PKH address string accepted by `zakurad`'s `mining.miner_address`.
    pub fn regtest_address_string(&self) -> String {
        self.transparent_address()
            .to_zcash_address(NetworkType::Regtest)
            .encode()
    }

    /// Raw locking script bytes for this miner's P2PKH outputs.
    pub fn script_pubkey_bytes(&self) -> Vec<u8> {
        Script::from(self.transparent_address().script()).0.0
    }
}

/// A spendable transparent P2PKH coin parsed from a mined block's coinbase transaction.
#[derive(Clone, Debug)]
pub struct TransparentCoin {
    pub txid_display: String,
    pub outpoint: OutPoint,
    pub value_zat: u64,
    pub script_pubkey: Vec<u8>,
}

/// Configuration for an isolated temporary `zakurad` regtest instance.
#[derive(Clone, Debug)]
pub struct ZakuraNodeConfig {
    pub zakurad_bin: PathBuf,
    pub nu8_height: u32,
    pub nu9_height: u32,
    pub miner_address: String,
    pub debug_enable_at_height: u32,
    pub ephemeral: bool,
    pub debug_skip_non_finalized_state_backup_task: bool,
    pub unconditional_peers: Vec<SocketAddr>,
    pub startup_timeout: Duration,
}

impl Default for ZakuraNodeConfig {
    fn default() -> Self {
        let zakurad_bin = std::env::var_os("ZAKURAD_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_ZAKURAD_BIN));
        Self {
            zakurad_bin,
            nu8_height: 1,
            nu9_height: 1,
            miner_address: TestMinerKey::default().regtest_address_string(),
            debug_enable_at_height: 0,
            ephemeral: false,
            debug_skip_non_finalized_state_backup_task: true,
            unconditional_peers: Vec::new(),
            startup_timeout: Duration::from_secs(120),
        }
    }
}

impl ZakuraNodeConfig {
    /// Renders `zakurad.toml` pointing all caches and databases strictly inside `data_dir`.
    pub fn to_toml(&self, data_dir: &Path) -> String {
        let cache_dir = data_dir.join("cache");
        let identity_dir = data_dir.join("identity");
        let peers_toml = if self.unconditional_peers.is_empty() {
            "[]".to_string()
        } else {
            let list: Vec<String> = self
                .unconditional_peers
                .iter()
                .map(|a| format!("\"{a}\""))
                .collect();
            format!("[{}]", list.join(", "))
        };
        format!(
            r#"[consensus]
checkpoint_sync = false

[mempool]
debug_enable_at_height = {debug_enable}
eviction_memory_time = "30s"

[mining]
miner_address = "{miner_address}"

[network]
network = "Regtest"
listen_addr = "127.0.0.1:0"
p2p_stack = "legacy"
initial_testnet_peers = []
initial_mainnet_peers = []
unconditional_peers = {peers_toml}
crawl_new_peer_interval = "30s"
cache_dir = {cache_dir:?}
identity_dir = {identity_dir:?}

[network.testnet_parameters]
disable_pow = true

[[network.testnet_parameters.funding_streams]]
height_range = {{ start = 1, end = 1000 }}
recipients = [{{ receiver = "Deferred", numerator = 1 }}]

[[network.testnet_parameters.lockbox_disbursements]]
address = "t2RnBRiqrN1nW4ecZs1Fj3WWjNdnSs4kiX8"
amount = 1500000

[network.testnet_parameters.activation_heights]
"NU6.3" = 1
NU7 = 1
NU8 = {nu8}
NU9 = {nu9}

[rpc]
listen_addr = "127.0.0.1:0"
parallel_cpu_threads = 1
enable_cookie_auth = false

[state]
ephemeral = {ephemeral}
cache_dir = {cache_dir:?}
debug_skip_non_finalized_state_backup_task = {skip_backup}

[sync]
checkpoint_verify_concurrency_limit = 1

[tracing]
use_color = false
"#,
            debug_enable = self.debug_enable_at_height,
            miner_address = self.miner_address,
            peers_toml = peers_toml,
            cache_dir = cache_dir.display(),
            identity_dir = identity_dir.display(),
            nu8 = self.nu8_height,
            nu9 = self.nu9_height,
            ephemeral = self.ephemeral,
            skip_backup = self.debug_skip_non_finalized_state_backup_task,
        )
    }
}

/// Running isolated `zakurad` regtest instance.
///
/// Implements `Drop` to kill and reap the child process even if a test panics.
pub struct ZakuraNode {
    config: ZakuraNodeConfig,
    data_dir: Option<TempDir>,
    config_path: PathBuf,
    child: Option<Child>,
    rpc_addr: SocketAddr,
    rpc_url: String,
    http: Client,
    recent_logs: Arc<Mutex<Vec<String>>>,
    _log_thread: Option<std::thread::JoinHandle<()>>,
}

impl ZakuraNode {
    /// Spawns a fresh isolated `zakurad` regtest node with its own temporary directory.
    pub async fn start(config: ZakuraNodeConfig) -> Result<Self> {
        if !config.zakurad_bin.exists() {
            bail!(
                "zakurad binary not found at {}; build it or set ZAKURAD_BIN",
                config.zakurad_bin.display()
            );
        }
        let data_dir = tempfile::Builder::new()
            .prefix("zakurad_e2e_")
            .tempdir()
            .context("create temp dir for zakurad")?;
        std::fs::create_dir_all(data_dir.path().join("cache"))?;
        std::fs::create_dir_all(data_dir.path().join("identity"))?;
        let config_path = data_dir.path().join("zakurad.toml");
        std::fs::write(&config_path, config.to_toml(data_dir.path()))
            .context("write zakurad.toml")?;
        Self::spawn_from_dir(config, data_dir, config_path).await
    }

    async fn spawn_from_dir(
        config: ZakuraNodeConfig,
        data_dir: TempDir,
        config_path: PathBuf,
    ) -> Result<Self> {
        let mut child = Command::new(&config.zakurad_bin)
            .args(["-c"])
            .arg(&config_path)
            .arg("start")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("spawn {}", config.zakurad_bin.display()))?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("failed to capture zakurad stdout"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow!("failed to capture zakurad stderr"))?;

        let recent_logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let (tx_rpc, rx_rpc) = std::sync::mpsc::channel::<SocketAddr>();
        let (tx_mempool, rx_mempool) = std::sync::mpsc::channel::<()>();

        let logs_out = Arc::clone(&recent_logs);
        let log_thread = std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            let mut sent_rpc = false;
            let mut sent_mempool = false;
            for line in reader.lines().map_while(Result::ok) {
                if !sent_rpc && let Some(pos) = line.find(OPENED_RPC_ENDPOINT_MSG) {
                    let raw = line[pos + OPENED_RPC_ENDPOINT_MSG.len()..].trim();
                    if let Ok(addr) = raw.parse::<SocketAddr>() {
                        let _ = tx_rpc.send(addr);
                        sent_rpc = true;
                    }
                }
                if !sent_mempool && line.contains(MEMPOOL_ACTIVATED_MSG) {
                    let _ = tx_mempool.send(());
                    sent_mempool = true;
                }
                if let Ok(mut buf) = logs_out.lock() {
                    if buf.len() >= 256 {
                        buf.remove(0);
                    }
                    buf.push(line);
                }
            }
        });

        let logs_err = Arc::clone(&recent_logs);
        std::thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(Result::ok) {
                if let Ok(mut buf) = logs_err.lock() {
                    if buf.len() >= 256 {
                        buf.remove(0);
                    }
                    buf.push(format!("[stderr] {line}"));
                }
            }
        });

        let deadline = Instant::now() + config.startup_timeout;
        let rpc_addr = match rx_rpc.recv_timeout(config.startup_timeout) {
            Ok(addr) => addr,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let tail = recent_logs
                    .lock()
                    .map(|b| b.join("\n"))
                    .unwrap_or_default();
                bail!("timed out waiting for zakurad RPC endpoint:\n{tail}");
            }
        };

        let remaining = deadline.saturating_duration_since(Instant::now());
        if rx_mempool.recv_timeout(remaining).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            let tail = recent_logs
                .lock()
                .map(|b| b.join("\n"))
                .unwrap_or_default();
            bail!("timed out waiting for zakurad mempool activation:\n{tail}");
        }

        let http = Client::builder()
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("build reqwest RPC client")?;

        Ok(Self {
            config,
            data_dir: Some(data_dir),
            config_path,
            child: Some(child),
            rpc_addr,
            rpc_url: format!("http://{rpc_addr}"),
            http,
            recent_logs,
            _log_thread: Some(log_thread),
        })
    }

    pub fn rpc_addr(&self) -> SocketAddr {
        self.rpc_addr
    }

    pub fn rpc_url(&self) -> &str {
        &self.rpc_url
    }

    pub fn config(&self) -> &ZakuraNodeConfig {
        &self.config
    }

    pub fn recent_logs(&self) -> String {
        self.recent_logs
            .lock()
            .map(|b| b.join("\n"))
            .unwrap_or_default()
    }

    /// Stops this node cleanly and restarts it against the exact same RocksDB data directory.
    pub async fn restart(mut self) -> Result<Self> {
        self.kill_and_wait();
        let data_dir = self
            .data_dir
            .take()
            .ok_or_else(|| anyhow!("node data_dir already taken"))?;
        let config = self.config.clone();
        let config_path = self.config_path.clone();
        Self::spawn_from_dir(config, data_dir, config_path).await
    }

    /// Stops this node cleanly, returning after the process has fully exited.
    pub fn stop(mut self) {
        self.kill_and_wait();
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Performs a JSON-RPC 2.0 call and returns the `result` value.
    pub async fn rpc_call(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": "zakura-pir-adapter",
            "method": method,
            "params": params,
        });
        let resp = self
            .http
            .post(&self.rpc_url)
            .json(&body)
            .send()
            .await
            .with_context(|| format!("RPC {method} HTTP request failed"))?;
        if !resp.status().is_success() {
            bail!("RPC {method} returned HTTP {}", resp.status());
        }
        let mut parsed: Value = resp
            .json()
            .await
            .with_context(|| format!("RPC {method} invalid JSON"))?;
        if !parsed["error"].is_null() {
            bail!("RPC {method} error: {}", parsed["error"]);
        }
        parsed
            .get_mut("result")
            .map(Value::take)
            .ok_or_else(|| anyhow!("RPC {method} missing result field"))
    }

    /// Mines `count` blocks via the `generate` RPC and returns their display-order block hashes.
    pub async fn generate(&self, count: u32) -> Result<Vec<String>> {
        let result = self.rpc_call("generate", json!([count])).await?;
        let arr = result
            .as_array()
            .ok_or_else(|| anyhow!("generate did not return an array: {result}"))?;
        arr.iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow!("generate hash element was not string: {v}"))
            })
            .collect()
    }

    /// Returns the best chain height via `getblockcount`.
    pub async fn get_block_count(&self) -> Result<u32> {
        let result = self.rpc_call("getblockcount", json!([])).await?;
        let h = result
            .as_u64()
            .ok_or_else(|| anyhow!("getblockcount did not return integer: {result}"))?;
        u32::try_from(h).context("block height exceeded u32::MAX")
    }

    /// Returns the display-order block hash hex string at `height`.
    pub async fn get_block_hash(&self, height: u32) -> Result<String> {
        let result = self.rpc_call("getblockhash", json!([height])).await?;
        result
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("getblockhash did not return string: {result}"))
    }

    /// Returns the display-order genesis block hash in internal (little-endian) byte order.
    pub async fn genesis_hash_internal(&self) -> Result<[u8; 32]> {
        let hex_hash = self.get_block_hash(0).await?;
        display_hash_to_internal(&hex_hash)
    }

    /// Returns the full verbose `getblock(hash_or_height, 2)` JSON object.
    pub async fn get_block_v2(&self, hash_or_height: &str) -> Result<Value> {
        self.rpc_call("getblock", json!([hash_or_height, 2])).await
    }

    /// Returns `getblock(height, 2)` JSON by looking up the block hash at `height` first.
    pub async fn get_block_v2_by_height(&self, height: u32) -> Result<Value> {
        let hash = self.get_block_hash(height).await?;
        self.get_block_v2(&hash).await
    }

    /// Returns the hex-encoded raw serialized block at `height` (`getblock(hash, 0)`).
    pub async fn get_raw_block_by_height(&self, height: u32) -> Result<String> {
        let hash = self.get_block_hash(height).await?;
        let res = self.rpc_call("getblock", json!([hash, 0])).await?;
        res.as_str()
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("getblock(0) did not return hex string"))
    }

    /// Returns `getrawtransaction(txid, verbose)`.
    pub async fn get_raw_transaction(&self, txid: &str, verbose: bool) -> Result<Value> {
        let v = if verbose { 1 } else { 0 };
        self.rpc_call("getrawtransaction", json!([txid, v])).await
    }

    /// Submits a raw hex transaction to the mempool via `sendrawtransaction`.
    pub async fn send_raw_transaction(&self, tx_hex: &str) -> Result<String> {
        let res = self
            .rpc_call("sendrawtransaction", json!([tx_hex]))
            .await?;
        res.as_str()
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("sendrawtransaction did not return txid string: {res}"))
    }

    /// Returns the current `getrawmempool` txids.
    pub async fn get_raw_mempool(&self) -> Result<Vec<String>> {
        let res = self.rpc_call("getrawmempool", json!([])).await?;
        let arr = res
            .as_array()
            .ok_or_else(|| anyhow!("getrawmempool did not return array"))?;
        Ok(arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect())
    }

    /// Submits a hex-encoded serialized block via `submitblock`.
    pub async fn submit_block(&self, block_hex: &str) -> Result<Value> {
        self.rpc_call("submitblock", json!([block_hex])).await
    }

    /// Marks `block_hash_display` invalid so the node unwinds to its parent.
    pub async fn invalidate_block(&self, block_hash_display: &str) -> Result<()> {
        let _ = self
            .rpc_call("invalidateblock", json!([block_hash_display]))
            .await?;
        Ok(())
    }

    /// Extracts the first P2PKH coinbase output belonging to `miner` at `height`.
    pub async fn coinbase_coin_at(
        &self,
        height: u32,
        miner: &TestMinerKey,
    ) -> Result<TransparentCoin> {
        let block = self.get_block_v2_by_height(height).await?;
        let coinbase = block["tx"]
            .as_array()
            .and_then(|txs| txs.first())
            .ok_or_else(|| anyhow!("block {height} missing coinbase tx"))?;
        let txid_display = coinbase["txid"]
            .as_str()
            .ok_or_else(|| anyhow!("coinbase tx at {height} missing txid"))?
            .to_owned();
        let txid_internal = display_hash_to_internal(&txid_display)?;
        let expected_script = miner.script_pubkey_bytes();
        let expected_script_hex = hex::encode(&expected_script);
        let vouts = coinbase["vout"]
            .as_array()
            .ok_or_else(|| anyhow!("coinbase tx at {height} missing vout"))?;
        for vout in vouts {
            let script_hex = vout["scriptPubKey"]["hex"].as_str().unwrap_or("");
            if script_hex.eq_ignore_ascii_case(&expected_script_hex) {
                let value_zat = vout["valueZat"]
                    .as_u64()
                    .ok_or_else(|| anyhow!("coinbase vout missing integer valueZat"))?;
                let n = vout["n"]
                    .as_u64()
                    .ok_or_else(|| anyhow!("coinbase vout missing n"))?;
                return Ok(TransparentCoin {
                    txid_display,
                    outpoint: OutPoint::new(txid_internal, u32::try_from(n)?),
                    value_zat,
                    script_pubkey: expected_script,
                });
            }
        }
        bail!("no coinbase output paying test miner at height {height}")
    }
}

impl Drop for ZakuraNode {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

/// Configuration for an isolated `ztreamerd` (`7f09bbd561`) instance running in remote mode.
#[derive(Clone, Debug)]
pub struct ZtreamerConfig {
    pub ztreamerd_bin: PathBuf,
    pub remote_rpc_url: String,
    pub ironwood_payload_support: bool,
    pub index_map_size: u64,
    pub startup_timeout: Duration,
}

impl ZtreamerConfig {
    /// Builds a config pointing at `remote_rpc_url`.
    pub fn new(remote_rpc_url: impl Into<String>, ironwood_payload_support: bool) -> Self {
        let ztreamerd_bin = std::env::var_os("ZTREAMERD_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_ZTREAMERD_BIN));
        Self {
            ztreamerd_bin,
            remote_rpc_url: remote_rpc_url.into(),
            ironwood_payload_support,
            // 256 MiB LMDB map is plenty for regtest/benchmarks without inflating virtual address space.
            index_map_size: 256 * 1024 * 1024,
            startup_timeout: Duration::from_secs(60),
        }
    }
}

/// Running isolated `ztreamerd` remote-mode daemon.
///
/// Implements `Drop` to kill and reap the child process even if a test panics.
pub struct ZtreamerNode {
    config: ZtreamerConfig,
    index_dir: Option<TempDir>,
    child: Option<Child>,
    grpc_addr: SocketAddr,
    grpc_url: String,
    metrics_addr: SocketAddr,
    recent_logs: Arc<Mutex<Vec<String>>>,
}

impl ZtreamerNode {
    /// Spawns a fresh isolated `ztreamerd` instance in remote mode against `config.remote_rpc_url`.
    pub async fn start(config: ZtreamerConfig) -> Result<Self> {
        if !config.ztreamerd_bin.exists() {
            bail!(
                "ztreamerd binary not found at {}; build it or set ZTREAMERD_BIN",
                config.ztreamerd_bin.display()
            );
        }
        let index_dir = tempfile::Builder::new()
            .prefix("ztreamerd_e2e_")
            .tempdir()
            .context("create temp dir for ztreamerd")?;
        Self::spawn_from_dir(config, index_dir).await
    }

    async fn spawn_from_dir(config: ZtreamerConfig, index_dir: TempDir) -> Result<Self> {
        let grpc_addr = pick_free_loopback_addr()?;
        let metrics_addr = pick_free_loopback_addr()?;
        let mut cmd = Command::new(&config.ztreamerd_bin);
        cmd.arg("--remote-rpc")
            .arg(&config.remote_rpc_url)
            .arg("--index-dir")
            .arg(index_dir.path())
            .arg("--index-map-size")
            .arg(config.index_map_size.to_string())
            .arg("--grpc-listen")
            .arg(grpc_addr.to_string())
            .arg("--metrics-listen")
            .arg(metrics_addr.to_string())
            .arg("--max-tip-age")
            .arg("0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if config.ironwood_payload_support {
            cmd.arg("--ironwood-payload-support");
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn {}", config.ztreamerd_bin.display()))?;

        let recent_logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        if let Some(stdout) = child.stdout.take() {
            let logs = Arc::clone(&recent_logs);
            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    if let Ok(mut buf) = logs.lock() {
                        if buf.len() >= 256 {
                            buf.remove(0);
                        }
                        buf.push(line);
                    }
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let logs = Arc::clone(&recent_logs);
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    if let Ok(mut buf) = logs.lock() {
                        if buf.len() >= 256 {
                            buf.remove(0);
                        }
                        buf.push(format!("[stderr] {line}"));
                    }
                }
            });
        }

        let grpc_url = format!("http://{grpc_addr}");
        let mut node = Self {
            config,
            index_dir: Some(index_dir),
            child: Some(child),
            grpc_addr,
            grpc_url,
            metrics_addr,
            recent_logs,
        };
        node.wait_ready().await?;
        Ok(node)
    }

    async fn wait_ready(&mut self) -> Result<()> {
        let deadline = Instant::now() + self.config.startup_timeout;
        loop {
            if let Some(ref mut child) = self.child
                && let Some(status) = child.try_wait()?
            {
                bail!(
                    "ztreamerd exited early with {status} while waiting for gRPC at {}:\n{}",
                    self.grpc_url,
                    self.recent_logs()
                );
            }
            if let Ok(mut client) = GrpcCompactClient::connect(self.grpc_url.clone()).await
                && client.get_lightd_info().await.is_ok()
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!(
                    "timed out waiting for ztreamerd gRPC at {}:\n{}",
                    self.grpc_url,
                    self.recent_logs()
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Waits until `ztreamerd`'s `GetLatestBlock` height reaches `target_height`.
    pub async fn wait_for_height(&self, target_height: u64, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let mut client = GrpcCompactClient::connect(self.grpc_url.clone()).await?;
        loop {
            if let Ok(tip) = client.get_latest_block().await
                && tip.height >= target_height
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!(
                    "timed out waiting for ztreamerd height {target_height}:\n{}",
                    self.recent_logs()
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Waits until `ztreamerd`'s `GetBlock(height).hash` equals `expected_hash_internal`.
    pub async fn wait_for_block_hash(
        &self,
        height: u64,
        expected_hash_internal: &[u8; 32],
        timeout: Duration,
    ) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let mut client = GrpcCompactClient::connect(self.grpc_url.clone()).await?;
        loop {
            if let Ok(blk) = client.get_block(height).await
                && blk.hash.as_slice() == expected_hash_internal.as_slice()
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!(
                    "timed out waiting for ztreamerd block {height} hash match:\n{}",
                    self.recent_logs()
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub fn grpc_addr(&self) -> SocketAddr {
        self.grpc_addr
    }

    pub fn grpc_url(&self) -> &str {
        &self.grpc_url
    }

    pub fn metrics_addr(&self) -> SocketAddr {
        self.metrics_addr
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    pub fn index_dir(&self) -> &Path {
        self.index_dir
            .as_ref()
            .expect("ztreamerd index_dir present")
            .path()
    }

    /// Returns total on-disk bytes in `ztreamerd`'s `--index-dir` (LMDB `data.mdb`, etc.).
    pub fn index_size_bytes(&self) -> Result<u64> {
        dir_size_bytes(self.index_dir())
    }

    pub fn recent_logs(&self) -> String {
        self.recent_logs
            .lock()
            .map(|b| b.join("\n"))
            .unwrap_or_default()
    }

    /// Opens a fresh [`GrpcCompactClient`] connected to this `ztreamerd`.
    pub async fn connect_client(&self) -> Result<GrpcCompactClient> {
        Ok(GrpcCompactClient::connect(self.grpc_url.clone()).await?)
    }

    /// Restarts `ztreamerd` against the exact same LMDB `--index-dir` and `remote_rpc_url`.
    pub async fn restart(mut self, new_remote_rpc_url: Option<String>) -> Result<Self> {
        self.kill_and_wait();
        let index_dir = self
            .index_dir
            .take()
            .ok_or_else(|| anyhow!("ztreamerd index_dir already taken"))?;
        let mut config = self.config.clone();
        if let Some(url) = new_remote_rpc_url {
            config.remote_rpc_url = url;
        }
        Self::spawn_from_dir(config, index_dir).await
    }

    /// Stops this `ztreamerd` process cleanly.
    pub fn stop(mut self) {
        self.kill_and_wait();
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ZtreamerNode {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

/// Converts a 32-byte RPC display-order hex hash into internal little-endian byte order.
pub fn display_hash_to_internal(hex_hash: &str) -> Result<[u8; 32]> {
    let raw = hex::decode(hex_hash)
        .with_context(|| format!("invalid hex hash: {hex_hash}"))?;
    if raw.len() != 32 {
        bail!("expected 32-byte hash, got {} bytes", raw.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    out.reverse();
    Ok(out)
}
