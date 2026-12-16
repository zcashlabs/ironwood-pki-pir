use crate::transaction::{Coinbase, Hash, Signed};
use anyhow::{Context, Result, ensure};
use ironwood_pki_discovery::{
    BlockActions, RegtestJsonRpcSource, chain::rpc_display_hash, parse_rpc_block_json,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub const ACTIVATION: u32 = 256;
#[derive(Clone)]
pub struct Node {
    pub rpc: RegtestJsonRpcSource,
    pub genesis: Hash,
    archive: Option<PathBuf>,
}

pub fn bytes<const N: usize>(value: &Value) -> Result<[u8; N]> {
    let mut result = [0; N];
    hex::decode_to_slice(value.as_str().context("missing RPC hex")?, &mut result)?;
    Ok(result)
}

fn archive_path(directory: &Path, hash: &Value) -> Result<PathBuf> {
    Ok(directory.join(hex::encode(bytes::<32>(hash)?)))
}

fn checked_block(block: Value, height: u32, hash: &Value) -> Result<Value> {
    ensure!(
        block["height"] == height && block["hash"] == *hash,
        "wrong regtest block"
    );
    Ok(block)
}

impl Node {
    pub async fn connect(port: u16, path: &Path) -> Result<Self> {
        let cookie = std::fs::read_to_string(path)?;
        let (user, secret) = cookie.trim().split_once(':').context("RPC cookie")?;
        let source = |genesis| {
            RegtestJsonRpcSource::new(
                format!("http://127.0.0.1:{port}/"),
                Some((user.into(), secret.into())),
                genesis,
            )
        };
        let rpc = source([0; 32])?;
        let result = rpc.rpc_call("getblockhash", json!([0])).await?;
        let genesis = rpc_display_hash(result.as_str().context("genesis")?)?;
        let info = rpc.rpc_call("getblockchaininfo", json!([])).await?;
        ensure!(
            info["chain"] == "regtest" && info["consensus"]["nextblock"] == "3d9f4c21",
            "expected Ziggura modern regtest at height 255 or above"
        );
        Ok(Self {
            rpc: source(genesis)?,
            genesis,
            archive: None,
        })
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value> {
        Ok(self.rpc.rpc_call(method, params).await?)
    }

    pub async fn tip(&self) -> Result<u32> {
        Ok(self.rpc.fetch_tip_height().await?)
    }

    pub async fn hash(&self, height: u32) -> Result<Hash> {
        let raw = self.call("getblockhash", json!([height])).await?;
        Ok(rpc_display_hash(raw.as_str().context("block hash")?)?)
    }

    /// Optional, disposable archive shared by a test miner and its readers.
    /// Ziggura limits historical tree replay to height 1024. Capture verbose
    /// blocks while still at the tip and always resolve their hash from RPC.
    pub fn with_archive(mut self, directory: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&directory)?;
        self.archive = Some(directory);
        Ok(self)
    }

    pub async fn block(&self, height: u32) -> Result<Value> {
        let hash = self.call("getblockhash", json!([height])).await?;
        if let Some(dir) = &self.archive {
            match std::fs::read(archive_path(dir, &hash)?) {
                Ok(raw) => return checked_block(serde_json::from_slice(&raw)?, height, &hash),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        checked_block(
            self.call("getblock", json!([hash, 2])).await?,
            height,
            &hash,
        )
    }

    pub async fn block_actions(&self, height: u32) -> Result<BlockActions> {
        if self.archive.is_none() {
            return Ok(self.rpc.fetch_block_actions(height).await?);
        }
        Ok(parse_rpc_block_json(&self.block(height).await?)?)
    }

    pub async fn coin(&self, height: u32) -> Result<Coinbase> {
        let block = self.block(height).await?;
        let tx = &block["tx"][0];
        let output = &tx["vout"][0];
        ensure!(output["scriptPubKey"]["hex"] == "51");
        Ok(Coinbase {
            txid: rpc_display_hash(tx["txid"].as_str().context("coinbase id")?)?,
            value: output["valueZat"].as_i64().context("coinbase value")?,
        })
    }

    pub async fn mine(&self, count: u32) -> Result<u32> {
        let old = self.tip().await?;
        if let Some(dir) = &self.archive {
            for offset in 1..=count {
                let hashes = self.call("generate", json!([1])).await?;
                let hash = &hashes[0];
                let block = checked_block(
                    self.call("getblock", json!([hash, 2])).await?,
                    old + offset,
                    hash,
                )?;
                let path = archive_path(dir, hash)?;
                let temp = path.with_extension("pending");
                std::fs::write(&temp, serde_json::to_vec(&block)?)?;
                std::fs::rename(temp, path)?;
            }
        } else if count > 0 {
            self.call("generate", json!([count])).await?;
        }
        let tip = self.tip().await?;
        ensure!(tip == old + count);
        Ok(tip)
    }

    pub async fn broadcast(&self, tx: &Signed) -> Result<()> {
        let id = self
            .call("sendrawtransaction", json!([hex::encode(&tx.raw)]))
            .await?;
        ensure!(id == tx.txid, "txid mismatch {id} vs {}", tx.txid);
        let pending = self.call("getrawtransaction", json!([id, 1])).await?;
        ensure!(pending["hex"] == hex::encode(&tx.raw));
        Ok(())
    }

    pub async fn confirm(&self, tx: &Signed) -> Result<u32> {
        let height = self.mine(1).await?;
        let block = self.block(height).await?;
        let mined = block["tx"]
            .as_array()
            .context("transactions")?
            .iter()
            .find(|t| t["txid"] == tx.txid)
            .context("not mined")?;
        let raw = self.call("getrawtransaction", json!([tx.txid, 1])).await?;
        ensure!(mined["ironwood"] == raw["ironwood"] && raw["confirmations"] == 1);
        ensure!(raw["hex"] == hex::encode(&tx.raw));
        Ok(height)
    }
}

#[test]
fn archived_blocks_follow_the_rpc_chain_across_forks() -> Result<()> {
    let dir = Path::new("blocks");
    let left = json!("01".repeat(32));
    let right = json!("02".repeat(32));
    assert_ne!(archive_path(dir, &left)?, archive_path(dir, &right)?);
    assert!(archive_path(dir, &json!("bad-hash")).is_err());
    let block = json!({"height": 3712, "hash": left});
    assert!(checked_block(block.clone(), 3712, &right).is_err());
    assert!(checked_block(block.clone(), 3713, &left).is_err());
    assert_eq!(checked_block(block.clone(), 3712, &left)?, block);
    Ok(())
}
