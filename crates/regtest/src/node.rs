use crate::transaction::{Coinbase, Hash, Signed};
use anyhow::{Context, Result, ensure};
use ironwood_pki_discovery::{RegtestJsonRpcSource, chain::rpc_display_hash};
use serde_json::{Value, json};
use std::path::Path;

pub const ACTIVATION: u32 = 256;
#[derive(Clone)]
pub struct Node {
    pub rpc: RegtestJsonRpcSource,
    pub genesis: Hash,
}

pub fn bytes<const N: usize>(value: &Value) -> Result<[u8; N]> {
    let mut result = [0; N];
    hex::decode_to_slice(value.as_str().context("missing RPC hex")?, &mut result)?;
    Ok(result)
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

    pub async fn block(&self, height: u32) -> Result<Value> {
        let hash = self.call("getblockhash", json!([height])).await?;
        let block = self.call("getblock", json!([hash, 2])).await?;
        ensure!(block["height"] == height && block["hash"] == hash);
        Ok(block)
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
        if count > 0 {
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
