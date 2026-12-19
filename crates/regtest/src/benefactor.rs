//! The regtest relay pays from its own Ironwood note. Refresh duplicates on
//! intake and just before planning. The HTTP receipt only acknowledges queuing.
use crate::{
    node::{ACTIVATION, Node},
    wallet::Purse,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    extract::Request,
    http::{Method, StatusCode},
    middleware::{self, Next},
};
use ironwood_pki_discovery::chain::rpc_delivery;
use ironwood_pki_protocol::{KeyDigest, RegistrationActionOutcome, parse_registration_action};
use ironwood_pki_relay::{
    BenefactorRelay, ChainDuplicateChecker, HttpRelayState, RelayConfig, StatelessPowPolicy,
    SystemRelayClock, relay_router,
};
use serde_json::json;
use std::sync::Arc;

#[derive(Default)]
struct Known(Vec<KeyDigest>);
impl ChainDuplicateChecker for Known {
    fn is_known_digest(&self, digest: &KeyDigest) -> bool {
        self.0.contains(digest)
    }
}

type Intake = HttpRelayState<Known>;

async fn refresh(node: &Node, intake: &Intake) -> Result<()> {
    let mut known = Known::default();
    let mut add = |bytes: &[u8]| {
        if let RegistrationActionOutcome::Valid(ek) = parse_registration_action(bytes) {
            known.0.push(ek.digest(&node.genesis));
        }
    };
    let tip = node.tip().await?;
    let hash = node.hash(tip).await?;
    for height in ACTIVATION..=tip {
        for a in node.block_actions(height).await?.actions {
            add(&a.opaque_bytes);
        }
    }
    let pending = node.call("getrawmempool", json!([])).await?;
    for id in pending.as_array().context("mempool")? {
        let tx = node.call("getrawtransaction", json!([id, 1])).await?;
        if tx["ironwood"].get("vOpaquePayloads").is_some()
            || tx["ironwood"].get("vDelivery").is_some()
        {
            for entry in rpc_delivery(&tx["ironwood"])? {
                add(&entry);
            }
        }
    }
    ensure!(node.hash(tip).await? == hash && node.tip().await? == tip);
    *intake.relay.lock().unwrap().duplicate_checker_mut() = known;
    Ok(())
}

pub struct Relay {
    intake: Intake,
    funds: Purse,
}
impl Relay {
    pub fn new(node: &Node, funds: Purse) -> Result<Self> {
        let mut config = RelayConfig::with_defaults(node.genesis);
        config.hold_seconds_max = 1;
        let policy = StatelessPowPolicy::with_defaults(rand::random(), "ziggura", "regtest")?;
        let relay = BenefactorRelay::new(config, policy, Known::default())?;
        let intake = HttpRelayState::new(relay, rand::random(), Arc::new(SystemRelayClock));
        Ok(Self { intake, funds })
    }
    pub fn router(&self, node: Node) -> Router {
        let intake = self.intake.clone();
        relay_router(self.intake.clone()).layer(middleware::from_fn(
            move |req: Request, next: Next| {
                let intake = intake.clone();
                let node = node.clone();
                async move {
                    if req.method() == Method::POST && refresh(&node, &intake).await.is_err() {
                        return Err(StatusCode::SERVICE_UNAVAILABLE);
                    }
                    Ok(next.run(req).await)
                }
            },
        ))
    }
    pub async fn flush(&mut self, node: &Node) -> Result<Option<u32>> {
        if self.intake.relay.lock().unwrap().queued_entries_count() == 0 {
            return Ok(None);
        }
        refresh(node, &self.intake).await?;
        let now = self.intake.clock.now_unix();
        let plan = self.intake.relay.lock().unwrap().try_flush(now)?;
        let Some(plan) = plan else { return Ok(None) };
        let entries = plan.actions().iter().map(|a| a.to_vec()).collect();
        let spend = self.funds.spend(node, entries).await?;
        eprintln!(
            "Relay broadcasts a batch of {} in {}",
            plan.actions_count(),
            spend.tx.txid
        );
        Ok(Some(self.funds.mine(node, spend).await?))
    }
}
