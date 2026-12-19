//! Single canonical block stream for both publishers. Keep the two HTTP maps
//! unavailable together until replacement sessions have been prepared and verified.
use crate::{
    node::{ACTIVATION, Node},
    transaction::Hash,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    extract::Request,
    http::StatusCode,
    middleware::{self, Next},
};
use ironwood_pki_discovery::{
    DiscoveryConfig, DiscoveryPirEngine, DiscoveryPirHost, DiscoveryStateMachine,
};
use ironwood_pki_pir::{NativeP8Backend, QueryHost, QueryHostConfig};
use ironwood_pki_protocol::{CONFIRMATION_DEPTH_BLOCKS, PUBLISH_INTERVAL_BLOCKS, TABLE_BYTES};
use ironwood_pki_state::{BlockAction, RegistryConfig, RegistryStateMachine};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

const CAPACITY: u32 = 2;

pub struct Publisher {
    pub registry: RegistryStateMachine,
    pub discovery: DiscoveryStateMachine,
    pki_host: Arc<QueryHost<NativeP8Backend>>,
    discovery_host: Arc<DiscoveryPirHost>,
    ready: Arc<AtomicBool>,
    genesis: Hash,
}

pub fn anchor(tip: u32) -> Result<u32> {
    let delta = tip
        .checked_sub(ACTIVATION + CONFIRMATION_DEPTH_BLOCKS)
        .context("no confirmed NU9 block")?;
    Ok(ACTIVATION + delta / PUBLISH_INTERVAL_BLOCKS * PUBLISH_INTERVAL_BLOCKS)
}

impl Publisher {
    pub fn new(genesis: Hash) -> Result<Self> {
        let registry = RegistryStateMachine::new(RegistryConfig::new(
            "regtest", genesis, ACTIVATION, CAPACITY,
        ))?;
        let discovery =
            DiscoveryStateMachine::new(DiscoveryConfig::new(genesis, ACTIVATION, CAPACITY));
        let pki_host = QueryHost::new(
            NativeP8Backend::new(genesis),
            QueryHostConfig::new(CAPACITY),
        )?;
        let discovery_host = Arc::new(DiscoveryPirHost::new(DiscoveryPirEngine::native_p8(
            genesis,
        )));
        Ok(Self {
            registry,
            discovery,
            pki_host,
            discovery_host,
            ready: Arc::default(),
            genesis,
        })
    }

    pub fn router(&self) -> Router {
        let ready = self.ready.clone();
        self.pki_host
            .clone()
            .router()
            .merge(self.discovery_host.clone().router())
            .layer(middleware::from_fn(move |request: Request, next: Next| {
                let ready = ready.clone();
                async move {
                    if !ready.load(Ordering::Acquire) {
                        return Err(StatusCode::SERVICE_UNAVAILABLE);
                    }
                    Ok(next.run(request).await)
                }
            }))
    }

    fn pause(&self) {
        self.ready.store(false, Ordering::Release);
        self.pki_host.set_catching_up(true);
        self.discovery_host.set_catching_up(true);
    }

    pub async fn rewind(&mut self, node: &Node) -> Result<Option<u32>> {
        ensure!(self.genesis == node.genesis);
        let Some(last) = self.registry.current_height() else {
            return Ok(None);
        };
        let mut h = last.min(node.tip().await?);
        loop {
            let old = self
                .registry
                .block_state(h)
                .context("fork outside finality window")?;
            if old.block_hash == node.hash(h).await? {
                break;
            }
            self.pause();
            h = h.checked_sub(1).context("genesis mismatch")?;
        }
        if h == last {
            return Ok(None);
        }
        self.pause();
        self.registry.reorg_to(h)?;
        self.discovery.reorg_to(h)?;
        Ok(Some(h))
    }

    pub async fn sync(&mut self, node: &Node) -> Result<()> {
        self.rewind(node).await?;
        let target = anchor(node.tip().await?)?;
        if self.registry.current_height() == Some(target) && self.ready.load(Ordering::Acquire) {
            return Ok(());
        }
        self.pause();
        let start = self.registry.current_height().map_or(0, |h| h + 1);
        for h in start..=target {
            if h == 0 {
                self.registry.ingest_nu9_block(0, node.genesis, &[])?;
                self.discovery.ingest_block(0, node.genesis, &[])?;
                continue;
            }
            let block = node.block_actions(h).await?;
            ensure!(
                Some(block.prev_block_hash) == self.registry.current_block_hash(),
                "RPC chain changed at {h}"
            );
            let actions = block
                .actions
                .iter()
                .map(|a| BlockAction {
                    tx_index: a.tx_index,
                    action_index: a.action_index,
                    opaque_bytes: &a.opaque_bytes,
                })
                .collect::<Vec<_>>();
            self.registry
                .ingest_nu9_block(h, block.block_hash, &actions)?;
            self.discovery
                .ingest_block(h, block.block_hash, &block.actions)?;
            if self.registry.can_publish_tick() {
                let snapshot = self.registry.publish_tick()?.clone();
                // HTTP stays gated during replay. Only prepare native P8
                // sessions for the snapshot that readers can actually see.
                if h != target {
                    continue;
                }
                self.discovery.finish_catchup();
                self.pki_host
                    .publish_from_state(&self.registry, &snapshot)?;
                self.discovery_host
                    .publish_from_state(&mut self.discovery)?;
            }
        }
        let hash = node.hash(target).await?;
        ensure!(
            self.registry.current_height() == Some(target)
                && self.discovery.last_height() == Some(target)
        );
        ensure!(
            self.registry.current_block_hash() == Some(hash)
                && self.discovery.last_block_hash() == hash
        );
        ensure!(self.pki_host.is_ready() && !self.discovery_host.is_catching_up());
        self.ready.store(true, Ordering::Release);
        Ok(())
    }

    pub fn compare(&self, other: &Self) -> Result<()> {
        ensure!(self.pki_host.active_map() == other.pki_host.active_map());
        let snapshot = self
            .registry
            .active_snapshot()
            .context("missing publication")?;
        let fresh = other.registry.active_snapshot().context("fresh snapshot")?;
        for table in snapshot.tables() {
            let index = table.table_index;
            ensure!(
                self.registry.snapshot_table_bytes(snapshot, index)
                    == other.registry.snapshot_table_bytes(fresh, index)
            );
        }
        let a = &self.discovery;
        let b = &other.discovery;
        ensure!(a.running_hash() == b.running_hash() && a.last_block_hash() == b.last_block_hash());
        ensure!(a.active_epochs_count() == b.active_epochs_count());
        let mut left = vec![0; TABLE_BYTES as usize];
        let mut right = vec![0; TABLE_BYTES as usize];
        for id in 0..a.active_epochs_count() {
            a.build_epoch_table_into(id, &mut left)?;
            b.build_epoch_table_into(id, &mut right)?;
            ensure!(left == right && a.build_epoch_overflow(id)? == b.build_epoch_overflow(id)?);
        }
        Ok(())
    }
}

#[test]
fn tick_alignment() {
    assert!(anchor(ACTIVATION + 1).is_err());
    assert_eq!(anchor(ACTIVATION + 5).unwrap(), ACTIVATION);
    assert_eq!(anchor(ACTIVATION + 6).unwrap(), ACTIVATION + 4);
}
