//! Live end-to-end integration tests against spawned `zakurad` PR #3029 (`27181c097c`) AND
//! `ztreamerd` (`7f09bbd561`, `--remote-rpc ... --ironwood-payload-support`) daemons.
//!
//! Covers all 5 flows:
//! (a) Pure zero-PIR `1,120 B` standard-relay tx submitted via `CompactTxStreamer::SendTransaction`,
//!     synced via `GetBlockRange([IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS])`, compact trial-decrypted
//!     (`try_compact_hybrid_or_ecdh_note_decryption`), enhanced via `GetTransaction`, and
//!     sender-recovered via `ovk_hybrid` + `try_hybrid_output_recovery_with_leaf_hash`.
//! (b) Refused ECDH-only `(4, 0)` payment to Bob's hybrid address detected statelessly in the
//!     compact single-ECDH pass, excluded from spendable balance, coinbase exemption checked,
//!     and swept into a `1,120 B` hybrid note.
//! (c) Mixed `1,120 B` bundle paying zero-PIR Bob (`CompactTxStreamer` compact `1,268 B`) and
//!     Discovery PIR Carol (Native P8 + `CompactTxStreamer::GetTransaction`) in the same mined tx.
//! (d) Two-node conflicting double-spend reorg + `ztreamerd` `ironwood_payloads` LMDB unwind +
//!     Discovery PIR `HTTP 503` catch-up + restart persistence across both `zakurad` & `ztreamerd`.
//! (e) Empty `0 B` variant-2 opaque payload round-trip (`GetBlockRange` returns `nActions`
//!     zero-length `b""` entries, distinguishable from variant 0; unary `GetBlock` omits
//!     `ironwoodOpaquePayloads`; `ztreamerd` with flag OFF returns `UNIMPLEMENTED` on
//!     `GetBlockRange([IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS])` and ignores the pool on
//!     `GetBlockRangeNullifiers`).

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use hybrid_direct::stream::{
    CompactSyncState, PoolType, compute_payload_leaf_hash, scan_compact_blocks,
    verify_opaque_payload_proof,
};
use hybrid_direct::{
    CompactScanOutcome, DeliveryMode, HybridSpendingKey, HybridViewingKey, RecoveryOutcome,
    RequestedOutput, ScanMode, hybrid_context, prepare_hybrid_bundle,
    prepare_refused_note_sweep, recover_output, recover_output_with_leaf_hash,
    scan_compact_action,
};
use incrementalmerkletree::frontier::CommitmentTree;
use incrementalmerkletree::witness::IncrementalWitness;
use ironwood_pki_discovery::{
    DiscoveryConfig, DiscoveryError, DiscoveryPirClient, DiscoveryPirEngine, DiscoveryPirHost,
    DiscoveryStateMachine,
};
use ironwood_pki_protocol::DiscoveryTag;
use orchard::builder::opaque_payloads::{FillerPayload, OutputPayloads};
use orchard::bundle::opaque_payloads::OpaquePayloadLen;
use orchard::keys::{OutgoingViewingKey, SpendAuthorizingKey};
use orchard::tree::{Anchor, MerkleHashOrchard};
use orchard::Note;
use tokio::net::TcpListener;
use zakura_pir_adapter::{
    COINBASE_MATURITY, DiscoveryPayload1120, LocalRegtestParams, TestMinerKey, TransparentCoin,
    ZakuraChainSource, ZakuraNode, ZakuraNodeConfig, ZtreamerConfig, ZtreamerNode,
    decode_raw_tx_ironwood, display_hash_to_internal, local_regtest_network,
    parse_zakura_block_v2_to_actions, parse_zakura_delivery_bundle,
    pr3029_ironwood_logical_actions,
};
use zcash_primitives::transaction::TxVersion;
use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};
use zcash_primitives::transaction::fees::FeeRule as _;
use zcash_primitives::transaction::fees::transparent::InputSize;
use zcash_primitives::transaction::fees::zip317::FeeRule;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;
use zcash_transparent::builder::TransparentSigningSet;
use zcash_transparent::bundle::TxOut;

/// Satisfies the builder's Sapling prover bounds (our E2E tests build no Sapling bundles).
struct NoSaplingProver;

impl sapling::prover::SpendProver for NoSaplingProver {
    type Proof = Infallible;

    fn prepare_circuit(
        _: sapling::ProofGenerationKey,
        _: sapling::Diversifier,
        _: sapling::Rseed,
        _: sapling::value::NoteValue,
        _: jubjub::Fr,
        _: sapling::value::ValueCommitTrapdoor,
        _: bls12_381::Scalar,
        _: sapling::MerklePath,
    ) -> Option<sapling::circuit::Spend> {
        unreachable!("no Sapling spends in E2E tests")
    }

    fn create_proof<R: rand::Rng>(
        &self,
        _: sapling::circuit::Spend,
        _: &mut R,
    ) -> Self::Proof {
        unreachable!("no Sapling spends in E2E tests")
    }

    fn encode_proof(proof: Self::Proof) -> sapling::bundle::GrothProofBytes {
        match proof {}
    }
}

impl sapling::prover::OutputProver for NoSaplingProver {
    type Proof = Infallible;

    fn prepare_circuit(
        _: &sapling::keys::EphemeralSecretKey,
        _: sapling::PaymentAddress,
        _: jubjub::Fr,
        _: sapling::value::NoteValue,
        _: sapling::value::ValueCommitTrapdoor,
    ) -> sapling::circuit::Output {
        unreachable!("no Sapling outputs in E2E tests")
    }

    fn create_proof<R: rand::Rng>(
        &self,
        _: sapling::circuit::Output,
        _: &mut R,
    ) -> Self::Proof {
        unreachable!("no Sapling outputs in E2E tests")
    }

    fn encode_proof(proof: Self::Proof) -> sapling::bundle::GrothProofBytes {
        match proof {}
    }
}

/// Tracks the Ironwood note commitment tree across mined blocks fetched from `zakurad`.
struct IronwoodTreeTracker {
    tree: CommitmentTree<MerkleHashOrchard, 32>,
    commitments: Vec<(u32, String, MerkleHashOrchard)>,
}

impl Default for IronwoodTreeTracker {
    fn default() -> Self {
        Self {
            tree: CommitmentTree::empty(),
            commitments: Vec::new(),
        }
    }
}

impl IronwoodTreeTracker {
    async fn sync_through(&mut self, node: &ZakuraNode, from: u32, to: u32) -> Result<()> {
        for h in from..=to {
            let block = node.get_block_v2_by_height(h).await?;
            self.add_block_json(&block)?;
        }
        Ok(())
    }

    fn add_block_json(&mut self, block_json: &serde_json::Value) -> Result<()> {
        let height = u32::try_from(
            block_json["height"]
                .as_u64()
                .ok_or_else(|| anyhow!("block missing height"))?,
        )?;
        let txs = block_json["tx"]
            .as_array()
            .ok_or_else(|| anyhow!("block missing tx array"))?;
        for tx in txs {
            let Some(actions) = tx["ironwood"]["actions"].as_array() else {
                continue;
            };
            let txid = tx["txid"].as_str().unwrap_or("").to_owned();
            for a in actions {
                let cmx_hex = a["cmx"]
                    .as_str()
                    .ok_or_else(|| anyhow!("action missing cmx"))?;
                let cmx_bytes: [u8; 32] = hex::decode(cmx_hex)?
                    .try_into()
                    .map_err(|_| anyhow!("cmx not 32 bytes"))?;
                let cmx =
                    Option::from(orchard::note::ExtractedNoteCommitment::from_bytes(&cmx_bytes))
                        .ok_or_else(|| anyhow!("invalid cmx"))?;
                let leaf = MerkleHashOrchard::from_cmx(&cmx);
                self.tree
                    .append(leaf)
                    .map_err(|_| anyhow!("Ironwood tree full"))?;
                self.commitments.push((height, txid.clone(), leaf));
            }
        }
        Ok(())
    }

    fn anchor(&self) -> Anchor {
        self.tree.root().into()
    }

    fn witness_for_cmx(&self, target_cmx: [u8; 32]) -> Result<orchard::tree::MerklePath> {
        let target_opt =
            Option::from(orchard::note::ExtractedNoteCommitment::from_bytes(&target_cmx))
                .ok_or_else(|| anyhow!("invalid target cmx"))?;
        let target_leaf = MerkleHashOrchard::from_cmx(&target_opt);

        let mut tree = CommitmentTree::<MerkleHashOrchard, 32>::empty();
        let mut witness: Option<IncrementalWitness<MerkleHashOrchard, 32>> = None;
        for (_, _, leaf) in &self.commitments {
            match &mut witness {
                None => {
                    tree.append(*leaf)
                        .map_err(|_| anyhow!("tree append failed"))?;
                    if *leaf == target_leaf {
                        witness = IncrementalWitness::from_tree(tree.clone());
                    }
                }
                Some(w) => {
                    w.append(*leaf)
                        .map_err(|_| anyhow!("witness append failed"))?;
                }
            }
        }
        let witness = witness.ok_or_else(|| anyhow!("cmx not found in commitment tree"))?;
        witness
            .path()
            .ok_or_else(|| anyhow!("witness has no path"))
            .map(Into::into)
    }
}

fn memo_from_str(s: &str) -> MemoBytes {
    let mut raw = [0u8; 512];
    let bytes = s.as_bytes();
    let n = bytes.len().min(512);
    raw[..n].copy_from_slice(&bytes[..n]);
    MemoBytes::from_bytes(&raw).expect("512-byte memo valid")
}

fn memo_prefix_str(memo: &[u8; 512]) -> String {
    let end = memo.iter().position(|&b| b == 0).unwrap_or(512);
    String::from_utf8_lossy(&memo[..end]).into_owned()
}

fn test_hvk(seed_byte: u8) -> (HybridSpendingKey, HybridViewingKey) {
    let seed = [seed_byte; 32];
    let sk = HybridSpendingKey::from_seed(&seed, 1, 0).expect("valid sk");
    let hvk = sk.to_hybrid_viewing_key();
    (sk, hvk)
}

fn pr3029_fee(
    params: &LocalRegtestParams,
    height: u32,
    transparent_inputs: usize,
    ironwood_actions: usize,
    payload_len: Option<usize>,
) -> Result<u64> {
    let action_count = ironwood_actions.max(2);
    let opaque_payload_len = payload_len
        .map(|len| OpaquePayloadLen::new(len).map_err(|e| anyhow!("invalid payload len: {e:?}")))
        .transpose()?;
    let ironwood_inputs = zcash_primitives::transaction::fees::IronwoodFeeInputs {
        action_count,
        opaque_payload_len,
    };
    let expected_logical = pr3029_ironwood_logical_actions(action_count, payload_len);
    let actual_logical = zcash_primitives::transaction::fees::zip317::ironwood_logical_actions(
        ironwood_inputs,
    )
    .ok_or_else(|| anyhow!("ironwood_logical_actions overflow"))?;
    assert_eq!(actual_logical, expected_logical, "500 B fee formula mismatch");
    let inputs = vec![InputSize::STANDARD_P2PKH; transparent_inputs];
    let fee = FeeRule::standard()
        .fee_required(
            params,
            BlockHeight::from_u32(height),
            inputs,
            std::iter::empty::<usize>(),
            0,
            0,
            0,
            ironwood_inputs,
        )
        .map_err(|e| anyhow!("fee calc failed: {e:?}"))?;
    Ok(u64::from(fee))
}

/// Builds a v7 transaction spending one transparent P2PKH coinbase coin into one or more
/// Ironwood outputs (optionally hybrid ML-KEM-768 with `1,120 B` opaque payloads and
/// `FillerPayload::Generator`).
#[allow(clippy::too_many_arguments)]
fn build_coin_to_ironwood_tx(
    params: &LocalRegtestParams,
    height: u32,
    anchor: Anchor,
    miner: &TestMinerKey,
    coin: &TransparentCoin,
    ovk: OutgoingViewingKey,
    outputs: Vec<(u64, MemoBytes, RequestedOutput)>,
    deterministic_seed: Option<[u8; 32]>,
    enable_hybrid_opaque_1120: bool,
) -> Result<(String, [u8; 32], Vec<u8>)> {
    let mut builder = Builder::new(
        *params,
        BlockHeight::from_u32(height),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(anchor),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .map_err(|e| anyhow!("propose v7 failed: {e:?}"))?;

    let mut signing_set = TransparentSigningSet::new();
    signing_set.add_key(miner.secret);
    builder
        .add_transparent_p2pkh_input(
            miner.pubkey,
            coin.outpoint.clone(),
            TxOut::new(
                Zatoshis::from_u64(coin.value_zat)?,
                miner.transparent_address().script().into(),
            ),
        )
        .map_err(|e| anyhow!("add transparent input failed: {e:?}"))?;

    if enable_hybrid_opaque_1120 {
        let reqs: Vec<RequestedOutput> = outputs.iter().map(|(_, _, r)| r.clone()).collect();
        let plan = prepare_hybrid_bundle(
            DeliveryMode::Interop1120,
            &reqs,
            core::iter::empty(),
            deterministic_seed,
        )?;
        for ((value_zat, memo, req), contrib_opt) in
            outputs.into_iter().zip(plan.contributions)
        {
            match contrib_opt {
                Some(contrib) => {
                    builder
                        .add_ironwood_hybrid_output::<Infallible>(
                            Some(ovk.clone()),
                            req.address(),
                            Zatoshis::from_u64(value_zat)?,
                            memo,
                            contrib,
                            hybrid_context(),
                        )
                        .map_err(|e| anyhow!("add ironwood hybrid output failed: {e:?}"))?;
                }
                None => {
                    builder
                        .add_ironwood_output::<Infallible>(
                            Some(ovk.clone()),
                            req.address(),
                            Zatoshis::from_u64(value_zat)?,
                            memo,
                        )
                        .map_err(|e| anyhow!("add ironwood output failed: {e:?}"))?;
                }
            }
        }
        builder
            .enable_ironwood_opaque_payloads::<Infallible>(plan.output_payloads)
            .map_err(|e| anyhow!("enable_ironwood_opaque_payloads failed: {e:?}"))?;
    } else {
        for (value_zat, memo, req) in outputs {
            builder
                .add_ironwood_output::<Infallible>(
                    Some(ovk.clone()),
                    req.address(),
                    Zatoshis::from_u64(value_zat)?,
                    memo,
                )
                .map_err(|e| anyhow!("add ironwood output failed: {e:?}"))?;
        }
    }

    let built = builder
        .build(
            &signing_set,
            &[],
            &[],
            rand::rng(),
            &NoSaplingProver,
            &NoSaplingProver,
            &FeeRule::standard(),
        )
        .map_err(|e| anyhow!("build tx failed: {e:?}"))?;

    let mut raw_bytes = Vec::new();
    built.transaction().write(&mut raw_bytes)?;
    let txid_display = built.transaction().txid().to_string();
    let txid_internal = *built.transaction().txid().as_ref();
    Ok((txid_display, txid_internal, raw_bytes))
}

/// Builds a v7 transaction with variant 2 and `0 B` empty opaque payloads (`opaquePayloadLen = 0`).
#[allow(clippy::too_many_arguments)]
fn build_empty_v2_opaque_tx(
    params: &LocalRegtestParams,
    height: u32,
    anchor: Anchor,
    miner: &TestMinerKey,
    coin: &TransparentCoin,
    ovk: OutgoingViewingKey,
    recipient: orchard::Address,
    value_zat: u64,
    memo: MemoBytes,
) -> Result<(String, [u8; 32], Vec<u8>)> {
    let mut builder = Builder::new(
        *params,
        BlockHeight::from_u32(height),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(anchor),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .map_err(|e| anyhow!("propose v7 failed: {e:?}"))?;

    let mut signing_set = TransparentSigningSet::new();
    signing_set.add_key(miner.secret);
    builder
        .add_transparent_p2pkh_input(
            miner.pubkey,
            coin.outpoint.clone(),
            TxOut::new(
                Zatoshis::from_u64(coin.value_zat)?,
                miner.transparent_address().script().into(),
            ),
        )
        .map_err(|e| anyhow!("add transparent input failed: {e:?}"))?;
    builder
        .add_ironwood_output::<Infallible>(Some(ovk), recipient, Zatoshis::from_u64(value_zat)?, memo)
        .map_err(|e| anyhow!("add ironwood output failed: {e:?}"))?;

    let empty_len = OpaquePayloadLen::MIN;
    let empty_payload =
        orchard::bundle::opaque_payloads::OpaquePayload::from_bytes(Vec::new()).unwrap();
    let payloads = OutputPayloads::new(
        empty_len,
        vec![empty_payload.clone()],
        FillerPayload::Fixed(empty_payload),
    )
    .map_err(|e| anyhow!("empty OutputPayloads failed: {e:?}"))?;
    builder
        .enable_ironwood_opaque_payloads::<Infallible>(payloads)
        .map_err(|e| anyhow!("enable empty opaque payloads failed: {e:?}"))?;

    let built = builder
        .build(
            &signing_set,
            &[],
            &[],
            rand::rng(),
            &NoSaplingProver,
            &NoSaplingProver,
            &FeeRule::standard(),
        )
        .map_err(|e| anyhow!("build empty v2 tx failed: {e:?}"))?;
    let mut raw_bytes = Vec::new();
    built.transaction().write(&mut raw_bytes)?;
    Ok((
        built.transaction().txid().to_string(),
        *built.transaction().txid().as_ref(),
        raw_bytes,
    ))
}

/// Builds a v7 sweep tx spending a refused ECDH-only note into a standard `1,120 B` hybrid note.
#[allow(clippy::too_many_arguments)]
fn build_ironwood_sweep_tx(
    params: &LocalRegtestParams,
    height: u32,
    anchor: Anchor,
    bob_sk: &HybridSpendingKey,
    bob_hvk: &HybridViewingKey,
    refused_note: Note,
    merkle_path: orchard::tree::MerklePath,
    memo: MemoBytes,
    fee: u64,
) -> Result<(String, [u8; 32], Vec<u8>)> {
    let mut builder = Builder::new(
        *params,
        BlockHeight::from_u32(height),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(anchor),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .map_err(|e| anyhow!("propose v7 failed: {e:?}"))?;

    let target = bob_hvk.change_receiver();
    let plan = prepare_hybrid_bundle(
        DeliveryMode::Interop1120,
        &[RequestedOutput::hybrid(target.clone())],
        core::iter::empty(),
        Some([0x55; 32]),
    )?;
    let contrib = plan
        .contributions
        .into_iter()
        .next()
        .flatten()
        .expect("hybrid contribution");

    let out_val = refused_note.value().inner() - fee;
    builder
        .add_ironwood_spend::<Infallible>(bob_hvk.fvk().clone(), refused_note, merkle_path)
        .map_err(|e| anyhow!("add ironwood spend failed: {e:?}"))?;
    builder
        .add_ironwood_hybrid_output::<Infallible>(
            Some(bob_hvk.ovk_hybrid()),
            target.address(),
            Zatoshis::from_u64(out_val)?,
            memo,
            contrib,
            hybrid_context(),
        )
        .map_err(|e| anyhow!("add ironwood hybrid output failed: {e:?}"))?;
    builder
        .enable_ironwood_opaque_payloads::<Infallible>(plan.output_payloads)
        .map_err(|e| anyhow!("enable opaque payloads failed: {e:?}"))?;

    let sak = SpendAuthorizingKey::from(bob_sk.as_orchard());
    let built = builder
        .build(
            &TransparentSigningSet::new(),
            &[],
            &[sak],
            rand::rng(),
            &NoSaplingProver,
            &NoSaplingProver,
            &FeeRule::standard(),
        )
        .map_err(|e| anyhow!("build sweep tx failed: {e:?}"))?;

    let mut raw_bytes = Vec::new();
    built.transaction().write(&mut raw_bytes)?;
    Ok((
        built.transaction().txid().to_string(),
        *built.transaction().txid().as_ref(),
        raw_bytes,
    ))
}

async fn sync_discovery_to(
    state: &mut DiscoveryStateMachine,
    src: &ZakuraChainSource,
    target_height: u32,
) -> Result<()> {
    for _ in 0..16 {
        let progressed = state.sync_from_source(src, u32::MAX)?;
        if state.last_height() == Some(target_height) {
            state.finish_catchup();
            return Ok(());
        }
        if progressed == 0 {
            break;
        }
    }
    Err(anyhow!(
        "discovery state stalled at {:?}, expected {target_height}",
        state.last_height()
    ))
}

async fn spawn_pir_http_server(
    host: Arc<DiscoveryPirHost>,
) -> Result<(String, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = host.router();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok((format!("http://{addr}"), handle))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zakura_opaque_ztreamer_full_e2e_suite() -> Result<()> {
    let miner = TestMinerKey::default();
    let params = local_regtest_network(1, 1);
    let node = ZakuraNode::start(ZakuraNodeConfig::default())
        .await
        .context("spawn zakurad PR #3029 regtest node")?;
    let genesis_hash = node.genesis_hash_internal().await?;

    // Mine enough blocks for mature coinbase outputs (heights 1..=8 mature by height 108).
    node.generate(COINBASE_MATURITY + 8).await?;
    let mut tip = node.get_block_count().await?;
    assert_eq!(tip, COINBASE_MATURITY + 8);

    // Spawn ztreamerd with --ironwood-payload-support ON in remote mode.
    let ztreamer = ZtreamerNode::start(ZtreamerConfig::new(node.rpc_url(), true))
        .await
        .context("spawn ztreamerd with --ironwood-payload-support")?;
    ztreamer
        .wait_for_height(u64::from(tip), Duration::from_secs(30))
        .await?;
    let mut grpc = ztreamer.connect_client().await?;
    let info = grpc.get_lightd_info().await?;
    assert!(
        info.ironwood_opaque_payload_support,
        "ztreamerd with flag ON must report ironwoodOpaquePayloadSupport = true"
    );

    let mut tree = IronwoodTreeTracker::default();
    tree.sync_through(&node, 1, tip).await?;

    // Wallet identities: Alice (sender), Bob (zero-PIR direct), Carol (opt-in Discovery PIR).
    let (_alice_sk, alice_hvk) = test_hvk(0x01);
    let (bob_sk, bob_hvk) = test_hvk(0x02);
    let (_carol_sk, carol_hvk) = test_hvk(0x03);
    let bob_recv = bob_hvk.external_receiver(0);
    let carol_recv = carol_hvk.external_receiver(0);
    let carol_tag_bytes = [0x42u8; 16];
    let carol_tag = DiscoveryTag::from_bytes(carol_tag_bytes);
    let carol_hint: [u8; 16] = [0x99; 16];
    let mut carol_aux = [0u8; 32];
    carol_aux[0..16].copy_from_slice(&carol_tag_bytes);
    carol_aux[16..32].copy_from_slice(&carol_hint);

    // -------------------------------------------------------------------------
    // (a) Pure zero-PIR 1,120 B standard-relay tx submitted via
    //     CompactTxStreamer::SendTransaction, synced via
    //     GetBlockRange([IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS]), compact
    //     trial-decrypted, enhanced via GetTransaction, and sender-recovered
    //     via ovk_hybrid + try_hybrid_output_recovery_with_leaf_hash.
    // -------------------------------------------------------------------------
    let coin_a = node.coinbase_coin_at(1, &miner).await?;
    let next_h = tip + 1;
    let fee_a = pr3029_fee(&params, next_h, 1, 2, Some(1_120))?;
    let val_a = coin_a.value_zat - fee_a;
    let memo_a = memo_from_str("flow-a-standard-1120");
    let (txid_a, txid_a_internal, raw_a) = build_coin_to_ironwood_tx(
        &params,
        next_h,
        tree.anchor(),
        &miner,
        &coin_a,
        alice_hvk.ovk_hybrid(),
        vec![(val_a, memo_a, RequestedOutput::hybrid(bob_recv.clone()))],
        Some([0xaa; 32]),
        true,
    )?;
    let send_resp_a = grpc.send_transaction(raw_a).await?;
    assert_eq!(
        send_resp_a.error_code, 0,
        "SendTransaction failed for 1,120 B tx: {}",
        send_resp_a.error_message
    );
    node.generate(1).await?;
    let height_a = tip + 1;
    tip = height_a;
    tree.sync_through(&node, height_a, height_a).await?;
    ztreamer
        .wait_for_height(u64::from(height_a), Duration::from_secs(30))
        .await?;

    grpc.reset_stats();
    let blocks_a = grpc
        .get_block_range_ironwood_with_payloads(u64::from(height_a), u64::from(height_a))
        .await?;
    let stats_a = grpc.stats();
    assert_eq!(blocks_a.len(), 1);
    assert_eq!(stats_a.ironwood_actions_received, 2);
    assert_eq!(stats_a.opaque_payload_bytes_received, 2 * 1_120);

    let hits_a = scan_compact_blocks(&bob_hvk, &blocks_a, ScanMode::Interop1120)?;
    assert_eq!(hits_a.len(), 1, "Bob must detect exactly 1 compact hit in flow (a)");
    let hit_a = &hits_a[0];
    assert!(hit_a.outcome.is_spendable());
    assert_eq!(hit_a.txid_internal, txid_a_internal);
    let payload_a = hit_a.opaque_payload.as_deref().expect("1,120 B payload present");
    assert_eq!(payload_a.len(), 1_120);

    // Enhance via CompactTxStreamer::GetTransaction and verify sender recovery with leaf hash only.
    let raw_tx_a = grpc.get_transaction(&hit_a.txid_internal).await?;
    let decoded_a = decode_raw_tx_ironwood(&raw_tx_a.data)?;
    let act_a = &decoded_a.actions[hit_a.action_index];
    let leaf_a = compute_payload_leaf_hash(payload_a);
    assert_eq!(
        decoded_a.leaf_hashes.as_ref().unwrap()[hit_a.action_index],
        leaf_a
    );
    let rec_full_a = recover_output(&alice_hvk.ovk_hybrid(), act_a, Some(payload_a));
    let rec_leaf_a = recover_output_with_leaf_hash(&alice_hvk.ovk_hybrid(), act_a, Some(&leaf_a));
    assert_eq!(rec_leaf_a, rec_full_a);
    match rec_leaf_a {
        RecoveryOutcome::Hybrid { note, memo, .. } => {
            assert_eq!(note.value().inner(), val_a);
            assert_eq!(memo_prefix_str(&memo), "flow-a-standard-1120");
        }
        other => panic!("expected RecoveryOutcome::Hybrid, got {other:?}"),
    }
    println!(
        "[flow a] PASS: 1,120 B tx {txid_a} via SendTransaction -> GetBlockRange ({} wire B) -> GetTransaction -> ZTxIdIrnPaylLeaf recovery",
        stats_a.wire_bytes
    );

    // -------------------------------------------------------------------------
    // (b) Refused ECDH-only (4, 0) payment detected statelessly in compact
    //     single-ECDH pass, excluded from spendable balance, coinbase exemption
    //     checked, swept into a 1,120 B hybrid note.
    // -------------------------------------------------------------------------
    let coin_b = node.coinbase_coin_at(2, &miner).await?;
    let next_h = tip + 1;
    let fee_b = pr3029_fee(&params, next_h, 1, 2, None)?;
    let val_b = coin_b.value_zat - fee_b;
    let memo_b = memo_from_str("flow-b-ecdh-only");
    let (txid_b, _txid_b_internal, raw_b) = build_coin_to_ironwood_tx(
        &params,
        next_h,
        tree.anchor(),
        &miner,
        &coin_b,
        alice_hvk.ovk_hybrid(),
        vec![(
            val_b,
            memo_b,
            RequestedOutput::ecdh_only(hybrid_direct::EcdhOnlyReceiver::new(bob_recv.address())),
        )],
        None,
        false,
    )?;
    let send_resp_b = grpc.send_transaction(raw_b).await?;
    assert_eq!(send_resp_b.error_code, 0, "{}", send_resp_b.error_message);
    node.generate(1).await?;
    let height_b = tip + 1;
    tip = height_b;
    tree.sync_through(&node, height_b, height_b).await?;
    ztreamer
        .wait_for_height(u64::from(height_b), Duration::from_secs(30))
        .await?;

    let blocks_b = grpc
        .get_block_range_ironwood_with_payloads(u64::from(height_b), u64::from(height_b))
        .await?;
    let hits_b = scan_compact_blocks(&bob_hvk, &blocks_b, ScanMode::Interop1120)?;
    assert_eq!(hits_b.len(), 1);
    let hit_b = &hits_b[0];
    assert!(hit_b.outcome.is_refused(), "ECDH-only must be marked refused");
    assert!(!hit_b.outcome.is_spendable(), "ECDH-only must NOT be spendable");
    assert!(hit_b.opaque_payload.is_none(), "variant-0 tx must have None payload");
    let refused_note = *hit_b.outcome.note().expect("note present");

    // Coinbase exemption check on the exact same compact (4, 0) action.
    let tx_b_proto = blocks_b[0]
        .vtx
        .iter()
        .find(|t| t.index == hit_b.tx_index)
        .expect("tx b present in compact block");
    let proto_act_b = &tx_b_proto.ironwood_actions[hit_b.action_index];
    let compact_b = hybrid_direct::stream::compact_action_from_proto(proto_act_b)?;
    let cb_outcome = scan_compact_action(&bob_hvk, &compact_b, None, true, ScanMode::Interop1120);
    assert!(matches!(cb_outcome, CompactScanOutcome::CreditedCoinbase { .. }));
    assert!(cb_outcome.is_spendable());

    let cmx_b = compact_b.cmx().to_bytes();
    let path_b = tree.witness_for_cmx(cmx_b)?;
    let _ = prepare_refused_note_sweep(
        &bob_hvk,
        refused_note,
        path_b.clone(),
        tree.anchor(),
        10_000,
        None,
        DeliveryMode::Interop1120,
    )?;

    let sweep_h = tip + 1;
    let sweep_fee = pr3029_fee(&params, sweep_h, 0, 2, Some(1_120))?;
    let sweep_memo = memo_from_str("flow-b-swept-1120");
    let (txid_sweep, _txid_sweep_internal, raw_sweep) = build_ironwood_sweep_tx(
        &params,
        sweep_h,
        tree.anchor(),
        &bob_sk,
        &bob_hvk,
        refused_note,
        path_b,
        sweep_memo,
        sweep_fee,
    )?;
    let send_sweep = grpc.send_transaction(raw_sweep).await?;
    assert_eq!(send_sweep.error_code, 0, "{}", send_sweep.error_message);
    node.generate(1).await?;
    let height_sweep = tip + 1;
    tip = height_sweep;
    tree.sync_through(&node, height_sweep, height_sweep).await?;
    ztreamer
        .wait_for_height(u64::from(height_sweep), Duration::from_secs(30))
        .await?;

    let swept_blocks = grpc
        .get_block_range_ironwood_with_payloads(u64::from(height_sweep), u64::from(height_sweep))
        .await?;
    let swept_hits = scan_compact_blocks(&bob_hvk, &swept_blocks, ScanMode::Interop1120)?;
    assert_eq!(swept_hits.len(), 1);
    assert!(swept_hits[0].outcome.is_spendable());
    let swept_raw = grpc.get_transaction(&swept_hits[0].txid_internal).await?;
    let swept_dec = decode_raw_tx_ironwood(&swept_raw.data)?;
    match recover_output(
        &bob_hvk.ovk_hybrid(),
        &swept_dec.actions[swept_hits[0].action_index],
        swept_hits[0].opaque_payload.as_deref(),
    ) {
        RecoveryOutcome::Hybrid { note, memo, .. } => {
            assert_eq!(note.value().inner(), val_b - sweep_fee);
            assert_eq!(memo_prefix_str(&memo), "flow-b-swept-1120");
        }
        other => panic!("expected Hybrid after sweep, got {other:?}"),
    }
    println!("[flow b] PASS: refused {txid_b} at h={height_b} swept via {txid_sweep} at h={height_sweep}");

    // -------------------------------------------------------------------------
    // (c) Mixed 1,120 B bundle paying zero-PIR Bob (compact 1,268 B) and
    //     Discovery PIR Carol (Native P8 + CompactTxStreamer::GetTransaction)
    //     in the EXACT same mined transaction.
    // -------------------------------------------------------------------------
    let coin_c = node.coinbase_coin_at(3, &miner).await?;
    let next_h = tip + 1;
    let fee_c = pr3029_fee(&params, next_h, 1, 2, Some(1_120))?;
    let bob_val_c = (coin_c.value_zat - fee_c) / 2;
    let carol_val_c = (coin_c.value_zat - fee_c) - bob_val_c;
    let (txid_c, txid_c_internal, raw_c) = build_coin_to_ironwood_tx(
        &params,
        next_h,
        tree.anchor(),
        &miner,
        &coin_c,
        alice_hvk.ovk_hybrid(),
        vec![
            (
                bob_val_c,
                memo_from_str("flow-c-bob-1120"),
                RequestedOutput::hybrid(bob_recv.clone()),
            ),
            (
                carol_val_c,
                memo_from_str("flow-c-carol-pir-1120"),
                RequestedOutput::hybrid_with_aux(carol_recv.clone(), carol_aux),
            ),
        ],
        Some([0xcc; 32]),
        true,
    )?;
    let send_c = grpc.send_transaction(raw_c).await?;
    assert_eq!(send_c.error_code, 0, "{}", send_c.error_message);
    node.generate(1).await?;
    let height_c = tip + 1;
    tip = height_c;
    tree.sync_through(&node, height_c, height_c).await?;
    ztreamer
        .wait_for_height(u64::from(height_c), Duration::from_secs(30))
        .await?;

    // Verify Zakura PR #3029 JSON exposes `ironwood.actions[].opaquePayload`.
    let block_c_json = node.get_block_v2_by_height(height_c).await?;
    let parsed_bundle_c = parse_zakura_delivery_bundle(1, &block_c_json["tx"][1])?
        .ok_or_else(|| anyhow!("expected (4, 2) opaque-payload bundle in tx[1]"))?;
    assert_eq!(parsed_bundle_c.payload_len, 1_120);
    assert_eq!(parsed_bundle_c.actions.len(), 2);

    // Bob syncs purely via zero-PIR gRPC CompactTxStreamer (1,268 B/action).
    let bob_blocks_c = grpc
        .get_block_range_ironwood_with_payloads(u64::from(height_c), u64::from(height_c))
        .await?;
    let bob_hits_c = scan_compact_blocks(&bob_hvk, &bob_blocks_c, ScanMode::Interop1120)?;
    assert_eq!(bob_hits_c.len(), 1);
    assert!(bob_hits_c[0].outcome.is_spendable());

    // Carol syncs via Discovery PIR (Native P8 HTTP), then fetches the matched tx via
    // CompactTxStreamer::GetTransaction (no whole-JSON-block download!).
    let chain_src = ZakuraChainSource::new(node.rpc_url().to_owned(), genesis_hash)?;
    let disc_cfg = DiscoveryConfig::new(genesis_hash, height_c, 4);
    let mut disc_state = DiscoveryStateMachine::new(disc_cfg);
    sync_discovery_to(&mut disc_state, &chain_src, height_c).await?;
    let engine = DiscoveryPirEngine::native_p8(genesis_hash);
    let pir_host = Arc::new(DiscoveryPirHost::new(engine.clone()));
    let map = pir_host.publish_from_state(&mut disc_state)?;
    assert_eq!(map.anchor_height, height_c);
    assert_eq!(map.total_entries_count, 2);

    let (pir_url, pir_server_handle) = spawn_pir_http_server(Arc::clone(&pir_host)).await?;
    let mut pir_client = DiscoveryPirClient::new_http(&pir_url, engine)?;
    let carol_entries = pir_client
        .query_verified_tag(0, carol_tag, height_c, &map.anchor_hash)
        .await?;
    assert_eq!(carol_entries.len(), 1);
    let found = &carol_entries[0];
    let pir_payload_bytes = DiscoveryPayload1120 {
        kem_ct: found.kem_ciphertext,
        tag: *found.tag.as_bytes(),
        hint: found.hint,
    }
    .to_bytes();

    // Fetch matched transaction via CompactTxStreamer::GetTransaction!
    let matched_raw = grpc.get_transaction(&txid_c_internal).await?;
    let decoded_c = decode_raw_tx_ironwood(&matched_raw.data)?;
    let leaves_c = decoded_c.leaf_hashes.as_ref().expect("variant-2 leaf hashes");
    let siblings_c: Vec<[u8; 32]> = leaves_c
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != found.action_index as usize)
        .map(|(_, h)| *h)
        .collect();
    verify_opaque_payload_proof(
        1_120,
        found.action_index,
        &pir_payload_bytes,
        &siblings_c,
        &decoded_c.payloads_digest.unwrap(),
    )?;
    let carol_act = &decoded_c.actions[found.action_index as usize];
    match hybrid_direct::scan_action(
        &carol_hvk,
        carol_act,
        Some(&pir_payload_bytes),
        false,
        ScanMode::Interop1120,
    ) {
        hybrid_direct::ScanOutcome::CreditedHybrid { note, memo, .. } => {
            assert_eq!(note.value().inner(), carol_val_c);
            assert_eq!(memo_prefix_str(&memo), "flow-c-carol-pir-1120");
        }
        other => panic!("expected Carol CreditedHybrid, got {other:?}"),
    }
    println!(
        "[flow c] PASS: mixed 1,120 B tx {txid_c} paid Bob (ztreamerd compact 1,268 B) & Carol (Native P8 + GetTransaction)"
    );

    // -------------------------------------------------------------------------
    // (d) Two-node conflicting double-spend reorg + ztreamerd ironwood_payloads
    //     LMDB unwind + Discovery PIR HTTP 503 catch-up + restart persistence.
    // -------------------------------------------------------------------------
    let h_common = tip;
    let coin_d = node.coinbase_coin_at(4, &miner).await?;
    let fork_h = h_common + 1;
    let fee_d = pr3029_fee(&params, fork_h, 1, 2, Some(1_120))?;

    let node_b = ZakuraNode::start(ZakuraNodeConfig::default())
        .await
        .context("spawn sibling zakurad node_b")?;
    for h in 1..=h_common {
        let raw_blk = node.get_raw_block_by_height(h).await?;
        let _ = node_b.submit_block(&raw_blk).await?;
    }
    assert_eq!(node_b.get_block_hash(h_common).await?, node.get_block_hash(h_common).await?);

    // Branch A on `node` (will be orphaned).
    let tag_a = DiscoveryTag::from_bytes([0xaa; 16]);
    let mut aux_a = [0u8; 32];
    aux_a[0..16].copy_from_slice(&[0xaa; 16]);
    let (_txid_da, txid_da_internal, raw_da) = build_coin_to_ironwood_tx(
        &params,
        fork_h,
        tree.anchor(),
        &miner,
        &coin_d,
        alice_hvk.ovk_hybrid(),
        vec![(
            coin_d.value_zat - fee_d,
            memo_from_str("branch-A-orphaned"),
            RequestedOutput::hybrid_with_aux(bob_recv.clone(), aux_a),
        )],
        Some([0x11; 32]),
        true,
    )?;
    assert_eq!(grpc.send_transaction(raw_da).await?.error_code, 0);
    node.generate(1).await?;
    ztreamer
        .wait_for_height(u64::from(fork_h), Duration::from_secs(30))
        .await?;

    let mut sync_state = CompactSyncState::default();
    let _ = grpc
        .sync_compact_reorg_safe(&mut sync_state, u64::from(height_c))
        .await?;
    assert_eq!(sync_state.tip_height(), Some(u64::from(fork_h)));
    sync_discovery_to(&mut disc_state, &chain_src, fork_h).await?;
    let _ = pir_host.publish_from_state(&mut disc_state)?;

    // Test HTTP 503 catch-up gate.
    pir_host.set_catching_up(true);
    let err_503 = pir_client.fetch_map().await;
    assert!(matches!(err_503, Err(DiscoveryError::ServiceUnavailable)));

    // Build & mine longer conflicting Branch B on `node_b`.
    let tag_b = DiscoveryTag::from_bytes([0xbb; 16]);
    let mut aux_b = [0u8; 32];
    aux_b[0..16].copy_from_slice(&[0xbb; 16]);
    let (_txid_db, txid_db_internal, raw_db) = build_coin_to_ironwood_tx(
        &params,
        fork_h,
        tree.anchor(),
        &miner,
        &coin_d,
        alice_hvk.ovk_hybrid(),
        vec![(
            coin_d.value_zat - fee_d,
            memo_from_str("branch-B-winner"),
            RequestedOutput::hybrid_with_aux(bob_recv.clone(), aux_b),
        )],
        Some([0x22; 32]),
        true,
    )?;
    node_b.send_raw_transaction(&hex::encode(&raw_db)).await?;
    node_b.generate(2).await?;
    let winning_tip = fork_h + 1;
    let winning_hash = node_b.get_block_hash(winning_tip).await?;
    let winning_hash_internal = display_hash_to_internal(&winning_hash)?;

    for h in fork_h..=winning_tip {
        let raw_blk = node_b.get_raw_block_by_height(h).await?;
        let _ = node.submit_block(&raw_blk).await?;
    }
    node_b.stop();
    assert_eq!(node.get_block_hash(winning_tip).await?, winning_hash);

    // Wait for ztreamerd to unwind ironwood_payloads and follow Branch B.
    ztreamer
        .wait_for_block_hash(
            u64::from(winning_tip),
            &winning_hash_internal,
            Duration::from_secs(30),
        )
        .await?;

    // Restart BOTH zakurad (RocksDB) and ztreamerd (LMDB) against their persisted dirs!
    pir_server_handle.abort();
    drop(grpc);
    let node = node.restart().await?;
    let ztreamer = ztreamer.restart(Some(node.rpc_url().to_owned())).await?;
    ztreamer
        .wait_for_block_hash(
            u64::from(winning_tip),
            &winning_hash_internal,
            Duration::from_secs(30),
        )
        .await?;

    let mut grpc2 = ztreamer.connect_client().await?;
    let rolled_back = grpc2
        .sync_compact_reorg_safe(&mut sync_state, u64::from(height_c))
        .await?;
    assert_eq!(rolled_back, Some(u64::from(h_common)));
    assert_eq!(sync_state.tip_height(), Some(u64::from(winning_tip)));

    let all_txids: Vec<[u8; 32]> = sync_state
        .blocks
        .values()
        .flat_map(|b| b.vtx.iter().map(|t| t.txid.as_slice().try_into().unwrap()))
        .collect();
    assert!(!all_txids.contains(&txid_da_internal), "orphaned tx A must be absent");
    assert!(all_txids.contains(&txid_db_internal), "winning tx B must be present");

    // Verify Discovery PIR unwinds & matches after restart.
    let chain_src2 = ZakuraChainSource::new(node.rpc_url().to_owned(), genesis_hash)?;
    let _ = disc_state.reorg_to(h_common)?;
    sync_discovery_to(&mut disc_state, &chain_src2, winning_tip).await?;
    let map_after = pir_host.publish_from_state(&mut disc_state)?;
    assert_eq!(map_after.anchor_height, winning_tip);
    assert!(!pir_host.is_catching_up());
    let (pir_url2, pir_server_handle2) = spawn_pir_http_server(Arc::clone(&pir_host)).await?;
    let mut pir_client2 =
        DiscoveryPirClient::new_http(&pir_url2, DiscoveryPirEngine::native_p8(genesis_hash))?;
    assert!(
        pir_client2
            .query_verified_tag(0, tag_a, winning_tip, &map_after.anchor_hash)
            .await?
            .is_empty()
    );
    assert_eq!(
        pir_client2
            .query_verified_tag(0, tag_b, winning_tip, &map_after.anchor_hash)
            .await?
            .len(),
        1
    );
    let winning_block_json = node.get_block_v2_by_height(fork_h).await?;
    assert_eq!(parse_zakura_block_v2_to_actions(&winning_block_json)?.actions.len(), 2);
    pir_server_handle2.abort();
    println!(
        "[flow d] PASS: two-node double-spend reorg from h={h_common} -> h={winning_tip} across zakurad+ztreamerd restarts"
    );

    // -------------------------------------------------------------------------
    // (e) Empty 0 B variant-2 opaque payload round-trip + unary GetBlock
    //     omission + flag-OFF ztreamerd UNIMPLEMENTED check.
    // -------------------------------------------------------------------------
    tip = winning_tip;
    tree.sync_through(&node, fork_h, winning_tip).await?;
    let coin_e = node.coinbase_coin_at(5, &miner).await?;
    let next_h = tip + 1;
    let fee_e = pr3029_fee(&params, next_h, 1, 2, Some(0))?;
    let (txid_e, _txid_e_internal, raw_e) = build_empty_v2_opaque_tx(
        &params,
        next_h,
        tree.anchor(),
        &miner,
        &coin_e,
        alice_hvk.ovk_hybrid(),
        bob_recv.address(),
        coin_e.value_zat - fee_e,
        memo_from_str("flow-e-empty-v2"),
    )?;
    let send_e = grpc2.send_transaction(raw_e).await?;
    assert_eq!(send_e.error_code, 0, "0 B variant-2 SendTransaction failed: {}", send_e.error_message);
    node.generate(1).await?;
    let height_e = tip + 1;
    ztreamer
        .wait_for_height(u64::from(height_e), Duration::from_secs(30))
        .await?;

    // GetBlockRange([IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS]) MUST return nActions zero-length b"" entries!
    let blocks_e = grpc2
        .get_block_range_ironwood_with_payloads(u64::from(height_e), u64::from(height_e))
        .await?;
    let tx_e = blocks_e[0]
        .vtx
        .iter()
        .find(|t| t.index == 1)
        .expect("tx 1 present at height_e");
    assert_eq!(tx_e.ironwood_actions.len(), 2);
    assert_eq!(
        tx_e.ironwood_opaque_payloads.len(),
        2,
        "0 B variant-2 MUST return nActions zero-length entries, distinguishable from variant 0"
    );
    assert!(tx_e.ironwood_opaque_payloads.iter().all(|p| p.is_empty()));

    // Unary GetBlock MUST omit ironwoodOpaquePayloads (even on variant-2 1,120 B block height_c!).
    let unary_c = grpc2.get_block(u64::from(height_c)).await?;
    assert!(
        unary_c.vtx.iter().all(|t| t.ironwood_opaque_payloads.is_empty()),
        "unary GetBlock MUST omit ironwoodOpaquePayloads"
    );

    // Second ztreamerd with --ironwood-payload-support OFF.
    let ztreamer_off = ZtreamerNode::start(ZtreamerConfig::new(node.rpc_url(), false))
        .await
        .context("spawn ztreamerd with --ironwood-payload-support OFF")?;
    ztreamer_off
        .wait_for_height(u64::from(height_e), Duration::from_secs(30))
        .await?;
    let mut grpc_off = ztreamer_off.connect_client().await?;
    let info_off = grpc_off.get_lightd_info().await?;
    assert!(
        !info_off.ironwood_opaque_payload_support,
        "flag OFF must report ironwoodOpaquePayloadSupport = false"
    );
    let err_range_off = grpc_off
        .get_block_range_ironwood_with_payloads(u64::from(height_e), u64::from(height_e))
        .await
        .expect_err("GetBlockRange with IRONWOOD_OPAQUE_PAYLOADS must fail when flag is OFF");
    match err_range_off {
        hybrid_direct::stream::StreamError::Status(status) => {
            assert_eq!(
                status.code(),
                tonic::Code::Unimplemented,
                "expected UNIMPLEMENTED, got {status:?}"
            );
        }
        other => panic!("expected gRPC UNIMPLEMENTED status, got {other:?}"),
    }
    // GetBlockRangeNullifiers MUST ignore IRONWOOD_OPAQUE_PAYLOADS even when flag is OFF.
    let nf_blocks = grpc_off
        .get_block_range_nullifiers(
            u64::from(height_e),
            u64::from(height_e),
            &[PoolType::Ironwood, PoolType::IronwoodOpaquePayloads],
        )
        .await?;
    assert_eq!(nf_blocks.len(), 1);
    println!(
        "[flow e] PASS: 0 B variant-2 tx {txid_e} preserved 2x b\"\", unary GetBlock omitted payloads, flag-OFF returned UNIMPLEMENTED"
    );

    drop(grpc2);
    drop(grpc_off);
    ztreamer_off.stop();
    ztreamer.stop();
    node.stop();
    Ok(())
}
