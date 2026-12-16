//! Runnable End-to-End NU9 ML-KEM-768 PKI PIR + Payment Discovery PIR Regtest POC.
//!
//! Run with:
//! `cargo run -p ironwood-pki-discovery --example regtest_poc`

use std::sync::Arc;

use ironwood_pki_discovery::{
    BlockAction, ChainBlockSource, DiscoveryConfig, DiscoveryPirClient, DiscoveryPirEngine,
    DiscoveryPirHost, DiscoveryStateMachine, InMemoryRegtestChain, IronwoodWalletIdentity,
    derive_hybrid_note_key, ml_kem_encapsulate,
};
use ironwood_pki_pir::{
    HttpTransport, NativeP8Backend, PkiPirClient, QueryHost, QueryHostConfig,
};
use ironwood_pki_protocol::{
    CONFIRMATION_DEPTH_BLOCKS, DISCOVERY_ACTION_BYTES, DiscoveryTag, REGISTRATION_ACTION_BYTES,
    SHORT_RECEIVER_BYTES, ShortReceiver, channel_tag, encode_discovery_action, first_contact_tag,
};
use ironwood_pki_relay::{
    AdmissionProof, BenefactorRelay, ClientId, InMemoryDuplicateChecker, RELAY_HOLD_SECONDS_MAX,
    RelayConfig, StatelessPowPolicy, solve_pow_challenge, validate_registration_bundle_actions,
};
use ironwood_pki_state::{BlockAction as PkiBlockAction, RegistryConfig, RegistryStateMachine};
use tokio::net::TcpListener;

const POC_GENESIS: [u8; 32] = [0x77u8; 32];
const POC_ACTIVATION: u32 = 10;

struct PkiStage {
    pki_url: String,
    pki_task: tokio::task::JoinHandle<()>,
    short_bytes: [u8; SHORT_RECEIVER_BYTES as usize],
    anchor_hash: [u8; 32],
    tip_height: u32,
}

struct PaymentStage {
    payment_height: u32,
    tag: DiscoveryTag,
    ss_alice: [u8; 32],
    note_key_alice: [u8; 32],
    next_tag_alice: DiscoveryTag,
}

async fn spawn_http(router: axum::Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    assert!(addr.port() != 0);
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let url = format!("http://{addr}");
    assert!(url.starts_with("http://127.0.0.1:"));
    (url, task)
}

fn onboard_bob_through_relay(bob: &IronwoodWalletIdentity) -> Vec<BlockAction> {
    let now_unix: u64 = 1_750_000_000;
    let policy =
        StatelessPowPolicy::with_defaults([0xA5u8; 32], "regtest-benefactor", "regtest")
            .expect("valid PoW policy");
    let mut relay = BenefactorRelay::new(
        RelayConfig::with_defaults(POC_GENESIS),
        policy,
        InMemoryDuplicateChecker::new(64),
    )
    .expect("valid relay");

    let digest = bob.ek_digest(&POC_GENESIS);
    let challenge = relay.policy().issue_challenge(digest, now_unix);
    let nonce = solve_pow_challenge(&challenge, 20_000_000).expect("PoW nonce found");
    let proof = AdmissionProof::Pow { challenge, nonce };
    let client_id = ClientId::from_bytes([0x01u8; 32]);
    let receipt = relay
        .submit(bob.ek().clone(), client_id, &proof, now_unix)
        .expect("relay accepts ek");
    assert!(receipt.digest == digest);

    let plan = relay
        .try_flush(now_unix + u64::from(RELAY_HOLD_SECONDS_MAX))
        .expect("flush succeeds")
        .expect("registration plan emitted");
    let action_slices: Vec<&[u8]> = plan.actions().iter().map(|a| a.as_slice()).collect();
    validate_registration_bundle_actions(&action_slices, &POC_GENESIS, false)
        .expect("pure ZKR1 bundle");
    assert!(plan.total_opaque_bytes() == REGISTRATION_ACTION_BYTES);

    println!(
        "[2] Benefactor relay flushed {} ZKR1 action ({} B, ZIP 317 Rev 4 fee {} zat)",
        plan.actions_count(),
        plan.total_opaque_bytes(),
        plan.required_fee_zat()
    );
    plan.actions()
        .iter()
        .enumerate()
        .map(|(idx, payload)| BlockAction {
            tx_index: 1,
            action_index: idx as u32,
            opaque_bytes: payload.to_vec(),
        })
        .collect()
}

fn sync_pki_to_anchor(
    pki_state: &mut RegistryStateMachine,
    chain: &InMemoryRegtestChain,
    anchor_height: u32,
) {
    assert!(anchor_height >= POC_ACTIVATION);
    for h in POC_ACTIVATION..=anchor_height {
        let block = chain.block_actions(h).expect("block exists");
        let actions: Vec<PkiBlockAction<'_>> = block
            .actions
            .iter()
            .map(|act| PkiBlockAction {
                tx_index: act.tx_index,
                action_index: act.action_index,
                opaque_bytes: act.opaque_bytes.as_slice(),
            })
            .collect();
        pki_state
            .ingest_block(block.height, block.block_hash, &actions)
            .expect("PKI ingest");
    }
    assert!(pki_state.current_height() == Some(anchor_height));
}

async fn run_pki_stage(bob: &IronwoodWalletIdentity, chain: &mut InMemoryRegtestChain) -> PkiStage {
    chain
        .mine_empty_blocks(POC_ACTIVATION - 1)
        .expect("mine pre-activation");
    chain
        .mine_block(onboard_bob_through_relay(bob))
        .expect("mine ZKR1 block");
    let anchor_height = POC_ACTIVATION + 4;
    let tip_height = anchor_height + CONFIRMATION_DEPTH_BLOCKS;
    chain
        .mine_empty_blocks(tip_height - POC_ACTIVATION)
        .expect("mine anchor+confirmations");

    let pki_cfg = RegistryConfig::new("regtest", POC_GENESIS, POC_ACTIVATION, 2);
    let mut pki_state = RegistryStateMachine::new(pki_cfg).expect("PKI state");
    sync_pki_to_anchor(&mut pki_state, chain, anchor_height);
    let bob_digest = bob.ek_digest(&POC_GENESIS);
    let rank_index = pki_state.lookup_rank(&bob_digest).expect("Bob rank");
    let pki_snap = pki_state.publish_tick().expect("PKI tick").clone();
    let pki_host = QueryHost::new(NativeP8Backend::new(POC_GENESIS), QueryHostConfig::new(2))
        .expect("PKI host");
    pki_host
        .publish_from_state(&pki_state, &pki_snap)
        .expect("publish PKI");
    let (pki_url, pki_task) = spawn_http(pki_host.clone().router()).await;

    let short_bytes = bob.short_receiver(&POC_GENESIS, rank_index).to_bytes();
    assert!(short_bytes.len() == SHORT_RECEIVER_BYTES as usize);
    println!(
        "[3] PKI PIR live at {pki_url}; Bob ShortReceiver={} B, rank_index={rank_index}",
        short_bytes.len()
    );
    let anchor_hash = chain.block_actions(anchor_height).unwrap().block_hash;
    PkiStage {
        pki_url,
        pki_task,
        short_bytes,
        anchor_hash,
        tip_height,
    }
}

async fn run_alice_payment(pki: &PkiStage, chain: &mut InMemoryRegtestChain) -> PaymentStage {
    let parsed_short = ShortReceiver::from_bytes(&pki.short_bytes);
    let mut pki_client = PkiPirClient::new(
        POC_GENESIS,
        NativeP8Backend::new(POC_GENESIS),
        HttpTransport::new(pki.pki_url.clone()).expect("PKI transport"),
    );
    let fetched_ek = pki_client
        .lookup_short_receiver(&parsed_short, pki.tip_height, &pki.anchor_hash)
        .await
        .expect("PKI PIR lookup");
    assert!(pki_client.stats().pir_queries_count == 1);

    let (kem_ct, ss_alice) = ml_kem_encapsulate(&fetched_ek).expect("encapsulate");
    let tag = first_contact_tag(
        &POC_GENESIS,
        &parsed_short.diversifier,
        &parsed_short.pk_d,
        &parsed_short.digest,
    );
    let note_key_alice = derive_hybrid_note_key(
        &POC_GENESIS,
        &parsed_short.diversifier,
        &parsed_short.pk_d,
        &parsed_short.digest,
        &ss_alice,
    );
    let next_tag_alice = channel_tag(&POC_GENESIS, &ss_alice, 1);
    let delivery = encode_discovery_action(tag, &kem_ct, &[0x42u8; 16]);
    assert!(delivery.len() == DISCOVERY_ACTION_BYTES as usize);

    let pay_blk = chain
        .mine_block(vec![BlockAction {
            tx_index: 1,
            action_index: 0,
            opaque_bytes: delivery.to_vec(),
        }])
        .expect("mine discovery delivery action");
    println!(
        "[4] Alice fetched ek (1 PIR query), encapsulated ML-KEM-768, mined delivery ({} B) tag={tag}",
        delivery.len()
    );
    PaymentStage {
        payment_height: pay_blk.height,
        tag,
        ss_alice,
        note_key_alice,
        next_tag_alice,
    }
}

#[tokio::main]
async fn main() {
    println!("=== Ironwood NU9 ML-KEM-768 PKI PIR + Payment Discovery PIR Regtest POC ===");

    let bob = IronwoodWalletIdentity::generate_random().expect("ML-KEM-768 keygen");
    let bob_digest = bob.ek_digest(&POC_GENESIS);
    println!("[1] Bob generated Ironwood (d, pk_d) + ML-KEM-768 ek digest={bob_digest}");

    let mut chain = InMemoryRegtestChain::new(POC_GENESIS);
    let pki = run_pki_stage(&bob, &mut chain).await;
    let pay = run_alice_payment(&pki, &mut chain).await;

    let disc_cfg = DiscoveryConfig::new(POC_GENESIS, POC_ACTIVATION, 2);
    let mut disc_state = DiscoveryStateMachine::new(disc_cfg);
    disc_state
        .sync_from_source(&chain, 64)
        .expect("sync discovery");
    let disc_engine = DiscoveryPirEngine::native_p8(POC_GENESIS);
    let disc_host = Arc::new(DiscoveryPirHost::new(disc_engine.clone()));
    disc_host
        .publish_from_state(&mut disc_state)
        .expect("publish discovery");
    let (disc_url, disc_task) = spawn_http(disc_host.clone().router()).await;

    let mut disc_client =
        DiscoveryPirClient::new_http(disc_url.clone(), disc_engine).expect("client");
    let disc_map = disc_client.fetch_map().await.expect("fetch discovery map");
    let epoch = disc_map
        .epoch_for_height(pay.payment_height)
        .expect("adaptive span covers payment height")
        .epoch_id;
    let entries = disc_client
        .query_tag(epoch, pay.tag)
        .await
        .expect("discovery query");
    assert!(entries.len() == 1);
    let ss_bob = bob
        .decapsulate(&entries[0].kem_ciphertext)
        .expect("decapsulate");
    assert!(pay.ss_alice == ss_bob);
    let note_key_bob =
        derive_hybrid_note_key(&POC_GENESIS, &bob.diversifier, &bob.pk_d, &bob_digest, &ss_bob);
    assert!(pay.note_key_alice == note_key_bob);
    let next_tag_bob = channel_tag(&POC_GENESIS, &ss_bob, 1);
    assert!(pay.next_tag_alice == next_tag_bob);
    println!(
        "[5] Bob queried Discovery PIR ({disc_url}), decapsulated identical shared secret!\n    \
         hybrid_note_key={}  next_channel_tag(1)={next_tag_bob}",
        hex::encode(note_key_bob)
    );

    pki.pki_task.abort();
    disc_task.abort();
}
