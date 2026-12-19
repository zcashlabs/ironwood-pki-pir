//! End-to-end ML-KEM-768 Wallet POC integration test exercising:
//! `ironwood-pki-relay` -> `InMemoryRegtestChain` -> `ironwood-pki-state` ->
//! `ironwood-pki-pir` (real native P8 over TCP HTTP) -> real ML-KEM-768 `encapsulate` ->
//! `ZKD1` action -> `ironwood-pki-discovery` (real native P8 over TCP HTTP) ->
//! real ML-KEM-768 `decapsulate` + hybrid note key + `channel_tag(ss, 1)`.

use std::sync::Arc;

use ironwood_pki_discovery::{
    BlockAction, ChainBlockSource, DiscoveryConfig, DiscoveryPirClient, DiscoveryPirEngine,
    DiscoveryPirHost, DiscoveryStateMachine, InMemoryRegtestChain, IronwoodWalletIdentity,
    derive_bound_hybrid_note_key, dummy_ml_kem_delivery_ciphertext, ml_kem_encapsulate,
};
use ironwood_pki_pir::{
    HttpTransport, NativeP8Backend, PkiPirClient, QueryHost, QueryHostConfig,
};
use ironwood_pki_protocol::{
    CONFIRMATION_DEPTH_BLOCKS, DISCOVERY_ACTION_BYTES, DiscoveryTag, KEM_CIPHERTEXT_BYTES,
    REGISTRATION_ACTION_BYTES, SHORT_RECEIVER_BYTES, ShortReceiver, channel_tag,
    delivery_entry_hash, encode_discovery_action, first_contact_tag,
    ironwood_delivery_digest_from_entries, verify_delivery_entry_against_digest,
};
use ironwood_pki_relay::{
    AdmissionProof, BenefactorRelay, ClientId, InMemoryDuplicateChecker, RELAY_HOLD_SECONDS_MAX,
    RelayConfig, StatelessPowPolicy, solve_pow_challenge, validate_registration_bundle_actions,
};
use ironwood_pki_state::{
    BlockAction as PkiBlockAction, RegistryConfig, RegistryStateMachine,
};
use tokio::net::TcpListener;

const POC_GENESIS: [u8; 32] = [0x19u8; 32];
const POC_ACTIVATION_HEIGHT: u32 = 10;

struct PkiStageOutput {
    pki_url: String,
    pki_task: tokio::task::JoinHandle<()>,
    bob_short_bytes: [u8; SHORT_RECEIVER_BYTES as usize],
    anchor_hash: [u8; 32],
    tip_height: u32,
}

struct AlicePaymentOutput {
    payment_height: u32,
    first_contact_tag: DiscoveryTag,
    kem_ct: [u8; KEM_CIPHERTEXT_BYTES as usize],
    hint: [u8; 16],
    ss_alice: [u8; 32],
    ecdh_ss: [u8; 32],
    ephemeral_key: [u8; 32],
    cmx: [u8; 32],
    delivery_digest: [u8; 32],
    dummy_sibling_hash: [u8; 32],
    note_key_alice: [u8; 32],
    next_tag_alice: DiscoveryTag,
}

/// Syncs `RegistryStateMachine` from `chain` through `target_height` (inclusive).
fn sync_pki_state_through(
    pki_state: &mut RegistryStateMachine,
    chain: &InMemoryRegtestChain,
    start_height: u32,
    target_height: u32,
) {
    assert!(start_height <= target_height);
    for height in start_height..=target_height {
        let block = chain.block_actions(height).expect("chain block exists");
        let pki_actions: Vec<PkiBlockAction<'_>> = block
            .actions
            .iter()
            .map(|act| PkiBlockAction {
                tx_index: act.tx_index,
                action_index: act.action_index,
                opaque_bytes: act.opaque_bytes.as_slice(),
            })
            .collect();
        pki_state
            .ingest_block(block.height, block.block_hash, &pki_actions)
            .expect("PKI state ingests regtest block");
    }
    assert!(pki_state.current_height() == Some(target_height));
}

/// Runs Bob's onboarding through `BenefactorRelay` and returns canonical `ZKR1` actions.
fn register_bob_via_benefactor_relay(bob: &IronwoodWalletIdentity) -> Vec<BlockAction> {
    let now_unix: u64 = 1_750_000_000;
    let relay_cfg = RelayConfig::with_defaults(POC_GENESIS);
    let policy =
        StatelessPowPolicy::with_defaults([0x5Cu8; 32], "regtest-relay-1", "regtest")
            .expect("valid PoW policy");
    let dup_checker = InMemoryDuplicateChecker::new(64);
    let mut relay = BenefactorRelay::new(relay_cfg, policy, dup_checker).expect("valid relay");

    let ek_digest = bob.ek_digest(&POC_GENESIS);
    let challenge = relay.policy().issue_challenge(ek_digest, now_unix);
    let nonce = solve_pow_challenge(&challenge, 20_000_000).expect("20-bit PoW solved");
    let proof = AdmissionProof::Pow { challenge, nonce };

    let receipt = relay
        .submit(
            bob.ek().clone(),
            ClientId::from_bytes([0x07u8; 32]),
            &proof,
            now_unix,
        )
        .expect("relay accepts validated ML-KEM-768 ek");
    assert_eq!(receipt.digest, ek_digest);

    let plan = relay
        .try_flush(now_unix + u64::from(RELAY_HOLD_SECONDS_MAX))
        .expect("relay flush succeeds")
        .expect("relay emits NU9 bundle plan after hold timeout");
    let action_slices: Vec<&[u8]> = plan.actions().iter().map(|a| a.as_slice()).collect();
    validate_registration_bundle_actions(&action_slices, &POC_GENESIS, false)
        .expect("pure ZKR1 registration bundle");
    assert_eq!(plan.actions_count(), 1);
    assert_eq!(plan.total_opaque_bytes(), REGISTRATION_ACTION_BYTES);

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

/// Starts an Axum router on an ephemeral loopback TCP port and returns `(base_url, handle)`.
async fn spawn_http_server(router: axum::Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral loopback port");
    let addr = listener.local_addr().expect("listener local addr");
    assert!(addr.port() != 0);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let url = format!("http://{addr}");
    assert!(url.starts_with("http://127.0.0.1:"));
    (url, handle)
}

/// Mines Bob's relay-planned `ZKR1` bundle and publishes the real native P8 PKI PIR host.
async fn setup_pki_stage(
    bob: &IronwoodWalletIdentity,
    chain: &mut InMemoryRegtestChain,
) -> PkiStageOutput {
    chain
        .mine_empty_blocks(POC_ACTIVATION_HEIGHT - 1)
        .expect("mine up to pre-activation");
    let reg_actions = register_bob_via_benefactor_relay(bob);
    chain.mine_block(reg_actions).expect("mine ZKR1 block");
    let anchor_height = POC_ACTIVATION_HEIGHT + 4;
    let tip_height = anchor_height + CONFIRMATION_DEPTH_BLOCKS;
    chain
        .mine_empty_blocks(tip_height - POC_ACTIVATION_HEIGHT)
        .expect("mine anchor and confirmations");

    let pki_cfg = RegistryConfig::new("regtest", POC_GENESIS, POC_ACTIVATION_HEIGHT, 2);
    let mut pki_state = RegistryStateMachine::new(pki_cfg).expect("valid PKI state");
    sync_pki_state_through(&mut pki_state, chain, POC_ACTIVATION_HEIGHT, anchor_height);
    let bob_digest = bob.ek_digest(&POC_GENESIS);
    let rank_index = pki_state.lookup_rank(&bob_digest).expect("Bob rank assigned");
    let pki_snapshot = pki_state.publish_tick().expect("publish 4-block tick").clone();

    let pki_host = QueryHost::new(NativeP8Backend::new(POC_GENESIS), QueryHostConfig::new(2))
        .expect("valid PKI host");
    pki_host
        .publish_from_state(&pki_state, &pki_snapshot)
        .expect("publish native P8 PKI table");
    let (pki_url, pki_task) = spawn_http_server(pki_host.clone().router()).await;

    let bob_short = bob.short_receiver(&POC_GENESIS, rank_index);
    let bob_short_bytes = bob_short.to_bytes();
    assert_eq!(bob_short_bytes.len(), SHORT_RECEIVER_BYTES as usize);
    let anchor_hash = chain.block_actions(anchor_height).unwrap().block_hash;
    PkiStageOutput {
        pki_url,
        pki_task,
        bob_short_bytes,
        anchor_hash,
        tip_height,
    }
}

/// Alice privately resolves Bob's `ek` in 1 P8 query, encapsulates with ML-KEM-768, and mines ZKD1.
async fn alice_pay_bob(
    bob: &IronwoodWalletIdentity,
    pki: &PkiStageOutput,
    chain: &mut InMemoryRegtestChain,
) -> AlicePaymentOutput {
    let parsed_short = ShortReceiver::from_bytes(&pki.bob_short_bytes);
    let mut pki_client = PkiPirClient::new(
        POC_GENESIS,
        NativeP8Backend::new(POC_GENESIS),
        HttpTransport::new(pki.pki_url.clone()).expect("valid PKI URL"),
    );
    let fetched_ek = pki_client
        .lookup_short_receiver(&parsed_short, pki.tip_height, &pki.anchor_hash)
        .await
        .expect("Alice privately fetches Bob's ek");
    assert_eq!(pki_client.stats().pir_queries_count, 1);
    assert_eq!(fetched_ek.digest(&POC_GENESIS), parsed_short.digest);
    assert_eq!(fetched_ek, *bob.ek());

    let (kem_ct, ss_alice) = ml_kem_encapsulate(&fetched_ek).expect("ML-KEM-768 encapsulate");
    let fc_tag = first_contact_tag(
        &POC_GENESIS,
        &parsed_short.diversifier,
        &parsed_short.pk_d,
        &parsed_short.digest,
    );
    let hint = [0x5Au8; 16];
    let delivery_payload = encode_discovery_action(fc_tag, &kem_ct, &hint);

    // Equal-length NU9 bundle: action 1 carries a genuine throwaway ML-KEM-768 ciphertext.
    let dummy_ct = dummy_ml_kem_delivery_ciphertext().expect("throwaway ML-KEM-768 ct");
    let dummy_payload =
        encode_discovery_action(DiscoveryTag::from_bytes([0xEE; 16]), &dummy_ct, &[0x99; 16]);
    let delivery_digest = ironwood_delivery_digest_from_entries(
        DISCOVERY_ACTION_BYTES,
        &[&delivery_payload, &dummy_payload],
    )
    .expect("NU9 delivery digest");
    let dummy_sibling_hash = delivery_entry_hash(&dummy_payload).expect("dummy entry hash");

    let ecdh_ss = [0x71u8; 32];
    let ephemeral_key = [0x72u8; 32];
    let cmx = [0x73u8; 32];
    let note_key_alice = derive_bound_hybrid_note_key(
        &POC_GENESIS,
        &parsed_short.diversifier,
        &parsed_short.pk_d,
        &parsed_short.digest,
        &delivery_payload,
        &ephemeral_key,
        &cmx,
        &ecdh_ss,
        &ss_alice,
    );
    let next_tag_alice = channel_tag(&POC_GENESIS, &ss_alice, 1);

    let payment_block = chain
        .mine_block(vec![
            BlockAction {
                tx_index: 1,
                action_index: 0,
                opaque_bytes: delivery_payload.to_vec(),
            },
            BlockAction {
                tx_index: 1,
                action_index: 1,
                opaque_bytes: dummy_payload.to_vec(),
            },
        ])
        .expect("mine NU9 equal-length payment discovery bundle");
    AlicePaymentOutput {
        payment_height: payment_block.height,
        first_contact_tag: fc_tag,
        kem_ct,
        hint,
        ss_alice,
        ecdh_ss,
        ephemeral_key,
        cmx,
        delivery_digest,
        dummy_sibling_hash,
        note_key_alice,
        next_tag_alice,
    }
}

#[tokio::test]
async fn end_to_end_ml_kem_768_pki_and_discovery_regtest_poc() {
    let bob = IronwoodWalletIdentity::generate_random().expect("ML-KEM-768 keygen");
    let bob_digest = bob.ek_digest(&POC_GENESIS);
    let mut chain = InMemoryRegtestChain::new(POC_GENESIS);

    let pki = setup_pki_stage(&bob, &mut chain).await;
    let alice = alice_pay_bob(&bob, &pki, &mut chain).await;

    let disc_cfg = DiscoveryConfig::new(POC_GENESIS, POC_ACTIVATION_HEIGHT, 2);
    let mut disc_state = DiscoveryStateMachine::new(disc_cfg);
    disc_state
        .sync_from_source(&chain, 64)
        .expect("sync discovery state from chain");
    let disc_engine = DiscoveryPirEngine::native_p8(POC_GENESIS);
    let disc_host = Arc::new(DiscoveryPirHost::new(disc_engine.clone()));
    disc_host
        .publish_from_state(&mut disc_state)
        .expect("publish native P8 discovery table");
    let (disc_url, disc_task) = spawn_http_server(disc_host.clone().router()).await;

    let mut disc_client =
        DiscoveryPirClient::new_http(disc_url, disc_engine).expect("valid discovery client");
    let disc_map = disc_client.fetch_map().await.expect("fetch discovery map");
    let payment_epoch = disc_map
        .epoch_for_height(alice.payment_height)
        .expect("adaptive span covers payment height")
        .epoch_id;
    let bob_tag = first_contact_tag(&POC_GENESIS, &bob.diversifier, &bob.pk_d, &bob_digest);
    assert_eq!(bob_tag, alice.first_contact_tag);
    let recovered = disc_client
        .query_tag(payment_epoch, bob_tag)
        .await
        .expect("Bob privately queries discovery PIR");
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].kem_ciphertext, alice.kem_ct);
    assert_eq!(recovered[0].hint, alice.hint);
    assert_eq!(recovered[0].height, alice.payment_height);

    let recovered_entry =
        encode_discovery_action(recovered[0].tag, &recovered[0].kem_ciphertext, &recovered[0].hint);
    verify_delivery_entry_against_digest(
        DISCOVERY_ACTION_BYTES,
        recovered[0].action_index,
        &recovered_entry,
        &[alice.dummy_sibling_hash],
        &alice.delivery_digest,
    )
    .expect("Bob authenticates PIR-retrieved delivery entry against txid delivery digest");

    let ss_bob = bob
        .decapsulate(&recovered[0].kem_ciphertext)
        .expect("Bob ML-KEM-768 decapsulate");
    assert_eq!(alice.ss_alice, ss_bob);
    let note_key_bob = derive_bound_hybrid_note_key(
        &POC_GENESIS,
        &bob.diversifier,
        &bob.pk_d,
        &bob_digest,
        &recovered_entry,
        &alice.ephemeral_key,
        &alice.cmx,
        &alice.ecdh_ss,
        &ss_bob,
    );
    assert_eq!(alice.note_key_alice, note_key_bob);
    assert_eq!(alice.next_tag_alice, channel_tag(&POC_GENESIS, &ss_bob, 1));

    // Verify outset direct ML-KEM-768 trial decryption works identically on the same 1,120 B
    // on-chain opaque payload without using Discovery PIR (and ignores the dummy action).
    let (enc_note, sealed_key) = ironwood_pki_discovery::seal_hybrid_note_ciphertext(
        &POC_GENESIS,
        &bob.diversifier,
        &bob.pk_d,
        &bob_digest,
        &recovered_entry,
        &alice.ephemeral_key,
        &alice.cmx,
        &alice.ecdh_ss,
        &alice.ss_alice,
        b"e2e-hybrid-note-plaintext",
    )
    .expect("seal hybrid note ciphertext");
    assert_eq!(sealed_key, alice.note_key_alice);
    let dummy_payload =
        ironwood_pki_discovery::dummy_ml_kem_opaque_payload_1120().expect("dummy 1120 payload");
    let bundle = [
        ironwood_pki_discovery::OpaqueActionCiphertext {
            opaque_payload: &recovered_entry,
            ephemeral_key: alice.ephemeral_key,
            cmx: alice.cmx,
            ecdh_shared_secret: alice.ecdh_ss,
            enc_ciphertext: &enc_note,
        },
        ironwood_pki_discovery::OpaqueActionCiphertext {
            opaque_payload: &dummy_payload,
            ephemeral_key: [0x11u8; 32],
            cmx: [0x22u8; 32],
            ecdh_shared_secret: [0x33u8; 32],
            enc_ciphertext: &[0x99u8; 580],
        },
    ];
    let direct_hits = bob.trial_decrypt_bundle(&POC_GENESIS, &bundle);
    assert_eq!(direct_hits.len(), 1);
    assert_eq!(direct_hits[0].action_index, 0);
    assert_eq!(direct_hits[0].note.plaintext, b"e2e-hybrid-note-plaintext");
    assert_eq!(direct_hits[0].note.kem_shared_secret, alice.ss_alice);
    assert_eq!(direct_hits[0].note.note_key, alice.note_key_alice);

    pki.pki_task.abort();
    disc_task.abort();
}
