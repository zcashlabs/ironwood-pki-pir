//! All assertions run against mined transactions and loopback HTTP services.
use crate::{
    benefactor::Relay,
    hybrid::{Recipient, Secrets, Wallet, dummy},
    node::{ACTIVATION, Node},
    publisher::{Publisher, anchor},
    transaction::{Hash, Signed},
    wallet::Purse,
};
use anyhow::{Context, Result, ensure};
use ironwood_pki_discovery::{
    DiscoveryError, DiscoveryPirClient, DiscoveryPirEngine, chain::rpc_delivery,
};
use ironwood_pki_pir::{HttpTransport, NativeP8Backend, PirError, PkiPirClient};
use ironwood_pki_protocol::{
    DiscoveryActionOutcome, DiscoveryEntry, DiscoveryTag, KemDerivationScope, ProtocolError,
    ShortReceiver, channel_tag, discovery_row_index, encode_registration_action,
    parse_discovery_action, zip317_registration_bundle_fee_zat,
};
use ironwood_pki_relay::{
    HttpSubmitRequest, HttpSubmitResponse, PowChallenge, encode_ek_base64url, solve_pow_challenge,
};
use reqwest::{Client, StatusCode};
use serde_json::json;
use std::io::{self, Write};

fn wallet(secret: Hash, node: &Node, index: u32) -> Result<Wallet> {
    Wallet::restore(secret, &node.genesis, KemDerivationScope::External, index)
}

fn pki(node: &Node, url: &str) -> Result<PkiPirClient<NativeP8Backend, HttpTransport>> {
    Ok(PkiPirClient::new(
        node.genesis,
        NativeP8Backend::new(node.genesis),
        HttpTransport::new(url)?,
    ))
}

async fn tick(node: &Node, pubsub: &mut Publisher) -> Result<()> {
    let tip = node.tip().await?;
    let height = ACTIVATION + (tip - ACTIVATION).next_multiple_of(4) + 2;
    node.mine(height - tip).await?;
    pubsub.sync(node).await
}

async fn lookup(node: &Node, url: &str, tag: DiscoveryTag) -> Result<Vec<DiscoveryEntry>> {
    let tip = node.tip().await?;
    let hash = node.hash(anchor(tip)?).await?;
    let mut client =
        DiscoveryPirClient::new_http(url, DiscoveryPirEngine::native_p8(node.genesis))?;
    Ok(client.query_verified_tag(0, tag, tip, &hash).await?)
}

async fn reject_changed_delivery(node: &Node, tx: &Signed) -> Result<()> {
    let offset = tx.delivery_offset.context("missing entries")?;
    ensure!(tx.raw[offset] == 253);
    let mut long = tx.raw.clone();
    long[offset + 1..offset + 3].copy_from_slice(&2049u16.to_le_bytes());
    let mut modified = tx.raw.clone();
    modified[offset + 3] ^= 1;
    let mut bad_proof = tx.raw.clone();
    bad_proof[tx.proof_offset..tx.proof_offset + 32].fill(0xff);
    for (bytes, expected) in [
        (bad_proof, "InvalidProof"),
        (long, "DeliveryLength"),
        (modified, "InvalidSpendSignature"),
    ] {
        let error = node
            .call("sendrawtransaction", json!([hex::encode(bytes)]))
            .await
            .err()
            .with_context(|| format!("node accepted transaction, expected {expected}"))?;
        ensure!(
            error.to_string().contains(expected),
            "unexpected rejection {error}"
        );
    }
    ensure!(node.call("getrawmempool", json!([])).await? == json!([]));
    Ok(())
}

async fn payment(
    node: &Node,
    sender: &mut Purse,
    to: &Recipient,
    tag: DiscoveryTag,
    check: bool,
) -> Result<Secrets> {
    let mut spend = sender.pay(node, to, &[tag], dummy()?).await?;
    if check {
        reject_changed_delivery(node, &spend.tx).await?;
    }
    let secrets = spend.sent.pop().context("payment output")?;
    let height = sender.mine(node, spend).await?;
    let block = node.rpc.fetch_block_actions(height).await?;
    ensure!(block.actions.len() == 2);
    ensure!(
        block
            .actions
            .iter()
            .filter(|a| matches!(
                parse_discovery_action(&a.opaque_bytes),
                DiscoveryActionOutcome::Valid(payload) if payload.tag() == tag
            ))
            .count()
            == 1
    );
    Ok(secrets)
}

async fn recover_one(
    node: &Node,
    url: &str,
    recipient: &Wallet,
    tag: DiscoveryTag,
    sent: &Secrets,
) -> Result<Hash> {
    let hits = lookup(node, url, tag).await?;
    ensure!(hits.len() == 1);
    let received = recipient.receive(node, &hits[0]).await?;
    ensure!(received == *sent);
    let mut bad = hits[0].clone();
    bad.hint[0] ^= 1;
    ensure!(recipient.receive(node, &bad).await.is_err());
    Ok(received.kem)
}

async fn onboarding(
    node: &Node,
    url: &str,
    pubs: &mut Publisher,
    sender: &mut Purse,
) -> Result<()> {
    let bob = wallet(rand::random(), node, 0)?;
    let to = Recipient::from_uri(&bob.request()?)?;
    let sent = payment(node, sender, &to, to.first(&node.genesis), true).await?;
    tick(node, pubs).await?;
    ensure!(pubs.registry.total_entries_count() == 0);
    recover_one(node, url, &bob, bob.first(&node.genesis), &sent).await?;
    println!("PASS 1  req-pqek, P8, entry authentication, Pallas + ML-KEM, note commitment");
    Ok(())
}

async fn queue(client: &Client, node: &Node, url: &str, bob: &Wallet) -> Result<HttpSubmitRequest> {
    let digest = bob.identity.ek_digest(&node.genesis);
    let challenge: PowChallenge = client
        .get(format!(
            "{url}/relay/v1/challenge?digest={}",
            digest.to_hex()
        ))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(challenge.digest == digest && challenge.difficulty_bits == 20);
    let nonce = solve_pow_challenge(&challenge, 40_000_000).context("PoW budget")?;
    let request = HttpSubmitRequest {
        ek: encode_ek_base64url(bob.identity.ek()),
        challenge,
        nonce,
    };
    let post = format!("{url}/relay/v1/submit");
    let mut extra = json!(request);
    extra["receiver"] = json!("must reject extra fields");
    ensure!(client.post(&post).json(&extra).send().await?.status() == StatusCode::BAD_REQUEST);
    let response = client.post(&post).json(&request).send().await?;
    ensure!(
        response.status() == StatusCode::ACCEPTED,
        "relay status {}",
        response.status()
    );
    let receipt: HttpSubmitResponse = response.json().await?;
    ensure!(receipt.status == "queued" && receipt.digest == digest);
    Ok(request)
}

async fn registration(
    node: &Node,
    url: &str,
    pubs: &mut Publisher,
    relay: &mut Relay,
) -> Result<(Wallet, Recipient)> {
    let bob = wallet(rand::random(), node, 3)?;
    let second = wallet(rand::random(), node, 4)?;
    let client = Client::new();
    let request = queue(&client, node, url, &bob).await?;
    queue(&client, node, url, &second).await?;
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let height = relay.flush(node).await?.context("no relay batch")?;
    let block = node.block(height).await?;
    let tx = &block["tx"][1];
    let entries = rpc_delivery(&tx["ironwood"])?;
    ensure!(entries.len() == 2 && entries.iter().all(|e| e.starts_with(b"ZKR1")));
    ensure!(
        tx["vin"] == json!([])
            && tx["ironwood"]["valueBalanceZat"] == zip317_registration_bundle_fee_zat(2)
    );
    let duplicate = client
        .post(format!("{url}/relay/v1/submit"))
        .json(&request)
        .send()
        .await?;
    ensure!(duplicate.status().is_client_error());
    node.mine(9).await?;
    pubs.sync(node).await?;
    let tip = node.tip().await?;
    let hash = node.hash(anchor(tip)?).await?;
    ensure!(tip - height + 1 >= 10 && pubs.registry.total_entries_count() == 2);
    let digest = bob.identity.ek_digest(&node.genesis);
    let rank = pubs.registry.lookup_rank(&digest).context("missing key")?;
    ensure!(
        rank == u32::from(digest.as_bytes() > second.identity.ek_digest(&node.genesis).as_bytes())
    );
    let short = bob.identity.short_receiver(&node.genesis, rank);
    let mut self_check = pki(node, url)?;
    ensure!(self_check.lookup_short_receiver(&short, tip, &hash).await? == *bob.identity.ek());
    let qr = short.to_bytes();
    ensure!(qr.len() == 79);
    let parsed = ShortReceiver::from_slice(&qr)?;
    let mut sender = pki(node, url)?;
    let ek = sender.lookup_short_receiver(&parsed, tip, &hash).await?;
    ensure!(sender.stats().pir_queries_count == 1 && ek.digest(&node.genesis) == digest);
    println!(
        "PASS 2  two-key PoW relay batch, shielded fee, 10 confirmations, 79 B, one PKI query"
    );
    Ok((bob, Recipient::from_short(&node.genesis, &parsed, ek)?))
}

async fn channel(
    node: &Node,
    url: &str,
    pubs: &mut Publisher,
    sender: &mut Purse,
    bob: &Wallet,
    to: &Recipient,
) -> Result<()> {
    let first = payment(node, sender, to, to.first(&node.genesis), false).await?;
    let mut sent = vec![first];
    for counter in 1..=2 {
        let tag = channel_tag(&node.genesis, &sent[0].kem, counter);
        sent.push(payment(node, sender, to, tag, false).await?);
    }
    tick(node, pubs).await?;
    let mut tag = bob.first(&node.genesis);
    let mut channel = None;
    let mut next = 0;
    for output in sent {
        let ss = recover_one(node, url, bob, tag, &output).await?;
        next += 1;
        tag = channel_tag(&node.genesis, channel.get_or_insert(ss), next);
    }
    ensure!(next == 3 && lookup(node, url, tag).await?.is_empty());
    println!("PASS 3  recovered tag_0, tag_1, tag_2 with throwaway dummies, next counter 3");
    Ok(())
}

async fn overflow(node: &Node, url: &str, pubs: &mut Publisher, sender: &mut Purse) -> Result<()> {
    let secret = rand::random();
    let mut used = std::collections::HashSet::new();
    for h in ACTIVATION..=node.tip().await? {
        for action in node.rpc.fetch_block_actions(h).await?.actions {
            if let DiscoveryActionOutcome::Valid(payload) =
                parse_discovery_action(&action.opaque_bytes)
            {
                used.insert(discovery_row_index(&node.genesis, 0, payload.tag()));
            }
        }
    }
    // Reserve the random change row too. Only the ten payments can enter the test row.
    let change = dummy()?;
    let DiscoveryActionOutcome::Valid(change_payload) = parse_discovery_action(&change) else {
        anyhow::bail!("dummy payment payload must be 1,120 bytes");
    };
    used.insert(discovery_row_index(&node.genesis, 0, change_payload.tag()));
    let index = (0..128)
        .find(|i| {
            wallet(secret, node, *i).is_ok_and(|w| {
                !used.contains(&discovery_row_index(
                    &node.genesis,
                    0,
                    w.first(&node.genesis),
                ))
            })
        })
        .context("free discovery row")?;
    let mut spend = {
        let bob = wallet(secret, node, index)?;
        let to = Recipient::from_uri(&bob.request()?)?;
        sender
            .pay(node, &to, &[to.first(&node.genesis); 10], change)
            .await?
    };
    let expected = std::mem::take(&mut spend.sent);
    sender.mine(node, spend).await?;
    tick(node, pubs).await?;
    let restored = wallet(secret, node, index)?;
    let tag = restored.first(&node.genesis);
    let hits = lookup(node, url, tag).await?;
    ensure!(hits.len() == 10 && expected.len() == 10 && pubs.discovery.total_overflow_count() == 3);
    let tip = node.tip().await?;
    let mut client =
        DiscoveryPirClient::new_http(url, DiscoveryPirEngine::native_p8(node.genesis))?;
    let map = client
        .fetch_verified_map(tip, &node.hash(anchor(tip)?).await?)
        .await?;
    let extra = client.fetch_overflow(&map.epochs[0]).await?;
    ensure!(
        hits[7..] == extra
            && hits
                .windows(2)
                .all(|p| p[0].action_index < p[1].action_index)
    );
    let secrets: std::collections::HashSet<_> = expected.iter().map(|s| s.kem).collect();
    ensure!(secrets.len() == 10, "repeated encapsulation secret");
    for (hit, secrets) in hits.iter().zip(expected) {
        ensure!(restored.receive(node, hit).await? == secrets);
    }
    println!("PASS 4  account-only restore, 7 P8 + 3 overflow, 10/10 secret and note matches");
    Ok(())
}

async fn register(node: &Node, sender: &mut Purse, bob: &Wallet, pad: bool) -> Result<()> {
    let mut entries = vec![encode_registration_action(bob.identity.ek()).to_vec()];
    if pad {
        entries.push(vec![0; 1188]);
    }
    let spend = sender.spend(node, entries).await?;
    sender.mine(node, spend).await?;
    Ok(())
}

async fn padding_and_rejections(
    node: &Node,
    url: &str,
    pubs: &mut Publisher,
    sender: &mut Purse,
) -> Result<()> {
    let before = pubs.registry.total_entries_count();
    let bob = sender.identity(node, 6)?;
    register(node, sender, &bob, true).await?;
    tick(node, pubs).await?;
    ensure!(pubs.registry.total_entries_count() == before + 1);
    ensure!(
        pubs.registry
            .lookup_rank(&bob.identity.ek_digest(&node.genesis))
            == Some(before)
    );
    println!("PASS 5  one ZKR1 and one non-registration pad add exactly one rank");
    let mut invalid = encode_registration_action(bob.identity.ek());
    invalid[4] = 1;
    invalid[5] = 0x0d;
    let spend = sender.spend(node, vec![invalid.to_vec()]).await?;
    sender.mine(node, spend).await?;
    tick(node, pubs).await?;
    ensure!(pubs.registry.metrics().actions_invalid_fips203_count == 1);
    ensure!(pubs.registry.total_entries_count() == before + 1);
    let old_hash = node.hash(anchor(node.tip().await?)?).await?;
    let tip = node.mine(8).await?;
    let mut client = pki(node, url)?;
    ensure!(matches!(
        client.fetch_verified_map(tip, &old_hash).await,
        Err(PirError::Protocol(ProtocolError::MapFreshnessError { .. }))
    ));
    let discovery = DiscoveryPirClient::new_http(url, DiscoveryPirEngine::native_p8(node.genesis))?;
    ensure!(matches!(
        discovery.fetch_verified_map(tip, &old_hash).await,
        Err(DiscoveryError::IntegrityMismatch {
            context: "discovery map anchor_height outside freshness window"
        })
    ));
    pubs.sync(node).await?;
    println!(
        "PASS 7  bad proof, oversized and modified delivery rejected, invalid modulus skipped, both stale maps rejected"
    );
    Ok(())
}

// The supervisor owns daemon lifetimes. Only loopback ports and cookie paths cross this pipe.
async fn transition(name: &str) -> Result<Node> {
    println!("@{name}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let (port, path) = line.trim().split_once(' ').context("supervisor stopped")?;
    Node::connect(port.parse()?, path.as_ref()).await
}

async fn fork_data(node: &Node, sender: &mut Purse) -> Result<Wallet> {
    let bob = wallet(rand::random(), node, 10)?;
    register(node, sender, &bob, false).await?;
    let to = Recipient::from_uri(&bob.request()?)?;
    payment(node, sender, &to, to.first(&node.genesis), false).await?;
    Ok(bob)
}

async fn reorg(node: &Node, url: &str, pubs: &mut Publisher, sender: &mut Purse) -> Result<()> {
    let base = node.tip().await?;
    let count = pubs.registry.total_entries_count();
    let payments = pubs.discovery.total_entries_count();
    let mut alternate = sender.clone();
    let peer = transition("PREFIX").await?;
    ensure!(peer.hash(base).await? == node.hash(base).await?);
    let orphan = fork_data(node, sender).await?;
    tick(node, pubs).await?;
    let lost_hash = pubs.discovery.running_hash();
    let lost = orphan.identity.ek_digest(&node.genesis);
    ensure!(pubs.registry.lookup_rank(&lost) == Some(count));
    ensure!(pubs.discovery.total_entries_count() == payments + 2);
    let winner = transition("WINNER").await?;
    let won = fork_data(&winner, &mut alternate).await?;
    winner.mine(10).await?;
    let recovered = transition("REPLAY").await?;
    ensure!(pubs.rewind(&recovered).await? == Some(base));
    ensure!(pubs.registry.is_catching_up() && pubs.discovery.is_catching_up());
    ensure!(
        pubs.registry.total_entries_count() == count
            && pubs.discovery.total_entries_count() == payments
    );
    for route in ["registry", "discovery"] {
        ensure!(
            reqwest::get(format!("{url}/{route}/v1/map"))
                .await?
                .status()
                == StatusCode::SERVICE_UNAVAILABLE
        );
    }
    pubs.sync(&recovered).await?;
    ensure!(pubs.registry.lookup_rank(&lost).is_none());
    ensure!(
        pubs.registry
            .lookup_rank(&won.identity.ek_digest(&node.genesis))
            == Some(count)
    );
    ensure!(pubs.discovery.running_hash() != lost_hash);
    ensure!(
        lookup(&recovered, url, orphan.first(&node.genesis))
            .await?
            .is_empty()
    );
    ensure!(
        lookup(&recovered, url, won.first(&node.genesis))
            .await?
            .len()
            == 1
    );
    let mut fresh = Publisher::new(winner.genesis)?;
    fresh.sync(&winner).await?;
    pubs.compare(&fresh)?;
    let fresh_url = crate::serve(fresh.router()).await?;
    for route in ["registry", "discovery"] {
        let map = |addr: &str| format!("{addr}/{route}/v1/map");
        let a = reqwest::get(map(url))
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        let b = reqwest::get(map(&fresh_url))
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        ensure!(a == b, "fork map mismatch for {route}");
    }
    println!(
        "PASS 6  P2P reorg at {base}, both HTTP 503, canonical maps, tables and overflow byte-identical"
    );
    Ok(())
}

pub async fn run(node: &Node, url: &str, pubs: &mut Publisher, relay: &mut Relay) -> Result<()> {
    let mut sender = Purse::shield(node, 2).await?;
    onboarding(node, url, pubs, &mut sender).await?;
    let (bob, to) = registration(node, url, pubs, relay).await?;
    channel(node, url, pubs, &mut sender, &bob, &to).await?;
    overflow(node, url, pubs, &mut sender).await?;
    padding_and_rejections(node, url, pubs, &mut sender).await?;
    reorg(node, url, pubs, &mut sender).await
}
