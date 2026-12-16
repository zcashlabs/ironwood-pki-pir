//! Minimal ZIP 248 encoder for the two regtest transaction shapes. Shield a mature
//! OP_TRUE coinbase, then spend Ironwood notes with a delivery bundle and no transparent IO.
use anyhow::{Result, ensure};
use ironwood_pki_protocol::ironwood_delivery_digest_from_entries;
use orchard::{
    builder::UnauthorizedBundle, bundle::BundleVersion, circuit::ProvingKey,
    keys::SpendAuthorizingKey,
};
use std::sync::LazyLock;

pub type Hash = [u8; 32];
pub const VERSION: BundleVersion = BundleVersion::ironwood_v3();
pub const BRANCH: u32 = 0x3d9f4c21;
static PROVER: LazyLock<ProvingKey> =
    LazyLock::new(|| ProvingKey::build(VERSION.circuit_version()));

pub struct Coinbase {
    pub txid: Hash,
    pub value: i64,
}

pub struct Signed {
    pub raw: Vec<u8>,
    pub txid: String,
    pub delivery_offset: Option<usize>,
    pub proof_offset: usize,
}

fn hash(personal: &[u8], parts: &[&[u8]]) -> Hash {
    let mut h = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(personal)
        .to_state();
    for part in parts {
        h.update(part);
    }
    h.finalize().as_bytes().try_into().unwrap()
}

fn compact(dst: &mut Vec<u8>, n: usize) {
    match n {
        0..=252 => dst.push(n as u8),
        253..=65535 => {
            dst.push(253);
            dst.extend((n as u16).to_le_bytes());
        }
        _ => {
            dst.push(254);
            dst.extend(u32::try_from(n).expect("bounded bundle").to_le_bytes());
        }
    }
}

fn bundle(dst: &mut Vec<u8>, id: [u8; 2], body: &[u8]) {
    dst.extend(id);
    compact(dst, body.len());
    dst.extend(body);
}

fn transparent(coin: &Coinbase, effects: &mut Vec<u8>, digests: &mut Vec<u8>) {
    let mut body = vec![1];
    body.extend(coin.txid);
    body.extend(0u32.to_le_bytes());
    body.extend(u32::MAX.to_le_bytes());
    body.extend([0; 7]); // No outputs, PQ inputs or PQ outputs. Zero lock time.
    bundle(effects, [0, 0], &body);
    digests.extend([0, 0]);
    digests.extend(hash(
        b"ZTxIdTranspaH_v7",
        &[
            &hash(b"ZTxIdPrevoutHash", &[&body[1..37]]),
            &hash(b"ZTxIdSequencHash", &[&body[37..41]]),
            &hash(b"ZTxIdOutputsHash", &[]),
            &hash(b"ZTxIdPqTrnspHash", &[&[0, 0]]),
            &[0; 4],
        ],
    ));
}

pub fn actions(b: &UnauthorizedBundle<i64>) -> Vec<[u8; 820]> {
    b.actions()
        .iter()
        .map(|action| {
            let encrypted = action.encrypted_note();
            let mut a = [0; 820];
            a[..32].copy_from_slice(&action.cv_net().to_bytes());
            a[32..64].copy_from_slice(&action.nullifier().to_bytes());
            a[64..96].copy_from_slice(&<[u8; 32]>::from(action.rk()));
            a[96..128].copy_from_slice(&action.cmx().to_bytes());
            a[128..160].copy_from_slice(&encrypted.epk_bytes);
            a[160..740].copy_from_slice(&encrypted.enc_ciphertext.0);
            a[740..].copy_from_slice(&encrypted.out_ciphertext);
            a
        })
        .collect()
}

fn effects_hash(actions: &[[u8; 820]], flags: u8, entries: &[Vec<u8>]) -> Result<Hash> {
    let (mut small, mut memos, mut rest) = (Vec::new(), Vec::new(), Vec::new());
    for a in actions {
        small.extend_from_slice(&a[32..64]);
        small.extend_from_slice(&a[96..212]);
        memos.extend_from_slice(&a[212..724]);
        rest.extend_from_slice(&a[..32]);
        rest.extend_from_slice(&a[64..96]);
        rest.extend_from_slice(&a[724..]);
    }
    let mut body = Vec::new();
    body.extend(hash(b"ZTxIdIrnActCH_v6", &[&small]));
    body.extend(hash(b"ZTxIdIrnActMH_v6", &[&memos]));
    body.extend(hash(b"ZTxIdIrnActNH_v6", &[&rest]));
    body.push(flags);
    if let Some(first) = entries.first() {
        ensure!(entries.len() == actions.len());
        let refs = entries.iter().map(Vec::as_slice).collect::<Vec<_>>();
        body.extend(ironwood_delivery_digest_from_entries(
            first.len() as u32,
            &refs,
        )?);
    }
    Ok(hash(b"ZTxIdIronwd_Hash", &[&body]))
}

fn sighash(txid: Hash, coin: Option<&Coinbase>, id: [u8; 2], index: Option<u16>) -> Hash {
    let amounts = coin.map(|c| c.value.to_le_bytes());
    let script: &[u8] = if coin.is_some() { &[1, 0x51] } else { &[] };
    let context = index.map(u16::to_le_bytes);
    hash(
        b"ZcashSigHash_v7_",
        &[
            &[0],
            &txid,
            &hash(
                b"ZTxTrAmountsHash",
                &[amounts.as_ref().map_or(&[], |a| a.as_slice())],
            ),
            &hash(b"ZTxTrScriptsHash", &[script]),
            &hash(b"ZTxPqSpentOutHsh", &[]),
            &id,
            context.as_ref().map_or(&[], |a| a.as_slice()),
        ],
    )
}

pub fn sign(
    b: UnauthorizedBundle<i64>,
    coin: Option<&Coinbase>,
    keys: &[SpendAuthorizingKey],
    actions: &[[u8; 820]],
    entries: &[Vec<u8>],
    expiry: u32,
) -> Result<Signed> {
    ensure!(actions.len() == b.actions().len() && (1..=330).contains(&actions.len()));
    let id = [4, if entries.is_empty() { 0 } else { 2 }];
    let flags = b.flags().to_byte(VERSION).unwrap();
    let balance = *b.value_balance();
    let fee = balance.checked_add(coin.map_or(0, |c| c.value)).unwrap();
    ensure!(fee > 0 && balance != 0);
    let mut raw = Vec::new();
    for word in [0x80000007, 0x8787a320, BRANCH, expiry] {
        raw.extend(word.to_le_bytes());
    }
    let header = hash(b"ZTxIdHeadersH_v7", &[&raw]);
    let map_count = 1 + u8::from(coin.is_some());
    raw.push(map_count + 1);
    if let Some(c) = coin {
        raw.extend([0, 0]);
        raw.extend(c.value.to_le_bytes());
    }
    raw.extend(id);
    raw.extend(balance.to_le_bytes());
    raw.extend([5, 0]);
    raw.extend((-fee).to_le_bytes());
    let deltas = hash(b"ZTxIdVPDeltaHash", &[&raw[17..]]);
    raw.push(map_count);
    let mut digests = Vec::new();
    if let Some(c) = coin {
        transparent(c, &mut raw, &mut digests);
    }
    let mut body = Vec::new();
    compact(&mut body, actions.len());
    body.extend_from_slice(actions.as_flattened());
    body.push(flags);
    let offset = body.len();
    if let Some(first) = entries.first() {
        compact(&mut body, first.len());
        for entry in entries {
            body.extend(entry);
        }
    }
    bundle(&mut raw, id, &body);
    let delivery_offset = entries.first().map(|_| raw.len() - body.len() + offset);
    digests.extend(id);
    digests.extend(effects_hash(actions, flags, entries)?);
    let mut personal = *b"ZcashTxHash_0000";
    personal[12..].copy_from_slice(&BRANCH.to_le_bytes());
    let txid = hash(
        &personal,
        &[&header, &deltas, &hash(b"ZTxIdEffBnd_Hash", &[&digests])],
    );
    let spends = (0..actions.len())
        .map(|i| sighash(txid, coin, id, Some(i as u16)))
        .collect::<Vec<_>>();
    let binding = sighash(txid, coin, id, None);
    let signed = b
        .create_proof(&PROVER, rand::rng())?
        .apply_signatures_with_sighashes(rand::rng(), &spends, binding, keys)?;
    raw.push(map_count);
    if coin.is_some() {
        bundle(&mut raw, [0, 0], &[1, 0, 0]);
    }
    let mut auth = signed.anchor().to_bytes().to_vec();
    let proof = signed.authorization().proof().as_ref();
    compact(&mut auth, proof.len());
    let proof_in_auth = auth.len();
    auth.extend(proof);
    for a in signed.actions() {
        auth.extend([1, 0]);
        auth.extend(<[u8; 64]>::from(a.authorization()));
    }
    auth.extend([1, 0]);
    auth.extend(<[u8; 64]>::from(signed.authorization().binding_signature()));
    bundle(&mut raw, id, &auth);
    let proof_offset = raw.len() - auth.len() + proof_in_auth;
    let mut display = txid;
    display.reverse();
    Ok(Signed {
        raw,
        txid: hex::encode(display),
        delivery_offset,
        proof_offset,
    })
}

#[test]
fn compact_size_boundaries() {
    for (len, expected) in [
        (252, &[252][..]),
        (253, &[253, 253, 0]),
        (2048, &[253, 0, 8]),
        (65535, &[253, 255, 255]),
        (65536, &[254, 0, 0, 1, 0]),
    ] {
        let mut bytes = Vec::new();
        compact(&mut bytes, len);
        assert_eq!(bytes, expected);
    }
}

#[test]
fn effects_require_one_equal_length_entry_per_action() {
    let actions = [[0; 820]; 2];
    let standard = effects_hash(&actions, 3, &[]).unwrap();
    let delivery = effects_hash(&actions, 3, &[vec![1], vec![2]]).unwrap();
    assert_ne!(standard, delivery);
    assert_ne!(
        delivery,
        effects_hash(&actions, 3, &[vec![2], vec![1]]).unwrap()
    );
    assert!(effects_hash(&actions, 3, &[vec![1]]).is_err());
    assert!(effects_hash(&actions, 3, &[vec![1], vec![2, 3]]).is_err());
}
