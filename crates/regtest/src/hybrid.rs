//! Regtest Ironwood V3 note encryption. The Halo 2 statement commits to the note,
//! independent of the ciphertext. Replace encryption before signing the final effects.
use crate::{
    node::{Node, bytes},
    transaction::Hash,
};
use anyhow::{Context, Result, bail, ensure};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use group::{
    Group, GroupEncoding,
    ff::{FromUniformBytes, PrimeField},
};
use ironwood_pki_discovery::{
    IronwoodWalletIdentity, chain::rpc_delivery, derive_bound_hybrid_note_key,
    dummy_ml_kem_delivery_ciphertext, ml_kem_encapsulate,
};
use ironwood_pki_protocol::{
    DiscoveryEntry, DiscoveryTag, EncapsulationKey, KemDerivationScope, ShortReceiver,
    delivery_entry_hash, derive_account_kem_root, encode_discovery_action, first_contact_tag,
    verify_delivery_entry_against_digest,
};
use ironwood_pki_relay::PqPaymentRequest;
use orchard::{
    Address, Note, NoteVersion,
    keys::{FullViewingKey, IncomingViewingKey, Scope, SpendingKey},
    note::{ExtractedNoteCommitment, RandomSeed, Rho},
    note_encryption::IronwoodDomain,
    value::NoteValue,
};
use pasta_curves::pallas::{Point, Scalar};
use zcash_address::unified::{self, Container, Encoding, Receiver, Revision, Uitem};
use zcash_note_encryption::Domain;
use zcash_protocol::consensus::NetworkType;
use zcash_spec::PrfExpand;

pub const VALUE: u64 = 10000;
pub struct Wallet {
    pub identity: IronwoodWalletIdentity,
    address: Address,
    ivk: IncomingViewingKey,
}

pub struct Recipient {
    pub address: Address,
    pub ek: EncapsulationKey,
}

#[derive(PartialEq, Eq)]
pub struct Secrets {
    pub kem: Hash,
    key: Hash,
}

fn agree(point: Hash, scalar: Scalar) -> Result<Hash> {
    let p = Option::<Point>::from(Point::from_bytes(&point)).context("invalid Pallas point")?;
    ensure!(!bool::from(p.is_identity()));
    Ok((p * scalar).to_bytes())
}

fn key(
    genesis: &Hash,
    address: Address,
    entry: &[u8],
    ek: &EncapsulationKey,
    fields: &[u8; 64],
    ecdh: &Hash,
    shared: &Hash,
) -> Hash {
    let raw = address.to_raw_address_bytes();
    derive_bound_hybrid_note_key(
        genesis,
        raw[..11].try_into().unwrap(),
        raw[11..].try_into().unwrap(),
        &ek.digest(genesis),
        entry,
        fields[32..].try_into().unwrap(),
        fields[..32].try_into().unwrap(),
        ecdh,
        shared,
    )
}

impl Recipient {
    pub fn from_uri(uri: &str) -> Result<Self> {
        let request = PqPaymentRequest::decode_uri(uri)?;
        let (network, _, ua) = unified::Address::decode(&request.address)?;
        ensure!(network == NetworkType::Regtest);
        let receivers = ua.items();
        let [Receiver::Orchard(raw)] = receivers.as_slice() else {
            bail!("missing receiver")
        };
        Self::new(*raw, request.ek)
    }

    pub fn from_short(genesis: &Hash, short: &ShortReceiver, ek: EncapsulationKey) -> Result<Self> {
        ensure!(short.digest == ek.digest(genesis));
        let raw = short.to_bytes();
        Self::new(raw[..43].try_into()?, ek)
    }

    fn new(raw: [u8; 43], ek: EncapsulationKey) -> Result<Self> {
        let address =
            Option::<Address>::from(Address::from_raw_address_bytes(&raw)).context("recipient")?;
        Ok(Self { address, ek })
    }

    pub fn first(&self, genesis: &Hash) -> DiscoveryTag {
        let raw = self.address.to_raw_address_bytes();
        first_contact_tag(
            genesis,
            raw[..11].try_into().unwrap(),
            raw[11..].try_into().unwrap(),
            &self.ek.digest(genesis),
        )
    }

    pub fn seal(
        &self,
        genesis: &Hash,
        tag: DiscoveryTag,
        note: Note,
        memo: &[u8; 512],
        action: &mut [u8; 820],
    ) -> Result<(Vec<u8>, Secrets)> {
        ensure!(note.recipient() == self.address);
        let (ct, kem) = ml_kem_encapsulate(&self.ek)?;
        // The draft leaves the hint format open. This test wallet authenticates
        // cmx and epk with an empty plaintext under the fresh encapsulation secret.
        let hint = ChaCha20Poly1305::new((&kem).into())
            .encrypt(
                &[0; 12].into(),
                Payload {
                    msg: &[],
                    aad: &action[96..160],
                },
            )
            .map_err(|_| anyhow::anyhow!("hint encryption"))?;
        let entry = encode_discovery_action(tag, &ct, hint.as_slice().try_into()?);
        let esk = Scalar::from_uniform_bytes(
            &PrfExpand::ORCHARD_ESK.with(note.rseed().as_bytes(), &note.rho().to_bytes()),
        );
        let ecdh = agree(self.address.to_raw_address_bytes()[11..].try_into()?, esk)?;
        let key = key(
            genesis,
            self.address,
            &entry,
            &self.ek,
            (&action[96..160]).try_into()?,
            &ecdh,
            &kem,
        );
        let plain = IronwoodDomain::note_plaintext_bytes(&note, memo);
        let encrypted = ChaCha20Poly1305::new((&key).into())
            .encrypt(&[0; 12].into(), plain.0.as_slice())
            .map_err(|_| anyhow::anyhow!("note encryption"))?;
        action[160..740].copy_from_slice(&encrypted);
        // No outgoing recovery key for hybrid outputs in this test wallet.
        rand::fill(&mut action[740..]);
        Ok((entry.to_vec(), Secrets { kem, key }))
    }
}

pub fn dummy() -> Result<Vec<u8>> {
    Ok(encode_discovery_action(
        DiscoveryTag::from_bytes(rand::random()),
        &dummy_ml_kem_delivery_ciphertext()?,
        &rand::random(),
    )
    .to_vec())
}

impl Wallet {
    pub fn restore(
        secret: Hash,
        genesis: &Hash,
        scope: KemDerivationScope,
        index: u32,
    ) -> Result<Self> {
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(secret)).context("account")?;
        let ivk = FullViewingKey::from(&sk).to_ivk(match scope {
            KemDerivationScope::External => Scope::External,
            KemDerivationScope::Internal => Scope::Internal,
        });
        let address = ivk.address_at(index);
        let raw = address.to_raw_address_bytes();
        let identity = IronwoodWalletIdentity::derive_diversified(
            &derive_account_kem_root(&secret, genesis),
            scope,
            index,
            raw[..11].try_into()?,
            raw[11..].try_into()?,
        )?;
        Ok(Self {
            identity,
            address,
            ivk,
        })
    }

    pub fn request(&self) -> Result<String> {
        let ua = unified::Address::try_from_items(
            Revision::R0,
            vec![Uitem::Data(Receiver::Orchard(
                self.address.to_raw_address_bytes(),
            ))],
        )?;
        Ok(
            PqPaymentRequest::new(ua.encode(&NetworkType::Regtest), self.identity.ek().clone())?
                .encode_uri()?,
        )
    }

    pub fn first(&self, genesis: &Hash) -> DiscoveryTag {
        let id = &self.identity;
        first_contact_tag(genesis, &id.diversifier, &id.pk_d, &id.ek_digest(genesis))
    }

    pub async fn receive(&self, node: &Node, e: &DiscoveryEntry) -> Result<Secrets> {
        let (note, secrets) = self.receive_note(node, e).await?;
        ensure!(note.value().inner() == VALUE);
        Ok(secrets)
    }

    /// Return the authenticated, spendable note, including variable-value payments.
    pub async fn receive_note(&self, node: &Node, e: &DiscoveryEntry) -> Result<(Note, Secrets)> {
        let block = node.block(e.height).await?;
        let iw = &block["tx"][e.tx_index as usize]["ironwood"];
        let entries = rpc_delivery(iw)?;
        let i = e.action_index as usize;
        ensure!(i < entries.len());
        let siblings = entries
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, entry)| delivery_entry_hash(entry))
            .collect::<Result<Vec<_>, _>>()?;
        let entry = e.opaque_payload();
        let digest_field = iw
            .get("ironwood_opaque_payloads_digest")
            .or_else(|| iw.get("ironwood_opaque_payload_digest"))
            .or_else(|| iw.get("ironwood_delivery_digest"))
            .context("missing opaque payload digest")?;
        verify_delivery_entry_against_digest(
            1120,
            e.action_index,
            &entry,
            &siblings,
            &bytes(digest_field)?,
        )?;
        let a = &iw["actions"][i];
        let epk = bytes(&a["ephemeralKey"])?;
        let cmx: Hash = bytes(&a["cmx"])?;
        let mut fields = [0; 64];
        fields[..32].copy_from_slice(&cmx);
        fields[32..].copy_from_slice(&epk);
        let kem = self.identity.decapsulate(&e.kem_ciphertext)?;
        ChaCha20Poly1305::new((&kem).into())
            .decrypt(
                &[0; 12].into(),
                Payload {
                    msg: &e.hint,
                    aad: &fields,
                },
            )
            .map_err(|_| anyhow::anyhow!("hint authentication"))?;
        let ivk = Option::<Scalar>::from(Scalar::from_repr(self.ivk.to_bytes()[32..].try_into()?))
            .context("ivk")?;
        let ecdh = agree(epk, ivk)?;
        let key = key(
            &node.genesis,
            self.address,
            &entry,
            self.identity.ek(),
            &fields,
            &ecdh,
            &kem,
        );
        let cipher = bytes::<580>(&a["encCiphertext"])?;
        let plain = ChaCha20Poly1305::new((&key).into())
            .decrypt(&[0; 12].into(), cipher.as_slice())
            .map_err(|_| anyhow::anyhow!("note authentication"))?;
        let rho = Option::<Rho>::from(Rho::from_bytes(&bytes(&a["nullifier"])?)).context("rho")?;
        let seed =
            Option::<RandomSeed>::from(RandomSeed::from_bytes(plain[20..52].try_into()?, &rho))
                .context("rseed")?;
        let value = u64::from_le_bytes(plain[12..20].try_into()?);
        ensure!(plain[0] == 3 && plain[1..12] == self.identity.diversifier);
        let note = Option::<Note>::from(Note::from_parts(
            self.address,
            NoteValue::from_raw(value),
            rho,
            seed,
            NoteVersion::V3,
        ))
        .context("note")?;
        ensure!(ExtractedNoteCommitment::from(note.commitment()).to_bytes() == cmx);
        let esk = IronwoodDomain::derive_esk(&note).context("esk")?;
        ensure!(IronwoodDomain::epk_bytes(&IronwoodDomain::ka_derive_public(&note, &esk)).0 == epk);
        Ok((note, Secrets { kem, key }))
    }
}

#[test]
fn restore_separates_scope_index_and_network() -> Result<()> {
    use KemDerivationScope::{External, Internal};
    let restore = |network, scope, index| Wallet::restore([11; 32], &[network; 32], scope, index);
    let original = restore(1, External, 3)?;
    let uri = original.request()?;
    let receiver = Recipient::from_uri(&uri)?;
    ensure!(receiver.address == original.address && receiver.ek == *original.identity.ek());
    ensure!(restore(1, External, 3)?.request()? == uri);
    for other in [
        restore(1, Internal, 3)?,
        restore(1, External, 4)?,
        restore(2, External, 3)?,
    ] {
        ensure!(other.identity.ek() != original.identity.ek());
    }
    Ok(())
}
