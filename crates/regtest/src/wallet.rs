//! Test wallets keep only their latest change note. Rebuild a witness from the
//! canonical regtest commitments each time. This also handles shuffled output positions.
use crate::hybrid::{Recipient, Secrets, VALUE, Wallet};
use crate::{
    node::{ACTIVATION, Node, bytes},
    transaction::{self, Signed, VERSION},
};
use anyhow::{Context, Result, ensure};
use incrementalmerkletree::{Hashable, Level};
use ironwood_pki_protocol::zip317_delivery_logical_actions;
use ironwood_pki_protocol::{DiscoveryTag, KemDerivationScope};
use orchard::{
    Anchor, Note,
    builder::{Builder, BundleType},
    keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey},
    note::ExtractedNoteCommitment,
    tree::{MerkleHashOrchard as Tree, MerklePath},
    value::NoteValue,
};

#[derive(Clone)]
pub struct Purse {
    key: SpendingKey,
    note: Note,
}

pub struct Spend {
    pub tx: Signed,
    pub change: Note,
    pub sent: Vec<Secrets>,
}

fn builder(n: u8, anchor: Anchor) -> Result<Builder> {
    Ok(Builder::new(
        BundleType::Transactional {
            bundle_required: true,
            pad_to_minimum: Some(n),
        },
        VERSION,
        VERSION.default_flags(),
        anchor,
    )?)
}

pub fn path(mut layer: Vec<Tree>, mut index: usize) -> Result<MerklePath> {
    ensure!(index < layer.len());
    let pos = u32::try_from(index)?;
    let mut siblings = [Tree::empty_leaf(); 32];
    for (level, sibling) in siblings.iter_mut().enumerate() {
        let height = Level::from(level as u8);
        if layer.len() % 2 == 1 {
            layer.push(Tree::empty_root(height));
        }
        *sibling = layer[index ^ 1];
        layer = layer
            .chunks_exact(2)
            .map(|p| Tree::combine(height, &p[0], &p[1]))
            .collect();
        index /= 2;
    }
    Ok(MerklePath::from_parts(pos, siblings))
}

impl Purse {
    pub async fn shield(node: &Node, coin_height: u32) -> Result<Self> {
        let key = Option::<SpendingKey>::from(SpendingKey::from_bytes(rand::random()))
            .context("spending key")?;
        Self::shield_to(node, coin_height, key).await
    }

    /// Fund a wallet-derived key from a mature regtest coinbase.
    pub async fn shield_to(node: &Node, coin_height: u32, key: SpendingKey) -> Result<Self> {
        let coin = node.coin(coin_height).await?;
        let fvk = FullViewingKey::from(&key);
        let address = fvk.address_at(0u32, Scope::Internal);
        let mut b = builder(1, Anchor::empty_tree())?;
        b.add_output(
            None,
            address,
            NoteValue::from_raw(u64::try_from(coin.value - 2000)?),
            [0; 512],
        )?;
        let (b, _) = b.build::<i64>(rand::rng())?.context("shielding bundle")?;
        let (note, _, _) = b
            .decrypt_output_with_key(0, &fvk.to_ivk(Scope::Internal))
            .context("shield note")?;
        let actions = transaction::actions(&b);
        let expiry = node.tip().await? + 40;
        let tx = tokio::task::spawn_blocking(move || {
            transaction::sign(b, Some(&coin), &[], &actions, &[], expiry)
        })
        .await??;
        node.broadcast(&tx).await?;
        node.confirm(&tx).await?;
        Ok(Self { key, note })
    }

    pub fn note(&self) -> Note {
        self.note
    }

    async fn witness(&self, node: &Node, tip: u32) -> Result<MerklePath> {
        let mut leaves = Vec::new();
        let wanted = ExtractedNoteCommitment::from(self.note.commitment()).to_bytes();
        let mut pos = None;
        for height in ACTIVATION..=tip {
            let block = node.block(height).await?;
            for tx in block["tx"].as_array().context("block tx array")? {
                if let Some(actions) = tx["ironwood"]["actions"].as_array() {
                    for a in actions {
                        let cmx = bytes(&a["cmx"])?;
                        if cmx == wanted {
                            pos = Some(leaves.len());
                        }
                        leaves.push(
                            Option::<Tree>::from(Tree::from_bytes(&cmx)).context("commitment")?,
                        );
                    }
                }
            }
        }
        path(leaves, pos.context("change note off chain")?)
    }

    pub async fn spend(&self, node: &Node, entries: Vec<Vec<u8>>) -> Result<Spend> {
        self.build(node, entries, None).await
    }

    pub fn identity(&self, node: &Node, index: u32) -> Result<Wallet> {
        Wallet::restore(
            *self.key.to_bytes(),
            &node.genesis,
            KemDerivationScope::External,
            index,
        )
    }

    pub async fn pay(
        &self,
        node: &Node,
        to: &Recipient,
        tags: &[DiscoveryTag],
        padding: Vec<u8>,
    ) -> Result<Spend> {
        ensure!(!tags.is_empty() && tags.len() <= 10 && padding.len() == 1120);
        let mut entries = vec![Vec::new(); tags.len()];
        entries.push(padding);
        self.build(node, entries, Some((to, tags))).await
    }

    async fn build(
        &self,
        node: &Node,
        mut entries: Vec<Vec<u8>>,
        pay: Option<(&Recipient, &[DiscoveryTag])>,
    ) -> Result<Spend> {
        let tip = node.tip().await?;
        let path = self.witness(node, tip).await?;
        let anchor = path.root(self.note.commitment().into());
        let n = u32::try_from(entries.len())?;
        ensure!((1..=16).contains(&n));
        let len = if pay.is_some() {
            1120
        } else {
            u32::try_from(entries[0].len())?
        };
        ensure!((1..=2048).contains(&len));
        let fee = 1000 * u64::from(n + zip317_delivery_logical_actions(n, len));
        let fvk = FullViewingKey::from(&self.key);
        let mut b = builder(n as u8, anchor)?;
        b.add_spend(fvk.clone(), self.note, path)?;
        let count = pay.map_or(0, |(_, tags)| tags.len());
        if let Some((to, _)) = pay {
            for _ in 0..count {
                b.add_output(
                    Some(fvk.to_ovk(Scope::External)),
                    to.address,
                    NoteValue::from_raw(VALUE),
                    [0; 512],
                )?;
            }
        }
        let change_value = self
            .note
            .value()
            .inner()
            .checked_sub(fee + VALUE * count as u64)
            .context("funds")?;
        b.add_output(
            None,
            fvk.address_at(1u32, Scope::Internal),
            NoteValue::from_raw(change_value),
            [0; 512],
        )?;
        let (b, meta) = b.build::<i64>(rand::rng())?.context("spend bundle")?;
        let i = meta.output_action_index(count).context("change index")?;
        let (change, _, _) = b
            .decrypt_output_with_key(i, &fvk.to_ivk(Scope::Internal))
            .context("change note")?;
        let mut actions = transaction::actions(&b);
        let mut sent = Vec::new();
        if let Some((to, tags)) = pay {
            entries.swap(i, count);
            for (output, tag) in tags.iter().enumerate() {
                let index = meta
                    .output_action_index(output)
                    .context("recipient index")?;
                let (note, _, memo) = b
                    .recover_output_with_ovk(index, &fvk.to_ovk(Scope::External))
                    .context("outgoing note")?;
                let (entry, secrets) =
                    to.seal(&node.genesis, *tag, note, &memo, &mut actions[index])?;
                entries[index] = entry;
                sent.push((index, secrets));
            }
            sent.sort_by_key(|(index, _)| *index);
        }
        let ask = SpendAuthorizingKey::from(&self.key);
        let tx = tokio::task::spawn_blocking(move || {
            transaction::sign(b, None, &[ask], &actions, &entries, tip + 40)
        })
        .await??;
        Ok(Spend {
            tx,
            change,
            sent: sent.into_iter().map(|(_, ss)| ss).collect(),
        })
    }

    pub async fn mine(&mut self, node: &Node, spend: Spend) -> Result<u32> {
        node.broadcast(&spend.tx).await?;
        let height = node.confirm(&spend.tx).await?;
        self.note = spend.change;
        Ok(height)
    }
}
