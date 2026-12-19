//! NU9 Payment Discovery wire types, tag derivation, row addressing, and `8,192 B` PIR row codec
//! riding on *Opaque Action Payloads for Ironwood* (`kem_ct(1,088) || tag(16) || hint(16)`).

use std::fmt;

use blake2b_simd::Params as Blake2bParams;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::{Digest, Sha256};

use crate::constants::{
    CHANNEL_TAG_DOMAIN, DISCOVERY_ACTION_BYTES, DISCOVERY_COORD_BYTES, DISCOVERY_ENTRY_BYTES,
    DISCOVERY_HINT_BYTES, DISCOVERY_METADATA_BYTES, DISCOVERY_OVERFLOW_BYTES_MAX,
    DISCOVERY_PROTOCOL_ID, DISCOVERY_ROW_DOMAIN, DISCOVERY_ROW_ENTRIES_BYTES,
    DISCOVERY_ROW_ENTRIES_COUNT_MAX, DISCOVERY_ROW_PADDING_BYTES, DISCOVERY_SESSION_ID_DOMAIN,
    DISCOVERY_SPAN_BLOCKS_MAX, DISCOVERY_SPAN_ENTRIES_HARD_MAX, DISCOVERY_SPAN_ENTRIES_TARGET,
    DISCOVERY_TAG_BYTES, DIVERSIFIER_BYTES, FIRST_CONTACT_TAG_DOMAIN, KEM_CIPHERTEXT_BYTES,
    KEM_KEY_DERIVATION_PERSONALIZATION, KEM_ROOT_DERIVATION_PERSONALIZATION,
    KEM_SHARED_SECRET_BYTES, PK_D_BYTES, ROW_BYTES, TABLE_BYTES, TABLE_ROWS_COUNT,
};
use crate::error::ProtocolError;
use crate::math::u32_to_usize;
use crate::types::{KeyDigest, SessionId};

/// 16-byte (`128`-bit) discovery tag carried in `ZKD1` actions and indexed into Discovery PIR rows.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DiscoveryTag([u8; DISCOVERY_TAG_BYTES as usize]);

impl DiscoveryTag {
    /// Wraps raw 16-byte discovery tag bytes.
    #[inline]
    pub fn from_bytes(bytes: [u8; DISCOVERY_TAG_BYTES as usize]) -> Self {
        const { assert!(DISCOVERY_TAG_BYTES == 16) };
        assert!(bytes.len() == u32_to_usize(DISCOVERY_TAG_BYTES));
        Self(bytes)
    }

    /// Parses a `DiscoveryTag` from an untrusted byte slice of length 16.
    pub fn from_slice(slice: &[u8]) -> Result<Self, ProtocolError> {
        let expected = u32_to_usize(DISCOVERY_TAG_BYTES);
        if slice.len() != expected {
            return Err(ProtocolError::InvalidLength {
                context: "DiscoveryTag",
                expected_bytes: DISCOVERY_TAG_BYTES,
                actual_bytes: slice.len() as u64,
            });
        }
        let mut bytes = [0u8; DISCOVERY_TAG_BYTES as usize];
        bytes.copy_from_slice(slice);
        assert!(bytes.len() == expected);
        assert!(bytes == slice);
        Ok(Self(bytes))
    }

    /// Returns the underlying 16-byte tag array.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; DISCOVERY_TAG_BYTES as usize] {
        &self.0
    }

    /// Returns `true` iff all 16 bytes of the tag are zero.
    #[inline]
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }

    /// Encodes the tag as a canonical 32-character lowercase hexadecimal string.
    pub fn to_hex(&self) -> String {
        let encoded = hex::encode(self.0);
        assert!(encoded.len() == u32_to_usize(DISCOVERY_TAG_BYTES * 2));
        assert!(encoded.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        encoded
    }

    /// Decodes a canonical 32-character lowercase hexadecimal string into a `DiscoveryTag`.
    pub fn from_hex(input: &str) -> Result<Self, ProtocolError> {
        let expected_chars = u32_to_usize(DISCOVERY_TAG_BYTES * 2);
        if input.len() != expected_chars {
            return Err(ProtocolError::InvalidHex {
                context: "DiscoveryTag",
            });
        }
        let is_lower_hex = input
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !is_lower_hex {
            return Err(ProtocolError::InvalidHex {
                context: "DiscoveryTag",
            });
        }
        let mut bytes = [0u8; DISCOVERY_TAG_BYTES as usize];
        hex::decode_to_slice(input, &mut bytes).map_err(|_| ProtocolError::InvalidHex {
            context: "DiscoveryTag",
        })?;
        assert!(bytes.len() == u32_to_usize(DISCOVERY_TAG_BYTES));
        Ok(Self(bytes))
    }
}

impl fmt::Debug for DiscoveryTag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "DiscoveryTag({})", self.to_hex())
    }
}

impl fmt::Display for DiscoveryTag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

impl Serialize for DiscoveryTag {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for DiscoveryTag {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct TagVisitor;
        impl de::Visitor<'_> for TagVisitor {
            type Value = DiscoveryTag;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a 32-character lowercase hexadecimal discovery tag")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                DiscoveryTag::from_hex(value).map_err(E::custom)
            }
        }
        deserializer.deserialize_str(TagVisitor)
    }
}

/// Derives the first-contact payment discovery tag binding off-chain Ironwood receiver
/// `(diversifier, pk_d)` together with `genesis_hash` and `ek_digest` (ZIP-XXXX §7.3 #1).
///
/// Binding off-chain `(d, pk_d)` prevents chain observers holding public on-chain `ek` values
/// from computing a recipient's discovery tag and surveilling first-contact payments.
pub fn first_contact_tag(
    genesis_hash: &[u8; 32],
    diversifier: &[u8; DIVERSIFIER_BYTES as usize],
    pk_d: &[u8; PK_D_BYTES as usize],
    ek_digest: &KeyDigest,
) -> DiscoveryTag {
    assert!(FIRST_CONTACT_TAG_DOMAIN.ends_with(b"\0"));
    assert!(diversifier.len() == u32_to_usize(DIVERSIFIER_BYTES));

    let mut hasher = Sha256::new();
    hasher.update(FIRST_CONTACT_TAG_DOMAIN);
    hasher.update(genesis_hash);
    hasher.update(diversifier);
    hasher.update(pk_d);
    hasher.update(ek_digest.as_bytes());
    let hash: [u8; 32] = hasher.finalize().into();

    let mut tag = [0u8; DISCOVERY_TAG_BYTES as usize];
    tag.copy_from_slice(&hash[0..u32_to_usize(DISCOVERY_TAG_BYTES)]);
    assert!(tag.len() == u32_to_usize(DISCOVERY_TAG_BYTES));
    DiscoveryTag::from_bytes(tag)
}

/// Derives a subsequent bilateral channel discovery tag from an established ML-KEM shared secret
/// and monotonic per-channel `counter`.
pub fn channel_tag(
    genesis_hash: &[u8; 32],
    shared_secret: &[u8; KEM_SHARED_SECRET_BYTES as usize],
    counter: u64,
) -> DiscoveryTag {
    assert!(CHANNEL_TAG_DOMAIN.ends_with(b"\0"));
    assert!(shared_secret.len() == u32_to_usize(KEM_SHARED_SECRET_BYTES));

    let mut hasher = Sha256::new();
    hasher.update(CHANNEL_TAG_DOMAIN);
    hasher.update(genesis_hash);
    hasher.update(shared_secret);
    hasher.update(counter.to_le_bytes());
    let hash: [u8; 32] = hasher.finalize().into();

    let mut tag = [0u8; DISCOVERY_TAG_BYTES as usize];
    tag.copy_from_slice(&hash[0..u32_to_usize(DISCOVERY_TAG_BYTES)]);
    assert!(tag.len() == u32_to_usize(DISCOVERY_TAG_BYTES));
    DiscoveryTag::from_bytes(tag)
}

/// ZIP 32 / ZIP 333 address scope for deterministic per-address ML-KEM-768 keypair derivation.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum KemDerivationScope {
    /// External receiving addresses shared with counterparties.
    External = 0,
    /// Internal change / wallet-private addresses.
    Internal = 1,
}

/// Derives a network-scoped 32-byte account ML-KEM root key from an account's 32-byte Ironwood
/// root secret and `genesis_hash`, ensuring mainnet and testnet never share ML-KEM keypairs.
pub fn derive_account_kem_root(
    account_secret: &[u8; 32],
    genesis_hash: &[u8; 32],
) -> [u8; 32] {
    const { assert!(KEM_ROOT_DERIVATION_PERSONALIZATION.len() == 16) };
    assert!(account_secret.len() == 32);
    let mut state = Blake2bParams::new()
        .hash_length(32)
        .personal(&KEM_ROOT_DERIVATION_PERSONALIZATION)
        .to_state();
    state.update(account_secret);
    state.update(genesis_hash);
    let out: [u8; 32] = state
        .finalize()
        .as_bytes()
        .try_into()
        .expect("BLAKE2b-256 equals 32 bytes");
    assert!(out.len() == 32);
    out
}

/// Deterministically derives the 64-byte FIPS 203 `(d || z)` ML-KEM-768 seed for
/// `(account_kem_root, scope, diversifier_index)` so 24-word seed restoration regenerates
/// every diversified ML-KEM keypair and `first_contact_tag` identically.
pub fn derive_diversified_kem_seed(
    account_kem_root: &[u8; 32],
    scope: KemDerivationScope,
    diversifier_index: u32,
) -> [u8; 64] {
    const { assert!(KEM_KEY_DERIVATION_PERSONALIZATION.len() == 16) };
    assert!(account_kem_root.len() == 32);
    let mut state = Blake2bParams::new()
        .hash_length(64)
        .personal(&KEM_KEY_DERIVATION_PERSONALIZATION)
        .to_state();
    state.update(account_kem_root);
    state.update(&[scope as u8]);
    state.update(&diversifier_index.to_le_bytes());
    let out: [u8; 64] = state
        .finalize()
        .as_bytes()
        .try_into()
        .expect("BLAKE2b-512 equals 64 bytes");
    assert!(out.len() == 64);
    out
}

/// Returns `true` iff an adaptive Discovery PIR span covering inclusive block range
/// `[start_height, end_height]` with `total_indexed_count` (`entries_count + overflow_count`)
/// valid `ZKD1` actions has reached its deterministic count-or-day sealing trigger
/// (`>= 10,000` actions OR `>= 3,456` blocks).
#[inline]
pub fn is_discovery_span_sealed(
    start_height: u32,
    end_height: u32,
    total_indexed_count: u32,
) -> bool {
    const { assert!(DISCOVERY_SPAN_BLOCKS_MAX >= 1) };
    const { assert!(DISCOVERY_SPAN_ENTRIES_TARGET >= 1) };
    assert!(start_height <= end_height);
    assert!(total_indexed_count <= DISCOVERY_SPAN_ENTRIES_HARD_MAX);
    let blocks_count = u64::from(end_height) - u64::from(start_height) + 1;
    assert!(blocks_count <= u64::from(DISCOVERY_SPAN_BLOCKS_MAX));
    total_indexed_count >= DISCOVERY_SPAN_ENTRIES_TARGET
        || blocks_count >= u64::from(DISCOVERY_SPAN_BLOCKS_MAX)
}

/// Maps `(genesis_hash, epoch_id, tag)` deterministically to a PIR row index in `0..4,096`.
pub fn discovery_row_index(genesis_hash: &[u8; 32], epoch_id: u32, tag: DiscoveryTag) -> u32 {
    const { assert!(TABLE_ROWS_COUNT.is_power_of_two()) };
    assert!(DISCOVERY_ROW_DOMAIN.ends_with(b"\0"));

    let mut hasher = Sha256::new();
    hasher.update(DISCOVERY_ROW_DOMAIN);
    hasher.update(genesis_hash);
    hasher.update(epoch_id.to_le_bytes());
    hasher.update(tag.as_bytes());
    let hash: [u8; 32] = hasher.finalize().into();

    let raw = u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]]);
    let row_index = raw % TABLE_ROWS_COUNT;
    assert!(row_index < TABLE_ROWS_COUNT);
    row_index
}

/// Computes the canonical content-addressed `SessionId` for a Discovery PIR span, binding
/// its PIR table bytes (`rows_sha256`), public setup (`public_sha256`), and lossless public
/// overflow list (`overflow_sha256`).
pub fn discovery_session_id(
    genesis_hash: &[u8; 32],
    epoch_id: u32,
    rows_sha256: &[u8; 32],
    public_sha256: &[u8; 32],
    overflow_sha256: &[u8; 32],
) -> SessionId {
    assert!(DISCOVERY_SESSION_ID_DOMAIN.ends_with(b"\0"));
    assert!(!DISCOVERY_PROTOCOL_ID.is_empty());

    let mut hasher = Sha256::new();
    hasher.update(DISCOVERY_SESSION_ID_DOMAIN);
    hasher.update(DISCOVERY_PROTOCOL_ID.as_bytes());
    hasher.update([0u8]);
    hasher.update(genesis_hash);
    hasher.update(epoch_id.to_le_bytes());
    hasher.update(rows_sha256);
    hasher.update(public_sha256);
    hasher.update(overflow_sha256);
    let digest: [u8; 32] = hasher.finalize().into();
    SessionId::from_bytes(digest)
}

/// Zero-copy borrowed view of a valid `1,120`-byte prefix-free discovery opaque payload
/// (`kem_ct(1,088) || tag(16) || hint(16)`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DiscoveryPayloadRef<'a> {
    tag: DiscoveryTag,
    kem_ciphertext: &'a [u8; KEM_CIPHERTEXT_BYTES as usize],
    hint: &'a [u8; DISCOVERY_HINT_BYTES as usize],
}

impl<'a> DiscoveryPayloadRef<'a> {
    /// Returns the 16-byte discovery tag (`payload[1088..1104]`).
    #[inline]
    pub fn tag(&self) -> DiscoveryTag {
        self.tag
    }

    /// Returns the borrowed 1,088-byte ML-KEM-768 ciphertext (`payload[0..1088]`).
    #[inline]
    pub fn kem_ciphertext(&self) -> &'a [u8; KEM_CIPHERTEXT_BYTES as usize] {
        self.kem_ciphertext
    }

    /// Returns the borrowed 16-byte encrypted hint (`payload[1104..1120]`).
    #[inline]
    pub fn hint(&self) -> &'a [u8; DISCOVERY_HINT_BYTES as usize] {
        self.hint
    }

    /// Materializes a `DiscoveryEntry` stamped with canonical chain coordinates
    /// `(height, tx_index, action_index)`.
    pub fn to_entry(&self, height: u32, tx_index: u32, action_index: u32) -> DiscoveryEntry {
        assert!(self.kem_ciphertext.len() == u32_to_usize(KEM_CIPHERTEXT_BYTES));
        assert!(self.hint.len() == u32_to_usize(DISCOVERY_HINT_BYTES));
        DiscoveryEntry {
            tag: self.tag,
            kem_ciphertext: *self.kem_ciphertext,
            hint: *self.hint,
            height,
            tx_index,
            action_index,
        }
    }
}

/// Deterministic outcome of parsing one NU9 Ironwood action's `vOpaquePayloads[i]` as a
/// prefix-free `opaquePayloadLen = 1,120` Payment Discovery payload
/// (`kem_ct(1,088) || tag(16) || hint(16)`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum DiscoveryActionOutcome<'a> {
    /// Length != `DISCOVERY_ACTION_BYTES (1,120)` (e.g., `1,088 B` base ML-KEM or `1,188 B` `ZKR1`): ignore.
    Ignored,
    /// Prefix-free `1,120`-byte `kem_ct(1,088) || tag(16) || hint(16)` discovery opaque payload.
    Valid(DiscoveryPayloadRef<'a>),
}

/// Parses one Ironwood action's `vOpaquePayloads[i]` as a prefix-free `1,120 B` discovery payload
/// (`kem_ct(0..1088) || tag(1088..1104) || hint(1104..1120)`) without allocating.
pub fn parse_discovery_action(opaque_bytes: &[u8]) -> DiscoveryActionOutcome<'_> {
    let expected_len = u32_to_usize(DISCOVERY_ACTION_BYTES);
    if opaque_bytes.len() != expected_len {
        return DiscoveryActionOutcome::Ignored;
    }

    let ct_end = u32_to_usize(KEM_CIPHERTEXT_BYTES);
    let tag_end = ct_end + u32_to_usize(DISCOVERY_TAG_BYTES);
    assert!(tag_end + u32_to_usize(DISCOVERY_HINT_BYTES) == expected_len);

    let kem_ciphertext: &[u8; KEM_CIPHERTEXT_BYTES as usize] = opaque_bytes[0..ct_end]
        .try_into()
        .expect("ciphertext slice equals KEM_CIPHERTEXT_BYTES");
    let mut tag_bytes = [0u8; DISCOVERY_TAG_BYTES as usize];
    tag_bytes.copy_from_slice(&opaque_bytes[ct_end..tag_end]);
    let hint: &[u8; DISCOVERY_HINT_BYTES as usize] = opaque_bytes[tag_end..expected_len]
        .try_into()
        .expect("hint slice equals DISCOVERY_HINT_BYTES");

    assert!(opaque_bytes.len() == expected_len);
    DiscoveryActionOutcome::Valid(DiscoveryPayloadRef {
        tag: DiscoveryTag::from_bytes(tag_bytes),
        kem_ciphertext,
        hint,
    })
}

/// Encodes a prefix-free discovery opaque payload (`kem_ct(1,088) || tag(16) || hint(16)`, `1,120 B`).
pub fn encode_discovery_action(
    tag: DiscoveryTag,
    kem_ciphertext: &[u8; KEM_CIPHERTEXT_BYTES as usize],
    hint: &[u8; DISCOVERY_HINT_BYTES as usize],
) -> [u8; DISCOVERY_ACTION_BYTES as usize] {
    let mut out = [0u8; DISCOVERY_ACTION_BYTES as usize];
    encode_discovery_action_into(tag, kem_ciphertext, hint, &mut out);
    let ct_end = u32_to_usize(KEM_CIPHERTEXT_BYTES);
    let tag_end = ct_end + u32_to_usize(DISCOVERY_TAG_BYTES);
    assert!(out[0..ct_end] == *kem_ciphertext);
    assert!(out[ct_end..tag_end] == *tag.as_bytes());
    assert!(out.len() == u32_to_usize(DISCOVERY_ACTION_BYTES));
    out
}

/// Encodes a prefix-free discovery opaque payload (`kem_ct(1,088) || tag(16) || hint(16)`)
/// directly into a `1,120`-byte output buffer.
pub fn encode_discovery_action_into(
    tag: DiscoveryTag,
    kem_ciphertext: &[u8; KEM_CIPHERTEXT_BYTES as usize],
    hint: &[u8; DISCOVERY_HINT_BYTES as usize],
    out: &mut [u8; DISCOVERY_ACTION_BYTES as usize],
) {
    let ct_end = u32_to_usize(KEM_CIPHERTEXT_BYTES);
    let tag_end = ct_end + u32_to_usize(DISCOVERY_TAG_BYTES);
    let total_len = u32_to_usize(DISCOVERY_ACTION_BYTES);
    assert!(tag_end + u32_to_usize(DISCOVERY_HINT_BYTES) == total_len);

    out[0..ct_end].copy_from_slice(kem_ciphertext);
    out[ct_end..tag_end].copy_from_slice(tag.as_bytes());
    out[tag_end..total_len].copy_from_slice(hint);

    assert!(out[0..ct_end] == *kem_ciphertext);
    assert!(out[ct_end..tag_end] == *tag.as_bytes());
    assert!(out[tag_end..total_len] == *hint);
}

/// Encodes a `1,120`-byte opaque payload with `kem_ct` at bytes `0..1088` and 32 bytes of
/// trailing discovery metadata or random filler at bytes `1088..1120` (used for non-PIR
/// recipients in mixed `1,120`-byte bundles and throwaway dummy outputs).
pub fn encode_opaque_payload_with_filler(
    kem_ciphertext: &[u8; KEM_CIPHERTEXT_BYTES as usize],
    trailing_metadata: &[u8; DISCOVERY_METADATA_BYTES as usize],
) -> [u8; DISCOVERY_ACTION_BYTES as usize] {
    let ct_end = u32_to_usize(KEM_CIPHERTEXT_BYTES);
    let total_len = u32_to_usize(DISCOVERY_ACTION_BYTES);
    assert!(ct_end + u32_to_usize(DISCOVERY_METADATA_BYTES) == total_len);

    let mut out = [0u8; DISCOVERY_ACTION_BYTES as usize];
    out[0..ct_end].copy_from_slice(kem_ciphertext);
    out[ct_end..total_len].copy_from_slice(trailing_metadata);

    assert!(out[0..ct_end] == *kem_ciphertext);
    assert!(out[ct_end..total_len] == *trailing_metadata);
    out
}

/// Fixed `1,132`-byte Discovery PIR entry whose first `1,120` bytes are the verbatim on-chain
/// `vOpaquePayloads[i]` bytes:
/// `kem_ct(1,088) || tag(16) || hint(16) || height(4) || tx_index(4) || action_index(4)`.
#[derive(Clone, Eq, PartialEq)]
pub struct DiscoveryEntry {
    pub tag: DiscoveryTag,
    pub kem_ciphertext: [u8; KEM_CIPHERTEXT_BYTES as usize],
    pub hint: [u8; DISCOVERY_HINT_BYTES as usize],
    pub height: u32,
    pub tx_index: u32,
    pub action_index: u32,
}

impl DiscoveryEntry {
    /// Returns the verbatim `1,120`-byte `vOpaquePayloads[i]` prefix
    /// (`kem_ct(1,088) || tag(16) || hint(16)`).
    pub fn opaque_payload(&self) -> [u8; DISCOVERY_ACTION_BYTES as usize] {
        encode_discovery_action(self.tag, &self.kem_ciphertext, &self.hint)
    }

    /// Returns `true` iff every field of this entry encodes to zero bytes.
    pub fn is_all_zero(&self) -> bool {
        let zero_meta = self.height == 0 && self.tx_index == 0 && self.action_index == 0;
        let zero_payload = self.tag.is_zero()
            && self.hint.iter().all(|&b| b == 0)
            && self.kem_ciphertext.iter().all(|&b| b == 0);
        assert!(self.kem_ciphertext.len() == u32_to_usize(KEM_CIPHERTEXT_BYTES));
        assert!(self.hint.len() == u32_to_usize(DISCOVERY_HINT_BYTES));
        zero_meta && zero_payload
    }

    /// Encodes this entry into a fixed `1,132`-byte slot buffer
    /// (`kem_ct(1,088) || tag(16) || hint(16) || height(4) || tx_index(4) || action_index(4)`).
    pub fn encode_into(&self, out: &mut [u8; DISCOVERY_ENTRY_BYTES as usize]) {
        let ct_end = u32_to_usize(KEM_CIPHERTEXT_BYTES);
        let tag_end = ct_end + u32_to_usize(DISCOVERY_TAG_BYTES);
        let hint_end = tag_end + u32_to_usize(DISCOVERY_HINT_BYTES);
        let coord = u32_to_usize(DISCOVERY_COORD_BYTES);
        let total = u32_to_usize(DISCOVERY_ENTRY_BYTES);
        assert!(hint_end == u32_to_usize(DISCOVERY_ACTION_BYTES));
        assert!(hint_end + coord * 3 == total);

        out[0..ct_end].copy_from_slice(&self.kem_ciphertext);
        out[ct_end..tag_end].copy_from_slice(self.tag.as_bytes());
        out[tag_end..hint_end].copy_from_slice(&self.hint);
        out[hint_end..(hint_end + coord)].copy_from_slice(&self.height.to_le_bytes());
        out[(hint_end + coord)..(hint_end + coord * 2)]
            .copy_from_slice(&self.tx_index.to_le_bytes());
        out[(hint_end + coord * 2)..total].copy_from_slice(&self.action_index.to_le_bytes());

        assert!(out[0..ct_end] == self.kem_ciphertext);
        assert!(out[ct_end..tag_end] == *self.tag.as_bytes());
    }

    /// Encodes this entry into an owned `1,132`-byte array.
    pub fn to_bytes(&self) -> [u8; DISCOVERY_ENTRY_BYTES as usize] {
        let mut out = [0u8; DISCOVERY_ENTRY_BYTES as usize];
        self.encode_into(&mut out);
        let ct_end = u32_to_usize(KEM_CIPHERTEXT_BYTES);
        let tag_end = ct_end + u32_to_usize(DISCOVERY_TAG_BYTES);
        assert!(out.len() == u32_to_usize(DISCOVERY_ENTRY_BYTES));
        assert!(out[0..ct_end] == self.kem_ciphertext);
        assert!(out[ct_end..tag_end] == *self.tag.as_bytes());
        out
    }

    /// Decodes a `1,132`-byte discovery slot buffer into a `DiscoveryEntry`.
    pub fn decode(bytes: &[u8; DISCOVERY_ENTRY_BYTES as usize]) -> Self {
        let ct_end = u32_to_usize(KEM_CIPHERTEXT_BYTES);
        let tag_end = ct_end + u32_to_usize(DISCOVERY_TAG_BYTES);
        let hint_end = tag_end + u32_to_usize(DISCOVERY_HINT_BYTES);
        let coord = u32_to_usize(DISCOVERY_COORD_BYTES);
        let total = u32_to_usize(DISCOVERY_ENTRY_BYTES);
        assert!(bytes.len() == total);
        assert!(hint_end == u32_to_usize(DISCOVERY_ACTION_BYTES));
        assert!(hint_end + coord * 3 == total);

        let mut kem_ciphertext = [0u8; KEM_CIPHERTEXT_BYTES as usize];
        let mut tag_bytes = [0u8; DISCOVERY_TAG_BYTES as usize];
        let mut hint = [0u8; DISCOVERY_HINT_BYTES as usize];
        kem_ciphertext.copy_from_slice(&bytes[0..ct_end]);
        tag_bytes.copy_from_slice(&bytes[ct_end..tag_end]);
        hint.copy_from_slice(&bytes[tag_end..hint_end]);

        let height = u32::from_le_bytes(
            bytes[hint_end..(hint_end + coord)]
                .try_into()
                .expect("height bytes"),
        );
        let tx_index = u32::from_le_bytes(
            bytes[(hint_end + coord)..(hint_end + coord * 2)]
                .try_into()
                .expect("tx_index bytes"),
        );
        let action_index = u32::from_le_bytes(
            bytes[(hint_end + coord * 2)..total]
                .try_into()
                .expect("action_index bytes"),
        );

        Self {
            tag: DiscoveryTag::from_bytes(tag_bytes),
            kem_ciphertext,
            hint,
            height,
            tx_index,
            action_index,
        }
    }
}

impl fmt::Debug for DiscoveryEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DiscoveryEntry")
            .field("tag", &self.tag)
            .field("height", &self.height)
            .field("tx_index", &self.tx_index)
            .field("action_index", &self.action_index)
            .finish()
    }
}

/// Encodes `0..=7` non-zero `DiscoveryEntry` items into a canonical `8,192`-byte discovery PIR
/// row with strict `0x00` padding on unoccupied slots and trailing `268` bytes (`7,924..8,192`).
pub fn encode_discovery_row(
    row_out: &mut [u8; ROW_BYTES as usize],
    entries: &[DiscoveryEntry],
) {
    assert!(entries.len() <= u32_to_usize(DISCOVERY_ROW_ENTRIES_COUNT_MAX));

    // Zero the entire row up front to prevent buffer bleeds.
    row_out.fill(0u8);

    let occupied_slots_count = entries.len() as u32;
    for (slot_idx_usize, entry) in entries.iter().enumerate() {
        assert!(
            !entry.is_all_zero(),
            "occupied discovery entry must not be indistinguishable from an empty zero slot"
        );
        let start = slot_idx_usize * u32_to_usize(DISCOVERY_ENTRY_BYTES);
        let end = start + u32_to_usize(DISCOVERY_ENTRY_BYTES);
        let slot_buf: &mut [u8; DISCOVERY_ENTRY_BYTES as usize] = (&mut row_out[start..end])
            .try_into()
            .expect("slot slice equals DISCOVERY_ENTRY_BYTES");
        entry.encode_into(slot_buf);
    }

    assert!(verify_discovery_row_zero_padding(row_out, occupied_slots_count).is_ok());
}

/// Verifies negative-space strict `0x00` padding on one `8,192`-byte discovery row across all
/// unoccupied slots (`occupied_slots_count..7`) AND trailing `268` bytes (`7,924..8,192`).
pub fn verify_discovery_row_zero_padding(
    row: &[u8; ROW_BYTES as usize],
    occupied_slots_count: u32,
) -> Result<(), ProtocolError> {
    const { assert!(DISCOVERY_ROW_ENTRIES_BYTES + DISCOVERY_ROW_PADDING_BYTES == ROW_BYTES) };
    if occupied_slots_count > DISCOVERY_ROW_ENTRIES_COUNT_MAX {
        return Err(ProtocolError::InvalidDiscoveryRowCount {
            entries_count: occupied_slots_count,
        });
    }

    let zero_start = occupied_slots_count * DISCOVERY_ENTRY_BYTES;
    assert!(zero_start <= DISCOVERY_ROW_ENTRIES_BYTES);

    for byte_offset in zero_start..ROW_BYTES {
        let byte_value = row[u32_to_usize(byte_offset)];
        if byte_value != 0u8 {
            return Err(ProtocolError::NonZeroPadding {
                byte_offset,
                byte_value,
            });
        }
    }
    Ok(())
}

/// Verifies negative-space strict `0x00` padding across an entire 32 MiB Discovery PIR table
/// given the per-row occupancy counts (`0..=7` for each of the `4,096` rows).
pub fn verify_discovery_table_zero_padding(
    table_bytes: &[u8],
    row_counts: &[u8; TABLE_ROWS_COUNT as usize],
) -> Result<(), ProtocolError> {
    if table_bytes.len() != u32_to_usize(TABLE_BYTES) {
        return Err(ProtocolError::InvalidLength {
            context: "Discovery PIR table",
            expected_bytes: TABLE_BYTES,
            actual_bytes: table_bytes.len() as u64,
        });
    }

    let row_len = u32_to_usize(ROW_BYTES);
    assert!(table_bytes.len() == u32_to_usize(TABLE_ROWS_COUNT) * row_len);

    for row_index in 0..TABLE_ROWS_COUNT {
        let start = u32_to_usize(row_index) * row_len;
        let row: &[u8; ROW_BYTES as usize] = table_bytes[start..(start + row_len)]
            .try_into()
            .expect("row slice equals ROW_BYTES");
        let occupied = u32::from(row_counts[u32_to_usize(row_index)]);
        verify_discovery_row_zero_padding(row, occupied)?;
    }

    const { assert!(DISCOVERY_ROW_PADDING_BYTES == 268) };
    Ok(())
}

/// Decoded contents of one verified `8,192`-byte discovery PIR row (`0..=7` contiguous entries).
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct DecodedDiscoveryRow {
    occupied_slots_count: u32,
    entries: [Option<DiscoveryEntry>; DISCOVERY_ROW_ENTRIES_COUNT_MAX as usize],
}

impl DecodedDiscoveryRow {
    /// Returns the number of occupied entries decoded from this discovery row (`0..=7`).
    #[inline]
    pub fn occupied_slots_count(&self) -> u32 {
        assert!(self.occupied_slots_count <= DISCOVERY_ROW_ENTRIES_COUNT_MAX);
        assert!(
            self.entries[u32_to_usize(self.occupied_slots_count)..]
                .iter()
                .all(Option::is_none)
        );
        self.occupied_slots_count
    }

    /// Returns the `slot_index`-th entry if occupied.
    pub fn entry(&self, slot_index: u32) -> Option<&DiscoveryEntry> {
        assert!(self.occupied_slots_count <= DISCOVERY_ROW_ENTRIES_COUNT_MAX);
        if slot_index < self.occupied_slots_count {
            let entry = self.entries[u32_to_usize(slot_index)].as_ref();
            assert!(entry.is_some());
            entry
        } else {
            None
        }
    }

    /// Iterates over all occupied entries in the row.
    pub fn entries_iter(&self) -> impl Iterator<Item = &DiscoveryEntry> {
        let count = u32_to_usize(self.occupied_slots_count);
        assert!(count <= u32_to_usize(DISCOVERY_ROW_ENTRIES_COUNT_MAX));
        assert!(self.entries[count..].iter().all(Option::is_none));
        self.entries[..count].iter().map(|slot| {
            slot.as_ref()
                .expect("every slot below occupied_slots_count must be populated")
        })
    }

    /// Iterates over all occupied entries in the row whose `tag` matches `expected_tag`.
    pub fn matching_entries(
        &self,
        expected_tag: DiscoveryTag,
    ) -> impl Iterator<Item = &DiscoveryEntry> {
        assert!(self.occupied_slots_count <= DISCOVERY_ROW_ENTRIES_COUNT_MAX);
        self.entries_iter().filter(move |entry| entry.tag == expected_tag)
    }
}

/// Decodes a decrypted `8,192`-byte Discovery PIR row, enforcing contiguous slot packing and
/// strict `0x00` negative-space padding on all unoccupied slots and trailing `268` bytes.
pub fn decode_discovery_row(
    row: &[u8; ROW_BYTES as usize],
) -> Result<DecodedDiscoveryRow, ProtocolError> {
    // Always verify mandatory trailing 268-byte pad (`7,924..8,192`) first.
    verify_discovery_row_zero_padding(row, DISCOVERY_ROW_ENTRIES_COUNT_MAX)?;

    let mut entries: [Option<DiscoveryEntry>; DISCOVERY_ROW_ENTRIES_COUNT_MAX as usize] =
        std::array::from_fn(|_| None);
    let mut occupied_slots_count: u32 = 0;

    for slot_index in 0..DISCOVERY_ROW_ENTRIES_COUNT_MAX {
        let start = u32_to_usize(slot_index * DISCOVERY_ENTRY_BYTES);
        let end = start + u32_to_usize(DISCOVERY_ENTRY_BYTES);
        let slot_bytes: &[u8; DISCOVERY_ENTRY_BYTES as usize] = row[start..end]
            .try_into()
            .expect("slot slice equals DISCOVERY_ENTRY_BYTES");

        if slot_bytes.iter().all(|&b| b == 0) {
            // Once an empty slot appears, every remaining slot through byte 8,192 MUST be 0x00.
            verify_discovery_row_zero_padding(row, occupied_slots_count)?;
            break;
        }
        entries[u32_to_usize(occupied_slots_count)] = Some(DiscoveryEntry::decode(slot_bytes));
        occupied_slots_count += 1;
    }

    assert!(occupied_slots_count <= DISCOVERY_ROW_ENTRIES_COUNT_MAX);
    assert!(entries[u32_to_usize(occupied_slots_count)..].iter().all(Option::is_none));
    Ok(DecodedDiscoveryRow {
        occupied_slots_count,
        entries,
    })
}

/// Encodes a span's lossless overflow entries into canonical concatenated `1,132`-byte records.
pub fn encode_discovery_overflow(entries: &[DiscoveryEntry]) -> Vec<u8> {
    let max_entries = u32_to_usize(DISCOVERY_SPAN_ENTRIES_HARD_MAX);
    assert!(entries.len() <= max_entries);
    let entry_len = u32_to_usize(DISCOVERY_ENTRY_BYTES);
    let mut out = vec![0u8; entries.len() * entry_len];
    for (idx, entry) in entries.iter().enumerate() {
        assert!(!entry.is_all_zero());
        let start = idx * entry_len;
        let slot: &mut [u8; DISCOVERY_ENTRY_BYTES as usize] = (&mut out[start..(start + entry_len)])
            .try_into()
            .expect("overflow slot equals DISCOVERY_ENTRY_BYTES");
        entry.encode_into(slot);
    }
    assert!(out.len() <= u32_to_usize(DISCOVERY_OVERFLOW_BYTES_MAX));
    out
}

/// Decodes and validates a span's lossless public overflow payload (`expected_count * 1,132` B),
/// verifying exact length, non-zero entries, inclusive `[start_height, end_height]` bounds, and
/// strict canonical chain order `(height, tx_index, action_index)`.
pub fn decode_discovery_overflow(
    bytes: &[u8],
    expected_count: u32,
    start_height: u32,
    end_height: u32,
) -> Result<Vec<DiscoveryEntry>, ProtocolError> {
    if expected_count > DISCOVERY_SPAN_ENTRIES_HARD_MAX {
        return Err(ProtocolError::InvalidLength {
            context: "Discovery overflow count",
            expected_bytes: DISCOVERY_OVERFLOW_BYTES_MAX,
            actual_bytes: u64::from(expected_count) * u64::from(DISCOVERY_ENTRY_BYTES),
        });
    }
    let expected_bytes = expected_count * DISCOVERY_ENTRY_BYTES;
    if bytes.len() != u32_to_usize(expected_bytes) {
        return Err(ProtocolError::InvalidLength {
            context: "Discovery overflow payload",
            expected_bytes,
            actual_bytes: bytes.len() as u64,
        });
    }
    let entry_len = u32_to_usize(DISCOVERY_ENTRY_BYTES);
    let mut out = Vec::with_capacity(u32_to_usize(expected_count));
    let mut prev_coord: Option<(u32, u32, u32)> = None;
    for idx in 0..u32_to_usize(expected_count) {
        let start = idx * entry_len;
        let slot: &[u8; DISCOVERY_ENTRY_BYTES as usize] = bytes[start..(start + entry_len)]
            .try_into()
            .expect("overflow slice equals DISCOVERY_ENTRY_BYTES");
        let entry = DiscoveryEntry::decode(slot);
        let coord = (entry.height, entry.tx_index, entry.action_index);
        if entry.is_all_zero()
            || entry.height < start_height
            || entry.height > end_height
            || prev_coord.is_some_and(|prev| coord <= prev)
        {
            return Err(ProtocolError::InvalidDeliveryBundle {
                reason: "invalid or non-canonical discovery overflow entry",
            });
        }
        prev_coord = Some(coord);
        out.push(entry);
    }
    assert!(out.len() == u32_to_usize(expected_count));
    Ok(out)
}
