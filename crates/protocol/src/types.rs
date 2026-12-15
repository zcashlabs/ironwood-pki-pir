//! Core cryptographic, address, and session-identity types for ZIP-XXXX.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::constants::{
    DIGEST_BYTES, DIVERSIFIER_BYTES, KEY_BYTES, KEY_DIGEST_DOMAIN, ML_KEM_768_COEFFS_COUNT,
    ML_KEM_768_POLY_BYTES, ML_KEM_MODULUS_Q, PK_D_BYTES, PROTOCOL_ID, RANK_INDEX_BYTES,
    RECEIVER_BYTES, RUNNING_HASH_DOMAIN, SESSION_ID_DOMAIN, SHORT_RECEIVER_BYTES,
};
use crate::error::ProtocolError;
use crate::hex32;
use crate::math::{div_exact_u32, u32_to_usize};
use crate::table::SlotAddress;

/// Computes SHA-256 over an arbitrary byte slice.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const { assert!(DIGEST_BYTES == 32) };
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest: [u8; 32] = hasher.finalize().into();
    assert!(digest.len() == u32_to_usize(DIGEST_BYTES));
    digest
}

/// Returns the genesis `running_hash` before any keys have been ingested (32 zero bytes).
#[inline]
pub fn running_hash_initial() -> [u8; 32] {
    let zero = [0u8; 32];
    assert!(zero.len() == u32_to_usize(DIGEST_BYTES));
    assert!(zero.iter().all(|&b| b == 0));
    zero
}

/// Advances the sequential registry `running_hash` by one newly accepted `KeyDigest`.
///
/// Formula (ZIP-XXXX §4.2):
/// `SHA-256("zcash/ironwood/registry/v1/hash\0" || prev || digest)`.
pub fn running_hash_update(prev: &[u8; 32], digest: &KeyDigest) -> [u8; 32] {
    assert!(RUNNING_HASH_DOMAIN.ends_with(b"\0"));
    assert!(prev.len() == u32_to_usize(DIGEST_BYTES));
    let mut hasher = Sha256::new();
    hasher.update(RUNNING_HASH_DOMAIN);
    hasher.update(prev);
    hasher.update(digest.as_bytes());
    let next: [u8; 32] = hasher.finalize().into();
    assert!(next.len() == u32_to_usize(DIGEST_BYTES));
    next
}

/// Validates an ML-KEM-768 encapsulation key against FIPS 203 §7.2 (modulus check).
///
/// The first 1,152 bytes encode 768 little-endian 12-bit polynomial coefficients (`t_hat`),
/// packed two coefficients per 3 bytes; every coefficient MUST be strictly less than `q = 3,329`.
/// The trailing 32 bytes (`1,152..1,184`) are the public seed `rho` and are unconstrained.
pub fn validate_fips203_ek_bytes(bytes: &[u8; KEY_BYTES as usize]) -> Result<(), ProtocolError> {
    let chunks_count = div_exact_u32(ML_KEM_768_POLY_BYTES, 3);
    assert!(chunks_count * 2 == ML_KEM_768_COEFFS_COUNT);
    assert!(bytes.len() == u32_to_usize(KEY_BYTES));

    for chunk_index in 0..chunks_count {
        let offset = u32_to_usize(chunk_index * 3);
        let b0 = bytes[offset];
        let b1 = bytes[offset + 1];
        let b2 = bytes[offset + 2];

        let c0 = u16::from(b0) | (u16::from(b1 & 0x0f) << 8);
        let c1 = u16::from(b1 >> 4) | (u16::from(b2) << 4);
        assert!(c0 < 4_096);
        assert!(c1 < 4_096);

        if c0 >= ML_KEM_MODULUS_Q {
            return Err(ProtocolError::InvalidMlKemModulus {
                coeff_index: chunk_index * 2,
                coeff_value: c0,
            });
        }
        if c1 >= ML_KEM_MODULUS_Q {
            return Err(ProtocolError::InvalidMlKemModulus {
                coeff_index: chunk_index * 2 + 1,
                coeff_value: c1,
            });
        }
    }
    Ok(())
}

/// Returns `true` iff `bytes` satisfies the FIPS 203 §7.2 ML-KEM-768 modulus check.
#[inline]
pub fn is_valid_fips203_ek_bytes(bytes: &[u8; KEY_BYTES as usize]) -> bool {
    const { assert!(ML_KEM_MODULUS_Q == 3_329) };
    assert!(bytes.len() == u32_to_usize(KEY_BYTES));
    validate_fips203_ek_bytes(bytes).is_ok()
}

/// Network-separated 32-byte SHA-256 commitment to a validated ML-KEM-768 encapsulation key.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyDigest(#[serde(with = "hex32")] [u8; 32]);

impl KeyDigest {
    /// Wraps raw 32-byte digest bytes.
    #[inline]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        const { assert!(DIGEST_BYTES == 32) };
        assert!(bytes.len() == u32_to_usize(DIGEST_BYTES));
        Self(bytes)
    }

    /// Parses a `KeyDigest` from an untrusted byte slice of length 32.
    pub fn from_slice(slice: &[u8]) -> Result<Self, ProtocolError> {
        let expected = u32_to_usize(DIGEST_BYTES);
        if slice.len() != expected {
            return Err(ProtocolError::InvalidLength {
                context: "KeyDigest",
                expected_bytes: DIGEST_BYTES,
                actual_bytes: slice.len() as u64,
            });
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(slice);
        assert!(bytes.len() == expected);
        assert!(bytes == slice);
        Ok(Self(bytes))
    }

    /// Computes `SHA-256("zcash/ironwood/registry/v1/ek\0" || genesis_hash || ek)`.
    pub fn compute(genesis_hash: &[u8; 32], ek: &EncapsulationKey) -> Self {
        assert!(KEY_DIGEST_DOMAIN.ends_with(b"\0"));
        assert!(ek.as_bytes().len() == u32_to_usize(KEY_BYTES));
        Self::compute_from_validated_bytes(genesis_hash, ek.as_bytes())
    }

    /// Computes a `KeyDigest` from raw bytes after asserting FIPS 203 §7.2 validity.
    pub fn compute_from_validated_bytes(
        genesis_hash: &[u8; 32],
        ek_bytes: &[u8; KEY_BYTES as usize],
    ) -> Self {
        assert!(KEY_DIGEST_DOMAIN.ends_with(b"\0"));
        assert!(validate_fips203_ek_bytes(ek_bytes).is_ok());
        let mut hasher = Sha256::new();
        hasher.update(KEY_DIGEST_DOMAIN);
        hasher.update(genesis_hash);
        hasher.update(ek_bytes);
        let digest: [u8; 32] = hasher.finalize().into();
        assert!(digest.len() == u32_to_usize(DIGEST_BYTES));
        Self(digest)
    }

    /// Returns the underlying 32-byte array.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the digest as a 64-character lowercase hexadecimal string.
    pub fn to_hex(&self) -> String {
        hex32::encode_hex32(&self.0)
    }

    /// Decodes a canonical 64-character lowercase hexadecimal string into a `KeyDigest`.
    pub fn from_hex(input: &str) -> Result<Self, ProtocolError> {
        let bytes = hex32::decode_hex32(input, "KeyDigest")?;
        assert!(bytes.len() == u32_to_usize(DIGEST_BYTES));
        assert!(input.len() == u32_to_usize(DIGEST_BYTES * 2));
        Ok(Self(bytes))
    }
}

impl fmt::Debug for KeyDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "KeyDigest({})", self.to_hex())
    }
}

impl fmt::Display for KeyDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

/// Validated 1,184-byte FIPS 203 ML-KEM-768 encapsulation key.
///
/// Construction always enforces FIPS 203 §7.2, so every `EncapsulationKey` value is valid.
#[derive(Clone, Eq, PartialEq)]
pub struct EncapsulationKey([u8; KEY_BYTES as usize]);

impl EncapsulationKey {
    /// Validates and wraps a 1,184-byte ML-KEM-768 encapsulation key.
    pub fn from_bytes(bytes: [u8; KEY_BYTES as usize]) -> Result<Self, ProtocolError> {
        assert!(bytes.len() == u32_to_usize(KEY_BYTES));
        validate_fips203_ek_bytes(&bytes)?;
        let key = Self(bytes);
        assert!(is_valid_fips203_ek_bytes(key.as_bytes()));
        Ok(key)
    }

    /// Validates length and FIPS 203 §7.2 modulus constraints on an untrusted slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self, ProtocolError> {
        let expected = u32_to_usize(KEY_BYTES);
        if slice.len() != expected {
            return Err(ProtocolError::InvalidLength {
                context: "EncapsulationKey",
                expected_bytes: KEY_BYTES,
                actual_bytes: slice.len() as u64,
            });
        }
        let mut bytes = [0u8; KEY_BYTES as usize];
        bytes.copy_from_slice(slice);
        assert!(bytes.len() == expected);
        Self::from_bytes(bytes)
    }

    /// Returns the canonical 1,184-byte representation.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; KEY_BYTES as usize] {
        &self.0
    }

    /// Computes this key's network-separated `KeyDigest`.
    #[inline]
    pub fn digest(&self, genesis_hash: &[u8; 32]) -> KeyDigest {
        KeyDigest::compute(genesis_hash, self)
    }
}

impl fmt::Debug for EncapsulationKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "EncapsulationKey(len={}, head={}..tail={})",
            KEY_BYTES,
            hex::encode(&self.0[0..4]),
            hex::encode(&self.0[(KEY_BYTES as usize - 4)..])
        )
    }
}

/// Canonical 79-byte short PQ receiver: `d(11) || pk_d(32) || digest(32) || rank_index(u32 LE)`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ShortReceiver {
    pub diversifier: [u8; DIVERSIFIER_BYTES as usize],
    pub pk_d: [u8; PK_D_BYTES as usize],
    pub digest: KeyDigest,
    pub rank_index: u32,
}

impl ShortReceiver {
    /// Constructs a `ShortReceiver` from its constituent Ironwood and registry fields.
    pub fn new(
        diversifier: [u8; DIVERSIFIER_BYTES as usize],
        pk_d: [u8; PK_D_BYTES as usize],
        digest: KeyDigest,
        rank_index: u32,
    ) -> Self {
        assert!(diversifier.len() == u32_to_usize(DIVERSIFIER_BYTES));
        assert!(pk_d.len() == u32_to_usize(PK_D_BYTES));
        Self {
            diversifier,
            pk_d,
            digest,
            rank_index,
        }
    }

    /// Constructs a `ShortReceiver` from a 43-byte Ironwood receiver `d(11) || pk_d(32)`.
    pub fn from_receiver_bytes(
        receiver: [u8; RECEIVER_BYTES as usize],
        digest: KeyDigest,
        rank_index: u32,
    ) -> Self {
        let div_len = u32_to_usize(DIVERSIFIER_BYTES);
        let rec_len = u32_to_usize(RECEIVER_BYTES);
        assert!(receiver.len() == rec_len);
        assert!(div_len + u32_to_usize(PK_D_BYTES) == rec_len);

        let mut diversifier = [0u8; DIVERSIFIER_BYTES as usize];
        let mut pk_d = [0u8; PK_D_BYTES as usize];
        diversifier.copy_from_slice(&receiver[0..div_len]);
        pk_d.copy_from_slice(&receiver[div_len..rec_len]);
        Self::new(diversifier, pk_d, digest, rank_index)
    }

    /// Returns the 43-byte canonical Ironwood receiver `d(11) || pk_d(32)`.
    pub fn receiver_bytes(&self) -> [u8; RECEIVER_BYTES as usize] {
        let div_len = u32_to_usize(DIVERSIFIER_BYTES);
        let rec_len = u32_to_usize(RECEIVER_BYTES);
        let mut out = [0u8; RECEIVER_BYTES as usize];
        out[0..div_len].copy_from_slice(&self.diversifier);
        out[div_len..rec_len].copy_from_slice(&self.pk_d);
        assert!(out[0..div_len] == self.diversifier);
        assert!(out[div_len..rec_len] == self.pk_d);
        out
    }

    /// Encodes the short receiver into its exact 79-byte canonical representation.
    pub fn to_bytes(&self) -> [u8; SHORT_RECEIVER_BYTES as usize] {
        let rec_end = u32_to_usize(RECEIVER_BYTES);
        let dig_end = u32_to_usize(RECEIVER_BYTES + DIGEST_BYTES);
        let total = u32_to_usize(SHORT_RECEIVER_BYTES);
        assert!(dig_end + u32_to_usize(RANK_INDEX_BYTES) == total);

        let mut out = [0u8; SHORT_RECEIVER_BYTES as usize];
        out[0..rec_end].copy_from_slice(&self.receiver_bytes());
        out[rec_end..dig_end].copy_from_slice(self.digest.as_bytes());
        out[dig_end..total].copy_from_slice(&self.rank_index.to_le_bytes());

        assert!(u32::from_le_bytes([out[75], out[76], out[77], out[78]]) == self.rank_index);
        out
    }

    /// Decodes a `ShortReceiver` from a 79-byte array.
    pub fn from_bytes(bytes: &[u8; SHORT_RECEIVER_BYTES as usize]) -> Self {
        let rec_end = u32_to_usize(RECEIVER_BYTES);
        let dig_end = u32_to_usize(RECEIVER_BYTES + DIGEST_BYTES);
        let total = u32_to_usize(SHORT_RECEIVER_BYTES);
        assert!(bytes.len() == total);

        let mut receiver = [0u8; RECEIVER_BYTES as usize];
        let mut digest = [0u8; DIGEST_BYTES as usize];
        let mut rank_le = [0u8; RANK_INDEX_BYTES as usize];
        receiver.copy_from_slice(&bytes[0..rec_end]);
        digest.copy_from_slice(&bytes[rec_end..dig_end]);
        rank_le.copy_from_slice(&bytes[dig_end..total]);

        let decoded = Self::from_receiver_bytes(
            receiver,
            KeyDigest::from_bytes(digest),
            u32::from_le_bytes(rank_le),
        );
        assert!(decoded.to_bytes() == *bytes);
        decoded
    }

    /// Decodes a `ShortReceiver` from an untrusted byte slice of length 79.
    pub fn from_slice(slice: &[u8]) -> Result<Self, ProtocolError> {
        let expected = u32_to_usize(SHORT_RECEIVER_BYTES);
        if slice.len() != expected {
            return Err(ProtocolError::InvalidLength {
                context: "ShortReceiver",
                expected_bytes: SHORT_RECEIVER_BYTES,
                actual_bytes: slice.len() as u64,
            });
        }
        let mut bytes = [0u8; SHORT_RECEIVER_BYTES as usize];
        bytes.copy_from_slice(slice);
        assert!(bytes.len() == expected);
        let decoded = Self::from_bytes(&bytes);
        assert!(decoded.to_bytes().as_slice() == slice);
        Ok(decoded)
    }

    /// Computes the direct-addressed PIR `(table_index, row_index, slot_index)` for this receiver.
    #[inline]
    pub fn slot_address(&self) -> SlotAddress {
        let address = SlotAddress::from_rank(self.rank_index);
        assert!(address.to_rank() == Some(self.rank_index));
        assert!(address.slot_index < crate::constants::DATA_ROW_ENTRIES_COUNT_MAX);
        address
    }
}

/// Content-addressed PIR table session identifier (`SHA-256` rendered as 64-char lowercase hex).
///
/// Computed deterministically over `(protocol, genesis_hash, table_index, rows_sha256,
/// public_sha256)` so `"final"` tables keep the same `session_id` forever.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(#[serde(with = "hex32")] [u8; 32]);

impl SessionId {
    /// Computes the canonical content-addressed `SessionId` for a PIR data table.
    pub fn compute(
        genesis_hash: &[u8; 32],
        table_index: u32,
        rows_sha256: &[u8; 32],
        public_sha256: &[u8; 32],
    ) -> Self {
        assert!(SESSION_ID_DOMAIN.ends_with(b"\0"));
        assert!(!PROTOCOL_ID.is_empty());

        let mut hasher = Sha256::new();
        hasher.update(SESSION_ID_DOMAIN);
        hasher.update(PROTOCOL_ID.as_bytes());
        hasher.update([0u8]);
        hasher.update(genesis_hash);
        hasher.update(table_index.to_le_bytes());
        hasher.update(rows_sha256);
        hasher.update(public_sha256);
        let digest: [u8; 32] = hasher.finalize().into();
        assert!(digest.len() == u32_to_usize(DIGEST_BYTES));
        Self(digest)
    }

    /// Wraps raw 32-byte session identifier bytes.
    #[inline]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        const { assert!(DIGEST_BYTES == 32) };
        assert!(bytes.len() == u32_to_usize(DIGEST_BYTES));
        Self(bytes)
    }

    /// Returns the underlying 32-byte array.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the session identifier as a 64-character lowercase hexadecimal string.
    pub fn to_hex(&self) -> String {
        hex32::encode_hex32(&self.0)
    }

    /// Decodes a canonical 64-character lowercase hexadecimal string into a `SessionId`.
    pub fn from_hex(input: &str) -> Result<Self, ProtocolError> {
        let bytes = hex32::decode_hex32(input, "SessionId")?;
        assert!(bytes.len() == u32_to_usize(DIGEST_BYTES));
        assert!(input.len() == u32_to_usize(DIGEST_BYTES * 2));
        Ok(Self(bytes))
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SessionId({})", self.to_hex())
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}
