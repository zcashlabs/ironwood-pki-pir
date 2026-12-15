//! Pure, zero-allocation NU9 per-Ironwood-action `ZKR1` registration payload codec.
//!
//! Under NU9, each non-coinbase Ironwood action carries its own `opaque_bytes` field
//! (`<= ACTION_OPAQUE_BYTES_MAX = 2,048 B`). A valid PKI registration action carries exactly
//! `"ZKR1"(4) || ek(1,184)` (`1,188 B`).

use crate::constants::{
    BUNDLE_REGISTRATION_ACTIONS_MAX, KEY_BYTES, REGISTRATION_ACTION_BYTES,
    REGISTRATION_HEADER_BYTES, REGISTRATION_MAGIC,
};
use crate::error::ProtocolError;
use crate::math::u32_to_usize;
use crate::types::{
    EncapsulationKey, KeyDigest, is_valid_fips203_ek_bytes, validate_fips203_ek_bytes,
};

/// Zero-copy borrowed view of a FIPS-203-validated encapsulation key inside an action payload.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct EncapsulationKeyRef<'a>(&'a [u8; KEY_BYTES as usize]);

impl<'a> EncapsulationKeyRef<'a> {
    /// Returns the underlying 1,184-byte ML-KEM-768 encapsulation key.
    #[inline]
    pub fn as_bytes(&self) -> &'a [u8; KEY_BYTES as usize] {
        self.0
    }

    /// Computes this key's network-separated `KeyDigest` without copying the key.
    #[inline]
    pub fn digest(&self, genesis_hash: &[u8; 32]) -> KeyDigest {
        KeyDigest::compute_from_validated_bytes(genesis_hash, self.0)
    }

    /// Copies this borrowed key into an owned `EncapsulationKey`.
    pub fn to_owned_key(&self) -> EncapsulationKey {
        assert!(self.0.len() == u32_to_usize(KEY_BYTES));
        let owned = EncapsulationKey::from_bytes(*self.0)
            .expect("EncapsulationKeyRef is always pre-validated against FIPS 203");
        assert!(owned.as_bytes() == self.0);
        owned
    }
}

/// Reason why a `ZKR1`-prefixed action payload was rejected during deterministic parsing.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum RegistrationMalformedReason {
    /// Payload started with `"ZKR1"` but its length was not `REGISTRATION_ACTION_BYTES (1,188)`.
    InvalidLength { payload_bytes: u64 },
    /// Payload had length `1,188` but failed FIPS 203 §7.2 modulus check (`coeff >= 3329`).
    InvalidMlKemModulus { coeff_index: u32, coeff_value: u16 },
}

/// Complete deterministic outcome of parsing one NU9 Ironwood action's `opaque_bytes`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum RegistrationActionOutcome<'a> {
    /// Fewer than 4 bytes or magic != `"ZKR1"` (e.g., `"ZKD1"` discovery or future version):
    /// PKI publishers MUST ignore silently.
    Ignored,
    /// Recognized `"ZKR1"` magic with wrong byte length or invalid FIPS 203 ML-KEM-768 key:
    /// PKI publishers MUST skip this action, increment a counter, and continue the block.
    Malformed(RegistrationMalformedReason),
    /// Valid `1,188`-byte `"ZKR1" || ek` registration action.
    Valid(EncapsulationKeyRef<'a>),
}

/// Parses one Ironwood action's `opaque_bytes` as a `ZKR1` registration payload with zero
/// heap allocation.
pub fn parse_registration_action(opaque_bytes: &[u8]) -> RegistrationActionOutcome<'_> {
    let header_len = u32_to_usize(REGISTRATION_HEADER_BYTES);
    if opaque_bytes.len() < header_len {
        return RegistrationActionOutcome::Ignored;
    }
    if opaque_bytes[0..header_len] != REGISTRATION_MAGIC {
        return RegistrationActionOutcome::Ignored;
    }

    let expected_len = u32_to_usize(REGISTRATION_ACTION_BYTES);
    if opaque_bytes.len() != expected_len {
        return RegistrationActionOutcome::Malformed(RegistrationMalformedReason::InvalidLength {
            payload_bytes: opaque_bytes.len() as u64,
        });
    }

    let key_bytes: &[u8; KEY_BYTES as usize] = opaque_bytes[header_len..expected_len]
        .try_into()
        .expect("payload length minus header equals KEY_BYTES");
    assert!(key_bytes.len() == u32_to_usize(KEY_BYTES));

    match validate_fips203_ek_bytes(key_bytes) {
        Ok(()) => {
            assert!(opaque_bytes[0..header_len] == REGISTRATION_MAGIC);
            RegistrationActionOutcome::Valid(EncapsulationKeyRef(key_bytes))
        }
        Err(ProtocolError::InvalidMlKemModulus {
            coeff_index,
            coeff_value,
        }) => RegistrationActionOutcome::Malformed(
            RegistrationMalformedReason::InvalidMlKemModulus {
                coeff_index,
                coeff_value,
            },
        ),
        Err(_) => unreachable!("validate_fips203_ek_bytes only returns InvalidMlKemModulus"),
    }
}

/// Encodes one validated ML-KEM-768 encapsulation key into a canonical `1,188`-byte `ZKR1`
/// NU9 Ironwood action payload (`"ZKR1" || ek`).
pub fn encode_registration_action(
    ek: &EncapsulationKey,
) -> [u8; REGISTRATION_ACTION_BYTES as usize] {
    let mut out = [0u8; REGISTRATION_ACTION_BYTES as usize];
    encode_registration_action_into(ek, &mut out);
    assert!(out[0..4] == REGISTRATION_MAGIC);
    assert!(out.len() == u32_to_usize(REGISTRATION_ACTION_BYTES));
    out
}

/// Encodes one validated ML-KEM-768 encapsulation key directly into a `1,188`-byte output buffer.
pub fn encode_registration_action_into(
    ek: &EncapsulationKey,
    out: &mut [u8; REGISTRATION_ACTION_BYTES as usize],
) {
    let header_len = u32_to_usize(REGISTRATION_HEADER_BYTES);
    let total_len = u32_to_usize(REGISTRATION_ACTION_BYTES);
    assert!(is_valid_fips203_ek_bytes(ek.as_bytes()));
    assert!(header_len + u32_to_usize(KEY_BYTES) == total_len);

    out[0..header_len].copy_from_slice(&REGISTRATION_MAGIC);
    out[header_len..total_len].copy_from_slice(ek.as_bytes());

    assert!(out[0..header_len] == REGISTRATION_MAGIC);
    assert!(&out[header_len..total_len] == ek.as_bytes());
}

/// Computes an ascending-by-`KeyDigest` index ordering for `1..=8` distinct registration keys
/// without heap allocation, rejecting empty, oversized, or duplicate batches.
///
/// Useful for NU9 benefactor relays emitting sorted multi-action registration bundles.
pub fn sorted_distinct_registration_order(
    keys: &[EncapsulationKey],
    genesis_hash: &[u8; 32],
) -> Result<([u32; BUNDLE_REGISTRATION_ACTIONS_MAX as usize], u32), ProtocolError> {
    let len_u64 = keys.len() as u64;
    if len_u64 == 0 || len_u64 > u64::from(BUNDLE_REGISTRATION_ACTIONS_MAX) {
        return Err(ProtocolError::InvalidBundleActionCount {
            actions_count: len_u64,
        });
    }
    let count = len_u64 as u32;
    assert!(count >= 1);
    assert!(count <= BUNDLE_REGISTRATION_ACTIONS_MAX);

    let mut digests = [KeyDigest::from_bytes([0u8; 32]); BUNDLE_REGISTRATION_ACTIONS_MAX as usize];
    let mut order = [0u32; BUNDLE_REGISTRATION_ACTIONS_MAX as usize];
    for idx in 0..count {
        let i = u32_to_usize(idx);
        assert!(is_valid_fips203_ek_bytes(keys[i].as_bytes()));
        digests[i] = keys[i].digest(genesis_hash);
        order[i] = idx;
    }

    // Bounded insertion sort (at most 8 keys -> <= 28 comparisons, zero heap allocation).
    for i in 1..count {
        let key_idx = order[u32_to_usize(i)];
        let key_digest = digests[u32_to_usize(key_idx)];
        let mut j = i;
        while j > 0 && digests[u32_to_usize(order[u32_to_usize(j - 1)])] > key_digest {
            order[u32_to_usize(j)] = order[u32_to_usize(j - 1)];
            j -= 1;
        }
        order[u32_to_usize(j)] = key_idx;
    }

    for i in 1..count {
        let prev = digests[u32_to_usize(order[u32_to_usize(i - 1)])];
        let curr = digests[u32_to_usize(order[u32_to_usize(i)])];
        if prev == curr {
            return Err(ProtocolError::DuplicateRegistrationKey {
                duplicate_index: order[u32_to_usize(i)],
            });
        }
        assert!(prev < curr);
    }

    Ok((order, count))
}
