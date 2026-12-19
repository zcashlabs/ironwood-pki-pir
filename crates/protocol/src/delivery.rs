//! NU9 Ironwood opaque action payload bundle digests and ZIP 317 Rev 4 fee helpers matching
//! *Opaque Action Payloads for Ironwood* (`vOpaquePayloads`, `opaquePayloadLen`).

use blake2b_simd::Params;

use crate::constants::{
    DELIVERY_DIGEST_PERSONALIZATION, DELIVERY_ENTRY_HASH_PERSONALIZATION, MAX_OPAQUE_PAYLOAD_LEN,
    REGISTRATION_ACTION_BYTES, ZIP317_MARGINAL_FEE_ZAT, ZIP317_OPAQUE_PAYLOAD_CHUNK_BYTES,
};
use crate::error::ProtocolError;
use crate::math::{div_ceil_u32, u32_to_usize};

/// Maximum single-byte `compactSize` value in ZIP 248.
const COMPACT_SIZE_SINGLE_BYTE_MAX: u32 = 252;
/// Leading marker byte for 2-byte little-endian `compactSize` values (`253..=65,535`).
const COMPACT_SIZE_U16_MARKER: u8 = 0xFD;

/// Encodes `opaque_payload_len` (`1..=2,048`) as a canonical ZIP 248 `compactSize` into a 3-byte
/// buffer, returning `(buffer, encoded_len)` where `encoded_len` is `1` or `3`.
pub fn encode_delivery_compact_size(delivery_len: u32) -> Result<([u8; 3], u32), ProtocolError> {
    if delivery_len == 0 || delivery_len > MAX_OPAQUE_PAYLOAD_LEN {
        return Err(ProtocolError::InvalidDeliveryLength { delivery_len });
    }
    let mut out = [0u8; 3];
    if delivery_len <= COMPACT_SIZE_SINGLE_BYTE_MAX {
        out[0] = delivery_len as u8;
        assert!(out[0] >= 1);
        assert!(u32::from(out[0]) == delivery_len);
        return Ok((out, 1));
    }
    out[0] = COMPACT_SIZE_U16_MARKER;
    let le = (delivery_len as u16).to_le_bytes();
    out[1] = le[0];
    out[2] = le[1];
    assert!(out[0] == COMPACT_SIZE_U16_MARKER);
    assert!(u32::from(u16::from_le_bytes([out[1], out[2]])) == delivery_len);
    Ok((out, 3))
}

/// Computes `payload_hash[i] = BLAKE2b-256("ZTxIdIrnDlvEHash", payload)` for one `vOpaquePayloads[i]`.
pub fn delivery_entry_hash(entry: &[u8]) -> Result<[u8; 32], ProtocolError> {
    let len = u32::try_from(entry.len()).unwrap_or(u32::MAX);
    if len == 0 || len > MAX_OPAQUE_PAYLOAD_LEN {
        return Err(ProtocolError::InvalidDeliveryLength { delivery_len: len });
    }
    let digest = Params::new()
        .hash_length(32)
        .personal(&DELIVERY_ENTRY_HASH_PERSONALIZATION)
        .hash(entry);
    let bytes: [u8; 32] = digest
        .as_bytes()
        .try_into()
        .expect("BLAKE2b-256 outputs 32 bytes");
    assert!(bytes.len() == 32);
    assert!(entry.len() <= u32_to_usize(MAX_OPAQUE_PAYLOAD_LEN));
    Ok(bytes)
}

/// Computes `opaque_payload_digest = BLAKE2b-256("ZTxIdIrnDlvrHash", compactSize(opaquePayloadLen)
/// || payload_hash[0] || ... || payload_hash[n - 1])`.
pub fn ironwood_delivery_digest(
    delivery_len: u32,
    entry_hashes: &[[u8; 32]],
) -> Result<[u8; 32], ProtocolError> {
    if entry_hashes.is_empty() {
        return Err(ProtocolError::InvalidDeliveryBundle {
            reason: "delivery bundle must contain at least one action",
        });
    }
    let (len_buf, encoded_len) = encode_delivery_compact_size(delivery_len)?;
    let mut state = Params::new()
        .hash_length(32)
        .personal(&DELIVERY_DIGEST_PERSONALIZATION)
        .to_state();
    state.update(&len_buf[..u32_to_usize(encoded_len)]);
    for hash in entry_hashes {
        state.update(hash);
    }
    let bytes: [u8; 32] = state
        .finalize()
        .as_bytes()
        .try_into()
        .expect("BLAKE2b-256 outputs 32 bytes");
    assert!(bytes.len() == 32);
    assert!(encoded_len == 1 || encoded_len == 3);
    Ok(bytes)
}

/// Computes the opaque payload bundle digest directly from equal-length raw `vOpaquePayloads`.
pub fn ironwood_delivery_digest_from_entries(
    delivery_len: u32,
    entries: &[&[u8]],
) -> Result<[u8; 32], ProtocolError> {
    if entries.is_empty() {
        return Err(ProtocolError::InvalidDeliveryBundle {
            reason: "delivery bundle must contain at least one action",
        });
    }
    let (len_buf, encoded_len) = encode_delivery_compact_size(delivery_len)?;
    let expected_len = u32_to_usize(delivery_len);
    let mut state = Params::new()
        .hash_length(32)
        .personal(&DELIVERY_DIGEST_PERSONALIZATION)
        .to_state();
    state.update(&len_buf[..u32_to_usize(encoded_len)]);
    for entry in entries {
        if entry.len() != expected_len {
            return Err(ProtocolError::InvalidDeliveryBundle {
                reason: "all delivery entries in a bundle must have equal delivery_len",
            });
        }
        let hash = delivery_entry_hash(entry)?;
        state.update(&hash);
    }
    let bytes: [u8; 32] = state
        .finalize()
        .as_bytes()
        .try_into()
        .expect("BLAKE2b-256 outputs 32 bytes");
    assert!(bytes.len() == 32);
    assert!(!entries.is_empty());
    Ok(bytes)
}

/// Authenticates one PIR-retrieved delivery entry at `action_index` against a trusted
/// `ironwood_delivery_digest` given `delivery_len` and the `n - 1` sibling `entry_hash`es
/// in action order (omitting `action_index`).
pub fn verify_delivery_entry_against_digest(
    delivery_len: u32,
    action_index: u32,
    entry: &[u8],
    sibling_hashes: &[[u8; 32]],
    expected_digest: &[u8; 32],
) -> Result<(), ProtocolError> {
    let expected_len = u32_to_usize(delivery_len);
    if entry.len() != expected_len {
        return Err(ProtocolError::InvalidLength {
            context: "delivery entry",
            expected_bytes: delivery_len,
            actual_bytes: entry.len() as u64,
        });
    }
    let idx = u32_to_usize(action_index);
    if idx > sibling_hashes.len() {
        return Err(ProtocolError::InvalidDeliveryBundle {
            reason: "action_index exceeds bundle action count",
        });
    }
    let target_hash = delivery_entry_hash(entry)?;
    let (len_buf, encoded_len) = encode_delivery_compact_size(delivery_len)?;
    let mut state = Params::new()
        .hash_length(32)
        .personal(&DELIVERY_DIGEST_PERSONALIZATION)
        .to_state();
    state.update(&len_buf[..u32_to_usize(encoded_len)]);
    for hash in &sibling_hashes[..idx] {
        state.update(hash);
    }
    state.update(&target_hash);
    for hash in &sibling_hashes[idx..] {
        state.update(hash);
    }
    let computed: [u8; 32] = state
        .finalize()
        .as_bytes()
        .try_into()
        .expect("BLAKE2b-256 outputs 32 bytes");
    if computed != *expected_digest {
        return Err(ProtocolError::DigestMismatch {
            context: "ironwood_delivery_digest",
        });
    }
    assert!(computed == *expected_digest);
    assert!(idx <= sibling_hashes.len());
    Ok(())
}

/// Computes the ZIP 317 Revision 4 extra logical actions contributed by an Ironwood opaque-payload
/// bundle: `actions_count * ceil(opaque_payload_len / 500)` (in addition to `actions_count` base).
///
/// Under the `500`-byte fee quantum of *Opaque Action Payloads for Ironwood*, `1,088 B`, `1,120 B`,
/// and `1,188 B` all contribute `3` extra logical actions (`1 + 3 = 4` logical actions = `4,000 zat`).
pub fn zip317_opaque_payload_logical_actions(actions_count: u32, opaque_payload_len: u32) -> u32 {
    assert!(opaque_payload_len >= 1);
    assert!(opaque_payload_len <= MAX_OPAQUE_PAYLOAD_LEN);
    let chunks_per_action = div_ceil_u32(opaque_payload_len, ZIP317_OPAQUE_PAYLOAD_CHUNK_BYTES);
    let total = actions_count
        .checked_mul(chunks_per_action)
        .expect("ZIP 317 opaque payload logical actions fit in u32");
    assert!(total >= actions_count);
    total
}

/// Legacy alias for [`zip317_opaque_payload_logical_actions`].
#[inline]
pub fn zip317_delivery_logical_actions(actions_count: u32, delivery_len: u32) -> u32 {
    zip317_opaque_payload_logical_actions(actions_count, delivery_len)
}

/// Computes the ZIP 317 Revision 4 conventional fee in zatoshis for a `ZKR1` registration bundle
/// of `actions_count` actions (`opaquePayloadLen = 1,188 B`, `1 + ceil(1,188 / 500) = 4` logical
/// actions per key at `ZIP317_MARGINAL_FEE_ZAT = 1,000 zat`).
pub fn zip317_registration_bundle_fee_zat(actions_count: u32) -> u64 {
    assert!(actions_count >= 1);
    let extra_payload =
        zip317_opaque_payload_logical_actions(actions_count, REGISTRATION_ACTION_BYTES);
    let total_logical = actions_count
        .checked_add(extra_payload)
        .expect("total logical actions fit in u32");
    assert!(total_logical == actions_count * 4);
    u64::from(total_logical) * ZIP317_MARGINAL_FEE_ZAT
}
