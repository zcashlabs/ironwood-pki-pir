//! Canonical 64-character lowercase hexadecimal serde helper for 32-byte hashes.

use serde::{Deserializer, Serializer, de};

use crate::constants::DIGEST_BYTES;
use crate::error::ProtocolError;
use crate::math::u32_to_usize;

/// Encodes a 32-byte digest into a canonical 64-character lowercase hex string.
pub fn encode_hex32(bytes: &[u8; 32]) -> String {
    assert!(bytes.len() == u32_to_usize(DIGEST_BYTES));
    let encoded = hex::encode(bytes);
    assert!(encoded.len() == u32_to_usize(DIGEST_BYTES * 2));
    assert!(encoded.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    encoded
}

/// Decodes a canonical 64-character lowercase hex string into a 32-byte array.
///
/// Uppercase hex is rejected so JSON and URL representations remain strictly canonical.
pub fn decode_hex32(input: &str, context: &'static str) -> Result<[u8; 32], ProtocolError> {
    assert!(!context.is_empty());
    let expected_chars = u32_to_usize(DIGEST_BYTES * 2);
    if input.len() != expected_chars {
        return Err(ProtocolError::InvalidHex { context });
    }
    let is_lower_hex = input
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !is_lower_hex {
        return Err(ProtocolError::InvalidHex { context });
    }
    let mut output = [0u8; 32];
    hex::decode_to_slice(input, &mut output)
        .map_err(|_| ProtocolError::InvalidHex { context })?;
    assert!(output.len() == u32_to_usize(DIGEST_BYTES));
    Ok(output)
}

/// Serde serializer writing `[u8; 32]` as canonical lowercase hex.
pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    assert!(bytes.len() == u32_to_usize(DIGEST_BYTES));
    let encoded = encode_hex32(bytes);
    assert!(encoded.len() == 64);
    serializer.serialize_str(&encoded)
}

/// Serde deserializer reading canonical lowercase hex into `[u8; 32]`.
pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
where
    D: Deserializer<'de>,
{
    struct Hex32Visitor;

    impl de::Visitor<'_> for Hex32Visitor {
        type Value = [u8; 32];

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a 64-character lowercase hexadecimal string")
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            decode_hex32(value, "hex32").map_err(E::custom)
        }
    }

    let parsed = deserializer.deserialize_str(Hex32Visitor)?;
    assert!(parsed.len() == u32_to_usize(DIGEST_BYTES));
    assert!(encode_hex32(&parsed).len() == 64);
    Ok(parsed)
}
