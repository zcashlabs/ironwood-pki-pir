//! Raw receiver encodings, FIPS 203 validation, and UX size metrics.
//!
//! Per `draft-valargroup-ironwood-hybrid-mlkem768.pdf` (p. 9):
//! - `ECDH-only receiver = 0x00 || address` (44 bytes)
//! - `hybrid receiver    = 0x01 || address || ek` (1,228 bytes)
//!
//! Parsers read the tag byte first and enforce the exact length for that tag.
//! Truncated hybrid encodings are always rejected and never interpreted as ECDH-only.

use ml_kem::{
    Encapsulate, EncapsulationKey768, KeyExport,
    array::Array,
};
use orchard::Address;
use rand::CryptoRng;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::constants::{
    ECDH_ONLY_RECEIVER_LEN, ECDH_ONLY_RECEIVER_TAG, EK_LEN, ENTRY_LEN_STRICT,
    HYBRID_RECEIVER_LEN, HYBRID_RECEIVER_TAG, SHARED_SECRET_LEN,
};

/// Errors returned when parsing or validating raw receiver encodings.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReceiverError {
    /// Input slice was empty (missing receiver type tag).
    #[error("receiver encoding is empty")]
    Empty,
    /// Leading type tag byte was neither `0x00` nor `0x01`.
    #[error("unknown receiver tag byte 0x{0:02x}")]
    UnknownTag(u8),
    /// Input length did not match the exact length required by the tag byte.
    #[error("invalid length for receiver tag 0x{tag:02x}: expected {expected} bytes, got {found}")]
    InvalidLength {
        /// Leading tag byte.
        tag: u8,
        /// Exact length required for `tag`.
        expected: usize,
        /// Actual length supplied.
        found: usize,
    },
    /// Embedded 43-byte Ironwood address failed to decode.
    #[error("embedded 43-byte Ironwood address is invalid")]
    InvalidAddress,
    /// Embedded 1,184-byte ML-KEM-768 encapsulation key failed FIPS 203 validation.
    #[error("embedded 1,184-byte ML-KEM-768 encapsulation key failed FIPS 203 validation")]
    InvalidEncapsulationKey,
    /// Bech32m encoding failed (invalid HRP or non-ASCII character).
    #[error("invalid Bech32m human-readable part: {0}")]
    InvalidBech32mHrp(&'static str),
}

/// An ECDH-only Ironwood receiver (`0x00 || address`, 44 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcdhOnlyReceiver {
    address: Address,
}

impl EcdhOnlyReceiver {
    /// Wraps an Ironwood [`Address`] as an ECDH-only receiver.
    #[must_use]
    pub fn new(address: Address) -> Self {
        Self { address }
    }

    /// Returns the underlying Ironwood address.
    #[must_use]
    pub fn address(&self) -> Address {
        self.address
    }

    /// Encodes as `0x00 || address` (44 bytes).
    #[must_use]
    pub fn to_raw_bytes(&self) -> [u8; ECDH_ONLY_RECEIVER_LEN] {
        let mut out = [0u8; ECDH_ONLY_RECEIVER_LEN];
        out[0] = ECDH_ONLY_RECEIVER_TAG;
        out[1..].copy_from_slice(&self.address.to_raw_address_bytes());
        out
    }

    /// Decodes a 44-byte ECDH-only receiver.
    pub fn from_raw_bytes(bytes: &[u8]) -> Result<Self, ReceiverError> {
        let receiver = Receiver::from_raw_bytes(bytes)?;
        match receiver {
            Receiver::EcdhOnly(r) => Ok(r),
            Receiver::Hybrid(_) => Err(ReceiverError::UnknownTag(HYBRID_RECEIVER_TAG)),
        }
    }
}

/// A Hybrid ML-KEM-768 Ironwood receiver (`0x01 || address || ek`, 1,228 bytes).
///
/// The embedded encapsulation key `ek` is validated according to FIPS 203 on construction
/// and parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridReceiver {
    address: Address,
    ek: EncapsulationKey768,
    ek_bytes: [u8; EK_LEN],
}

impl HybridReceiver {
    /// Constructs a [`HybridReceiver`], validating `ek_bytes` per FIPS 203.
    pub fn new(address: Address, ek_bytes: [u8; EK_LEN]) -> Result<Self, ReceiverError> {
        let ek = validate_ek(&ek_bytes)?;
        Ok(Self {
            address,
            ek,
            ek_bytes,
        })
    }

    /// Constructs a [`HybridReceiver`] from an already-validated [`EncapsulationKey768`].
    #[must_use]
    pub fn from_parts(address: Address, ek: EncapsulationKey768) -> Self {
        let ek_arr = ek.to_bytes();
        let mut ek_bytes = [0u8; EK_LEN];
        ek_bytes.copy_from_slice(ek_arr.as_slice());
        Self {
            address,
            ek,
            ek_bytes,
        }
    }

    /// Returns the underlying Ironwood address.
    #[must_use]
    pub fn address(&self) -> Address {
        self.address
    }

    /// Returns the validated ML-KEM-768 encapsulation key.
    #[must_use]
    pub fn ek(&self) -> &EncapsulationKey768 {
        &self.ek
    }

    /// Returns the 1,184-byte serialized encapsulation key.
    #[must_use]
    pub fn ek_bytes(&self) -> &[u8; EK_LEN] {
        &self.ek_bytes
    }

    /// Encodes as `0x01 || address || ek` (1,228 bytes).
    #[must_use]
    pub fn to_raw_bytes(&self) -> [u8; HYBRID_RECEIVER_LEN] {
        let mut out = [0u8; HYBRID_RECEIVER_LEN];
        out[0] = HYBRID_RECEIVER_TAG;
        out[1..44].copy_from_slice(&self.address.to_raw_address_bytes());
        out[44..].copy_from_slice(&self.ek_bytes);
        out
    }

    /// Decodes a 1,228-byte hybrid receiver, validating both address and FIPS 203 `ek`.
    pub fn from_raw_bytes(bytes: &[u8]) -> Result<Self, ReceiverError> {
        let receiver = Receiver::from_raw_bytes(bytes)?;
        match receiver {
            Receiver::Hybrid(r) => Ok(r),
            Receiver::EcdhOnly(_) => Err(ReceiverError::UnknownTag(ECDH_ONLY_RECEIVER_TAG)),
        }
    }

    /// Encapsulates a fresh shared secret using OS CSPRNG (`getrandom`).
    #[must_use]
    pub fn encapsulate(&self) -> ([u8; ENTRY_LEN_STRICT], Zeroizing<[u8; SHARED_SECRET_LEN]>) {
        let (ct, ss) = self.ek.encapsulate();
        let mut ct_bytes = [0u8; ENTRY_LEN_STRICT];
        ct_bytes.copy_from_slice(ct.as_slice());
        let mut ss_bytes = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        ss_bytes.copy_from_slice(ss.as_slice());
        (ct_bytes, ss_bytes)
    }

    /// Encapsulates using an explicit `CryptoRng`.
    #[must_use]
    pub fn encapsulate_with_rng<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> ([u8; ENTRY_LEN_STRICT], Zeroizing<[u8; SHARED_SECRET_LEN]>) {
        let (ct, ss) = self.ek.encapsulate_with_rng(rng);
        let mut ct_bytes = [0u8; ENTRY_LEN_STRICT];
        ct_bytes.copy_from_slice(ct.as_slice());
        let mut ss_bytes = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        ss_bytes.copy_from_slice(ss.as_slice());
        (ct_bytes, ss_bytes)
    }

    /// Deterministic encapsulation for test vectors only.
    #[must_use]
    pub fn encapsulate_deterministic(
        &self,
        m: &[u8; 32],
    ) -> ([u8; ENTRY_LEN_STRICT], Zeroizing<[u8; SHARED_SECRET_LEN]>) {
        let m_arr: &Array<u8, _> = m.as_slice().try_into().expect("length 32");
        let (ct, ss) = self.ek.encapsulate_deterministic(m_arr);
        let mut ct_bytes = [0u8; ENTRY_LEN_STRICT];
        ct_bytes.copy_from_slice(ct.as_slice());
        let mut ss_bytes = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        ss_bytes.copy_from_slice(ss.as_slice());
        (ct_bytes, ss_bytes)
    }
}

/// Validates a serialized 1,184-byte ML-KEM-768 encapsulation key per FIPS 203.
pub fn validate_ek(ek_bytes: &[u8; EK_LEN]) -> Result<EncapsulationKey768, ReceiverError> {
    let arr: &Array<u8, _> = ek_bytes.as_slice().try_into().expect("length 1184");
    EncapsulationKey768::new(arr).map_err(|_| ReceiverError::InvalidEncapsulationKey)
}

/// Tagged Ironwood receiver encoding: either ECDH-only (44 B) or Hybrid ML-KEM-768 (1,228 B).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Receiver {
    /// ECDH-only receiver (`0x00 || address`, 44 bytes).
    EcdhOnly(EcdhOnlyReceiver),
    /// Hybrid ML-KEM-768 receiver (`0x01 || address || ek`, 1,228 bytes).
    Hybrid(HybridReceiver),
}

impl Receiver {
    /// Parses a raw receiver encoding, enforcing exact length per tag and FIPS 203 `ek` check.
    pub fn from_raw_bytes(bytes: &[u8]) -> Result<Self, ReceiverError> {
        let (&tag, rest) = bytes.split_first().ok_or(ReceiverError::Empty)?;
        match tag {
            ECDH_ONLY_RECEIVER_TAG => {
                if bytes.len() != ECDH_ONLY_RECEIVER_LEN {
                    return Err(ReceiverError::InvalidLength {
                        tag,
                        expected: ECDH_ONLY_RECEIVER_LEN,
                        found: bytes.len(),
                    });
                }
                let addr_bytes: &[u8; 43] = rest.try_into().expect("checked length");
                let address = Option::from(Address::from_raw_address_bytes(addr_bytes))
                    .ok_or(ReceiverError::InvalidAddress)?;
                Ok(Self::EcdhOnly(EcdhOnlyReceiver::new(address)))
            }
            HYBRID_RECEIVER_TAG => {
                if bytes.len() != HYBRID_RECEIVER_LEN {
                    return Err(ReceiverError::InvalidLength {
                        tag,
                        expected: HYBRID_RECEIVER_LEN,
                        found: bytes.len(),
                    });
                }
                let addr_bytes: &[u8; 43] = rest[..43].try_into().expect("checked length");
                let address = Option::from(Address::from_raw_address_bytes(addr_bytes))
                    .ok_or(ReceiverError::InvalidAddress)?;
                let ek_bytes: [u8; EK_LEN] = rest[43..].try_into().expect("checked length");
                let receiver = HybridReceiver::new(address, ek_bytes)?;
                Ok(Self::Hybrid(receiver))
            }
            other => Err(ReceiverError::UnknownTag(other)),
        }
    }

    /// Encodes the receiver to its raw tagged bytes.
    #[must_use]
    pub fn to_raw_bytes(&self) -> Vec<u8> {
        match self {
            Self::EcdhOnly(r) => r.to_raw_bytes().to_vec(),
            Self::Hybrid(r) => r.to_raw_bytes().to_vec(),
        }
    }

    /// Returns the underlying Ironwood address.
    #[must_use]
    pub fn address(&self) -> Address {
        match self {
            Self::EcdhOnly(r) => r.address(),
            Self::Hybrid(r) => r.address(),
        }
    }

    /// Returns `true` if this receiver requires Hybrid ML-KEM-768 delivery.
    #[must_use]
    pub fn is_hybrid(&self) -> bool {
        matches!(self, Self::Hybrid(_))
    }
}

/// QR and encoding size metrics for comparing receiver formats (for UX reporting).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ReceiverSizeMetrics {
    /// Human-readable receiver format label.
    pub label: &'static str,
    /// Raw tagged byte length (or raw compact length for comparison).
    pub raw_bytes: usize,
    /// Exact BIP-350 Bech32m string length: `hrp.len() + 1 + ceil(raw_bytes * 8 / 5) + 6`.
    pub bech32m_chars: usize,
    /// Approximate ZIP 316 single-receiver Unified Address raw byte length (with 16 B padding).
    pub ua_raw_bytes: usize,
    /// Exact BIP-350 Bech32m string length of the single-receiver UA.
    pub ua_bech32m_chars: usize,
    /// Static QR Version 40-L alphanumeric mode capacity (4,296 chars).
    pub qr_v40l_alphanumeric_capacity: usize,
    /// Static QR Version 40-L byte mode capacity (2,953 bytes).
    pub qr_v40l_byte_capacity: usize,
    /// Whether `bech32m_chars` (uppercased) fits in a single static QR v40-L alphanumeric code.
    pub fits_static_qr_v40l_alphanumeric: bool,
    /// Whether `ua_bech32m_chars` (uppercased) fits in a single static QR v40-L alphanumeric code.
    pub ua_fits_static_qr_v40l_alphanumeric: bool,
    /// Whether `raw_bytes` fits in a single static QR v40-L byte-mode code.
    pub fits_static_qr_v40l_byte: bool,
    /// Multipart UR fragment count for `raw_bytes` at 140 bytes/fragment (`ceil(raw / 140)`).
    pub raw_ur_140b_parts: usize,
    /// Multipart UR fragment count for `ua_raw_bytes` at 140 bytes/fragment (`ceil(ua / 140)`).
    pub ua_ur_140b_parts: usize,
}

/// Computes exact BIP-350 Bech32m character count for `raw_bytes` with `hrp_len`.
#[must_use]
pub const fn bech32m_char_len(hrp_len: usize, raw_bytes: usize) -> usize {
    let data_chars = (raw_bytes * 8).div_ceil(5);
    hrp_len + 1 + data_chars + 6
}

/// Computes `compactSize` encoded byte length for `n`.
#[must_use]
pub const fn compact_size_len(n: usize) -> usize {
    if n < 253 {
        1
    } else if n <= u16::MAX as usize {
        3
    } else if n <= u32::MAX as usize {
        5
    } else {
        9
    }
}

/// Computes UX size metrics for a receiver format.
#[must_use]
pub fn receiver_size_metrics(
    label: &'static str,
    hrp_len: usize,
    raw_bytes: usize,
    ua_typecode_bytes: usize,
) -> ReceiverSizeMetrics {
    const QR_V40L_ALPHANUM: usize = 4_296;
    const QR_V40L_BYTE: usize = 2_953;
    const UR_FRAG_BYTES: usize = 140;

    let bech32m_chars = bech32m_char_len(hrp_len, raw_bytes);
    // Single-receiver ZIP 316 UA: typecode + compactSize(len) + raw_bytes + 16 B F4Jumble padding.
    let ua_raw_bytes = ua_typecode_bytes + compact_size_len(raw_bytes) + raw_bytes + 16;
    let ua_bech32m_chars = bech32m_char_len(hrp_len, ua_raw_bytes);

    ReceiverSizeMetrics {
        label,
        raw_bytes,
        bech32m_chars,
        ua_raw_bytes,
        ua_bech32m_chars,
        qr_v40l_alphanumeric_capacity: QR_V40L_ALPHANUM,
        qr_v40l_byte_capacity: QR_V40L_BYTE,
        fits_static_qr_v40l_alphanumeric: bech32m_chars <= QR_V40L_ALPHANUM,
        ua_fits_static_qr_v40l_alphanumeric: ua_bech32m_chars <= QR_V40L_ALPHANUM,
        fits_static_qr_v40l_byte: raw_bytes <= QR_V40L_BYTE,
        raw_ur_140b_parts: raw_bytes.div_ceil(UR_FRAG_BYTES),
        ua_ur_140b_parts: ua_raw_bytes.div_ceil(UR_FRAG_BYTES),
    }
}

/// Standard size metrics comparing ECDH-only (44 B), compact short (79 B), and Hybrid ML-KEM-768 (1,228 B).
#[must_use]
pub fn standard_receiver_size_metrics() -> [ReceiverSizeMetrics; 3] {
    // ZIP 316 mainnet UA HRP is "u" (1 char).
    [
        receiver_size_metrics("ecdh_only_44b", 1, ECDH_ONLY_RECEIVER_LEN, 1),
        receiver_size_metrics("compact_short_79b", 1, 79, 1),
        receiver_size_metrics("hybrid_mlkem768_1228b", 1, HYBRID_RECEIVER_LEN, 3),
    ]
}

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

/// Encodes arbitrary bytes using BIP-350 Bech32m with the given lowercase ASCII `hrp`.
pub fn encode_bech32m(hrp: &str, data: &[u8]) -> Result<String, ReceiverError> {
    if hrp.is_empty() || !hrp.bytes().all(|b| (33..=126).contains(&b) && !b.is_ascii_uppercase()) {
        return Err(ReceiverError::InvalidBech32mHrp(
            "HRP must be non-empty lowercase ASCII printable characters",
        ));
    }

    let mut payload = Vec::with_capacity((data.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            payload.push(((acc >> bits) & 0x1f) as u8);
        }
    }
    if bits > 0 {
        payload.push(((acc << (5 - bits)) & 0x1f) as u8);
    }

    let mut chk_input = Vec::with_capacity(hrp.len() * 2 + 1 + payload.len() + 6);
    for b in hrp.bytes() {
        chk_input.push(b >> 5);
    }
    chk_input.push(0);
    for b in hrp.bytes() {
        chk_input.push(b & 0x1f);
    }
    chk_input.extend_from_slice(&payload);
    chk_input.extend_from_slice(&[0; 6]);
    let polymod = bech32_polymod(&chk_input) ^ BECH32M_CONST;

    let mut out = String::with_capacity(hrp.len() + 1 + payload.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for v in payload {
        out.push(BECH32_CHARSET[usize::from(v)] as char);
    }
    for i in 0..6 {
        let v = ((polymod >> (5 * (5 - i))) & 0x1f) as usize;
        out.push(BECH32_CHARSET[v] as char);
    }
    Ok(out)
}
