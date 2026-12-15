//! Explicit division and integer conversion helpers enforcing TigerStyle arithmetic safety.

use crate::constants::OPAQUE_BYTE_BURN_ZAT;

/// Integer floor division with explicit preconditions and postconditions.
///
/// Panics if `denominator == 0` because dividing by zero is always a programmer error.
#[inline]
pub fn div_floor_u32(numerator: u32, denominator: u32) -> u32 {
    assert!(denominator > 0, "denominator must be positive");
    let quotient = numerator / denominator;
    let remainder = numerator % denominator;
    assert!(remainder < denominator);
    let reconstructed = quotient
        .checked_mul(denominator)
        .and_then(|v| v.checked_add(remainder));
    assert!(reconstructed == Some(numerator));
    quotient
}

/// Exact integer division that asserts `numerator` is an exact multiple of `denominator`.
///
/// Callers parsing untrusted wire inputs must validate divisibility first and return an
/// operating error before calling `div_exact_u32`.
#[inline]
pub fn div_exact_u32(numerator: u32, denominator: u32) -> u32 {
    assert!(denominator > 0, "denominator must be positive");
    assert!(
        numerator.is_multiple_of(denominator),
        "numerator {numerator} must be an exact multiple of {denominator}"
    );
    let quotient = numerator / denominator;
    assert!(quotient.checked_mul(denominator) == Some(numerator));
    quotient
}

/// Integer ceiling division computed in `u64` to prevent intermediate overflow.
#[inline]
pub fn div_ceil_u32(numerator: u32, denominator: u32) -> u32 {
    assert!(denominator > 0, "denominator must be positive");
    let num_u64 = u64::from(numerator);
    let den_u64 = u64::from(denominator);
    let quotient_u64 = num_u64.div_ceil(den_u64);
    assert!(quotient_u64 <= u64::from(u32::MAX));
    let quotient = quotient_u64 as u32;
    assert!(u64::from(quotient) * den_u64 >= num_u64);
    if quotient > 0 {
        assert!(u64::from(quotient - 1) * den_u64 < num_u64);
    }
    quotient
}

/// Converts a protocol `u32` length or index into a host `usize` for slice indexing.
#[inline]
pub fn u32_to_usize(value: u32) -> usize {
    const { assert!(usize::BITS >= 32) };
    let converted = usize::try_from(value).expect("host pointer width must be at least 32 bits");
    assert!(u32::try_from(converted) == Ok(value));
    converted
}

/// Converts a bounded slice length `usize` into an explicit protocol `u32`.
#[inline]
pub fn usize_to_u32(value: usize) -> Option<u32> {
    let converted = u32::try_from(value).ok();
    if let Some(narrow) = converted {
        assert!(u32_to_usize(narrow) == value);
    } else {
        assert!(value > u32_to_usize(u32::MAX));
    }
    converted
}

/// Computes the exact consensus burn in zatoshis for `opaque_bytes_count` opaque bytes.
#[inline]
pub fn opaque_bytes_burn_zat(opaque_bytes_count: u32) -> u64 {
    const { assert!(OPAQUE_BYTE_BURN_ZAT > 0) };
    let burn_zat = u64::from(opaque_bytes_count)
        .checked_mul(OPAQUE_BYTE_BURN_ZAT)
        .expect("u32 * OPAQUE_BYTE_BURN_ZAT cannot overflow u64");
    assert!(burn_zat / OPAQUE_BYTE_BURN_ZAT == u64::from(opaque_bytes_count));
    burn_zat
}
