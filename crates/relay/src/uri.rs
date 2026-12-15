//! ZIP 321 `req-pqek` full-key post-quantum payment request URI codec (ZIP-XXXY §2).
//!
//! Encodes and decodes `zcash:<addr>?req-pqek=<1,579 unpadded Base64url chars>` plus optional
//! `amount` and `memo` parameters. Decoders fail closed on malformed Base64url, wrong byte
//! length, invalid FIPS 203 §7.2 modulus coefficients, duplicate parameters, or unknown `req-*`
//! parameters.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ironwood_pki_protocol::{
    EncapsulationKey, KEY_BYTES, is_valid_fips203_ek_bytes, u32_to_usize, usize_to_u32,
};

use crate::constants::{
    REQ_PQEK_BASE64URL_CHARS, REQ_PQEK_PARAM_NAME, ZIP321_ADDRESS_BYTES_MAX, ZIP321_MEMO_BYTES_MAX,
    ZIP321_QUERY_PARAMS_MAX, ZIP321_URI_BYTES_MAX,
};
use crate::error::UriError;

/// Canonical ZIP 321 URI scheme prefix.
const ZCASH_URI_SCHEME: &str = "zcash:";

/// Maximum Zcash supply in whole ZEC (`21,000,000`).
const ZEC_SUPPLY_MAX: u64 = 21_000_000;

/// Maximum fractional decimal digits in a ZIP 321 ZEC amount (`1 ZEC = 10^8 zat`).
const ZEC_FRACTIONAL_DIGITS_MAX: u32 = 8;

/// Decoded or constructible ZIP 321 full-key post-quantum payment request (`req-pqek`).
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct PqPaymentRequest {
    pub address: String,
    pub ek: EncapsulationKey,
    pub amount: Option<String>,
    pub memo: Option<Vec<u8>>,
}

impl PqPaymentRequest {
    /// Creates a minimal `req-pqek` payment request with validated `address` and `ek`.
    pub fn new(address: impl Into<String>, ek: EncapsulationKey) -> Result<Self, UriError> {
        let address = address.into();
        validate_address(&address)?;
        assert!(is_valid_fips203_ek_bytes(ek.as_bytes()));
        assert!(!address.is_empty());
        Ok(Self {
            address,
            ek,
            amount: None,
            memo: None,
        })
    }

    /// Attaches a validated ZIP 321 decimal ZEC `amount` (e.g. `"1.25"`).
    pub fn with_amount(mut self, amount: impl Into<String>) -> Result<Self, UriError> {
        let amount = amount.into();
        validate_amount(&amount)?;
        assert!(!amount.is_empty());
        assert!(amount.is_ascii());
        self.amount = Some(amount);
        Ok(self)
    }

    /// Attaches a validated raw `memo` payload (up to 512 bytes per ZIP 321).
    pub fn with_memo_bytes(mut self, memo: Vec<u8>) -> Result<Self, UriError> {
        validate_memo_len(&memo)?;
        assert!(memo.len() <= u32_to_usize(ZIP321_MEMO_BYTES_MAX));
        assert!(is_valid_fips203_ek_bytes(self.ek.as_bytes()));
        self.memo = Some(memo);
        Ok(self)
    }

    /// Attaches a validated UTF-8 text `memo` (up to 512 bytes per ZIP 321).
    pub fn with_memo_text(self, memo: &str) -> Result<Self, UriError> {
        let bytes = memo.as_bytes().to_vec();
        assert!(bytes.len() == memo.len());
        assert!(is_valid_fips203_ek_bytes(self.ek.as_bytes()));
        self.with_memo_bytes(bytes)
    }

    /// Encodes this payment request into its canonical ZIP 321 `zcash:` URI.
    pub fn encode_uri(&self) -> Result<String, UriError> {
        encode_req_pqek_uri(self)
    }

    /// Decodes a canonical ZIP 321 `req-pqek` URI, failing closed on any violation.
    pub fn decode_uri(uri: &str) -> Result<Self, UriError> {
        decode_req_pqek_uri(uri)
    }
}

/// Encodes a validated 1,184-byte ML-KEM-768 encapsulation key as 1,579 unpadded Base64url chars.
pub fn encode_ek_base64url(ek: &EncapsulationKey) -> String {
    assert!(is_valid_fips203_ek_bytes(ek.as_bytes()));
    let encoded = URL_SAFE_NO_PAD.encode(ek.as_bytes());
    assert!(encoded.len() == u32_to_usize(REQ_PQEK_BASE64URL_CHARS));
    assert!(!encoded.contains('='));
    encoded
}

/// Decodes and validates a 1,579-char unpadded Base64url ML-KEM-768 encapsulation key.
///
/// Fails closed on wrong character length, non-Base64url bytes, padding `=`, non-canonical
/// trailing bits, wrong byte length, or invalid FIPS 203 §7.2 modulus coefficients (`>= 3,329`).
pub fn decode_ek_base64url(encoded: &str) -> Result<EncapsulationKey, UriError> {
    let expected_chars = u32_to_usize(REQ_PQEK_BASE64URL_CHARS);
    if encoded.len() != expected_chars {
        return Err(UriError::InvalidReqPqekLength {
            expected_chars: REQ_PQEK_BASE64URL_CHARS,
            actual_chars: encoded.len() as u64,
        });
    }
    if !is_unpadded_base64url_ascii(encoded) {
        return Err(UriError::InvalidBase64Url {
            param: REQ_PQEK_PARAM_NAME,
        });
    }

    let decoded = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| UriError::InvalidBase64Url {
            param: REQ_PQEK_PARAM_NAME,
        })?;
    let ek = EncapsulationKey::from_slice(&decoded)?;

    // Paired canonicality assertion: decoded key must re-encode identically and pass FIPS 203.
    assert!(decoded.len() == u32_to_usize(KEY_BYTES));
    assert!(is_valid_fips203_ek_bytes(ek.as_bytes()));
    assert!(encode_ek_base64url(&ek) == encoded);
    Ok(ek)
}

/// Encodes a `PqPaymentRequest` into `zcash:<addr>?req-pqek=<1579 chars>[&amount=...][&memo=...]`.
pub fn encode_req_pqek_uri(request: &PqPaymentRequest) -> Result<String, UriError> {
    validate_address(&request.address)?;
    if let Some(amount) = &request.amount {
        validate_amount(amount)?;
    }
    if let Some(memo) = &request.memo {
        validate_memo_len(memo)?;
    }

    let ek_b64 = encode_ek_base64url(&request.ek);
    let mut uri = String::with_capacity(
        ZCASH_URI_SCHEME.len() + request.address.len() + 1 + REQ_PQEK_PARAM_NAME.len() + 1
            + ek_b64.len()
            + 64,
    );
    uri.push_str(ZCASH_URI_SCHEME);
    uri.push_str(&request.address);
    uri.push('?');
    uri.push_str(REQ_PQEK_PARAM_NAME);
    uri.push('=');
    uri.push_str(&ek_b64);

    if let Some(amount) = &request.amount {
        uri.push_str("&amount=");
        uri.push_str(amount);
    }
    if let Some(memo) = &request.memo {
        let memo_b64 = URL_SAFE_NO_PAD.encode(memo);
        assert!(!memo_b64.contains('='));
        uri.push_str("&memo=");
        uri.push_str(&memo_b64);
    }

    if uri.len() > u32_to_usize(ZIP321_URI_BYTES_MAX) {
        return Err(UriError::UriTooLong {
            actual_bytes: uri.len() as u64,
            max_bytes: ZIP321_URI_BYTES_MAX,
        });
    }
    assert!(uri.starts_with(ZCASH_URI_SCHEME));
    assert!(uri.contains("req-pqek="));
    Ok(uri)
}

/// Decodes a ZIP 321 `req-pqek` URI, failing closed on any syntax, Base64url, or FIPS 203 error.
pub fn decode_req_pqek_uri(uri: &str) -> Result<PqPaymentRequest, UriError> {
    if uri.len() > u32_to_usize(ZIP321_URI_BYTES_MAX) {
        return Err(UriError::UriTooLong {
            actual_bytes: uri.len() as u64,
            max_bytes: ZIP321_URI_BYTES_MAX,
        });
    }
    validate_uri_characters(uri)?;

    let body = uri
        .strip_prefix(ZCASH_URI_SCHEME)
        .ok_or(UriError::InvalidScheme)?;
    let (address, query) = body.split_once('?').ok_or(UriError::MissingReqPqek)?;
    validate_address(address)?;
    if query.is_empty() || query.contains('?') {
        return Err(UriError::MalformedQueryParam);
    }

    let parsed = parse_query_params(query)?;
    let ek = parsed.ek.ok_or(UriError::MissingReqPqek)?;
    assert!(is_valid_fips203_ek_bytes(ek.as_bytes()));
    assert!(!address.is_empty());

    Ok(PqPaymentRequest {
        address: address.to_owned(),
        ek,
        amount: parsed.amount,
        memo: parsed.memo,
    })
}

struct ParsedQueryParams {
    ek: Option<EncapsulationKey>,
    amount: Option<String>,
    memo: Option<Vec<u8>>,
}

fn parse_query_params(query: &str) -> Result<ParsedQueryParams, UriError> {
    assert!(!query.is_empty());
    let mut seen_names: [Option<&str>; ZIP321_QUERY_PARAMS_MAX as usize] =
        [None; ZIP321_QUERY_PARAMS_MAX as usize];
    let mut seen_count: u32 = 0;

    let mut ek: Option<EncapsulationKey> = None;
    let mut amount: Option<String> = None;
    let mut memo: Option<Vec<u8>> = None;

    for pair in query.split('&') {
        if seen_count >= ZIP321_QUERY_PARAMS_MAX {
            return Err(UriError::TooManyQueryParams {
                max_params: ZIP321_QUERY_PARAMS_MAX,
            });
        }
        let (name, value) = pair.split_once('=').ok_or(UriError::MalformedQueryParam)?;
        validate_param_name(name)?;
        record_unique_param_name(&mut seen_names, &mut seen_count, name)?;

        if name == REQ_PQEK_PARAM_NAME {
            ek = Some(decode_ek_base64url(value)?);
        } else if name == "amount" {
            validate_amount(value)?;
            amount = Some(value.to_owned());
        } else if name == "memo" {
            memo = Some(decode_memo_base64url(value)?);
        } else if name.starts_with("req-") {
            return Err(UriError::UnsupportedRequiredParam {
                name: name.to_owned(),
            });
        }
    }

    assert!(seen_count >= 1);
    assert!(seen_count <= ZIP321_QUERY_PARAMS_MAX);
    Ok(ParsedQueryParams { ek, amount, memo })
}

fn record_unique_param_name<'a>(
    seen_names: &mut [Option<&'a str>; ZIP321_QUERY_PARAMS_MAX as usize],
    seen_count: &mut u32,
    name: &'a str,
) -> Result<(), UriError> {
    assert!(*seen_count < ZIP321_QUERY_PARAMS_MAX);
    assert!(!name.is_empty());

    for index in 0..*seen_count {
        let existing = seen_names[u32_to_usize(index)].expect("populated below seen_count");
        if existing == name {
            return Err(UriError::DuplicateQueryParam {
                name: name.to_owned(),
            });
        }
    }

    seen_names[u32_to_usize(*seen_count)] = Some(name);
    *seen_count += 1;
    assert!(*seen_count <= ZIP321_QUERY_PARAMS_MAX);
    Ok(())
}

fn validate_uri_characters(uri: &str) -> Result<(), UriError> {
    assert!(uri.len() <= u32_to_usize(ZIP321_URI_BYTES_MAX));
    for byte in uri.bytes() {
        // Reject ASCII control characters, whitespace, non-ASCII bytes, and `#` fragments.
        if !(0x21..=0x7e).contains(&byte) || byte == b'#' {
            return Err(UriError::ForbiddenCharacter);
        }
    }
    assert!(uri.is_ascii());
    Ok(())
}

fn validate_address(address: &str) -> Result<(), UriError> {
    if address.is_empty() || address.len() > u32_to_usize(ZIP321_ADDRESS_BYTES_MAX) {
        return Err(UriError::InvalidAddress);
    }
    if !address.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err(UriError::InvalidAddress);
    }
    assert!(!address.is_empty());
    assert!(address.len() <= u32_to_usize(ZIP321_ADDRESS_BYTES_MAX));
    Ok(())
}

fn validate_param_name(name: &str) -> Result<(), UriError> {
    if name.is_empty() {
        return Err(UriError::MalformedQueryParam);
    }
    let valid = name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'+' || byte == b'.');
    if !valid {
        return Err(UriError::MalformedQueryParam);
    }
    assert!(!name.is_empty());
    assert!(name.is_ascii());
    Ok(())
}

fn validate_amount(amount: &str) -> Result<(), UriError> {
    if amount.is_empty() {
        return Err(UriError::InvalidAmount {
            value: amount.to_owned(),
        });
    }
    let (whole_str, frac_str) = match amount.split_once('.') {
        Some((whole, frac)) => (whole, Some(frac)),
        None => (amount, None),
    };
    if whole_str.is_empty() || !whole_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UriError::InvalidAmount {
            value: amount.to_owned(),
        });
    }

    let whole_zec: u64 = whole_str.parse().map_err(|_| UriError::InvalidAmount {
        value: amount.to_owned(),
    })?;
    let mut has_nonzero_frac = false;
    if let Some(frac) = frac_str {
        let frac_len = usize_to_u32(frac.len()).unwrap_or(u32::MAX);
        if frac.is_empty()
            || frac_len > ZEC_FRACTIONAL_DIGITS_MAX
            || !frac.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(UriError::InvalidAmount {
                value: amount.to_owned(),
            });
        }
        has_nonzero_frac = frac.bytes().any(|b| b != b'0');
    }

    if whole_zec > ZEC_SUPPLY_MAX || (whole_zec == ZEC_SUPPLY_MAX && has_nonzero_frac) {
        return Err(UriError::InvalidAmount {
            value: amount.to_owned(),
        });
    }
    assert!(whole_zec <= ZEC_SUPPLY_MAX);
    assert!(amount.is_ascii());
    Ok(())
}

fn validate_memo_len(memo: &[u8]) -> Result<(), UriError> {
    const { assert!(ZIP321_MEMO_BYTES_MAX == 512) };
    let max_bytes = u32_to_usize(ZIP321_MEMO_BYTES_MAX);
    if memo.len() > max_bytes {
        return Err(UriError::MemoTooLong {
            actual_bytes: memo.len() as u64,
            max_bytes: ZIP321_MEMO_BYTES_MAX,
        });
    }
    assert!(memo.len() <= max_bytes);
    Ok(())
}

fn decode_memo_base64url(encoded: &str) -> Result<Vec<u8>, UriError> {
    if !is_unpadded_base64url_ascii(encoded) {
        return Err(UriError::InvalidBase64Url { param: "memo" });
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| UriError::InvalidBase64Url { param: "memo" })?;
    validate_memo_len(&decoded)?;
    assert!(decoded.len() <= u32_to_usize(ZIP321_MEMO_BYTES_MAX));
    assert!(URL_SAFE_NO_PAD.encode(&decoded) == encoded);
    Ok(decoded)
}

fn is_unpadded_base64url_ascii(value: &str) -> bool {
    let valid = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if valid {
        assert!(!value.contains('='));
        assert!(!value.contains('+'));
        assert!(!value.contains('/'));
    }
    valid
}
