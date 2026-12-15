//! Structured operating errors for ZIP-XXXY URI decoding and benefactor relay operations.

use http::StatusCode;
use ironwood_pki_protocol::ProtocolError;
use thiserror::Error;

/// Operating errors returned when encoding or decoding ZIP 321 `req-pqek` payment request URIs.
#[derive(Clone, Eq, PartialEq, Debug, Error)]
pub enum UriError {
    /// URI exceeds the maximum accepted byte length.
    #[error("URI length {actual_bytes} exceeds maximum {max_bytes}")]
    UriTooLong { actual_bytes: u64, max_bytes: u32 },

    /// URI does not start with the canonical `zcash:` scheme.
    #[error("URI must begin with canonical 'zcash:' scheme")]
    InvalidScheme,

    /// Address segment is empty, too long, or contains disallowed characters.
    #[error("invalid Zcash address in URI")]
    InvalidAddress,

    /// URI contains a `#` fragment, whitespace, or ASCII control characters.
    #[error("URI contains forbidden control, whitespace, or fragment character")]
    ForbiddenCharacter,

    /// URI has no query section or no `req-pqek` parameter.
    #[error("URI is missing required 'req-pqek' parameter")]
    MissingReqPqek,

    /// Query string contains too many parameters.
    #[error("URI query contains more than {max_params} parameters")]
    TooManyQueryParams { max_params: u32 },

    /// A query item is missing `=` or has an empty parameter name.
    #[error("malformed query parameter")]
    MalformedQueryParam,

    /// The same query parameter name appears more than once.
    #[error("duplicate query parameter '{name}'")]
    DuplicateQueryParam { name: String },

    /// Encountered an unrecognized ZIP 321 `req-*` parameter (MUST fail closed).
    #[error("unsupported required ZIP 321 parameter '{name}'")]
    UnsupportedRequiredParam { name: String },

    /// `req-pqek` value does not have the exact 1,579-character unpadded Base64url length.
    #[error("invalid req-pqek character length: expected {expected_chars}, got {actual_chars}")]
    InvalidReqPqekLength {
        expected_chars: u32,
        actual_chars: u64,
    },

    /// `req-pqek` or `memo` is not canonical unpadded Base64url.
    #[error("invalid unpadded Base64url encoding in '{param}'")]
    InvalidBase64Url { param: &'static str },

    /// Decoded `ek` fails length or FIPS 203 §7.2 modulus validation.
    #[error("invalid ML-KEM-768 encapsulation key: {0}")]
    InvalidEncapsulationKey(#[from] ProtocolError),

    /// `amount` parameter violates ZIP 321 decimal ZEC formatting or supply bounds.
    #[error("invalid ZIP 321 amount '{value}'")]
    InvalidAmount { value: String },

    /// Decoded `memo` exceeds the 512-byte Zcash memo field limit.
    #[error("memo length {actual_bytes} exceeds maximum {max_bytes} bytes")]
    MemoTooLong { actual_bytes: u64, max_bytes: u32 },
}

/// Operating errors returned by the non-custodial benefactor registration relay.
#[derive(Clone, Eq, PartialEq, Debug, Error)]
pub enum RelayError {
    /// Relay static configuration violates ZIP-XXXY bounds.
    #[error("invalid relay configuration: {reason}")]
    InvalidConfig { reason: &'static str },

    /// Encapsulation key encoding or FIPS 203 §7.2 validation failed.
    #[error("invalid encapsulation key: {0}")]
    InvalidKey(#[from] ProtocolError),

    /// Encapsulation key Base64url string is malformed.
    #[error("invalid encapsulation key encoding: {0}")]
    InvalidKeyEncoding(#[from] UriError),

    /// Provided admission proof kind is not accepted by the active `AdmissionPolicy`.
    #[error("unsupported admission proof type")]
    UnsupportedAdmissionProof,

    /// PoW challenge `relay_id`, `network`, `digest`, or `difficulty_bits` does not match.
    #[error("PoW challenge context mismatch: {reason}")]
    ChallengeContextMismatch { reason: &'static str },

    /// PoW challenge has passed its expiry timestamp (`now_unix >= expires_unix`).
    #[error("PoW challenge expired at {expires_unix} (now {now_unix})")]
    ChallengeExpired { expires_unix: u64, now_unix: u64 },

    /// PoW challenge HMAC-SHA256 tag failed constant-time verification.
    #[error("PoW challenge MAC verification failed")]
    InvalidChallengeMac,

    /// PoW nonce hash does not meet the required leading-zero-bit difficulty.
    #[error("insufficient PoW: required {required_bits} leading zero bits, got {actual_bits}")]
    InsufficientPow {
        required_bits: u32,
        actual_bits: u32,
    },

    /// Pluggable `AdmissionPolicy` rejected the client proof.
    #[error("admission policy denied request: {reason}")]
    AdmissionDenied { reason: &'static str },

    /// Key digest is already pending in the relay queue or known on-chain/mempool.
    #[error("duplicate key digest already queued or registered")]
    DuplicateKey,

    /// Client has exhausted its sliding hourly submission quota.
    #[error("client exceeded hourly submission quota ({limit_per_hour}/hr)")]
    ClientQuotaExceeded {
        limit_per_hour: u32,
        retry_after_seconds: u64,
    },

    /// Relay pending queue reached its static `RELAY_QUEUE_ENTRIES_MAX` bound.
    #[error("relay queue full (capacity {capacity_entries})")]
    QueueFull { capacity_entries: u32 },

    /// Global sliding hourly consensus burn cap would be exceeded.
    #[error("relay hourly burn cap exceeded (spent {spent_zat} / cap {cap_zat} zat)")]
    HourlyBurnCapExceeded {
        spent_zat: u64,
        required_zat: u64,
        cap_zat: u64,
    },

    /// Hard ZIP-XXXY §4 prohibition violated: mixing registration and payment/discovery actions.
    #[error("forbidden bundle composition: {reason}")]
    MixedRegistrationAndPayment { reason: &'static str },
}

impl RelayError {
    /// Maps a `RelayError` to its canonical HTTP status code for the intake router.
    pub fn http_status(&self) -> StatusCode {
        let status = match self {
            Self::InvalidConfig { .. } => StatusCode::INTERNAL_SERVER_ERROR,
            Self::InvalidKey(_)
            | Self::InvalidKeyEncoding(_)
            | Self::MixedRegistrationAndPayment { .. } => StatusCode::BAD_REQUEST,
            Self::UnsupportedAdmissionProof
            | Self::ChallengeContextMismatch { .. }
            | Self::ChallengeExpired { .. }
            | Self::InvalidChallengeMac
            | Self::InsufficientPow { .. }
            | Self::AdmissionDenied { .. } => StatusCode::FORBIDDEN,
            Self::DuplicateKey => StatusCode::CONFLICT,
            Self::ClientQuotaExceeded { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::QueueFull { .. } | Self::HourlyBurnCapExceeded { .. } => {
                StatusCode::SERVICE_UNAVAILABLE
            }
        };
        assert!(status.is_client_error() || status.is_server_error());
        assert!(status != StatusCode::OK);
        status
    }
}
