//! ZIP-XXXY zero-ZEC post-quantum onboarding (`req-pqek` ZIP 321 URI codec) and statically
//! bounded, non-custodial benefactor registration relay aligned with NU9 per-Ironwood-action
//! `ZKR1` bundles.

pub mod admission;
pub mod constants;
pub mod error;
pub mod http;
pub mod relay;
pub mod uri;

#[cfg(test)]
mod tests;

pub use admission::{
    AdmissionContext, AdmissionPolicy, AdmissionProof, PowChallenge, StatelessPowPolicy,
    compute_pow_work_hash, leading_zero_bits, solve_pow_challenge,
};
pub use constants::{
    FULL_BATCH_BUNDLE_BYTES, FULL_BATCH_REGISTRATION_FEE_ZAT, GIFT_SWEEP_CONFIRMATIONS_MIN,
    HOUR_SECONDS, HTTP_CLIENT_ID_DOMAIN, HTTP_SUBMIT_BODY_BYTES_MAX,
    PERMANENT_QR_CONFIRMATIONS_MIN, POW_CHALLENGE_MAC_DOMAIN, POW_WORK_HASH_DOMAIN,
    RELAY_BATCH_ENTRIES_MAX, RELAY_BATCH_ENTRIES_MIN, RELAY_CLIENT_SUBMISSIONS_PER_HOUR,
    RELAY_CLIENT_TRACKER_SLOTS_MAX, RELAY_FEE_LEDGER_SLOTS_MAX, RELAY_HOLD_SECONDS_MAX,
    RELAY_HOURLY_FEE_ZAT_MAX, RELAY_LABEL_BYTES_MAX, RELAY_POW_CHALLENGE_SECONDS,
    RELAY_POW_DIFFICULTY_BITS_MAX, RELAY_POW_DIFFICULTY_BITS_MIN, RELAY_QUEUE_ENTRIES_MAX,
    REQ_PQEK_BASE64URL_CHARS, REQ_PQEK_PARAM_NAME, SELF_REG_DELAY_BLOCKS_MAX,
    SELF_REG_DELAY_BLOCKS_MIN, SHORT_ADDRESS_CONFIRMATIONS_MIN, SOLO_REGISTRATION_FEE_ZAT,
    ZIP321_ADDRESS_BYTES_MAX, ZIP321_MEMO_BYTES_MAX, ZIP321_QUERY_PARAMS_MAX,
    ZIP321_URI_BYTES_MAX,
};
pub use error::{RelayError, UriError};
pub use http::{
    CLIENT_ID_HEADER_NAME, ChallengeQuery, FixedRelayClock, HttpErrorResponse, HttpRelayState,
    HttpSubmitRequest, HttpSubmitResponse, RelayClock, SystemRelayClock, relay_router,
};
pub use relay::{
    BenefactorRelay, ChainDuplicateChecker, ClientId, InMemoryDuplicateChecker,
    RegistrationBundlePlan, RelayConfig, SubmitReceipt, plan_registration_bundle,
    validate_registration_bundle_actions,
};
pub use uri::{
    PqPaymentRequest, decode_ek_base64url, decode_req_pqek_uri, encode_ek_base64url,
    encode_req_pqek_uri,
};
