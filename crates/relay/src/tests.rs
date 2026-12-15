//! Exhaustive positive and negative-space unit tests for ZIP-XXXY URI codec, stateless PoW,
//! pluggable admission control, bounded benefactor relay, NU9 bundle separation, and HTTP router.

use std::sync::Arc;

use axum::body::Body;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use ironwood_pki_protocol::{
    DISCOVERY_HINT_BYTES, DiscoveryTag, EncapsulationKey, KEM_CIPHERTEXT_BYTES, KEY_BYTES,
    OPAQUE_BYTE_BURN_ZAT, REGISTRATION_ACTION_BYTES, encode_discovery_action,
    encode_registration_action, parse_registration_action, u32_to_usize,
};
use tower::ServiceExt;

use crate::admission::{
    AdmissionContext, AdmissionPolicy, AdmissionProof, PowChallenge, StatelessPowPolicy,
    leading_zero_bits, solve_pow_challenge,
};
use crate::constants::{
    FULL_BATCH_BUNDLE_BYTES, FULL_BATCH_ENVELOPE_BURN_ZAT, HOUR_SECONDS,
    RELAY_CLIENT_SUBMISSIONS_PER_HOUR, RELAY_HOLD_SECONDS_MAX, RELAY_POW_CHALLENGE_SECONDS,
    RELAY_POW_DIFFICULTY_BITS_MIN, RELAY_QUEUE_ENTRIES_MAX, REQ_PQEK_BASE64URL_CHARS,
    SOLO_ENVELOPE_BURN_ZAT, ZIP321_MEMO_BYTES_MAX,
};
use crate::error::{RelayError, UriError};
use crate::http::{
    CLIENT_ID_HEADER_NAME, FixedRelayClock, HttpRelayState, HttpSubmitRequest, HttpSubmitResponse,
    relay_router,
};
use crate::relay::{
    BenefactorRelay, ClientId, InMemoryDuplicateChecker, RelayConfig, plan_registration_bundle,
    validate_registration_bundle_actions,
};
use crate::uri::{
    PqPaymentRequest, decode_ek_base64url, decode_req_pqek_uri, encode_ek_base64url,
    encode_req_pqek_uri,
};

const TEST_GENESIS_HASH: [u8; 32] = [0x42; 32];
const TEST_SECRET_KEY: [u8; 32] = [0x9a; 32];
const TEST_ADDRESS: &str = "u1ironwoodtestaddress0000000000000000000000000000000000000000";

/// Deterministic FIPS-203-valid ML-KEM-768 encapsulation key generator parameterized by `seed`.
fn make_valid_ek(seed: u32) -> EncapsulationKey {
    let mut bytes = [0u8; KEY_BYTES as usize];
    // Pack valid 12-bit coefficients (< 3,329) by keeping every coefficient <= 0x07ff (2,047).
    for chunk in 0..384u32 {
        let base = u32_to_usize(chunk * 3);
        let c0: u16 = ((seed.wrapping_mul(31).wrapping_add(chunk * 7)) % 3_329) as u16;
        let c1: u16 = ((seed.wrapping_mul(17).wrapping_add(chunk * 13 + 5)) % 3_329) as u16;
        bytes[base] = (c0 & 0xff) as u8;
        bytes[base + 1] = (((c0 >> 8) & 0x0f) as u8) | (((c1 & 0x0f) as u8) << 4);
        bytes[base + 2] = ((c1 >> 4) & 0xff) as u8;
    }
    let seed_bytes = seed.to_le_bytes();
    bytes[1_152..1_156].copy_from_slice(&seed_bytes);
    let ek = EncapsulationKey::from_bytes(bytes).expect("constructed key must satisfy FIPS 203");
    assert!(ek.as_bytes()[1_152..1_156] == seed_bytes);
    assert!(ek.as_bytes().len() == u32_to_usize(KEY_BYTES));
    ek
}

/// Constructs a 1,184-byte buffer containing an invalid FIPS 203 modulus coefficient (`>= 3,329`).
fn make_invalid_modulus_ek_bytes(bad_coeff: u16) -> [u8; KEY_BYTES as usize] {
    assert!(bad_coeff >= 3_329);
    assert!(bad_coeff < 4_096);
    let mut bytes = *make_valid_ek(1).as_bytes();
    bytes[0] = (bad_coeff & 0xff) as u8;
    bytes[1] = (bytes[1] & 0xf0) | (((bad_coeff >> 8) & 0x0f) as u8);
    bytes
}

fn make_client_id(id: u32) -> ClientId {
    let mut raw = [0u8; 32];
    raw[0..4].copy_from_slice(&id.to_le_bytes());
    let client = ClientId::from_bytes(raw);
    assert!(client.as_bytes()[0..4] == id.to_le_bytes());
    assert!(client.as_bytes()[4..32] == [0u8; 28]);
    client
}

/// Test pluggable Blind RSA token policy proving `AdmissionPolicy` extensibility.
struct StaticBlindRsaPolicy {
    expected_token: Vec<u8>,
}

impl AdmissionPolicy for StaticBlindRsaPolicy {
    fn verify(
        &self,
        context: &AdmissionContext<'_>,
        proof: &AdmissionProof,
    ) -> Result<(), RelayError> {
        assert!(!self.expected_token.is_empty());
        assert!(context.digest.as_bytes().len() == 32);
        match proof {
            AdmissionProof::BlindRsaToken { token_bytes } => {
                if token_bytes == &self.expected_token {
                    Ok(())
                } else {
                    Err(RelayError::AdmissionDenied {
                        reason: "invalid blind RSA token",
                    })
                }
            }
            AdmissionProof::Pow { .. } => Err(RelayError::UnsupportedAdmissionProof),
        }
    }
}

fn make_token_proof(token: &[u8]) -> AdmissionProof {
    assert!(!token.is_empty());
    assert!(token.len() <= 64);
    AdmissionProof::BlindRsaToken {
        token_bytes: token.to_vec(),
    }
}

fn make_token_relay(
    config: RelayConfig,
) -> BenefactorRelay<StaticBlindRsaPolicy, InMemoryDuplicateChecker> {
    let policy = StaticBlindRsaPolicy {
        expected_token: b"valid-blind-rsa-token".to_vec(),
    };
    let checker = InMemoryDuplicateChecker::new(2_048);
    let relay = BenefactorRelay::new(config, policy, checker).expect("valid relay config");
    assert!(relay.queued_entries_count() == 0);
    assert!(relay.hourly_burn_spent_zat(1_000) == 0);
    relay
}

// --- ZIP 321 `req-pqek` URI codec tests ---

#[test]
fn uri_roundtrip_minimal_and_full_params() {
    let ek = make_valid_ek(7);
    let minimal = PqPaymentRequest::new(TEST_ADDRESS, ek.clone()).expect("valid minimal");
    let encoded_min = encode_req_pqek_uri(&minimal).expect("encode minimal");
    assert!(encoded_min.starts_with("zcash:"));
    let decoded_min = decode_req_pqek_uri(&encoded_min).expect("decode minimal");
    assert_eq!(decoded_min, minimal);

    let full = PqPaymentRequest::new(TEST_ADDRESS, ek.clone())
        .expect("valid request")
        .with_amount("12.34567890")
        .expect("valid amount")
        .with_memo_text("Zero-ZEC PQ payment request")
        .expect("valid memo");
    let encoded_full = full.encode_uri().expect("encode full");
    let decoded_full = PqPaymentRequest::decode_uri(&encoded_full).expect("decode full");
    assert_eq!(decoded_full, full);

    let with_optional = format!("{encoded_full}&label=alice");
    let decoded_opt = decode_req_pqek_uri(&with_optional).expect("ignore optional param");
    assert_eq!(decoded_opt, full);
}

#[test]
fn uri_fails_closed_on_invalid_base64_length_and_modulus() {
    let ek = make_valid_ek(11);
    let valid_b64 = encode_ek_base64url(&ek);
    assert_eq!(valid_b64.len(), u32_to_usize(REQ_PQEK_BASE64URL_CHARS));

    // Wrong length (truncated and padded).
    let short_uri = format!("zcash:{TEST_ADDRESS}?req-pqek={}", &valid_b64[..1_578]);
    assert!(matches!(
        decode_req_pqek_uri(&short_uri),
        Err(UriError::InvalidReqPqekLength { .. })
    ));
    let padded_uri = format!("zcash:{TEST_ADDRESS}?req-pqek={valid_b64}=");
    assert!(matches!(
        decode_req_pqek_uri(&padded_uri),
        Err(UriError::InvalidReqPqekLength { .. })
    ));

    // Illegal Base64url characters (`+` and `/`).
    let mut bad_chars = valid_b64.clone().into_bytes();
    bad_chars[10] = b'+';
    let bad_b64 = String::from_utf8(bad_chars).expect("ascii");
    assert!(matches!(
        decode_ek_base64url(&bad_b64),
        Err(UriError::InvalidBase64Url { .. })
    ));

    // Valid 1,579-char Base64url encoding an invalid FIPS 203 modulus (3,329 and 4,095).
    for bad_coeff in [3_329u16, 4_095u16] {
        let bad_bytes = make_invalid_modulus_ek_bytes(bad_coeff);
        let bad_ek_b64 = URL_SAFE_NO_PAD.encode(bad_bytes);
        assert_eq!(bad_ek_b64.len(), u32_to_usize(REQ_PQEK_BASE64URL_CHARS));
        let bad_uri = format!("zcash:{TEST_ADDRESS}?req-pqek={bad_ek_b64}");
        assert!(matches!(
            decode_req_pqek_uri(&bad_uri),
            Err(UriError::InvalidEncapsulationKey(_))
        ));
    }
}

#[test]
fn uri_fails_closed_on_scheme_duplicates_unknown_req_and_limits() {
    let valid_b64 = encode_ek_base64url(&make_valid_ek(19));

    assert_eq!(
        decode_req_pqek_uri(&format!("bitcoin:{TEST_ADDRESS}?req-pqek={valid_b64}")),
        Err(UriError::InvalidScheme)
    );
    assert_eq!(
        decode_req_pqek_uri(&format!("zcash:{TEST_ADDRESS}?amount=1.0")),
        Err(UriError::MissingReqPqek)
    );
    assert!(matches!(
        decode_req_pqek_uri(&format!(
            "zcash:{TEST_ADDRESS}?req-pqek={valid_b64}&req-pqek={valid_b64}"
        )),
        Err(UriError::DuplicateQueryParam { .. })
    ));
    assert!(matches!(
        decode_req_pqek_uri(&format!(
            "zcash:{TEST_ADDRESS}?req-pqek={valid_b64}&req-unknown=1"
        )),
        Err(UriError::UnsupportedRequiredParam { .. })
    ));
    assert_eq!(
        decode_req_pqek_uri(&format!(
            "zcash:{TEST_ADDRESS}?req-pqek={valid_b64}#fragment"
        )),
        Err(UriError::ForbiddenCharacter)
    );
    assert!(matches!(
        decode_req_pqek_uri(&format!(
            "zcash:{TEST_ADDRESS}?req-pqek={valid_b64}&amount=21000000.00000001"
        )),
        Err(UriError::InvalidAmount { .. })
    ));
    assert!(matches!(
        decode_req_pqek_uri(&format!(
            "zcash:{TEST_ADDRESS}?req-pqek={valid_b64}&amount=1.123456789"
        )),
        Err(UriError::InvalidAmount { .. })
    ));

    let oversized_memo = vec![0xab; u32_to_usize(ZIP321_MEMO_BYTES_MAX) + 1];
    assert!(matches!(
        PqPaymentRequest::new(TEST_ADDRESS, make_valid_ek(19))
            .expect("valid")
            .with_memo_bytes(oversized_memo),
        Err(UriError::MemoTooLong { .. })
    ));
}

// --- Stateless PoW & pluggable AdmissionPolicy tests ---

#[test]
fn pow_challenge_issue_solve_verify_and_negative_cases() {
    assert!(
        StatelessPowPolicy::new(TEST_SECRET_KEY, "relay-1", "mainnet", 19, 600).is_err()
    );
    let policy =
        StatelessPowPolicy::with_defaults(TEST_SECRET_KEY, "relay-1", "mainnet").expect("policy");
    assert_eq!(policy.difficulty_bits(), RELAY_POW_DIFFICULTY_BITS_MIN);

    let ek = make_valid_ek(42);
    let digest = ek.digest(&TEST_GENESIS_HASH);
    let issued_at: u64 = 1_700_000_000;
    let challenge = policy.issue_challenge(digest, issued_at);
    assert_eq!(
        challenge.expires_unix,
        issued_at + u64::from(RELAY_POW_CHALLENGE_SECONDS)
    );

    let nonce = solve_pow_challenge(&challenge, 20_000_000).expect("20-bit PoW solution");
    let valid_ctx = AdmissionContext {
        digest: &digest,
        now_unix: challenge.expires_unix - 1,
    };
    assert!(policy.verify_pow(&valid_ctx, &challenge, nonce).is_ok());

    // Negative: expired at exact boundary `now_unix == expires_unix`.
    let expired_ctx = AdmissionContext {
        digest: &digest,
        now_unix: challenge.expires_unix,
    };
    assert!(matches!(
        policy.verify_pow(&expired_ctx, &challenge, nonce),
        Err(RelayError::ChallengeExpired { .. })
    ));

    // Negative: wrong nonce (insufficient work).
    let wrong_nonce = nonce.wrapping_add(1);
    assert!(matches!(
        policy.verify_pow(&valid_ctx, &challenge, wrong_nonce),
        Err(RelayError::InsufficientPow { .. })
    ));

    // Negative: tampered MAC, wrong relay_id, wrong network, wrong digest.
    let mut bad_mac = challenge.clone();
    bad_mac.mac_hex = "0".repeat(64);
    assert_eq!(
        policy.verify_pow(&valid_ctx, &bad_mac, nonce),
        Err(RelayError::InvalidChallengeMac)
    );
    let mut bad_relay = challenge.clone();
    bad_relay.relay_id = "other-relay".to_owned();
    assert!(matches!(
        policy.verify_pow(&valid_ctx, &bad_relay, nonce),
        Err(RelayError::ChallengeContextMismatch { .. })
    ));
    let other_digest = make_valid_ek(43).digest(&TEST_GENESIS_HASH);
    let wrong_digest_ctx = AdmissionContext {
        digest: &other_digest,
        now_unix: issued_at + 1,
    };
    assert!(matches!(
        policy.verify_pow(&wrong_digest_ctx, &challenge, nonce),
        Err(RelayError::ChallengeContextMismatch { .. })
    ));

    // Negative: Blind RSA token rejected by StatelessPowPolicy.
    assert_eq!(
        policy.verify(&valid_ctx, &make_token_proof(b"tok")),
        Err(RelayError::UnsupportedAdmissionProof)
    );
}

#[test]
fn leading_zero_bits_edge_cases() {
    assert_eq!(leading_zero_bits(&[0u8; 32]), 256);
    let mut one_bit = [0u8; 32];
    one_bit[0] = 0x80;
    assert_eq!(leading_zero_bits(&one_bit), 0);
    let mut twenty_bits = [0u8; 32];
    twenty_bits[2] = 0x0f;
    assert_eq!(leading_zero_bits(&twenty_bits), 20);
}

// --- Bounded BenefactorRelay & NU9 batching tests ---

#[test]
fn relay_flushes_eight_key_batch_sorted_with_exact_burn() {
    let mut relay = make_token_relay(RelayConfig::with_defaults(TEST_GENESIS_HASH));
    let proof = make_token_proof(b"valid-blind-rsa-token");
    let now: u64 = 10_000;

    for i in 0..8u32 {
        let receipt = relay
            .submit(make_valid_ek(100 + i), make_client_id(i), &proof, now)
            .expect("submit");
        assert_eq!(receipt.queued_entries_count, i + 1);
    }

    let plan = relay.try_flush(now).expect("flush").expect("8-key batch");
    assert_eq!(plan.actions_count(), 8);
    assert_eq!(plan.total_opaque_bytes(), FULL_BATCH_BUNDLE_BYTES);
    assert_eq!(plan.required_burn_zat(), FULL_BATCH_ENVELOPE_BURN_ZAT);
    assert_eq!(relay.queued_entries_count(), 0);
    assert_eq!(relay.hourly_burn_spent_zat(now), FULL_BATCH_ENVELOPE_BURN_ZAT);

    // Verify digests strictly ascending and actions pass hard bundle validator.
    let mut refs: Vec<&[u8]> = Vec::new();
    for idx in 0..8usize {
        if idx > 0 {
            assert!(plan.digests()[idx - 1] < plan.digests()[idx]);
        }
        assert!(matches!(
            parse_registration_action(&plan.actions()[idx]),
            ironwood_pki_protocol::RegistrationActionOutcome::Valid(_)
        ));
        refs.push(&plan.actions()[idx]);
    }
    assert_eq!(
        validate_registration_bundle_actions(&refs, &TEST_GENESIS_HASH, false),
        Ok(8)
    );
}

#[test]
fn relay_holds_partial_batch_until_deadline_and_supports_min_batch() {
    let mut relay = make_token_relay(RelayConfig::with_defaults(TEST_GENESIS_HASH));
    let proof = make_token_proof(b"valid-blind-rsa-token");
    let t0: u64 = 20_000;

    for i in 0..3u32 {
        relay
            .submit(make_valid_ek(200 + i), make_client_id(i), &proof, t0 + u64::from(i))
            .expect("submit");
    }
    // Before 300s hold deadline: neither try_flush nor try_flush_min_batch flushes 3 keys.
    assert!(relay.try_flush(t0 + u64::from(RELAY_HOLD_SECONDS_MAX) - 1).expect("ok").is_none());
    assert!(
        relay
            .try_flush_min_batch(t0 + u64::from(RELAY_HOLD_SECONDS_MAX) - 1)
            .expect("ok")
            .is_none()
    );

    // Adding a 4th key triggers try_flush_min_batch immediately (4 >= RELAY_BATCH_ENTRIES_MIN).
    relay
        .submit(make_valid_ek(203), make_client_id(3), &proof, t0 + 10)
        .expect("submit 4th");
    assert!(relay.try_flush(t0 + 10).expect("ok").is_none());
    let min_plan = relay
        .try_flush_min_batch(t0 + 10)
        .expect("ok")
        .expect("4-key min batch");
    assert_eq!(min_plan.actions_count(), 4);
    assert_eq!(
        min_plan.required_burn_zat(),
        4 * u64::from(REGISTRATION_ACTION_BYTES) * OPAQUE_BYTE_BURN_ZAT
    );

    // Queue 2 keys and verify try_flush flushes partial batch at exact hold deadline (t + 300s).
    let t1 = t0 + 50;
    relay.submit(make_valid_ek(210), make_client_id(10), &proof, t1).expect("submit");
    relay.submit(make_valid_ek(211), make_client_id(11), &proof, t1 + 5).expect("submit");
    assert!(relay.try_flush(t1 + u64::from(RELAY_HOLD_SECONDS_MAX) - 1).expect("ok").is_none());
    let partial = relay
        .try_flush(t1 + u64::from(RELAY_HOLD_SECONDS_MAX))
        .expect("ok")
        .expect("partial batch at 300s");
    assert_eq!(partial.actions_count(), 2);
    assert_eq!(partial.required_burn_zat(), 2 * SOLO_ENVELOPE_BURN_ZAT);
}

#[test]
fn relay_enforces_queue_full_at_static_capacity() {
    let mut relay = make_token_relay(RelayConfig::with_defaults(TEST_GENESIS_HASH));
    let proof = make_token_proof(b"valid-blind-rsa-token");
    let t0: u64 = 30_000;
    for i in 0..RELAY_QUEUE_ENTRIES_MAX {
        relay
            .submit(make_valid_ek(1_000 + i), make_client_id(i), &proof, t0)
            .expect("queue entry");
    }
    let full_err = relay
        .submit(make_valid_ek(9_999), make_client_id(9_999), &proof, t0)
        .expect_err("queue full");
    assert_eq!(
        full_err,
        RelayError::QueueFull {
            capacity_entries: RELAY_QUEUE_ENTRIES_MAX
        }
    );
    assert_eq!(full_err.http_status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[test]
fn relay_enforces_client_quota_and_duplicate_rejection() {
    let mut relay = make_token_relay(RelayConfig::with_defaults(TEST_GENESIS_HASH));
    let proof = make_token_proof(b"valid-blind-rsa-token");
    let client = make_client_id(77);
    let t0: u64 = 30_000;
    let ek_a = make_valid_ek(500);
    relay.submit(ek_a.clone(), client, &proof, t0).expect("1st");

    // Pending duplicate rejected without consuming the 2nd quota slot.
    assert_eq!(
        relay.submit(ek_a, client, &proof, t0 + 1),
        Err(RelayError::DuplicateKey)
    );
    // Chain/mempool duplicate rejected without consuming the 2nd quota slot.
    let ek_known = make_valid_ek(501);
    relay
        .duplicate_checker_mut()
        .insert(ek_known.digest(&TEST_GENESIS_HASH));
    assert_eq!(
        relay.submit(ek_known, client, &proof, t0 + 2),
        Err(RelayError::DuplicateKey)
    );
    // 2nd distinct key succeeds; 3rd within same hour fails with ClientQuotaExceeded (429).
    relay.submit(make_valid_ek(502), client, &proof, t0 + 3).expect("2nd");
    let quota_err = relay
        .submit(make_valid_ek(503), client, &proof, t0 + 4)
        .expect_err("3rd exceeds 2/hr");
    assert!(matches!(
        quota_err,
        RelayError::ClientQuotaExceeded {
            limit_per_hour: RELAY_CLIENT_SUBMISSIONS_PER_HOUR,
            ..
        }
    ));
    assert_eq!(quota_err.http_status(), StatusCode::TOO_MANY_REQUESTS);
    // After 1 hour sliding window passes, client can submit again.
    relay
        .submit(make_valid_ek(503), client, &proof, t0 + u64::from(HOUR_SECONDS))
        .expect("quota reset after 3600s");
}

#[test]
fn relay_enforces_hourly_burn_cap_and_recovers_after_hour() {
    let mut tight_cfg = RelayConfig::with_defaults(TEST_GENESIS_HASH);
    tight_cfg.hourly_burn_zat_max = FULL_BATCH_ENVELOPE_BURN_ZAT;
    let mut relay = make_token_relay(tight_cfg);
    let proof = make_token_proof(b"valid-blind-rsa-token");
    let t0: u64 = 30_000;

    for i in 0..16u32 {
        relay
            .submit(make_valid_ek(700 + i), make_client_id(700 + i), &proof, t0)
            .expect("queue 16 keys");
    }
    assert!(relay.try_flush(t0).expect("first 8 flush").is_some());
    assert_eq!(relay.hourly_burn_remaining_zat(t0), 0);

    // Second batch hits hourly burn cap; remaining 8 keys stay safely queued.
    let cap_err = relay.try_flush(t0 + 10).expect_err("burn cap");
    assert!(matches!(cap_err, RelayError::HourlyBurnCapExceeded { .. }));
    assert_eq!(cap_err.http_status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(relay.queued_entries_count(), 8);

    // New intake is also rejected while hourly cap is exhausted.
    assert!(matches!(
        relay.submit(make_valid_ek(799), make_client_id(799), &proof, t0 + 11),
        Err(RelayError::HourlyBurnCapExceeded { .. })
    ));

    // After sliding hour expires, queued 8 keys flush cleanly.
    let flushed_after = relay
        .try_flush(t0 + u64::from(HOUR_SECONDS))
        .expect("budget restored")
        .expect("remaining 8 flush");
    assert_eq!(flushed_after.actions_count(), 8);
    assert_eq!(relay.queued_entries_count(), 0);
}

#[test]
fn relay_prunes_chain_duplicates_before_flush_and_rejects_mixed_bundles() {
    let mut relay = make_token_relay(RelayConfig::with_defaults(TEST_GENESIS_HASH));
    let proof = make_token_proof(b"valid-blind-rsa-token");
    let t0: u64 = 40_000;
    let ek_a = make_valid_ek(801);
    let ek_b = make_valid_ek(802);
    relay.submit(ek_a.clone(), make_client_id(1), &proof, t0).expect("a");
    relay.submit(ek_b.clone(), make_client_id(2), &proof, t0).expect("b");

    // Simulate `ek_a` confirming on-chain before the relay flushes.
    relay
        .duplicate_checker_mut()
        .insert(ek_a.digest(&TEST_GENESIS_HASH));
    let plan = relay
        .try_flush(t0 + u64::from(RELAY_HOLD_SECONDS_MAX))
        .expect("flush")
        .expect("only ek_b flushed");
    assert_eq!(plan.actions_count(), 1);
    assert_eq!(plan.digests()[0], ek_b.digest(&TEST_GENESIS_HASH));

    // Hard ZIP-XXXY §4 prohibition: mixing registration and payment/discovery actions MUST fail.
    let reg_action = encode_registration_action(&ek_b);
    let disc_action = encode_discovery_action(
        DiscoveryTag::from_bytes([0x11; 16]),
        &[0x22; KEM_CIPHERTEXT_BYTES as usize],
        &[0x33; DISCOVERY_HINT_BYTES as usize],
    );
    assert!(matches!(
        validate_registration_bundle_actions(&[&reg_action], &TEST_GENESIS_HASH, true),
        Err(RelayError::MixedRegistrationAndPayment { .. })
    ));
    assert!(matches!(
        validate_registration_bundle_actions(
            &[&reg_action, &disc_action],
            &TEST_GENESIS_HASH,
            false
        ),
        Err(RelayError::MixedRegistrationAndPayment { .. })
    ));
    assert!(matches!(
        plan_registration_bundle(&[ek_b.clone(), ek_b], &TEST_GENESIS_HASH, t0),
        Err(RelayError::InvalidKey(_))
    ));
}

// --- Optional Axum HTTP intake router tests ---

async fn fetch_solved_challenge(
    app: &axum::Router,
    ek: &EncapsulationKey,
) -> (PowChallenge, u64) {
    let digest = ek.digest(&TEST_GENESIS_HASH);
    let req = Request::builder()
        .uri(format!("/relay/v1/challenge?digest={}", digest.to_hex()))
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let challenge: PowChallenge = serde_json::from_slice(&bytes).expect("challenge json");
    let nonce = solve_pow_challenge(&challenge, 20_000_000).expect("solve 20-bit pow");
    (challenge, nonce)
}

#[tokio::test]
async fn http_router_rejects_custodial_fields_and_queues_valid() {
    let clock = Arc::new(FixedRelayClock::new(50_000));
    let policy =
        StatelessPowPolicy::with_defaults(TEST_SECRET_KEY, "relay-http", "testnet").expect("pow");
    let relay = BenefactorRelay::new(
        RelayConfig::with_defaults(TEST_GENESIS_HASH),
        policy,
        InMemoryDuplicateChecker::new(64),
    )
    .expect("relay");
    let app = relay_router(HttpRelayState::new(relay, [0x55; 32], clock));

    let ek = make_valid_ek(901);
    let ek_b64 = encode_ek_base64url(&ek);
    let (challenge, nonce) = fetch_solved_challenge(&app, &ek).await;

    // Negative: payload carrying `receiver` or `funds` MUST fail closed with 400 Bad Request.
    let custodial = serde_json::json!({
        "ek": ek_b64,
        "challenge": challenge,
        "nonce": nonce,
        "receiver": "u1forbiddenreceiver"
    });
    let bad_req = Request::builder()
        .method("POST")
        .uri("/relay/v1/submit")
        .header("content-type", "application/json")
        .body(Body::from(custodial.to_string()))
        .expect("req");
    assert_eq!(
        app.clone().oneshot(bad_req).await.expect("resp").status(),
        StatusCode::BAD_REQUEST
    );

    // Positive: valid `{ ek, challenge, nonce }` queues key with 202 Accepted.
    let good_body = serde_json::to_string(&HttpSubmitRequest {
        ek: ek_b64,
        challenge,
        nonce,
    })
    .expect("json");
    let ok_req = Request::builder()
        .method("POST")
        .uri("/relay/v1/submit")
        .header("content-type", "application/json")
        .header(CLIENT_ID_HEADER_NAME, "client-a")
        .body(Body::from(good_body))
        .expect("req");
    let ok_resp = app.oneshot(ok_req).await.expect("resp");
    assert_eq!(ok_resp.status(), StatusCode::ACCEPTED);
    let ok_bytes = ok_resp.into_body().collect().await.expect("body").to_bytes();
    let receipt: HttpSubmitResponse = serde_json::from_slice(&ok_bytes).expect("receipt json");
    assert_eq!(receipt.status, "queued");
    assert_eq!(receipt.digest, ek.digest(&TEST_GENESIS_HASH));
    assert_eq!(receipt.queued_entries_count, 1);
}

#[tokio::test]
async fn http_router_enforces_queue_full_503_and_expired_challenge_403() {
    let clock = Arc::new(FixedRelayClock::new(50_000));
    let policy =
        StatelessPowPolicy::with_defaults(TEST_SECRET_KEY, "relay-http", "testnet").expect("pow");
    let mut cfg = RelayConfig::with_defaults(TEST_GENESIS_HASH);
    cfg.queue_entries_max = 1;
    let relay =
        BenefactorRelay::new(cfg, policy, InMemoryDuplicateChecker::new(64)).expect("relay");
    let app = relay_router(HttpRelayState::new(relay, [0x55; 32], clock.clone()));

    let ek1 = make_valid_ek(911);
    let (chal1, nonce1) = fetch_solved_challenge(&app, &ek1).await;
    let body1 = serde_json::to_string(&HttpSubmitRequest {
        ek: encode_ek_base64url(&ek1),
        challenge: chal1,
        nonce: nonce1,
    })
    .expect("json");
    let req1 = Request::builder()
        .method("POST")
        .uri("/relay/v1/submit")
        .header("content-type", "application/json")
        .header(CLIENT_ID_HEADER_NAME, "client-1")
        .body(Body::from(body1))
        .expect("req");
    assert_eq!(
        app.clone().oneshot(req1).await.expect("resp").status(),
        StatusCode::ACCEPTED
    );

    // Queue full (capacity 1) -> returns 503 Service Unavailable.
    let ek2 = make_valid_ek(912);
    let (chal2, nonce2) = fetch_solved_challenge(&app, &ek2).await;
    let body2 = serde_json::to_string(&HttpSubmitRequest {
        ek: encode_ek_base64url(&ek2),
        challenge: chal2,
        nonce: nonce2,
    })
    .expect("json");
    let full_req = Request::builder()
        .method("POST")
        .uri("/relay/v1/submit")
        .header("content-type", "application/json")
        .header(CLIENT_ID_HEADER_NAME, "client-2")
        .body(Body::from(body2.clone()))
        .expect("req");
    assert_eq!(
        app.clone().oneshot(full_req).await.expect("resp").status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    // Advance clock past challenge expiry -> returns 403 Forbidden.
    clock.set_unix(50_000 + u64::from(RELAY_POW_CHALLENGE_SECONDS));
    let exp_req = Request::builder()
        .method("POST")
        .uri("/relay/v1/submit")
        .header("content-type", "application/json")
        .header(CLIENT_ID_HEADER_NAME, "client-2")
        .body(Body::from(body2))
        .expect("req");
    assert_eq!(
        app.oneshot(exp_req).await.expect("resp").status(),
        StatusCode::FORBIDDEN
    );
}
