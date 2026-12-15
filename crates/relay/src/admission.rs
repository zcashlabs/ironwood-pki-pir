//! Stateless HMAC-SHA256 PoW admission control and pluggable `AdmissionPolicy` trait
//! (ZIP-XXXY §3).

use hmac::{Hmac, Mac};
use ironwood_pki_protocol::{DIGEST_BYTES, KeyDigest, u32_to_usize};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::constants::{
    HOUR_SECONDS, POW_CHALLENGE_MAC_DOMAIN, POW_WORK_HASH_DOMAIN, RELAY_LABEL_BYTES_MAX,
    RELAY_POW_CHALLENGE_SECONDS, RELAY_POW_DIFFICULTY_BITS_MAX, RELAY_POW_DIFFICULTY_BITS_MIN,
};
use crate::error::RelayError;

type HmacSha256 = Hmac<Sha256>;

/// Stateless PoW challenge issued by an open benefactor relay (ZIP-XXXY §3).
///
/// Bound via HMAC-SHA256 to `(relay_id, network, expires_unix, difficulty_bits, digest)` so the
/// relay stores zero per-challenge state before a client submits valid work.
#[derive(Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowChallenge {
    pub relay_id: String,
    pub network: String,
    pub expires_unix: u64,
    pub difficulty_bits: u32,
    pub digest: KeyDigest,
    pub mac_hex: String,
}

/// Pluggable admission credential accompanying a relay registration submission.
#[derive(Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AdmissionProof {
    /// Stateless PoW proof (`>= 20` leading zero bits) for open public relays.
    Pow {
        challenge: PowChallenge,
        nonce: u64,
    },
    /// Opaque sponsorship token (e.g. RFC 9474 Blind RSA Privacy Pass) for private/wallet relays.
    BlindRsaToken {
        token_bytes: Vec<u8>,
    },
}

/// Read-only context passed to an `AdmissionPolicy` when verifying a submission.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct AdmissionContext<'a> {
    pub digest: &'a KeyDigest,
    pub now_unix: u64,
}

/// Pluggable admission-control interface (stateless PoW, Blind RSA Privacy Pass, etc.).
pub trait AdmissionPolicy: Send + Sync {
    /// Verifies that `proof` authorizes queueing `context.digest` at `context.now_unix`.
    fn verify(
        &self,
        context: &AdmissionContext<'_>,
        proof: &AdmissionProof,
    ) -> Result<(), RelayError>;
}

/// Stateless HMAC-SHA256 PoW challenge issuer and verifier enforcing ZIP-XXXY §1 bounds.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct StatelessPowPolicy {
    secret_key: [u8; 32],
    relay_id: String,
    network: String,
    difficulty_bits: u32,
    challenge_ttl_seconds: u32,
}

impl StatelessPowPolicy {
    /// Constructs a stateless PoW policy enforcing `difficulty_bits >= 20` and valid labels.
    pub fn new(
        secret_key: [u8; 32],
        relay_id: impl Into<String>,
        network: impl Into<String>,
        difficulty_bits: u32,
        challenge_ttl_seconds: u32,
    ) -> Result<Self, RelayError> {
        let relay_id = relay_id.into();
        let network = network.into();
        validate_policy_label(&relay_id, "relay_id")?;
        validate_policy_label(&network, "network")?;

        if !(RELAY_POW_DIFFICULTY_BITS_MIN..=RELAY_POW_DIFFICULTY_BITS_MAX)
            .contains(&difficulty_bits)
        {
            return Err(RelayError::InvalidConfig {
                reason: "difficulty_bits must be in RELAY_POW_DIFFICULTY_BITS_MIN..=256",
            });
        }
        if challenge_ttl_seconds == 0 || challenge_ttl_seconds > HOUR_SECONDS {
            return Err(RelayError::InvalidConfig {
                reason: "challenge_ttl_seconds must be in 1..=HOUR_SECONDS",
            });
        }

        assert!(difficulty_bits >= RELAY_POW_DIFFICULTY_BITS_MIN);
        assert!(challenge_ttl_seconds >= 1);
        Ok(Self {
            secret_key,
            relay_id,
            network,
            difficulty_bits,
            challenge_ttl_seconds,
        })
    }

    /// Constructs a stateless PoW policy using ZIP-XXXY defaults (`20` bits, `600 s` expiry).
    pub fn with_defaults(
        secret_key: [u8; 32],
        relay_id: impl Into<String>,
        network: impl Into<String>,
    ) -> Result<Self, RelayError> {
        const { assert!(RELAY_POW_DIFFICULTY_BITS_MIN == 20) };
        const { assert!(RELAY_POW_CHALLENGE_SECONDS == 600) };
        Self::new(
            secret_key,
            relay_id,
            network,
            RELAY_POW_DIFFICULTY_BITS_MIN,
            RELAY_POW_CHALLENGE_SECONDS,
        )
    }

    /// Returns the relay identifier bound into issued challenges.
    #[inline]
    pub fn relay_id(&self) -> &str {
        assert!(!self.relay_id.is_empty());
        assert!(self.relay_id.len() <= u32_to_usize(RELAY_LABEL_BYTES_MAX));
        &self.relay_id
    }

    /// Returns the Zcash network identifier bound into issued challenges.
    #[inline]
    pub fn network(&self) -> &str {
        assert!(!self.network.is_empty());
        assert!(self.network.len() <= u32_to_usize(RELAY_LABEL_BYTES_MAX));
        &self.network
    }

    /// Returns the configured minimum PoW difficulty in leading zero bits.
    #[inline]
    pub fn difficulty_bits(&self) -> u32 {
        assert!(self.difficulty_bits >= RELAY_POW_DIFFICULTY_BITS_MIN);
        assert!(self.difficulty_bits <= RELAY_POW_DIFFICULTY_BITS_MAX);
        self.difficulty_bits
    }

    /// Issues a stateless HMAC-SHA256 PoW challenge for `digest` expiring after `challenge_ttl`.
    pub fn issue_challenge(&self, digest: KeyDigest, now_unix: u64) -> PowChallenge {
        assert!(self.difficulty_bits >= RELAY_POW_DIFFICULTY_BITS_MIN);
        assert!(self.challenge_ttl_seconds >= 1);
        let expires_unix = now_unix.saturating_add(u64::from(self.challenge_ttl_seconds));
        let mac = self.compute_challenge_mac(expires_unix, self.difficulty_bits, &digest);
        let mac_hex = hex::encode(mac);
        assert!(mac_hex.len() == u32_to_usize(DIGEST_BYTES * 2));
        PowChallenge {
            relay_id: self.relay_id.clone(),
            network: self.network.clone(),
            expires_unix,
            difficulty_bits: self.difficulty_bits,
            digest,
            mac_hex,
        }
    }

    /// Verifies context binding, expiry, HMAC-SHA256 authenticity, and leading-zero-bit work.
    pub fn verify_pow(
        &self,
        context: &AdmissionContext<'_>,
        challenge: &PowChallenge,
        nonce: u64,
    ) -> Result<(), RelayError> {
        assert!(self.difficulty_bits >= RELAY_POW_DIFFICULTY_BITS_MIN);
        verify_challenge_context(self, context, challenge)?;

        if context.now_unix >= challenge.expires_unix {
            return Err(RelayError::ChallengeExpired {
                expires_unix: challenge.expires_unix,
                now_unix: context.now_unix,
            });
        }

        let provided_mac = decode_lowercase_hex_32(&challenge.mac_hex)?;
        let expected_mac = self.compute_challenge_mac(
            challenge.expires_unix,
            challenge.difficulty_bits,
            &challenge.digest,
        );
        if !constant_time_eq_32(&expected_mac, &provided_mac) {
            return Err(RelayError::InvalidChallengeMac);
        }

        let work_hash = compute_pow_work_hash(&provided_mac, &challenge.digest, nonce);
        let actual_bits = leading_zero_bits(&work_hash);
        if actual_bits < challenge.difficulty_bits {
            return Err(RelayError::InsufficientPow {
                required_bits: challenge.difficulty_bits,
                actual_bits,
            });
        }

        assert!(actual_bits >= self.difficulty_bits);
        assert!(context.now_unix < challenge.expires_unix);
        Ok(())
    }

    fn compute_challenge_mac(
        &self,
        expires_unix: u64,
        difficulty_bits: u32,
        digest: &KeyDigest,
    ) -> [u8; 32] {
        assert!(POW_CHALLENGE_MAC_DOMAIN.ends_with(b"\0"));
        assert!(self.relay_id.len() <= u32_to_usize(RELAY_LABEL_BYTES_MAX));

        let mut mac = HmacSha256::new_from_slice(&self.secret_key)
            .expect("HMAC-SHA256 accepts any 32-byte key");
        mac.update(POW_CHALLENGE_MAC_DOMAIN);
        mac.update(&(self.relay_id.len() as u32).to_le_bytes());
        mac.update(self.relay_id.as_bytes());
        mac.update(&(self.network.len() as u32).to_le_bytes());
        mac.update(self.network.as_bytes());
        mac.update(&expires_unix.to_le_bytes());
        mac.update(&difficulty_bits.to_le_bytes());
        mac.update(digest.as_bytes());

        let result: [u8; 32] = mac.finalize().into_bytes().into();
        assert!(result.len() == u32_to_usize(DIGEST_BYTES));
        result
    }
}

impl AdmissionPolicy for StatelessPowPolicy {
    fn verify(
        &self,
        context: &AdmissionContext<'_>,
        proof: &AdmissionProof,
    ) -> Result<(), RelayError> {
        assert!(self.difficulty_bits >= RELAY_POW_DIFFICULTY_BITS_MIN);
        assert!(context.digest.as_bytes().len() == u32_to_usize(DIGEST_BYTES));
        match proof {
            AdmissionProof::Pow { challenge, nonce } => self.verify_pow(context, challenge, *nonce),
            AdmissionProof::BlindRsaToken { .. } => Err(RelayError::UnsupportedAdmissionProof),
        }
    }
}

/// Computes the domain-separated SHA-256 work hash for `(mac_bytes, digest, nonce)`.
pub fn compute_pow_work_hash(
    mac_bytes: &[u8; 32],
    digest: &KeyDigest,
    nonce: u64,
) -> [u8; 32] {
    assert!(POW_WORK_HASH_DOMAIN.ends_with(b"\0"));
    let mut hasher = Sha256::new();
    hasher.update(POW_WORK_HASH_DOMAIN);
    hasher.update(mac_bytes);
    hasher.update(digest.as_bytes());
    hasher.update(nonce.to_le_bytes());
    let output: [u8; 32] = hasher.finalize().into();
    assert!(output.len() == u32_to_usize(DIGEST_BYTES));
    output
}

/// Counts leading zero bits (`0..=256`) in a 32-byte SHA-256 digest in big-endian bit order.
pub fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    assert!(hash.len() == u32_to_usize(DIGEST_BYTES));
    let mut total: u32 = 0;
    for &byte in hash {
        let zeros = byte.leading_zeros();
        total += zeros;
        if byte != 0 {
            break;
        }
    }
    assert!(total <= RELAY_POW_DIFFICULTY_BITS_MAX);
    total
}

/// Bounded client-side PoW solver searching `0..max_iterations` for a valid nonce.
pub fn solve_pow_challenge(challenge: &PowChallenge, max_iterations: u64) -> Option<u64> {
    assert!(max_iterations >= 1);
    assert!(challenge.difficulty_bits <= RELAY_POW_DIFFICULTY_BITS_MAX);
    let mac_bytes = decode_lowercase_hex_32(&challenge.mac_hex).ok()?;

    for nonce in 0..max_iterations {
        let work_hash = compute_pow_work_hash(&mac_bytes, &challenge.digest, nonce);
        if leading_zero_bits(&work_hash) >= challenge.difficulty_bits {
            assert!(leading_zero_bits(&work_hash) >= challenge.difficulty_bits);
            return Some(nonce);
        }
    }
    None
}

fn verify_challenge_context(
    policy: &StatelessPowPolicy,
    context: &AdmissionContext<'_>,
    challenge: &PowChallenge,
) -> Result<(), RelayError> {
    assert!(policy.difficulty_bits >= RELAY_POW_DIFFICULTY_BITS_MIN);
    if challenge.relay_id != policy.relay_id {
        return Err(RelayError::ChallengeContextMismatch {
            reason: "relay_id mismatch",
        });
    }
    if challenge.network != policy.network {
        return Err(RelayError::ChallengeContextMismatch {
            reason: "network mismatch",
        });
    }
    if challenge.digest != *context.digest {
        return Err(RelayError::ChallengeContextMismatch {
            reason: "digest mismatch",
        });
    }
    if challenge.difficulty_bits < policy.difficulty_bits
        || challenge.difficulty_bits > RELAY_POW_DIFFICULTY_BITS_MAX
    {
        return Err(RelayError::ChallengeContextMismatch {
            reason: "difficulty_bits below policy minimum",
        });
    }
    assert!(challenge.difficulty_bits >= RELAY_POW_DIFFICULTY_BITS_MIN);
    Ok(())
}

fn validate_policy_label(label: &str, kind: &'static str) -> Result<(), RelayError> {
    assert!(!kind.is_empty());
    if label.is_empty() || label.len() > u32_to_usize(RELAY_LABEL_BYTES_MAX) {
        return Err(RelayError::InvalidConfig {
            reason: "relay_id and network must be 1..=64 ASCII bytes",
        });
    }
    if !label.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(RelayError::InvalidConfig {
            reason: "relay_id and network must contain printable non-whitespace ASCII",
        });
    }
    assert!(label.is_ascii());
    Ok(())
}

fn decode_lowercase_hex_32(input: &str) -> Result<[u8; 32], RelayError> {
    let expected_chars = u32_to_usize(DIGEST_BYTES * 2);
    if input.len() != expected_chars {
        return Err(RelayError::InvalidChallengeMac);
    }
    let is_lower_hex = input
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !is_lower_hex {
        return Err(RelayError::InvalidChallengeMac);
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(input, &mut out).map_err(|_| RelayError::InvalidChallengeMac)?;
    assert!(out.len() == u32_to_usize(DIGEST_BYTES));
    assert!(input.len() == expected_chars);
    Ok(out)
}

fn constant_time_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    assert!(left.len() == u32_to_usize(DIGEST_BYTES));
    assert!(right.len() == u32_to_usize(DIGEST_BYTES));
    let mut diff: u8 = 0;
    for index in 0..32 {
        diff |= left[index] ^ right[index];
    }
    diff == 0
}
