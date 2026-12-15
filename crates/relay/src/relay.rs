//! Statically bounded, non-custodial benefactor registration relay (ZIP-XXXY §3 & NU9).
//!
//! All queue, per-client quota, and hourly burn-ledger storage is allocated once at startup with
//! fixed upper bounds. The relay accepts ONLY validated ML-KEM-768 encapsulation keys (`ek`) plus
//! an admission proof—never Ironwood receivers `(d, pk_d)`, decapsulation keys, or user funds.

use ironwood_pki_protocol::{
    BUNDLE_REGISTRATION_ACTIONS_MAX, DIGEST_BYTES, DiscoveryActionOutcome, EncapsulationKey,
    KeyDigest, OPAQUE_BYTE_BURN_ZAT, REGISTRATION_ACTION_BYTES, RegistrationActionOutcome,
    encode_registration_action_into, is_valid_fips203_ek_bytes, opaque_bytes_burn_zat,
    parse_discovery_action, parse_registration_action, sorted_distinct_registration_order,
    u32_to_usize, usize_to_u32,
};

use crate::admission::{AdmissionContext, AdmissionPolicy, AdmissionProof};
use crate::constants::{
    HOUR_SECONDS, RELAY_BATCH_ENTRIES_MAX, RELAY_BATCH_ENTRIES_MIN, RELAY_BURN_LEDGER_SLOTS_MAX,
    RELAY_CLIENT_SUBMISSIONS_PER_HOUR, RELAY_CLIENT_TRACKER_SLOTS_MAX, RELAY_HOLD_SECONDS_MAX,
    RELAY_HOURLY_BURN_ZAT_MAX, RELAY_QUEUE_ENTRIES_MAX, SOLO_ENVELOPE_BURN_ZAT,
};
use crate::error::RelayError;

/// Maximum configurable hourly burn cap guaranteeing the static burn ledger cannot overflow.
const BURN_CAP_STATIC_LEDGER_MAX_ZAT: u64 =
    (RELAY_BURN_LEDGER_SLOTS_MAX as u64 - 1) * SOLO_ENVELOPE_BURN_ZAT;

/// Opaque 32-byte salted client identity used exclusively for sliding hourly rate limiting.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ClientId([u8; 32]);

impl ClientId {
    /// Wraps a 32-byte opaque client identifier.
    #[inline]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        const { assert!(DIGEST_BYTES == 32) };
        assert!(bytes.len() == u32_to_usize(DIGEST_BYTES));
        Self(bytes)
    }

    /// Returns the underlying 32-byte client identifier.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        const { assert!(DIGEST_BYTES == 32) };
        assert!(self.0.len() == u32_to_usize(DIGEST_BYTES));
        &self.0
    }
}

/// Interface for checking whether an encapsulation key is already confirmed or in the mempool.
pub trait ChainDuplicateChecker: Send + Sync {
    /// Returns `true` iff `digest` is already confirmed on-chain or pending in the mempool.
    fn is_known_digest(&self, digest: &KeyDigest) -> bool;
}

/// Bounded in-memory duplicate checker suitable for tests and lightweight mempool mirrors.
#[derive(Clone, Debug)]
pub struct InMemoryDuplicateChecker {
    digests: Vec<KeyDigest>,
    capacity_max: u32,
}

impl InMemoryDuplicateChecker {
    /// Creates an empty duplicate checker with static upper bound `capacity_max`.
    pub fn new(capacity_max: u32) -> Self {
        assert!(capacity_max >= 1);
        let cap_usize = u32_to_usize(capacity_max);
        let digests = Vec::with_capacity(cap_usize);
        assert!(digests.capacity() >= cap_usize);
        Self {
            digests,
            capacity_max,
        }
    }

    /// Inserts a known on-chain or mempool digest if not already present and capacity remains.
    pub fn insert(&mut self, digest: KeyDigest) -> bool {
        assert!(self.digests.len() <= u32_to_usize(self.capacity_max));
        if self.is_known_digest(&digest) {
            return false;
        }
        if self.digests.len() >= u32_to_usize(self.capacity_max) {
            return false;
        }
        self.digests.push(digest);
        assert!(self.digests.len() <= u32_to_usize(self.capacity_max));
        true
    }
}

impl ChainDuplicateChecker for InMemoryDuplicateChecker {
    fn is_known_digest(&self, digest: &KeyDigest) -> bool {
        assert!(self.digests.len() <= u32_to_usize(self.capacity_max));
        assert!(digest.as_bytes().len() == u32_to_usize(DIGEST_BYTES));
        self.digests.contains(digest)
    }
}

/// Static configuration parameters for `BenefactorRelay`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct RelayConfig {
    pub genesis_hash: [u8; 32],
    pub queue_entries_max: u32,
    pub batch_entries_min: u32,
    pub batch_entries_max: u32,
    pub hold_seconds_max: u32,
    pub client_submissions_per_hour: u32,
    pub hourly_burn_zat_max: u64,
}

impl RelayConfig {
    /// Creates a `RelayConfig` initialized to exact ZIP-XXXY §1 defaults.
    pub fn with_defaults(genesis_hash: [u8; 32]) -> Self {
        const { assert!(RELAY_QUEUE_ENTRIES_MAX == 1_024) };
        const { assert!(RELAY_HOURLY_BURN_ZAT_MAX <= BURN_CAP_STATIC_LEDGER_MAX_ZAT) };
        Self {
            genesis_hash,
            queue_entries_max: RELAY_QUEUE_ENTRIES_MAX,
            batch_entries_min: RELAY_BATCH_ENTRIES_MIN,
            batch_entries_max: RELAY_BATCH_ENTRIES_MAX,
            hold_seconds_max: RELAY_HOLD_SECONDS_MAX,
            client_submissions_per_hour: RELAY_CLIENT_SUBMISSIONS_PER_HOUR,
            hourly_burn_zat_max: RELAY_HOURLY_BURN_ZAT_MAX,
        }
    }

    /// Validates that every configured bound respects ZIP-XXXY §1 and static memory ceilings.
    pub fn validate(&self) -> Result<(), RelayError> {
        if self.queue_entries_max == 0 || self.queue_entries_max > RELAY_QUEUE_ENTRIES_MAX {
            return Err(RelayError::InvalidConfig {
                reason: "queue_entries_max must be in 1..=RELAY_QUEUE_ENTRIES_MAX",
            });
        }
        if self.batch_entries_min == 0
            || self.batch_entries_min > self.batch_entries_max
            || self.batch_entries_max > BUNDLE_REGISTRATION_ACTIONS_MAX
        {
            return Err(RelayError::InvalidConfig {
                reason: "batch bounds must satisfy 1 <= min <= max <= 8",
            });
        }
        if self.hold_seconds_max == 0 || self.hold_seconds_max > HOUR_SECONDS {
            return Err(RelayError::InvalidConfig {
                reason: "hold_seconds_max must be in 1..=HOUR_SECONDS",
            });
        }
        if self.client_submissions_per_hour == 0
            || self.client_submissions_per_hour > RELAY_CLIENT_SUBMISSIONS_PER_HOUR
        {
            return Err(RelayError::InvalidConfig {
                reason: "client_submissions_per_hour must be in 1..=2",
            });
        }
        if self.hourly_burn_zat_max < SOLO_ENVELOPE_BURN_ZAT
            || self.hourly_burn_zat_max > BURN_CAP_STATIC_LEDGER_MAX_ZAT
        {
            return Err(RelayError::InvalidConfig {
                reason: "hourly_burn_zat_max out of static ledger bounds",
            });
        }
        assert!(self.batch_entries_max <= BUNDLE_REGISTRATION_ACTIONS_MAX);
        assert!(self.hourly_burn_zat_max >= SOLO_ENVELOPE_BURN_ZAT);
        Ok(())
    }
}

/// Non-authoritative receipt returned when the relay queues a validated key (ZIP-XXXY §3).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SubmitReceipt {
    pub digest: KeyDigest,
    pub queued_entries_count: u32,
    pub hold_seconds_max: u32,
}

/// Deterministic NU9 multi-action registration bundle plan emitted by the relay batch flusher.
///
/// Carries `1..=8` sorted, distinct `ZKR1` action payloads (`[u8; 1_188]` each) with zero payment
/// outputs and zero `ZKD1` discovery actions (enforcing ZIP-XXXY §4).
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct RegistrationBundlePlan {
    actions: [[u8; REGISTRATION_ACTION_BYTES as usize]; BUNDLE_REGISTRATION_ACTIONS_MAX as usize],
    digests: [KeyDigest; BUNDLE_REGISTRATION_ACTIONS_MAX as usize],
    actions_count: u32,
    total_opaque_bytes: u32,
    required_burn_zat: u64,
    flushed_at_unix: u64,
}

impl RegistrationBundlePlan {
    /// Returns the slice of `1..=8` sorted `ZKR1` action payloads (`1,188 B` each).
    #[inline]
    pub fn actions(&self) -> &[[u8; REGISTRATION_ACTION_BYTES as usize]] {
        assert!(self.actions_count >= 1);
        assert!(self.actions_count <= BUNDLE_REGISTRATION_ACTIONS_MAX);
        &self.actions[..u32_to_usize(self.actions_count)]
    }

    /// Returns the strictly ascending `KeyDigest` list matching `actions()`.
    #[inline]
    pub fn digests(&self) -> &[KeyDigest] {
        assert!(self.actions_count >= 1);
        assert!(self.actions_count <= BUNDLE_REGISTRATION_ACTIONS_MAX);
        &self.digests[..u32_to_usize(self.actions_count)]
    }

    /// Returns the number of registration actions in this NU9 bundle (`1..=8`).
    #[inline]
    pub fn actions_count(&self) -> u32 {
        assert!(self.actions_count >= 1);
        assert!(self.actions_count <= BUNDLE_REGISTRATION_ACTIONS_MAX);
        self.actions_count
    }

    /// Returns total opaque bytes across all registration actions (`actions_count * 1,188`).
    #[inline]
    pub fn total_opaque_bytes(&self) -> u32 {
        assert!(self.total_opaque_bytes == self.actions_count * REGISTRATION_ACTION_BYTES);
        assert!(self.total_opaque_bytes >= REGISTRATION_ACTION_BYTES);
        self.total_opaque_bytes
    }

    /// Returns the exact consensus burn required across all actions in this bundle (zatoshis).
    #[inline]
    pub fn required_burn_zat(&self) -> u64 {
        let expected = u64::from(self.total_opaque_bytes) * OPAQUE_BYTE_BURN_ZAT;
        assert!(self.required_burn_zat == expected);
        assert!(self.required_burn_zat >= SOLO_ENVELOPE_BURN_ZAT);
        self.required_burn_zat
    }

    /// Returns the Unix timestamp at which this bundle was flushed.
    #[inline]
    pub fn flushed_at_unix(&self) -> u64 {
        assert!(self.actions_count >= 1);
        assert!(self.required_burn_zat >= SOLO_ENVELOPE_BURN_ZAT);
        self.flushed_at_unix
    }
}

/// Builds a canonical NU9 multi-action registration bundle from `1..=8` distinct keys sorted
/// ascending by `KeyDigest`, verifying paired positive and negative invariants.
pub fn plan_registration_bundle(
    keys: &[EncapsulationKey],
    genesis_hash: &[u8; 32],
    flushed_at_unix: u64,
) -> Result<RegistrationBundlePlan, RelayError> {
    let (order, actions_count) = sorted_distinct_registration_order(keys, genesis_hash)?;
    assert!(actions_count >= 1);
    assert!(actions_count <= BUNDLE_REGISTRATION_ACTIONS_MAX);

    let mut actions =
        [[0u8; REGISTRATION_ACTION_BYTES as usize]; BUNDLE_REGISTRATION_ACTIONS_MAX as usize];
    let mut digests = [KeyDigest::from_bytes([0u8; 32]); BUNDLE_REGISTRATION_ACTIONS_MAX as usize];

    for slot in 0..actions_count {
        let slot_usize = u32_to_usize(slot);
        let key_idx = u32_to_usize(order[slot_usize]);
        let key = &keys[key_idx];
        assert!(is_valid_fips203_ek_bytes(key.as_bytes()));

        encode_registration_action_into(key, &mut actions[slot_usize]);
        digests[slot_usize] = key.digest(genesis_hash);

        // Paired post-encode positive + negative-space verification.
        match parse_registration_action(&actions[slot_usize]) {
            RegistrationActionOutcome::Valid(ek_ref) => {
                assert!(ek_ref.as_bytes() == key.as_bytes());
                assert!(ek_ref.digest(genesis_hash) == digests[slot_usize]);
            }
            _ => unreachable!("freshly encoded ZKR1 action must parse as Valid"),
        }
        assert!(matches!(
            parse_discovery_action(&actions[slot_usize]),
            DiscoveryActionOutcome::Ignored
        ));
        if slot > 0 {
            assert!(digests[slot_usize - 1] < digests[slot_usize]);
        }
    }

    let total_opaque_bytes = actions_count * REGISTRATION_ACTION_BYTES;
    let required_burn_zat = opaque_bytes_burn_zat(total_opaque_bytes);
    assert!(required_burn_zat == u64::from(total_opaque_bytes) * OPAQUE_BYTE_BURN_ZAT);

    Ok(RegistrationBundlePlan {
        actions,
        digests,
        actions_count,
        total_opaque_bytes,
        required_burn_zat,
        flushed_at_unix,
    })
}

/// Enforces the hard ZIP-XXXY §4 / NU9 prohibition against mixing registration and payment
/// actions inside a single Ironwood bundle.
///
/// Rejects any bundle that:
/// - carries payment outputs (`has_payment_outputs == true`),
/// - contains zero or `> 8` actions,
/// - mixes any `ZKD1` payment discovery action or non-`ZKR1` payload into the bundle, or
/// - violates strict ascending `KeyDigest` ordering or FIPS 203 §7.2 key validity.
pub fn validate_registration_bundle_actions(
    actions_opaque_bytes: &[&[u8]],
    genesis_hash: &[u8; 32],
    has_payment_outputs: bool,
) -> Result<u32, RelayError> {
    if has_payment_outputs {
        return Err(RelayError::MixedRegistrationAndPayment {
            reason: "registration bundle MUST NOT carry payment outputs",
        });
    }
    let actions_count = usize_to_u32(actions_opaque_bytes.len()).unwrap_or(u32::MAX);
    if actions_count == 0 || actions_count > BUNDLE_REGISTRATION_ACTIONS_MAX {
        return Err(RelayError::MixedRegistrationAndPayment {
            reason: "registration bundle must contain 1..=8 ZKR1 actions",
        });
    }

    let mut previous_digest: Option<KeyDigest> = None;
    for action_bytes in actions_opaque_bytes {
        if !matches!(
            parse_discovery_action(action_bytes),
            DiscoveryActionOutcome::Ignored
        ) {
            return Err(RelayError::MixedRegistrationAndPayment {
                reason: "registration bundle MUST NOT mix ZKD1 payment discovery actions",
            });
        }
        let ek_ref = match parse_registration_action(action_bytes) {
            RegistrationActionOutcome::Valid(ek_ref) => ek_ref,
            RegistrationActionOutcome::Ignored => {
                return Err(RelayError::MixedRegistrationAndPayment {
                    reason: "registration bundle MUST contain only ZKR1 actions",
                });
            }
            RegistrationActionOutcome::Malformed(_) => {
                return Err(RelayError::MixedRegistrationAndPayment {
                    reason: "malformed ZKR1 action in registration bundle",
                });
            }
        };
        let digest = ek_ref.digest(genesis_hash);
        if let Some(prev) = previous_digest
            && digest <= prev
        {
            return Err(RelayError::MixedRegistrationAndPayment {
                reason: "bundle ZKR1 actions must be distinct and sorted ascending by digest",
            });
        }
        previous_digest = Some(digest);
    }

    assert!(actions_count >= 1);
    assert!(actions_count <= BUNDLE_REGISTRATION_ACTIONS_MAX);
    Ok(actions_count)
}

#[derive(Clone, Eq, PartialEq, Debug)]
struct QueuedKey {
    ek: EncapsulationKey,
    digest: KeyDigest,
    queued_at_unix: u64,
}

/// Statically allocated circular ring buffer for pending `ek` registrations.
struct PendingQueue {
    entries: Box<[Option<QueuedKey>]>,
    digests: Box<[Option<KeyDigest>]>,
    head_index: u32,
    len_count: u32,
    capacity: u32,
}

impl PendingQueue {
    fn new(capacity: u32) -> Self {
        assert!(capacity >= 1);
        assert!(capacity <= RELAY_QUEUE_ENTRIES_MAX);
        let cap_usize = u32_to_usize(capacity);
        let entries = vec![None; cap_usize].into_boxed_slice();
        let digests = vec![None; cap_usize].into_boxed_slice();
        assert!(entries.len() == cap_usize);
        assert!(digests.len() == cap_usize);
        Self {
            entries,
            digests,
            head_index: 0,
            len_count: 0,
            capacity,
        }
    }

    #[inline]
    fn len_count(&self) -> u32 {
        assert!(self.len_count <= self.capacity);
        assert!(self.head_index < self.capacity);
        self.len_count
    }

    #[inline]
    fn is_full(&self) -> bool {
        assert!(self.len_count <= self.capacity);
        assert!(self.head_index < self.capacity);
        self.len_count == self.capacity
    }

    fn contains_digest(&self, target: &KeyDigest) -> bool {
        assert!(self.len_count <= self.capacity);
        for offset in 0..self.len_count {
            let slot = u32_to_usize((self.head_index + offset) % self.capacity);
            let slot_digest = self.digests[slot].expect("occupied ring slot has digest");
            if &slot_digest == target {
                assert!(self.entries[slot].is_some());
                return true;
            }
        }
        assert!(self.head_index < self.capacity);
        false
    }

    fn oldest_queued_at_unix(&self) -> Option<u64> {
        assert!(self.len_count <= self.capacity);
        if self.len_count == 0 {
            assert!(self.entries[u32_to_usize(self.head_index)].is_none());
            return None;
        }
        let head_usize = u32_to_usize(self.head_index);
        let entry = self.entries[head_usize]
            .as_ref()
            .expect("non-empty queue head must be occupied");
        assert!(self.digests[head_usize] == Some(entry.digest));
        Some(entry.queued_at_unix)
    }

    fn push_back(&mut self, item: QueuedKey) {
        assert!(self.len_count < self.capacity);
        let tail = (self.head_index + self.len_count) % self.capacity;
        let tail_usize = u32_to_usize(tail);
        assert!(self.entries[tail_usize].is_none());
        assert!(self.digests[tail_usize].is_none());

        self.digests[tail_usize] = Some(item.digest);
        self.entries[tail_usize] = Some(item);
        self.len_count += 1;
        assert!(self.len_count <= self.capacity);
    }

    fn pop_front(&mut self) -> QueuedKey {
        assert!(self.len_count >= 1);
        let head_usize = u32_to_usize(self.head_index);
        let item = self.entries[head_usize]
            .take()
            .expect("non-empty queue head must be occupied");
        let digest = self.digests[head_usize]
            .take()
            .expect("parallel digest slot must match entry");
        assert!(item.digest == digest);

        self.head_index = (self.head_index + 1) % self.capacity;
        self.len_count -= 1;
        assert!(self.len_count < self.capacity);
        item
    }

    fn prune_known_duplicates<D: ChainDuplicateChecker>(&mut self, checker: &D) -> u32 {
        assert!(self.len_count <= self.capacity);
        let original_len = self.len_count;
        let mut kept_count: u32 = 0;

        for read_offset in 0..original_len {
            let read_slot = u32_to_usize((self.head_index + read_offset) % self.capacity);
            let digest = self.digests[read_slot].expect("occupied slot has digest");
            if checker.is_known_digest(&digest) {
                self.entries[read_slot] = None;
                self.digests[read_slot] = None;
            } else {
                let write_slot = u32_to_usize((self.head_index + kept_count) % self.capacity);
                if write_slot != read_slot {
                    self.entries[write_slot] = self.entries[read_slot].take();
                    self.digests[write_slot] = self.digests[read_slot].take();
                }
                kept_count += 1;
            }
        }

        self.len_count = kept_count;
        let removed_count = original_len - kept_count;
        assert!(kept_count + removed_count == original_len);
        removed_count
    }
}

#[derive(Copy, Clone, Debug)]
struct ClientQuotaSlot {
    occupied: bool,
    client_id: ClientId,
    timestamps_unix: [u64; RELAY_CLIENT_SUBMISSIONS_PER_HOUR as usize],
    count: u32,
}

impl ClientQuotaSlot {
    fn empty() -> Self {
        const { assert!(RELAY_CLIENT_SUBMISSIONS_PER_HOUR >= 1) };
        const { assert!(DIGEST_BYTES == 32) };
        Self {
            occupied: false,
            client_id: ClientId([0u8; 32]),
            timestamps_unix: [0u64; RELAY_CLIENT_SUBMISSIONS_PER_HOUR as usize],
            count: 0,
        }
    }

    fn prune_expired(&mut self, now_unix: u64) {
        assert!(self.count <= RELAY_CLIENT_SUBMISSIONS_PER_HOUR);
        let window_seconds = u64::from(HOUR_SECONDS);
        let mut kept: u32 = 0;

        for idx in 0..self.count {
            let ts = self.timestamps_unix[u32_to_usize(idx)];
            if now_unix.saturating_sub(ts) < window_seconds {
                self.timestamps_unix[u32_to_usize(kept)] = ts;
                kept += 1;
            }
        }
        for idx in kept..RELAY_CLIENT_SUBMISSIONS_PER_HOUR {
            self.timestamps_unix[u32_to_usize(idx)] = 0;
        }
        self.count = kept;
        if self.count == 0 {
            self.occupied = false;
        }
        assert!(self.count <= RELAY_CLIENT_SUBMISSIONS_PER_HOUR);
    }
}

/// Statically allocated sliding-window per-client hourly quota tracker.
struct ClientQuotaTable {
    slots: Box<[ClientQuotaSlot]>,
    high_water_count: u32,
}

impl ClientQuotaTable {
    fn new() -> Self {
        let cap = u32_to_usize(RELAY_CLIENT_TRACKER_SLOTS_MAX);
        let slots = vec![ClientQuotaSlot::empty(); cap].into_boxed_slice();
        assert!(slots.len() == cap);
        const { assert!(RELAY_CLIENT_TRACKER_SLOTS_MAX >= RELAY_QUEUE_ENTRIES_MAX) };
        Self {
            slots,
            high_water_count: 0,
        }
    }

    fn check_available(
        &mut self,
        client_id: ClientId,
        now_unix: u64,
        limit_per_hour: u32,
    ) -> Result<u32, RelayError> {
        assert!(limit_per_hour >= 1);
        assert!(limit_per_hour <= RELAY_CLIENT_SUBMISSIONS_PER_HOUR);

        let mut free_slot: Option<u32> = None;
        for index in 0..self.high_water_count {
            let slot = &mut self.slots[u32_to_usize(index)];
            if slot.occupied {
                slot.prune_expired(now_unix);
            }
            if !slot.occupied {
                if free_slot.is_none() {
                    free_slot = Some(index);
                }
                continue;
            }
            if slot.client_id == client_id {
                return check_existing_client_slot(slot, index, now_unix, limit_per_hour);
            }
        }

        if let Some(slot_index) = free_slot {
            assert!(slot_index < RELAY_CLIENT_TRACKER_SLOTS_MAX);
            return Ok(slot_index);
        }
        if self.high_water_count < RELAY_CLIENT_TRACKER_SLOTS_MAX {
            let slot_index = self.high_water_count;
            assert!(!self.slots[u32_to_usize(slot_index)].occupied);
            return Ok(slot_index);
        }

        Err(RelayError::QueueFull {
            capacity_entries: RELAY_CLIENT_TRACKER_SLOTS_MAX,
        })
    }

    fn record_submission(&mut self, slot_index: u32, client_id: ClientId, now_unix: u64) {
        assert!(slot_index < RELAY_CLIENT_TRACKER_SLOTS_MAX);
        let slot = &mut self.slots[u32_to_usize(slot_index)];
        if !slot.occupied {
            slot.occupied = true;
            slot.client_id = client_id;
            slot.count = 0;
        }
        assert!(slot.client_id == client_id);
        assert!(slot.count < RELAY_CLIENT_SUBMISSIONS_PER_HOUR);

        slot.timestamps_unix[u32_to_usize(slot.count)] = now_unix;
        slot.count += 1;
        if slot_index >= self.high_water_count {
            self.high_water_count = slot_index + 1;
        }
        assert!(self.high_water_count <= RELAY_CLIENT_TRACKER_SLOTS_MAX);
    }
}

fn check_existing_client_slot(
    slot: &ClientQuotaSlot,
    slot_index: u32,
    now_unix: u64,
    limit_per_hour: u32,
) -> Result<u32, RelayError> {
    assert!(slot.occupied);
    assert!(slot.count >= 1);
    if slot.count >= limit_per_hour {
        let oldest = slot.timestamps_unix[0];
        let elapsed = now_unix.saturating_sub(oldest);
        let retry_after_seconds = u64::from(HOUR_SECONDS).saturating_sub(elapsed);
        return Err(RelayError::ClientQuotaExceeded {
            limit_per_hour,
            retry_after_seconds,
        });
    }
    Ok(slot_index)
}

#[derive(Copy, Clone, Debug)]
struct BurnRecord {
    occupied: bool,
    flushed_at_unix: u64,
    burn_zat: u64,
}

/// Statically allocated sliding 1-hour consensus burn ledger.
struct HourlyBurnLedger {
    records: Box<[BurnRecord]>,
    next_index: u32,
}

impl HourlyBurnLedger {
    fn new() -> Self {
        let cap = u32_to_usize(RELAY_BURN_LEDGER_SLOTS_MAX);
        let empty = BurnRecord {
            occupied: false,
            flushed_at_unix: 0,
            burn_zat: 0,
        };
        let records = vec![empty; cap].into_boxed_slice();
        assert!(records.len() == cap);
        const { assert!(RELAY_BURN_LEDGER_SLOTS_MAX == 1_024) };
        Self {
            records,
            next_index: 0,
        }
    }

    fn spent_in_window(&self, now_unix: u64) -> u64 {
        assert!(self.next_index < RELAY_BURN_LEDGER_SLOTS_MAX);
        let window_seconds = u64::from(HOUR_SECONDS);
        let mut total_zat: u64 = 0;

        for record in self.records.iter() {
            if record.occupied && now_unix.saturating_sub(record.flushed_at_unix) < window_seconds {
                total_zat = total_zat.saturating_add(record.burn_zat);
            }
        }
        assert!(self.records.len() == u32_to_usize(RELAY_BURN_LEDGER_SLOTS_MAX));
        total_zat
    }

    fn record_burn(&mut self, flushed_at_unix: u64, burn_zat: u64) {
        assert!(self.next_index < RELAY_BURN_LEDGER_SLOTS_MAX);
        assert!(burn_zat >= SOLO_ENVELOPE_BURN_ZAT);
        let slot = &mut self.records[u32_to_usize(self.next_index)];
        if slot.occupied {
            let elapsed = flushed_at_unix.saturating_sub(slot.flushed_at_unix);
            assert!(elapsed >= u64::from(HOUR_SECONDS));
        }
        *slot = BurnRecord {
            occupied: true,
            flushed_at_unix,
            burn_zat,
        };
        self.next_index = (self.next_index + 1) % RELAY_BURN_LEDGER_SLOTS_MAX;
    }
}

/// Statically bounded, non-custodial benefactor registration relay (ZIP-XXXY §3).
pub struct BenefactorRelay<P: AdmissionPolicy, D: ChainDuplicateChecker> {
    config: RelayConfig,
    policy: P,
    duplicate_checker: D,
    queue: PendingQueue,
    client_quotas: ClientQuotaTable,
    burn_ledger: HourlyBurnLedger,
}

impl<P: AdmissionPolicy, D: ChainDuplicateChecker> BenefactorRelay<P, D> {
    /// Initializes a `BenefactorRelay`, allocating all bounded queue and tracking tables upfront.
    pub fn new(
        config: RelayConfig,
        policy: P,
        duplicate_checker: D,
    ) -> Result<Self, RelayError> {
        config.validate()?;
        let queue = PendingQueue::new(config.queue_entries_max);
        let client_quotas = ClientQuotaTable::new();
        let burn_ledger = HourlyBurnLedger::new();
        assert!(queue.len_count() == 0);
        assert!(burn_ledger.spent_in_window(0) == 0);

        Ok(Self {
            config,
            policy,
            duplicate_checker,
            queue,
            client_quotas,
            burn_ledger,
        })
    }

    /// Returns the relay's immutable configuration.
    #[inline]
    pub fn config(&self) -> &RelayConfig {
        assert!(self.config.queue_entries_max <= RELAY_QUEUE_ENTRIES_MAX);
        assert!(self.config.batch_entries_max <= BUNDLE_REGISTRATION_ACTIONS_MAX);
        &self.config
    }

    /// Returns a shared reference to the active admission policy.
    #[inline]
    pub fn policy(&self) -> &P {
        assert!(self.queue.len_count() <= self.config.queue_entries_max);
        assert!(self.config.batch_entries_min <= self.config.batch_entries_max);
        &self.policy
    }

    /// Returns a shared reference to the chain/mempool duplicate checker.
    #[inline]
    pub fn duplicate_checker(&self) -> &D {
        assert!(self.queue.len_count() <= self.config.queue_entries_max);
        assert!(self.config.batch_entries_min <= self.config.batch_entries_max);
        &self.duplicate_checker
    }

    /// Returns a mutable reference to the chain/mempool duplicate checker (e.g. for block updates).
    #[inline]
    pub fn duplicate_checker_mut(&mut self) -> &mut D {
        assert!(self.queue.len_count() <= self.config.queue_entries_max);
        assert!(self.config.batch_entries_min <= self.config.batch_entries_max);
        &mut self.duplicate_checker
    }

    /// Returns the number of keys currently queued awaiting batch broadcast.
    #[inline]
    pub fn queued_entries_count(&self) -> u32 {
        let count = self.queue.len_count();
        assert!(count <= self.config.queue_entries_max);
        count
    }

    /// Returns total consensus burn spent within the sliding 1-hour window ending at `now_unix`.
    #[inline]
    pub fn hourly_burn_spent_zat(&self, now_unix: u64) -> u64 {
        let spent = self.burn_ledger.spent_in_window(now_unix);
        assert!(spent <= self.config.hourly_burn_zat_max);
        spent
    }

    /// Returns remaining hourly consensus burn capacity in zatoshis at `now_unix`.
    #[inline]
    pub fn hourly_burn_remaining_zat(&self, now_unix: u64) -> u64 {
        let spent = self.hourly_burn_spent_zat(now_unix);
        let remaining = self.config.hourly_burn_zat_max.saturating_sub(spent);
        assert!(spent + remaining == self.config.hourly_burn_zat_max);
        remaining
    }

    /// Validates admission proof, burn cap, queue bound, duplicates, and client quota, then queues
    /// the key for batched `ZKR1` registration.
    pub fn submit(
        &mut self,
        ek: EncapsulationKey,
        client_id: ClientId,
        proof: &AdmissionProof,
        now_unix: u64,
    ) -> Result<SubmitReceipt, RelayError> {
        assert!(is_valid_fips203_ek_bytes(ek.as_bytes()));
        let digest = ek.digest(&self.config.genesis_hash);

        let context = AdmissionContext {
            digest: &digest,
            now_unix,
        };
        self.policy.verify(&context, proof)?;
        self.check_burn_budget(now_unix, SOLO_ENVELOPE_BURN_ZAT)?;

        if self.queue.is_full() {
            return Err(RelayError::QueueFull {
                capacity_entries: self.config.queue_entries_max,
            });
        }
        if self.queue.contains_digest(&digest) || self.duplicate_checker.is_known_digest(&digest) {
            return Err(RelayError::DuplicateKey);
        }

        let quota_slot = self.client_quotas.check_available(
            client_id,
            now_unix,
            self.config.client_submissions_per_hour,
        )?;
        self.client_quotas
            .record_submission(quota_slot, client_id, now_unix);
        self.queue.push_back(QueuedKey {
            ek,
            digest,
            queued_at_unix: now_unix,
        });

        let queued_entries_count = self.queue.len_count();
        assert!(queued_entries_count >= 1);
        assert!(queued_entries_count <= self.config.queue_entries_max);
        Ok(SubmitReceipt {
            digest,
            queued_entries_count,
            hold_seconds_max: self.config.hold_seconds_max,
        })
    }

    /// Flushes a full `8`-action batch immediately when ready, or a partial batch (`1..=7`) once
    /// the oldest queued key has waited at least `hold_seconds_max` (`300 s`).
    pub fn try_flush(
        &mut self,
        now_unix: u64,
    ) -> Result<Option<RegistrationBundlePlan>, RelayError> {
        assert!(self.config.batch_entries_max <= BUNDLE_REGISTRATION_ACTIONS_MAX);
        assert!(self.queue.len_count() <= self.config.queue_entries_max);
        self.flush_with_threshold(now_unix, self.config.batch_entries_max)
    }

    /// Flushes `batch_entries_min..=batch_entries_max` (`4..=8`) actions immediately once at least
    /// `batch_entries_min` keys are queued, or a smaller partial batch when `hold_seconds_max`
    /// expires.
    pub fn try_flush_min_batch(
        &mut self,
        now_unix: u64,
    ) -> Result<Option<RegistrationBundlePlan>, RelayError> {
        assert!(self.config.batch_entries_min >= 1);
        assert!(self.config.batch_entries_min <= self.config.batch_entries_max);
        self.flush_with_threshold(now_unix, self.config.batch_entries_min)
    }

    fn flush_with_threshold(
        &mut self,
        now_unix: u64,
        immediate_threshold: u32,
    ) -> Result<Option<RegistrationBundlePlan>, RelayError> {
        assert!(immediate_threshold >= 1);
        assert!(immediate_threshold <= self.config.batch_entries_max);

        // Re-check recent blocks & mempool before burning fees (ZIP-XXXY §3).
        let _pruned = self.queue.prune_known_duplicates(&self.duplicate_checker);
        let queued = self.queue.len_count();
        if queued == 0 {
            return Ok(None);
        }

        let batch_count = if queued >= immediate_threshold {
            queued.min(self.config.batch_entries_max)
        } else {
            let oldest_unix = self
                .queue
                .oldest_queued_at_unix()
                .expect("non-empty queue has oldest entry");
            let held_seconds = now_unix.saturating_sub(oldest_unix);
            if held_seconds < u64::from(self.config.hold_seconds_max) {
                return Ok(None);
            }
            queued.min(self.config.batch_entries_max)
        };

        assert!(batch_count >= 1);
        assert!(batch_count <= self.config.batch_entries_max);
        let required_burn_zat = opaque_bytes_burn_zat(batch_count * REGISTRATION_ACTION_BYTES);
        self.check_burn_budget(now_unix, required_burn_zat)?;

        let first_ek = self.queue.pop_front().ek;
        let batch_keys: [EncapsulationKey; BUNDLE_REGISTRATION_ACTIONS_MAX as usize] =
            core::array::from_fn(|index| {
                if index == 0 {
                    first_ek.clone()
                } else if index < u32_to_usize(batch_count) {
                    self.queue.pop_front().ek
                } else {
                    first_ek.clone()
                }
            });

        let plan = plan_registration_bundle(
            &batch_keys[..u32_to_usize(batch_count)],
            &self.config.genesis_hash,
            now_unix,
        )?;
        assert!(plan.required_burn_zat() == required_burn_zat);
        self.burn_ledger
            .record_burn(now_unix, plan.required_burn_zat());
        Ok(Some(plan))
    }

    fn check_burn_budget(&self, now_unix: u64, required_zat: u64) -> Result<(), RelayError> {
        assert!(required_zat >= SOLO_ENVELOPE_BURN_ZAT);
        let spent_zat = self.burn_ledger.spent_in_window(now_unix);
        let projected_zat = spent_zat.saturating_add(required_zat);
        if projected_zat > self.config.hourly_burn_zat_max {
            return Err(RelayError::HourlyBurnCapExceeded {
                spent_zat,
                required_zat,
                cap_zat: self.config.hourly_burn_zat_max,
            });
        }
        assert!(projected_zat <= self.config.hourly_burn_zat_max);
        Ok(())
    }
}
