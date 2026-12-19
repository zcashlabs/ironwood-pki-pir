//! Pure 64-bit-seed deterministic PRNG and NU9 chain workload generators for PIR-VOPR.
//!
//! Zero external RNG dependencies and zero OS entropy: identical 64-bit seeds always produce
//! byte-identical blocks, keys, faults, reorgs, and crash schedules across platforms.

use ironwood_pki_protocol::{
    ACTION_OPAQUE_BYTES_MAX, BLOCK_OPAQUE_BYTES_MAX, DISCOVERY_ACTION_BYTES, DISCOVERY_HINT_BYTES,
    DISCOVERY_TAG_BYTES, DiscoveryTag, EncapsulationKey, KEM_CIPHERTEXT_BYTES, KEY_BYTES,
    ML_KEM_768_COEFFS_COUNT, ML_KEM_768_POLY_BYTES, ML_KEM_MODULUS_Q, REGISTRATION_ACTION_BYTES,
    REGISTRATION_HEADER_BYTES, REGISTRATION_MAGIC, const_assert, div_exact_u32, div_floor_u32,
    encode_discovery_action, encode_registration_action, is_valid_fips203_ek_bytes, sha256_bytes,
    u32_to_usize, usize_to_u32,
};
use ironwood_pki_state::{BLOCK_VALID_KEYS_MAX, BlockAction};

const_assert!(ML_KEM_MODULUS_Q == 3_329);
const_assert!(ML_KEM_768_POLY_BYTES == 1_152);
const_assert!(KEY_BYTES == 1_184);
const_assert!(REGISTRATION_ACTION_BYTES == 1_188);
const_assert!(DISCOVERY_ACTION_BYTES == 1_120);
const_assert!(BLOCK_VALID_KEYS_MAX == 27);

/// Owned NU9 non-coinbase Ironwood action for deterministic simulation and genesis replay.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct SimAction {
    pub tx_index: u32,
    pub action_index: u32,
    pub opaque_bytes: Vec<u8>,
}

/// Owned canonical block containing deterministic NU9 actions (`sum(opaque_bytes) <= 32 KiB`).
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct SimBlock {
    pub height: u32,
    pub block_hash: [u8; 32],
    pub actions: Vec<SimAction>,
}

impl SimBlock {
    /// Returns borrowed `BlockAction` slices suitable for `RegistryStateMachine::ingest_block`.
    pub fn as_block_actions(&self) -> Vec<BlockAction<'_>> {
        let mut out = Vec::with_capacity(self.actions.len());
        let mut total_bytes: u32 = 0;
        for action in &self.actions {
            let len = usize_to_u32(action.opaque_bytes.len()).expect("action len fits u32");
            total_bytes = total_bytes
                .checked_add(len)
                .expect("simulated block opaque bytes overflow");
            out.push(BlockAction {
                tx_index: action.tx_index,
                action_index: action.action_index,
                opaque_bytes: &action.opaque_bytes,
            });
        }
        assert!(total_bytes <= BLOCK_OPAQUE_BYTES_MAX);
        assert!(out.len() == self.actions.len());
        out
    }
}

/// Deterministic 64-bit-seeded SplitMix64 + Xoshiro256** PRNG.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct VoprPrng {
    seed: u64,
    state: [u64; 4],
}

impl VoprPrng {
    /// Initializes a deterministic PRNG from a 64-bit seed.
    pub fn new(seed: u64) -> Self {
        let mut splitmix = seed;
        let mut state = [0u64; 4];
        for slot in &mut state {
            *slot = splitmix64_next(&mut splitmix);
        }
        assert!(state.iter().any(|&word| word != 0));
        assert!(state.len() == 4);
        Self { seed, state }
    }

    /// Returns the original 64-bit seed used to construct this PRNG.
    #[inline]
    pub fn seed(&self) -> u64 {
        assert!(self.state.iter().any(|&word| word != 0));
        assert!(self.state.len() == 4);
        self.seed
    }

    /// Generates the next uniform 64-bit unsigned integer (Xoshiro256**).
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let result = self.state[1]
            .wrapping_mul(5)
            .rotate_left(7)
            .wrapping_mul(9);
        let t = self.state[1] << 17;
        self.state[2] ^= self.state[0];
        self.state[3] ^= self.state[1];
        self.state[1] ^= self.state[2];
        self.state[0] ^= self.state[3];
        self.state[2] ^= t;
        self.state[3] = self.state[3].rotate_left(45);
        assert!(self.state.iter().any(|&word| word != 0));
        assert!(self.state.len() == 4);
        result
    }

    /// Generates a deterministic `u32` in `0..upper_exclusive`.
    #[inline]
    pub fn next_u32_below(&mut self, upper_exclusive: u32) -> u32 {
        assert!(upper_exclusive >= 1);
        let value = (self.next_u64() % u64::from(upper_exclusive)) as u32;
        assert!(value < upper_exclusive);
        value
    }

    /// Generates a deterministic `u32` in `min_inclusive..=max_inclusive`.
    #[inline]
    pub fn next_u32_range(&mut self, min_inclusive: u32, max_inclusive: u32) -> u32 {
        assert!(min_inclusive <= max_inclusive);
        let span = u64::from(max_inclusive - min_inclusive) + 1;
        let offset = (self.next_u64() % span) as u32;
        let value = min_inclusive + offset;
        assert!(value >= min_inclusive);
        assert!(value <= max_inclusive);
        value
    }

    /// Returns `true` with probability `numerator / denominator`.
    #[inline]
    pub fn chance(&mut self, numerator: u32, denominator: u32) -> bool {
        assert!(denominator >= 1);
        assert!(numerator <= denominator);
        self.next_u32_below(denominator) < numerator
    }

    /// Fills `target` with deterministic pseudo-random bytes.
    pub fn fill_bytes(&mut self, target: &mut [u8]) {
        assert!(self.state.iter().any(|&word| word != 0));
        let mut offset: usize = 0;
        while offset < target.len() {
            let word = self.next_u64().to_le_bytes();
            let take = (target.len() - offset).min(8);
            target[offset..offset + take].copy_from_slice(&word[..take]);
            offset += take;
        }
        assert!(offset == target.len());
    }

    /// Generates a deterministic 32-byte array.
    pub fn next_bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.fill_bytes(&mut out);
        assert!(out.len() == 32);
        assert!(self.state.len() == 4);
        out
    }

    /// Generates a valid FIPS 203 §7.2 ML-KEM-768 `EncapsulationKey` (all coeffs `< 3,329`).
    pub fn next_valid_ek(&mut self) -> EncapsulationKey {
        let mut raw = [0u8; KEY_BYTES as usize];
        let pairs_count = div_exact_u32(ML_KEM_768_POLY_BYTES, 3);
        assert!(pairs_count * 2 == ML_KEM_768_COEFFS_COUNT);
        for pair_index in 0..pairs_count {
            let word = self.next_u64();
            let c0 = ((word & 0xffff) as u16) % ML_KEM_MODULUS_Q;
            let c1 = (((word >> 16) & 0xffff) as u16) % ML_KEM_MODULUS_Q;
            write_coeff_pair(&mut raw, pair_index, c0, c1);
        }
        self.fill_bytes(&mut raw[u32_to_usize(ML_KEM_768_POLY_BYTES)..]);
        assert!(is_valid_fips203_ek_bytes(&raw));
        EncapsulationKey::from_bytes(raw).expect("generated FIPS-203 key must validate")
    }

    /// Generates a 1,188-byte `ZKR1` action whose `ek` intentionally fails FIPS 203 §7.2.
    pub fn next_invalid_modulus_zkr1_action(&mut self) -> Vec<u8> {
        let mut raw = *self.next_valid_ek().as_bytes();
        let bad_coeff_index = self.next_u32_below(ML_KEM_768_COEFFS_COUNT);
        let bad_value =
            ML_KEM_MODULUS_Q + (self.next_u32_below(u32::from(4_096 - ML_KEM_MODULUS_Q)) as u16);
        assert!(bad_value >= ML_KEM_MODULUS_Q);
        set_single_coeff(&mut raw, bad_coeff_index, bad_value);
        assert!(!is_valid_fips203_ek_bytes(&raw));

        let mut action = Vec::with_capacity(u32_to_usize(REGISTRATION_ACTION_BYTES));
        action.extend_from_slice(&REGISTRATION_MAGIC);
        action.extend_from_slice(&raw);
        assert!(action.len() == u32_to_usize(REGISTRATION_ACTION_BYTES));
        action
    }

    /// Generates a `ZKR1` action with a structurally invalid length (truncated or overlong).
    pub fn next_malformed_length_zkr1_action(&mut self) -> Vec<u8> {
        let len = if self.chance(1, 2) {
            self.next_u32_range(REGISTRATION_HEADER_BYTES, REGISTRATION_ACTION_BYTES - 1)
        } else {
            self.next_u32_range(REGISTRATION_ACTION_BYTES + 1, ACTION_OPAQUE_BYTES_MAX)
        };
        assert!(len != REGISTRATION_ACTION_BYTES);
        assert!(len <= ACTION_OPAQUE_BYTES_MAX);

        let mut out = vec![0u8; u32_to_usize(len)];
        out[..4].copy_from_slice(&REGISTRATION_MAGIC);
        self.fill_bytes(&mut out[4..]);
        out
    }

    /// Generates an ignored non-`ZKR1`, non-`ZKD1` action payload (`0..=256` bytes).
    pub fn next_ignored_action(&mut self) -> Vec<u8> {
        let len = self.next_u32_range(0, 256);
        let mut out = vec![0u8; u32_to_usize(len)];
        self.fill_bytes(&mut out);
        if out.len() >= 4 {
            out[..4].copy_from_slice(b"ZKR2");
        }
        assert!(out.len() <= u32_to_usize(ACTION_OPAQUE_BYTES_MAX));
        if out.len() >= 4 {
            assert!(out[..4] != REGISTRATION_MAGIC);
        }
        out
    }

    /// Generates a valid prefix-free `1,120 B` discovery action for `tag`.
    pub fn next_valid_zkd1_action(&mut self, tag: DiscoveryTag) -> Vec<u8> {
        let mut kem_ct = [0u8; KEM_CIPHERTEXT_BYTES as usize];
        let mut hint = [0u8; DISCOVERY_HINT_BYTES as usize];
        self.fill_bytes(&mut kem_ct);
        self.fill_bytes(&mut hint);
        let encoded = encode_discovery_action(tag, &kem_ct, &hint);
        let ct_len = u32_to_usize(KEM_CIPHERTEXT_BYTES);
        let tag_end = ct_len + u32_to_usize(DISCOVERY_TAG_BYTES);
        assert!(encoded.len() == u32_to_usize(DISCOVERY_ACTION_BYTES));
        assert!(encoded[..ct_len] == kem_ct);
        assert!(encoded[ct_len..tag_end] == *tag.as_bytes());
        encoded.to_vec()
    }

    /// Generates a non-`1,120 B` action ignored by prefix-free discovery parsing.
    pub fn next_malformed_zkd1_action(&mut self) -> Vec<u8> {
        let len = if self.chance(1, 2) {
            self.next_u32_range(4, DISCOVERY_ACTION_BYTES - 1)
        } else {
            self.next_u32_range(DISCOVERY_ACTION_BYTES + 1, ACTION_OPAQUE_BYTES_MAX)
        };
        assert!(len != DISCOVERY_ACTION_BYTES);
        assert!(len <= ACTION_OPAQUE_BYTES_MAX);
        let mut out = vec![0u8; u32_to_usize(len)];
        self.fill_bytes(&mut out);
        out
    }

    /// Generates a deterministic 16-byte `DiscoveryTag`.
    pub fn next_discovery_tag(&mut self) -> DiscoveryTag {
        let mut raw = [0u8; DISCOVERY_TAG_BYTES as usize];
        self.fill_bytes(&mut raw);
        assert!(raw.len() == u32_to_usize(DISCOVERY_TAG_BYTES));
        assert!(self.state.len() == 4);
        DiscoveryTag::from_bytes(raw)
    }
}

/// Computes a deterministic 32-byte block hash from `(seed, fork_id, height)`.
pub fn deterministic_block_hash(seed: u64, fork_id: u32, height: u32) -> [u8; 32] {
    let mut preimage = [0u8; 16];
    preimage[0..8].copy_from_slice(&seed.to_le_bytes());
    preimage[8..12].copy_from_slice(&fork_id.to_le_bytes());
    preimage[12..16].copy_from_slice(&height.to_le_bytes());
    let hash = sha256_bytes(&preimage);
    assert!(preimage.len() == 16);
    assert!(hash.len() == 32);
    hash
}

/// Options controlling how a simulated NU9 block is populated with registration/fault actions.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct BlockGenProfile {
    pub fork_id: u32,
    pub target_valid_keys_min: u32,
    pub target_valid_keys_max: u32,
    pub inject_faults: bool,
}

/// Generates one canonical `SimBlock` at `height` with up to `27` valid keys (`<= 32 KiB`),
/// injecting intra-block duplicates, cross-block duplicates, invalid FIPS-203 keys, malformed
/// `ZKR1` lengths, `ZKD1` actions, and ignored actions when `profile.inject_faults` is enabled.
pub fn generate_pki_sim_block(
    prng: &mut VoprPrng,
    height: u32,
    profile: BlockGenProfile,
    known_keys: &mut Vec<EncapsulationKey>,
) -> SimBlock {
    assert!(profile.target_valid_keys_min <= profile.target_valid_keys_max);
    assert!(profile.target_valid_keys_max <= BLOCK_VALID_KEYS_MAX);

    let mut actions = Vec::new();
    let mut used_bytes: u32 = 0;
    let mut tx_index: u32 = 1;
    let mut action_index: u32 = 0;
    let mut block_keys: Vec<EncapsulationKey> = Vec::new();

    let target_keys =
        prng.next_u32_range(profile.target_valid_keys_min, profile.target_valid_keys_max);
    for _ in 0..target_keys {
        if used_bytes + REGISTRATION_ACTION_BYTES > BLOCK_OPAQUE_BYTES_MAX {
            break;
        }
        let ek = pick_or_create_ek(prng, profile.inject_faults, known_keys, &block_keys);
        let payload = encode_registration_action(&ek).to_vec();
        used_bytes += usize_to_u32(payload.len()).expect("payload len fits u32");
        block_keys.push(ek);
        push_sim_action(&mut actions, &mut tx_index, &mut action_index, payload, prng);
    }

    if profile.inject_faults {
        append_fault_actions(
            prng,
            &mut actions,
            &mut used_bytes,
            &mut tx_index,
            &mut action_index,
        );
    }

    for ek in block_keys {
        if known_keys.len() < 4_096 {
            known_keys.push(ek);
        }
    }

    let block_hash = deterministic_block_hash(prng.seed(), profile.fork_id, height);
    assert!(used_bytes <= BLOCK_OPAQUE_BYTES_MAX);
    SimBlock {
        height,
        block_hash,
        actions,
    }
}

fn pick_or_create_ek(
    prng: &mut VoprPrng,
    inject_faults: bool,
    known_keys: &[EncapsulationKey],
    block_keys: &[EncapsulationKey],
) -> EncapsulationKey {
    assert!(prng.state.len() == 4);
    if inject_faults && !block_keys.is_empty() && prng.chance(1, 10) {
        let idx = prng.next_u32_below(usize_to_u32(block_keys.len()).expect("len fits u32"));
        assert!(u32_to_usize(idx) < block_keys.len());
        return block_keys[u32_to_usize(idx)].clone();
    }
    if inject_faults && !known_keys.is_empty() && prng.chance(1, 6) {
        let idx = prng.next_u32_below(usize_to_u32(known_keys.len()).expect("len fits u32"));
        assert!(u32_to_usize(idx) < known_keys.len());
        return known_keys[u32_to_usize(idx)].clone();
    }
    let ek = prng.next_valid_ek();
    assert!(ek.as_bytes().len() == u32_to_usize(KEY_BYTES));
    ek
}

fn append_fault_actions(
    prng: &mut VoprPrng,
    actions: &mut Vec<SimAction>,
    used_bytes: &mut u32,
    tx_index: &mut u32,
    action_index: &mut u32,
) {
    assert!(*used_bytes <= BLOCK_OPAQUE_BYTES_MAX);
    let fault_count = prng.next_u32_range(0, 4);
    for _ in 0..fault_count {
        let kind = prng.next_u32_below(4);
        let payload = match kind {
            0 => prng.next_invalid_modulus_zkr1_action(),
            1 => prng.next_malformed_length_zkr1_action(),
            2 => {
                let tag = prng.next_discovery_tag();
                prng.next_valid_zkd1_action(tag)
            }
            _ => prng.next_ignored_action(),
        };
        let payload_len = usize_to_u32(payload.len()).expect("payload len fits u32");
        if *used_bytes + payload_len > BLOCK_OPAQUE_BYTES_MAX {
            continue;
        }
        *used_bytes += payload_len;
        push_sim_action(actions, tx_index, action_index, payload, prng);
    }
    assert!(*used_bytes <= BLOCK_OPAQUE_BYTES_MAX);
}

fn push_sim_action(
    actions: &mut Vec<SimAction>,
    tx_index: &mut u32,
    action_index: &mut u32,
    opaque_bytes: Vec<u8>,
    prng: &mut VoprPrng,
) {
    assert!(*tx_index >= 1);
    assert!(opaque_bytes.len() <= u32_to_usize(ACTION_OPAQUE_BYTES_MAX));
    actions.push(SimAction {
        tx_index: *tx_index,
        action_index: *action_index,
        opaque_bytes,
    });
    if prng.chance(1, 3) {
        *tx_index += 1;
        *action_index = 0;
    } else {
        *action_index += 1;
    }
}

fn splitmix64_next(state: &mut u64) -> u64 {
    let before = *state;
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    assert!(*state != before);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    let out = z ^ (z >> 31);
    assert!(size_of_val(&out) == 8);
    out
}

fn write_coeff_pair(raw: &mut [u8; KEY_BYTES as usize], pair_index: u32, c0: u16, c1: u16) {
    assert!(c0 < ML_KEM_MODULUS_Q);
    assert!(c1 < ML_KEM_MODULUS_Q);
    let offset = u32_to_usize(pair_index * 3);
    raw[offset] = (c0 & 0xff) as u8;
    raw[offset + 1] = ((c0 >> 8) as u8 & 0x0f) | (((c1 & 0x0f) as u8) << 4);
    raw[offset + 2] = (c1 >> 4) as u8;
}

fn set_single_coeff(raw: &mut [u8; KEY_BYTES as usize], coeff_index: u32, value: u16) {
    assert!(coeff_index < ML_KEM_768_COEFFS_COUNT);
    assert!(value < 4_096);
    let pair_index = div_floor_u32(coeff_index, 2);
    let offset = u32_to_usize(pair_index * 3);
    if coeff_index.is_multiple_of(2) {
        raw[offset] = (value & 0xff) as u8;
        raw[offset + 1] = (raw[offset + 1] & 0xf0) | ((value >> 8) as u8 & 0x0f);
    } else {
        raw[offset + 1] = (raw[offset + 1] & 0x0f) | (((value & 0x0f) as u8) << 4);
        raw[offset + 2] = (value >> 4) as u8;
    }
}
