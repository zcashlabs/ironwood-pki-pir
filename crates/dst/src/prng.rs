//! Pure 64-bit-seed deterministic PRNG (SplitMix64 + Xoshiro256**) and zero-OS-entropy
//! cryptographic/chain helpers for `ironwood-dst`.
//!
//! Zero wall-clock reads, zero `getrandom` calls, and zero OS I/O: identical 64-bit seeds
//! produce byte-identical blocks, ML-KEM-768 encapsulations, faults, reorgs, and crash schedules.

use ironwood_pki_discovery::{
    BlockAction as DiscoveryBlockAction, IronwoodWalletIdentity, ML_KEM_SEED_BYTES,
};
use ironwood_pki_protocol::{
    ACTION_OPAQUE_BYTES_MAX, BLOCK_OPAQUE_BYTES_MAX, DISCOVERY_ACTION_BYTES, DISCOVERY_HINT_BYTES,
    DISCOVERY_TAG_BYTES, DIVERSIFIER_BYTES, DiscoveryTag, EncapsulationKey, KEM_CIPHERTEXT_BYTES,
    KEM_SHARED_SECRET_BYTES, KEY_BYTES, ML_KEM_768_COEFFS_COUNT, ML_KEM_768_POLY_BYTES,
    ML_KEM_MODULUS_Q, PK_D_BYTES, REGISTRATION_ACTION_BYTES, REGISTRATION_HEADER_BYTES,
    REGISTRATION_MAGIC, const_assert, div_exact_u32, div_floor_u32, encode_discovery_action,
    encode_registration_action, is_valid_fips203_ek_bytes, sha256_bytes, u32_to_usize,
    usize_to_u32,
};
use ironwood_pki_state::{BLOCK_VALID_KEYS_MAX, BlockAction as StateBlockAction};
use ml_kem::kem::Key;
use ml_kem::{B32, EncapsulationKey as MlKemEk, MlKem768};

const_assert!(ML_KEM_MODULUS_Q == 3_329);
const_assert!(ML_KEM_768_POLY_BYTES == 1_152);
const_assert!(KEY_BYTES == 1_184);
const_assert!(REGISTRATION_ACTION_BYTES == 1_188);
const_assert!(DISCOVERY_ACTION_BYTES == 1_120);
const_assert!(KEM_CIPHERTEXT_BYTES == 1_088);
const_assert!(KEM_SHARED_SECRET_BYTES == 32);
const_assert!(BLOCK_VALID_KEYS_MAX == 27);

/// Owned NU9 non-coinbase Ironwood action for deterministic simulation and replay.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct SimAction {
    pub tx_index: u32,
    pub action_index: u32,
    pub opaque_bytes: Vec<u8>,
}

/// Owned canonical block containing deterministic NU9 actions.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct SimBlock {
    pub height: u32,
    pub block_hash: [u8; 32],
    pub actions: Vec<SimAction>,
}

impl SimBlock {
    /// Returns borrowed `ironwood_pki_state::BlockAction` slices for PKI state ingestion.
    pub fn as_state_actions(&self) -> Vec<StateBlockAction<'_>> {
        assert!(self.block_hash.len() == 32);
        let mut out = Vec::with_capacity(self.actions.len());
        for action in &self.actions {
            out.push(StateBlockAction {
                tx_index: action.tx_index,
                action_index: action.action_index,
                opaque_bytes: &action.opaque_bytes,
            });
        }
        assert!(out.len() == self.actions.len());
        out
    }

    /// Returns owned `ironwood_pki_discovery::BlockAction` entries for Discovery state ingestion.
    pub fn as_discovery_actions(&self) -> Vec<DiscoveryBlockAction> {
        assert!(self.block_hash.len() == 32);
        let mut out = Vec::with_capacity(self.actions.len());
        for action in &self.actions {
            out.push(DiscoveryBlockAction {
                tx_index: action.tx_index,
                action_index: action.action_index,
                opaque_bytes: action.opaque_bytes.clone(),
            });
        }
        assert!(out.len() == self.actions.len());
        out
    }
}

/// Deterministic 64-bit-seeded SplitMix64 + Xoshiro256** PRNG.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct DstPrng {
    seed: u64,
    state: [u64; 4],
}

impl DstPrng {
    /// Initializes a deterministic PRNG from a 64-bit seed.
    pub fn new(seed: u64) -> Self {
        let mut splitmix = seed;
        let mut state = [0u64; 4];
        for slot in &mut state {
            *slot = splitmix64_next(&mut splitmix);
        }
        assert!(state.iter().any(|&w| w != 0));
        assert!(state.len() == 4);
        Self { seed, state }
    }

    /// Derives an independent child PRNG mixed with `domain_tag`.
    pub fn fork(&mut self, domain_tag: u64) -> Self {
        assert!(self.state.iter().any(|&w| w != 0));
        let mixed = self.next_u64() ^ domain_tag.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let child = Self::new(mixed);
        assert!(child.seed == mixed);
        child
    }

    /// Returns the original 64-bit seed.
    #[inline]
    pub fn seed(&self) -> u64 {
        assert!(self.state.iter().any(|&w| w != 0));
        assert!(self.state.len() == 4);
        self.seed
    }

    /// Generates the next uniform 64-bit unsigned integer (Xoshiro256**).
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        assert!(self.state.iter().any(|&w| w != 0));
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
        assert!(self.state.iter().any(|&w| w != 0));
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

    /// Generates a deterministic `usize` in `0..upper_exclusive`.
    #[inline]
    pub fn next_usize_below(&mut self, upper_exclusive: usize) -> usize {
        assert!(upper_exclusive >= 1);
        let value = (self.next_u64() % (upper_exclusive as u64)) as usize;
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
        assert!(self.state.iter().any(|&w| w != 0));
        let mut offset: usize = 0;
        while offset < target.len() {
            let word = self.next_u64().to_le_bytes();
            let take = (target.len() - offset).min(8);
            target[offset..offset + take].copy_from_slice(&word[..take]);
            offset += take;
        }
        assert!(offset == target.len());
    }

    /// Generates a deterministic fixed-size byte array.
    pub fn next_bytes<const N: usize>(&mut self) -> [u8; N] {
        assert!(self.state.iter().any(|&w| w != 0));
        let mut out = [0u8; N];
        self.fill_bytes(&mut out);
        assert!(out.len() == N);
        out
    }

    /// Generates a deterministic 32-byte array.
    pub fn next_bytes32(&mut self) -> [u8; 32] {
        let out = self.next_bytes::<32>();
        assert!(out.len() == 32);
        assert!(self.state.len() == 4);
        out
    }

    /// Generates a deterministic non-zero 16-byte `DiscoveryTag`.
    pub fn next_discovery_tag(&mut self) -> DiscoveryTag {
        let mut raw = self.next_bytes::<{ DISCOVERY_TAG_BYTES as usize }>();
        if raw.iter().all(|&b| b == 0) {
            raw[0] = 1;
        }
        let tag = DiscoveryTag::from_bytes(raw);
        assert!(!tag.is_zero());
        assert!(tag.as_bytes().len() == u32_to_usize(DISCOVERY_TAG_BYTES));
        tag
    }

    /// Generates a valid FIPS 203 §7.2 ML-KEM-768 `EncapsulationKey` without calling keygen.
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

    /// Generates a real deterministic ML-KEM-768 `IronwoodWalletIdentity` (zero OS entropy).
    pub fn next_wallet_identity(&mut self) -> IronwoodWalletIdentity {
        let diversifier = self.next_bytes::<{ DIVERSIFIER_BYTES as usize }>();
        let pk_d = self.next_bytes::<{ PK_D_BYTES as usize }>();
        let kem_seed = self.next_bytes::<{ ML_KEM_SEED_BYTES as usize }>();
        let id = IronwoodWalletIdentity::from_seed(diversifier, pk_d, kem_seed)
            .expect("deterministic ML-KEM-768 identity must succeed");
        assert!(id.ek().as_bytes().len() == u32_to_usize(KEY_BYTES));
        assert!(id.diversifier == diversifier);
        id
    }

    /// Performs deterministic FIPS 203 ML-KEM-768 encapsulation against `ek` using PRNG randomness
    /// (zero `getrandom` / OS entropy).
    pub fn ml_kem_encapsulate_deterministic(
        &mut self,
        ek: &EncapsulationKey,
    ) -> (
        [u8; KEM_CIPHERTEXT_BYTES as usize],
        [u8; KEM_SHARED_SECRET_BYTES as usize],
    ) {
        assert!(ek.as_bytes().len() == u32_to_usize(KEY_BYTES));
        let key_array = Key::<MlKemEk<MlKem768>>::try_from(ek.as_bytes().as_slice())
            .expect("validated EncapsulationKey has exact 1,184 B length");
        let ml_ek = MlKemEk::<MlKem768>::new(&key_array)
            .expect("validated EncapsulationKey satisfies FIPS 203");
        let m = B32::from(self.next_bytes32());
        let (ct, ss) = ml_ek.encapsulate_deterministic(&m);
        let ct_bytes: [u8; KEM_CIPHERTEXT_BYTES as usize] = ct
            .as_slice()
            .try_into()
            .expect("ML-KEM-768 ciphertext equals 1,088 B");
        let ss_bytes: [u8; KEM_SHARED_SECRET_BYTES as usize] = ss
            .as_slice()
            .try_into()
            .expect("ML-KEM-768 shared secret equals 32 B");
        assert!(ct_bytes.len() == u32_to_usize(KEM_CIPHERTEXT_BYTES));
        (ct_bytes, ss_bytes)
    }

    /// Generates a 1,188-byte `ZKR1` action whose `ek` intentionally fails FIPS 203 §7.2.
    pub fn next_invalid_modulus_zkr1_action(&mut self) -> Vec<u8> {
        let mut raw = *self.next_valid_ek().as_bytes();
        let bad_coeff_index = self.next_u32_below(ML_KEM_768_COEFFS_COUNT);
        let span = u32::from(4_096 - ML_KEM_MODULUS_Q);
        let bad_value = ML_KEM_MODULUS_Q + (self.next_u32_below(span) as u16);
        set_single_coeff(&mut raw, bad_coeff_index, bad_value);
        assert!(!is_valid_fips203_ek_bytes(&raw));
        let mut out = Vec::with_capacity(u32_to_usize(REGISTRATION_ACTION_BYTES));
        out.extend_from_slice(&REGISTRATION_MAGIC);
        out.extend_from_slice(&raw);
        assert!(out.len() == u32_to_usize(REGISTRATION_ACTION_BYTES));
        out
    }

    /// Generates a malformed-length `ZKR1` action.
    pub fn next_malformed_length_zkr1_action(&mut self) -> Vec<u8> {
        let len = if self.chance(1, 2) {
            self.next_u32_range(REGISTRATION_HEADER_BYTES, REGISTRATION_ACTION_BYTES - 1)
        } else {
            self.next_u32_range(REGISTRATION_ACTION_BYTES + 1, ACTION_OPAQUE_BYTES_MAX)
        };
        assert!(len != REGISTRATION_ACTION_BYTES);
        let mut out = vec![0u8; u32_to_usize(len)];
        out[..4].copy_from_slice(&REGISTRATION_MAGIC);
        self.fill_bytes(&mut out[4..]);
        assert!(out.len() == u32_to_usize(len));
        out
    }

    /// Generates a valid prefix-free 1,120-byte discovery action for `tag`.
    pub fn next_valid_zkd1_action(&mut self, tag: DiscoveryTag) -> Vec<u8> {
        assert!(!tag.is_zero());
        let kem_ct = self.next_bytes::<{ KEM_CIPHERTEXT_BYTES as usize }>();
        let hint = self.next_bytes::<{ DISCOVERY_HINT_BYTES as usize }>();
        let out = encode_discovery_action(tag, &kem_ct, &hint).to_vec();
        assert!(out.len() == u32_to_usize(DISCOVERY_ACTION_BYTES));
        out
    }

    /// Generates an ignored non-`ZKR1`, non-`ZKD1` action payload.
    pub fn next_ignored_action(&mut self) -> Vec<u8> {
        let len = self.next_u32_range(4, 200);
        let mut out = vec![0u8; u32_to_usize(len)];
        self.fill_bytes(&mut out);
        out[..4].copy_from_slice(b"NOOP");
        assert!(out.len() == u32_to_usize(len));
        assert!(out[..4] != REGISTRATION_MAGIC);
        out
    }

    /// Generates a mixed block carrying valid `ZKR1` registrations, valid `ZKD1` discovery
    /// entries (with optional forced-overflow hot-tag collisions), and malformed/ignored noise.
    pub fn generate_mixed_block(
        &mut self,
        height: u32,
        fork_id: u32,
        hot_overflow_tag: Option<DiscoveryTag>,
        known_keys: &mut Vec<EncapsulationKey>,
    ) -> SimBlock {
        let mut actions = Vec::new();
        let mut used_bytes: u32 = 0;
        let mut tx_index: u32 = 1;
        let mut action_index: u32 = 0;

        self.append_pki_actions(
            &mut actions,
            &mut used_bytes,
            &mut tx_index,
            &mut action_index,
            known_keys,
        );
        self.append_discovery_actions(
            &mut actions,
            &mut used_bytes,
            &mut tx_index,
            &mut action_index,
            hot_overflow_tag,
        );
        self.append_noise_action(
            &mut actions,
            &mut used_bytes,
            &mut tx_index,
            &mut action_index,
        );

        assert!(used_bytes <= BLOCK_OPAQUE_BYTES_MAX);
        assert!(tx_index >= 1);
        SimBlock {
            height,
            block_hash: deterministic_block_hash(self.seed, fork_id, height),
            actions,
        }
    }

    fn append_pki_actions(
        &mut self,
        actions: &mut Vec<SimAction>,
        used_bytes: &mut u32,
        tx_index: &mut u32,
        action_index: &mut u32,
        known_keys: &mut Vec<EncapsulationKey>,
    ) {
        assert!(*used_bytes <= BLOCK_OPAQUE_BYTES_MAX);
        let pki_count = self.next_u32_range(1, 5);
        for _ in 0..pki_count {
            if *used_bytes + REGISTRATION_ACTION_BYTES > BLOCK_OPAQUE_BYTES_MAX {
                break;
            }
            let ek = if !known_keys.is_empty() && self.chance(1, 5) {
                let idx = self.next_usize_below(known_keys.len());
                known_keys[idx].clone()
            } else {
                let fresh = self.next_valid_ek();
                if known_keys.len() < 1_024 {
                    known_keys.push(fresh.clone());
                }
                fresh
            };
            let payload = encode_registration_action(&ek).to_vec();
            *used_bytes += usize_to_u32(payload.len()).expect("len fits u32");
            push_action(actions, tx_index, action_index, payload, self);
        }
        assert!(*used_bytes <= BLOCK_OPAQUE_BYTES_MAX);
    }

    fn append_discovery_actions(
        &mut self,
        actions: &mut Vec<SimAction>,
        used_bytes: &mut u32,
        tx_index: &mut u32,
        action_index: &mut u32,
        hot_overflow_tag: Option<DiscoveryTag>,
    ) {
        assert!(*used_bytes <= BLOCK_OPAQUE_BYTES_MAX);
        let count = if hot_overflow_tag.is_some() {
            9
        } else {
            self.next_u32_range(1, 6)
        };
        for _ in 0..count {
            if *used_bytes + DISCOVERY_ACTION_BYTES > BLOCK_OPAQUE_BYTES_MAX {
                break;
            }
            let tag = hot_overflow_tag.unwrap_or_else(|| self.next_discovery_tag());
            let payload = self.next_valid_zkd1_action(tag);
            *used_bytes += DISCOVERY_ACTION_BYTES;
            push_action(actions, tx_index, action_index, payload, self);
        }
        assert!(*used_bytes <= BLOCK_OPAQUE_BYTES_MAX);
    }

    fn append_noise_action(
        &mut self,
        actions: &mut Vec<SimAction>,
        used_bytes: &mut u32,
        tx_index: &mut u32,
        action_index: &mut u32,
    ) {
        assert!(*used_bytes <= BLOCK_OPAQUE_BYTES_MAX);
        if self.chance(1, 2) {
            let noise = match self.next_u32_below(3) {
                0 => self.next_invalid_modulus_zkr1_action(),
                1 => self.next_malformed_length_zkr1_action(),
                _ => self.next_ignored_action(),
            };
            let len = usize_to_u32(noise.len()).expect("noise len fits u32");
            if *used_bytes + len <= BLOCK_OPAQUE_BYTES_MAX {
                *used_bytes += len;
                push_action(actions, tx_index, action_index, noise, self);
            }
        }
        assert!(*used_bytes <= BLOCK_OPAQUE_BYTES_MAX);
    }
}

/// Computes a deterministic 32-byte block hash from `(seed, fork_id, height)`.
pub fn deterministic_block_hash(seed: u64, fork_id: u32, height: u32) -> [u8; 32] {
    let mut preimage = [0u8; 24];
    preimage[0..8].copy_from_slice(b"DSTBLK01");
    preimage[8..16].copy_from_slice(&seed.to_le_bytes());
    preimage[16..20].copy_from_slice(&fork_id.to_le_bytes());
    preimage[20..24].copy_from_slice(&height.to_le_bytes());
    let digest = sha256_bytes(&preimage);
    assert!(preimage.len() == 24);
    assert!(digest.len() == 32);
    digest
}

fn push_action(
    actions: &mut Vec<SimAction>,
    tx_index: &mut u32,
    action_index: &mut u32,
    opaque_bytes: Vec<u8>,
    prng: &mut DstPrng,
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
