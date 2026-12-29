//! Deterministic NU9 Ironwood block dataset generator shared across all 4 comparison modes:
//! - Mode 0: Classical Ironwood compact (`148 B/action`)
//! - Mode 1 (primary zero-PIR baseline): Compact + `1,120 B` opaque payload (`1,268 B/action`)
//! - Mode 2 (comparison row): Full ciphertext + `1,120 B` opaque payload (`1,940 B/action`)
//! - Mode 3: Opt-in Discovery PIR (`1,120 B`, Native P8 + `GetTransaction` on matches)

use blake2b_simd::Params;
use ironwood_pki_protocol::{
    DISCOVERY_ACTION_BYTES, DISCOVERY_HINT_BYTES, DISCOVERY_TAG_BYTES, DiscoveryTag,
    KEM_CIPHERTEXT_BYTES,
};
use ml_kem::{DecapsulationKey, MlKem768, Seed};
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;

/// Fixed deterministic 32-byte master seed for reproducible benchmarks.
pub const MASTER_SEED: [u8; 32] = *b"ironwood-hybrid-bench-seed-v1-00";

/// Compact Ironwood action size (`nullifier(32) || cmx(32) || ephemeralKey(32) || enc[0..52]`).
pub const COMPACT_ACTION_BYTES: usize = 148;
/// Full Ironwood action size excluding opaque payload, proof, and spendAuthSig (`820 B`).
pub const FULL_ACTION_EXCL_DELIVERY_BYTES: usize = 32 * 5 + 580 + 80;
/// `encCiphertext` length in bytes.
pub const ENC_CIPHERTEXT_BYTES: usize = 580;
/// `outCiphertext` length in bytes.
pub const OUT_CIPHERTEXT_BYTES: usize = 80;
/// Mined-only `1,088 B` ML-KEM-768 ciphertext length.
pub const DELIVERY_1088_BYTES: usize = KEM_CIPHERTEXT_BYTES as usize;
/// Primary standard-relay `1,120 B` opaque payload length (`kem_ct || tag(16) || hint(16)`).
pub const DELIVERY_1120_BYTES: usize = DISCOVERY_ACTION_BYTES as usize;
/// Mode 1 per-action wire encoding (`148 + 1,120 = 1,268 B`).
pub const MODE1_COMPACT_1268_BYTES: usize = COMPACT_ACTION_BYTES + DELIVERY_1120_BYTES;
/// Mode 2 per-action wire encoding (`820 + 1,120 = 1,940 B`).
pub const MODE2_FULL_1940_BYTES: usize = FULL_ACTION_EXCL_DELIVERY_BYTES + DELIVERY_1120_BYTES;
/// Fixed genesis hash used for the deterministic synthetic NU9 chain & Discovery PIR tables.
pub const BENCH_GENESIS_HASH: [u8; 32] = [0x99u8; 32];
/// Activation height for NU9 in the synthetic chain.
pub const BENCH_ACTIVATION_HEIGHT: u32 = 1;

/// One synthetic Ironwood action carrying exact wire-sized payloads for all 4 modes.
#[derive(Clone)]
pub struct BenchAction {
    pub height: u32,
    pub tx_index: u32,
    pub action_index: u32,
    pub cv_net: [u8; 32],
    pub nullifier: [u8; 32],
    pub rk: [u8; 32],
    pub cmx: [u8; 32],
    pub ephemeral_key: [u8; 32],
    pub enc_ciphertext: [u8; ENC_CIPHERTEXT_BYTES],
    pub out_ciphertext: [u8; OUT_CIPHERTEXT_BYTES],
    pub delivery_1088: [u8; DELIVERY_1088_BYTES],
    pub delivery_1120: [u8; DELIVERY_1120_BYTES],
    pub is_hit: bool,
}

impl BenchAction {
    /// Mode 0 wire encoding (`148 B`).
    pub fn compact_148(&self) -> [u8; COMPACT_ACTION_BYTES] {
        let mut out = [0u8; COMPACT_ACTION_BYTES];
        out[0..32].copy_from_slice(&self.nullifier);
        out[32..64].copy_from_slice(&self.cmx);
        out[64..96].copy_from_slice(&self.ephemeral_key);
        out[96..148].copy_from_slice(&self.enc_ciphertext[0..52]);
        out
    }

    /// Mode 1 per-action wire encoding (`148 + 1,120 = 1,268 B`).
    pub fn mode1_compact_1268_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MODE1_COMPACT_1268_BYTES);
        out.extend_from_slice(&self.compact_148());
        out.extend_from_slice(&self.delivery_1120);
        out
    }

    /// Full action bytes excluding opaque payload (`820 B`).
    pub fn full_excl_delivery(&self) -> [u8; FULL_ACTION_EXCL_DELIVERY_BYTES] {
        let mut out = [0u8; FULL_ACTION_EXCL_DELIVERY_BYTES];
        out[0..32].copy_from_slice(&self.cv_net);
        out[32..64].copy_from_slice(&self.nullifier);
        out[64..96].copy_from_slice(&self.rk);
        out[96..128].copy_from_slice(&self.cmx);
        out[128..160].copy_from_slice(&self.ephemeral_key);
        out[160..740].copy_from_slice(&self.enc_ciphertext);
        out[740..820].copy_from_slice(&self.out_ciphertext);
        out
    }

    /// Mode 2 per-action wire encoding (`820 + 1,120 = 1,940 B`).
    pub fn mode2_full_1940_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MODE2_FULL_1940_BYTES);
        out.extend_from_slice(&self.full_excl_delivery());
        out.extend_from_slice(&self.delivery_1120);
        out
    }
}

/// Derives a deterministic sub-seed from `MASTER_SEED` and a domain tag + index.
pub fn derive_subseed(domain: &[u8], index: u64) -> [u8; 32] {
    let mut state = Params::new().hash_length(32).to_state();
    state.update(&MASTER_SEED);
    state.update(domain);
    state.update(&index.to_le_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(state.finalize().as_bytes());
    out
}

/// Generates `total_actions` deterministic synthetic Ironwood actions with genuine FIPS 203
/// ML-KEM-768 ciphertexts.
pub fn generate_dataset(
    total_actions: usize,
    actions_per_block: usize,
    target_ek_bytes: &[u8; 1184],
    target_tag: DiscoveryTag,
    hit_indices: &[usize],
) -> Vec<BenchAction> {
    assert!(actions_per_block >= 1);
    let mut hit_mask = vec![false; total_actions];
    for &idx in hit_indices {
        if idx < total_actions {
            hit_mask[idx] = true;
        }
    }

    let target_ek = ml_kem::EncapsulationKey::<MlKem768>::new(
        &ml_kem::array::Array::try_from(&target_ek_bytes[..]).expect("1184 B ek"),
    )
    .expect("valid target FIPS 203 ek");

    (0..total_actions)
        .into_par_iter()
        .map(|i| {
            let mut rng = ChaCha20Rng::from_seed(derive_subseed(b"bench-action", i as u64));
            let height = BENCH_ACTIVATION_HEIGHT + ((i / actions_per_block) as u32);
            let within_block = i % actions_per_block;
            let tx_index = (within_block / 2) as u32 + 1;
            let action_index = (within_block % 2) as u32;

            let mut cv_net = [0u8; 32];
            let mut nullifier = [0u8; 32];
            let mut rk = [0u8; 32];
            let mut cmx = [0u8; 32];
            let mut ephemeral_key = [0u8; 32];
            let mut enc_ciphertext = [0u8; ENC_CIPHERTEXT_BYTES];
            let mut out_ciphertext = [0u8; OUT_CIPHERTEXT_BYTES];
            rng.fill_bytes(&mut cv_net);
            rng.fill_bytes(&mut nullifier);
            rng.fill_bytes(&mut rk);
            rng.fill_bytes(&mut cmx);
            rng.fill_bytes(&mut ephemeral_key);
            rng.fill_bytes(&mut enc_ciphertext);
            rng.fill_bytes(&mut out_ciphertext);

            let is_hit = hit_mask[i];
            let mut delivery_1088 = [0u8; DELIVERY_1088_BYTES];
            let mut tag_bytes = [0u8; DISCOVERY_TAG_BYTES as usize];
            let mut hint_bytes = [0u8; DISCOVERY_HINT_BYTES as usize];
            rng.fill_bytes(&mut hint_bytes);

            if is_hit {
                let (ct, _ss) = target_ek.encapsulate_deterministic(&ml_kem::array::Array::from(
                    derive_subseed(b"hit-encaps-m", i as u64),
                ));
                delivery_1088.copy_from_slice(ct.as_slice());
                tag_bytes.copy_from_slice(target_tag.as_bytes());
            } else {
                let mut d_z = [0u8; 64];
                rng.fill_bytes(&mut d_z);
                let throwaway_dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(d_z));
                let throwaway_ek = throwaway_dk.encapsulation_key();
                let (ct, _ss) = throwaway_ek.encapsulate_deterministic(&ml_kem::array::Array::from(
                    derive_subseed(b"filler-encaps-m", i as u64),
                ));
                delivery_1088.copy_from_slice(ct.as_slice());
                rng.fill_bytes(&mut tag_bytes);
            }

            let mut delivery_1120 = [0u8; DELIVERY_1120_BYTES];
            delivery_1120[0..DELIVERY_1088_BYTES].copy_from_slice(&delivery_1088);
            delivery_1120[DELIVERY_1088_BYTES..DELIVERY_1088_BYTES + DISCOVERY_TAG_BYTES as usize]
                .copy_from_slice(&tag_bytes);
            delivery_1120[DELIVERY_1088_BYTES + DISCOVERY_TAG_BYTES as usize..DELIVERY_1120_BYTES]
                .copy_from_slice(&hint_bytes);

            BenchAction {
                height,
                tx_index,
                action_index,
                cv_net,
                nullifier,
                rk,
                cmx,
                ephemeral_key,
                enc_ciphertext,
                out_ciphertext,
                delivery_1088,
                delivery_1120,
                is_hit,
            }
        })
        .collect()
}
