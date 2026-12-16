//! Real FIPS 203 ML-KEM-768 wallet helpers and hybrid Ironwood note key derivation.

use ironwood_pki_protocol::{
    DIVERSIFIER_BYTES, EncapsulationKey, KEM_CIPHERTEXT_BYTES, KEM_SHARED_SECRET_BYTES, KEY_BYTES,
    KemDerivationScope, KeyDigest, PK_D_BYTES, ShortReceiver, derive_diversified_kem_seed,
    u32_to_usize,
};
use ml_kem::kem::{Ciphertext, Decapsulate as _, Encapsulate as _, Key, KeyExport as _};
use ml_kem::{DecapsulationKey, EncapsulationKey as MlKemEk, MlKem768, Seed};
use sha2::{Digest, Sha256};

use crate::error::DiscoveryError;

/// Domain separator for deriving a hybrid Ironwood PQ note key binding off-chain `(d, pk_d)`,
/// `ek_digest`, and the ML-KEM-768 shared secret.
pub const HYBRID_NOTE_KEY_DOMAIN: &[u8] = b"zcash/ironwood/discovery/v1/hybrid-note-key\0";
/// Domain separator for action-bound hybrid note keys binding full `vDelivery[i]`, `ephemeralKey`,
/// `cmx`, ECDH shared secret, and ML-KEM-768 shared secret (NU9 delivery ZIP).
pub const HYBRID_BOUND_NOTE_KEY_DOMAIN: &[u8] =
    b"zcash/ironwood/discovery/v1/bound-hybrid-note-key\0";
/// Length of an ML-KEM-768 FIPS 203 decapsulation seed (`d || z`) in bytes.
pub const ML_KEM_SEED_BYTES: u32 = 64;

/// Recipient's Ironwood receiver `(d, pk_d)` paired with an ML-KEM-768 keypair `(dk_seed, ek)`.
#[derive(Clone)]
pub struct IronwoodWalletIdentity {
    pub diversifier: [u8; DIVERSIFIER_BYTES as usize],
    pub pk_d: [u8; PK_D_BYTES as usize],
    kem_seed: [u8; ML_KEM_SEED_BYTES as usize],
    ek: EncapsulationKey,
}

impl std::fmt::Debug for IronwoodWalletIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        assert!(self.diversifier.len() == DIVERSIFIER_BYTES as usize);
        assert!(self.pk_d.len() == PK_D_BYTES as usize);
        f.debug_struct("IronwoodWalletIdentity")
            .field("diversifier", &hex::encode(self.diversifier))
            .field("pk_d", &hex::encode(self.pk_d))
            .field("kem_seed", &"<redacted>")
            .field("ek_bytes_len", &self.ek.as_bytes().len())
            .finish()
    }
}

impl IronwoodWalletIdentity {
    /// Generates a deterministic ML-KEM-768 wallet identity from a 64-byte FIPS 203 seed.
    pub fn from_seed(
        diversifier: [u8; DIVERSIFIER_BYTES as usize],
        pk_d: [u8; PK_D_BYTES as usize],
        kem_seed: [u8; ML_KEM_SEED_BYTES as usize],
    ) -> Result<Self, DiscoveryError> {
        let seed = Seed::from(kem_seed);
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
        let ek_raw = dk.encapsulation_key().to_bytes();
        assert!(ek_raw.as_slice().len() == u32_to_usize(KEY_BYTES));
        let ek = EncapsulationKey::from_slice(ek_raw.as_slice())?;
        assert!(ek.as_bytes() == ek_raw.as_slice());
        Ok(Self {
            diversifier,
            pk_d,
            kem_seed,
            ek,
        })
    }

    /// Deterministically derives a diversified ML-KEM-768 wallet identity from an account's
    /// network-scoped `account_kem_root`, `(scope, diversifier_index)`, and Ironwood `(d, pk_d)`.
    pub fn derive_diversified(
        account_kem_root: &[u8; 32],
        scope: KemDerivationScope,
        diversifier_index: u32,
        diversifier: [u8; DIVERSIFIER_BYTES as usize],
        pk_d: [u8; PK_D_BYTES as usize],
    ) -> Result<Self, DiscoveryError> {
        let kem_seed = derive_diversified_kem_seed(account_kem_root, scope, diversifier_index);
        assert!(kem_seed.len() == u32_to_usize(ML_KEM_SEED_BYTES));
        let identity = Self::from_seed(diversifier, pk_d, kem_seed)?;
        assert!(identity.ek().as_bytes().len() == u32_to_usize(KEY_BYTES));
        Ok(identity)
    }

    /// Generates a fresh random ML-KEM-768 wallet identity using OS CSPRNG (`getrandom`).
    pub fn generate_random() -> Result<Self, DiscoveryError> {
        let mut diversifier = [0u8; DIVERSIFIER_BYTES as usize];
        let mut pk_d = [0u8; PK_D_BYTES as usize];
        let mut kem_seed = [0u8; ML_KEM_SEED_BYTES as usize];
        getrandom::getrandom(&mut diversifier)
            .map_err(|err| DiscoveryError::MlKem(err.to_string()))?;
        getrandom::getrandom(&mut pk_d).map_err(|err| DiscoveryError::MlKem(err.to_string()))?;
        getrandom::getrandom(&mut kem_seed)
            .map_err(|err| DiscoveryError::MlKem(err.to_string()))?;
        let identity = Self::from_seed(diversifier, pk_d, kem_seed)?;
        assert!(identity.ek().as_bytes().len() == u32_to_usize(KEY_BYTES));
        assert!(identity.kem_seed.len() == u32_to_usize(ML_KEM_SEED_BYTES));
        Ok(identity)
    }

    /// Returns the validated `1,184`-byte protocol `EncapsulationKey`.
    #[inline]
    pub fn ek(&self) -> &EncapsulationKey {
        assert!(self.ek.as_bytes().len() == u32_to_usize(KEY_BYTES));
        &self.ek
    }

    /// Computes the network-scoped `KeyDigest` for this wallet's encapsulation key.
    pub fn ek_digest(&self, genesis_hash: &[u8; 32]) -> KeyDigest {
        let digest = KeyDigest::compute(genesis_hash, &self.ek);
        assert!(digest.as_bytes().len() == 32);
        assert!(self.ek.as_bytes().len() == u32_to_usize(KEY_BYTES));
        digest
    }

    /// Constructs the `79`-byte `ShortReceiver` once `rank_index` is assigned on-chain.
    pub fn short_receiver(&self, genesis_hash: &[u8; 32], rank_index: u32) -> ShortReceiver {
        let digest = self.ek_digest(genesis_hash);
        let receiver = ShortReceiver::new(self.diversifier, self.pk_d, digest, rank_index);
        assert!(receiver.rank_index == rank_index);
        assert!(receiver.digest == digest);
        receiver
    }

    /// Decapsulates a `1,088`-byte ML-KEM-768 ciphertext into the 32-byte shared secret.
    pub fn decapsulate(
        &self,
        kem_ciphertext: &[u8; KEM_CIPHERTEXT_BYTES as usize],
    ) -> Result<[u8; KEM_SHARED_SECRET_BYTES as usize], DiscoveryError> {
        assert!(self.kem_seed.len() == u32_to_usize(ML_KEM_SEED_BYTES));
        let ss = ml_kem_decapsulate(&self.kem_seed, kem_ciphertext)?;
        assert!(ss.len() == u32_to_usize(KEM_SHARED_SECRET_BYTES));
        Ok(ss)
    }
}

/// Runs real FIPS 203 ML-KEM-768 encapsulation against a validated `EncapsulationKey`.
pub fn ml_kem_encapsulate(
    ek: &EncapsulationKey,
) -> Result<
    (
        [u8; KEM_CIPHERTEXT_BYTES as usize],
        [u8; KEM_SHARED_SECRET_BYTES as usize],
    ),
    DiscoveryError,
> {
    let key_array = Key::<MlKemEk<MlKem768>>::try_from(ek.as_bytes().as_slice())
        .map_err(|_| DiscoveryError::MlKem("invalid ML-KEM-768 key length".to_string()))?;
    let ml_ek = MlKemEk::<MlKem768>::new(&key_array).map_err(|_| {
        DiscoveryError::MlKem("ML-KEM-768 encapsulation key failed check".to_string())
    })?;
    let (ct, ss) = ml_ek.encapsulate();

    let ct_bytes: [u8; KEM_CIPHERTEXT_BYTES as usize] = ct
        .as_slice()
        .try_into()
        .expect("ML-KEM-768 ciphertext equals 1,088 bytes");
    let ss_bytes: [u8; KEM_SHARED_SECRET_BYTES as usize] = ss
        .as_slice()
        .try_into()
        .expect("ML-KEM-768 shared secret equals 32 bytes");
    assert!(ct_bytes.len() == u32_to_usize(KEM_CIPHERTEXT_BYTES));
    assert!(ss_bytes.len() == u32_to_usize(KEM_SHARED_SECRET_BYTES));
    Ok((ct_bytes, ss_bytes))
}

/// Runs real FIPS 203 ML-KEM-768 decapsulation from a 64-byte decapsulation seed.
pub fn ml_kem_decapsulate(
    kem_seed: &[u8; ML_KEM_SEED_BYTES as usize],
    kem_ciphertext: &[u8; KEM_CIPHERTEXT_BYTES as usize],
) -> Result<[u8; KEM_SHARED_SECRET_BYTES as usize], DiscoveryError> {
    let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(*kem_seed));
    let ct = Ciphertext::<MlKem768>::try_from(kem_ciphertext.as_slice())
        .map_err(|_| DiscoveryError::MlKem("invalid ML-KEM-768 ciphertext length".to_string()))?;
    let ss = dk.decapsulate(&ct);

    let ss_bytes: [u8; KEM_SHARED_SECRET_BYTES as usize] = ss
        .as_slice()
        .try_into()
        .expect("ML-KEM-768 shared secret equals 32 bytes");
    assert!(ss_bytes.len() == u32_to_usize(KEM_SHARED_SECRET_BYTES));
    assert!(kem_ciphertext.len() == u32_to_usize(KEM_CIPHERTEXT_BYTES));
    Ok(ss_bytes)
}

/// Derives a hybrid PQ Ironwood note key binding `(genesis_hash, d, pk_d, ek_digest, ss)`.
pub fn derive_hybrid_note_key(
    genesis_hash: &[u8; 32],
    diversifier: &[u8; DIVERSIFIER_BYTES as usize],
    pk_d: &[u8; PK_D_BYTES as usize],
    ek_digest: &KeyDigest,
    kem_shared_secret: &[u8; KEM_SHARED_SECRET_BYTES as usize],
) -> [u8; 32] {
    assert!(HYBRID_NOTE_KEY_DOMAIN.ends_with(b"\0"));
    assert!(kem_shared_secret.len() == u32_to_usize(KEM_SHARED_SECRET_BYTES));

    let mut hasher = Sha256::new();
    hasher.update(HYBRID_NOTE_KEY_DOMAIN);
    hasher.update(genesis_hash);
    hasher.update(diversifier);
    hasher.update(pk_d);
    hasher.update(ek_digest.as_bytes());
    hasher.update(kem_shared_secret);
    hasher.finalize().into()
}

/// Generates a genuine ML-KEM-768 ciphertext encapsulated to a fresh throwaway keypair for
/// non-payment/dummy/legacy actions in an equal-length NU9 delivery bundle.
///
/// Uniform random bytes are statistically distinguishable from real ML-KEM-768 ciphertexts
/// (TVD >= 0.80 due to `q = 3,329` rounding to 10 bits), so dummy outputs MUST use genuine
/// encapsulations (`draft-valargroup-ironwood-delivery-field`).
pub fn dummy_ml_kem_delivery_ciphertext()
-> Result<[u8; KEM_CIPHERTEXT_BYTES as usize], DiscoveryError> {
    let mut throwaway_seed = [0u8; ML_KEM_SEED_BYTES as usize];
    getrandom::getrandom(&mut throwaway_seed)
        .map_err(|err| DiscoveryError::MlKem(err.to_string()))?;
    let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(throwaway_seed));
    let (ct, _ss) = dk.encapsulation_key().encapsulate();
    let ct_bytes: [u8; KEM_CIPHERTEXT_BYTES as usize] = ct
        .as_slice()
        .try_into()
        .expect("ML-KEM-768 ciphertext equals 1,088 bytes");
    assert!(ct_bytes.len() == u32_to_usize(KEM_CIPHERTEXT_BYTES));
    assert!(throwaway_seed.len() == u32_to_usize(ML_KEM_SEED_BYTES));
    Ok(ct_bytes)
}

/// Derives an action-bound hybrid Ironwood note key binding the full `vDelivery[i]` entry bytes,
/// `ephemeral_key`, `cmx`, ECDH shared secret, and ML-KEM-768 shared secret so a copied or
/// misdelivered entry fails decryption (NU9 delivery ZIP §Wallet guidance).
#[allow(clippy::too_many_arguments)]
pub fn derive_bound_hybrid_note_key(
    genesis_hash: &[u8; 32],
    diversifier: &[u8; DIVERSIFIER_BYTES as usize],
    pk_d: &[u8; PK_D_BYTES as usize],
    ek_digest: &KeyDigest,
    delivery_entry: &[u8],
    ephemeral_key: &[u8; 32],
    cmx: &[u8; 32],
    ecdh_shared_secret: &[u8; 32],
    kem_shared_secret: &[u8; KEM_SHARED_SECRET_BYTES as usize],
) -> [u8; 32] {
    assert!(HYBRID_BOUND_NOTE_KEY_DOMAIN.ends_with(b"\0"));
    assert!(!delivery_entry.is_empty());

    let entry_len_le = (delivery_entry.len() as u64).to_le_bytes();
    let mut hasher = Sha256::new();
    hasher.update(HYBRID_BOUND_NOTE_KEY_DOMAIN);
    hasher.update(genesis_hash);
    hasher.update(diversifier);
    hasher.update(pk_d);
    hasher.update(ek_digest.as_bytes());
    hasher.update(entry_len_le);
    hasher.update(delivery_entry);
    hasher.update(ephemeral_key);
    hasher.update(cmx);
    hasher.update(ecdh_shared_secret);
    hasher.update(kem_shared_secret);
    hasher.finalize().into()
}
