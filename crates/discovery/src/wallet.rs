//! Real FIPS 203 ML-KEM-768 wallet helpers, action-bound hybrid Ironwood note encryption, and
//! outset direct ML-KEM-768 trial decryption for *Opaque Action Payloads for Ironwood*.

use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use ironwood_pki_protocol::{
    DISCOVERY_ACTION_BYTES, DISCOVERY_METADATA_BYTES, DIVERSIFIER_BYTES, EncapsulationKey,
    KEM_CIPHERTEXT_BYTES, KEM_SHARED_SECRET_BYTES, KEY_BYTES, KemDerivationScope, KeyDigest,
    PK_D_BYTES, ShortReceiver, derive_diversified_kem_seed, encode_opaque_payload_with_filler,
    u32_to_usize,
};
use ml_kem::kem::{Ciphertext, Decapsulate as _, Encapsulate as _, Key, KeyExport as _};
use ml_kem::{DecapsulationKey, EncapsulationKey as MlKemEk, MlKem768, Seed};
use sha2::{Digest, Sha256};

use crate::error::DiscoveryError;

/// Domain separator for deriving a hybrid Ironwood PQ note key binding off-chain `(d, pk_d)`,
/// `ek_digest`, and the ML-KEM-768 shared secret.
pub const HYBRID_NOTE_KEY_DOMAIN: &[u8] = b"zcash/ironwood/discovery/v1/hybrid-note-key\0";
/// Domain separator for action-bound hybrid note keys binding full `vOpaquePayloads[i]`,
/// `ephemeralKey`, `cmx`, ECDH shared secret, and ML-KEM-768 shared secret
/// (*Opaque Action Payloads for Ironwood*).
pub const HYBRID_BOUND_NOTE_KEY_DOMAIN: &[u8] =
    b"zcash/ironwood/discovery/v1/bound-hybrid-note-key\0";
/// Length of an ML-KEM-768 FIPS 203 decapsulation seed (`d || z`) in bytes.
pub const ML_KEM_SEED_BYTES: u32 = 64;
/// ChaCha20-Poly1305 authentication tag length in bytes for Ironwood `encCiphertext`.
pub const NOTE_AEAD_TAG_BYTES: usize = 16;
/// Fixed zero 12-byte AEAD nonce used with a fresh per-note symmetric key (ZIP 224 / Ironwood).
const NOTE_AEAD_NONCE: [u8; 12] = [0u8; 12];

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

    /// Directly trial-decrypts one Ironwood action carrying either a `1,088`-byte base ML-KEM
    /// opaque payload or a `1,120`-byte payload (`kem_ct || discovery_metadata`) without
    /// requiring Discovery PIR.
    pub fn trial_decrypt_opaque_payload(
        &self,
        genesis_hash: &[u8; 32],
        action: &OpaqueActionCiphertext<'_>,
    ) -> Option<DecryptedNote> {
        trial_decrypt_opaque_payload(self, genesis_hash, action)
    }

    /// Directly trial-decrypts every action in an equal-length `opaquePayloadLen == 1,088` or
    /// `1,120` Ironwood bundle belonging to this wallet identity without requiring Discovery PIR.
    pub fn trial_decrypt_bundle(
        &self,
        genesis_hash: &[u8; 32],
        actions: &[OpaqueActionCiphertext<'_>],
    ) -> Vec<BundleDecryptedNote> {
        trial_decrypt_bundle(self, genesis_hash, actions)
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
/// non-payment/dummy/legacy actions in an equal-length NU9 opaque-payload bundle.
///
/// Uniform random bytes are statistically distinguishable from real ML-KEM-768 ciphertexts
/// (TVD >= 0.80 due to `q = 3,329` rounding to 10 bits), so dummy outputs MUST use genuine
/// encapsulations (*Opaque Action Payloads for Ironwood*).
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

/// Generates a full `1,120`-byte dummy opaque payload (`throwaway_kem_ct(1,088) || random(32)`)
/// for change, legacy, or padding actions inside an `opaquePayloadLen = 1,120` bundle.
pub fn dummy_ml_kem_opaque_payload_1120()
-> Result<[u8; DISCOVERY_ACTION_BYTES as usize], DiscoveryError> {
    let ct = dummy_ml_kem_delivery_ciphertext()?;
    let mut filler = [0u8; DISCOVERY_METADATA_BYTES as usize];
    getrandom::getrandom(&mut filler).map_err(|err| DiscoveryError::MlKem(err.to_string()))?;
    let payload = encode_opaque_payload_with_filler(&ct, &filler);
    assert!(payload.len() == u32_to_usize(DISCOVERY_ACTION_BYTES));
    assert!(payload[0..u32_to_usize(KEM_CIPHERTEXT_BYTES)] == ct);
    Ok(payload)
}

/// Derives an action-bound hybrid Ironwood note key binding the full `vOpaquePayloads[i]` bytes
/// (`len(payload) || payload`), `ephemeral_key`, `cmx`, ECDH shared secret, and ML-KEM-768 shared
/// secret so a copied, truncated, or tampered payload fails decryption
/// (*Opaque Action Payloads for Ironwood*).
#[allow(clippy::too_many_arguments)]
pub fn derive_bound_hybrid_note_key(
    genesis_hash: &[u8; 32],
    diversifier: &[u8; DIVERSIFIER_BYTES as usize],
    pk_d: &[u8; PK_D_BYTES as usize],
    ek_digest: &KeyDigest,
    opaque_payload: &[u8],
    ephemeral_key: &[u8; 32],
    cmx: &[u8; 32],
    ecdh_shared_secret: &[u8; 32],
    kem_shared_secret: &[u8; KEM_SHARED_SECRET_BYTES as usize],
) -> [u8; 32] {
    assert!(HYBRID_BOUND_NOTE_KEY_DOMAIN.ends_with(b"\0"));
    assert!(!opaque_payload.is_empty());

    let payload_len_le = (opaque_payload.len() as u64).to_le_bytes();
    let mut hasher = Sha256::new();
    hasher.update(HYBRID_BOUND_NOTE_KEY_DOMAIN);
    hasher.update(genesis_hash);
    hasher.update(diversifier);
    hasher.update(pk_d);
    hasher.update(ek_digest.as_bytes());
    hasher.update(payload_len_le);
    hasher.update(opaque_payload);
    hasher.update(ephemeral_key);
    hasher.update(cmx);
    hasher.update(ecdh_shared_secret);
    hasher.update(kem_shared_secret);
    hasher.finalize().into()
}

/// Borrowed on-chain Ironwood action fields required for direct ML-KEM-768 hybrid trial
/// decryption (`opaquePayloadLen == 1,088` base ML-KEM or `1,120` with 32 B discovery metadata).
#[derive(Copy, Clone, Debug)]
pub struct OpaqueActionCiphertext<'a> {
    /// Complete verbatim `vOpaquePayloads[i]` slice (`1,088 B` or `1,120 B`).
    pub opaque_payload: &'a [u8],
    /// Action `ephemeralKey` (32 bytes).
    pub ephemeral_key: [u8; 32],
    /// Action extracted note commitment `cmx` (32 bytes).
    pub cmx: [u8; 32],
    /// Classical ECDH shared secret derived from `ivk` and `ephemeralKey` (32 bytes).
    pub ecdh_shared_secret: [u8; 32],
    /// Action `encCiphertext` authenticated under ChaCha20-Poly1305.
    pub enc_ciphertext: &'a [u8],
}

/// Successfully trial-decrypted hybrid Ironwood note plaintext and derived secrets.
#[derive(Clone, Eq, PartialEq)]
pub struct DecryptedNote {
    /// Authenticated note plaintext bytes decrypted from `encCiphertext`.
    pub plaintext: Vec<u8>,
    /// Decapsulated 32-byte FIPS 203 ML-KEM-768 shared secret from `vOpaquePayloads[i][0..1088]`.
    pub kem_shared_secret: [u8; KEM_SHARED_SECRET_BYTES as usize],
    /// Action-bound 32-byte symmetric note key binding the full `vOpaquePayloads[i]`.
    pub note_key: [u8; 32],
    /// Trailing 32-byte discovery metadata (`vOpaquePayloads[i][1088..1120]`) when
    /// `opaquePayloadLen == 1,120`, or `None` for `1,088`-byte base ML-KEM payloads.
    pub discovery_metadata: Option<[u8; DISCOVERY_METADATA_BYTES as usize]>,
}

impl std::fmt::Debug for DecryptedNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptedNote")
            .field("plaintext_len", &self.plaintext.len())
            .field("kem_shared_secret", &"<redacted>")
            .field("note_key", &"<redacted>")
            .field("has_discovery_metadata", &self.discovery_metadata.is_some())
            .finish()
    }
}

/// One trial-decrypted note paired with its zero-based action index within an Ironwood bundle.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct BundleDecryptedNote {
    pub action_index: u32,
    pub note: DecryptedNote,
}

/// Returns `true` iff `len` is a direct ML-KEM-768 trial-decryptable `opaquePayloadLen`
/// (`1,088` bytes base ML-KEM or `1,120` bytes `kem_ct || 32 B discovery metadata / filler`).
#[inline]
pub fn is_trial_decryptable_opaque_payload_len(len: usize) -> bool {
    len == u32_to_usize(KEM_CIPHERTEXT_BYTES) || len == u32_to_usize(DISCOVERY_ACTION_BYTES)
}

/// Encrypts `note_plaintext` into `encCiphertext` using ChaCha20-Poly1305 under the action-bound
/// hybrid note key (`derive_bound_hybrid_note_key`), returning `(enc_ciphertext, note_key)`.
///
/// Works identically for `1,088`-byte base ML-KEM payloads and `1,120`-byte payloads carrying
/// trailing `tag || hint` or random filler.
#[allow(clippy::too_many_arguments)]
pub fn seal_hybrid_note_ciphertext(
    genesis_hash: &[u8; 32],
    diversifier: &[u8; DIVERSIFIER_BYTES as usize],
    pk_d: &[u8; PK_D_BYTES as usize],
    ek_digest: &KeyDigest,
    opaque_payload: &[u8],
    ephemeral_key: &[u8; 32],
    cmx: &[u8; 32],
    ecdh_shared_secret: &[u8; 32],
    kem_shared_secret: &[u8; KEM_SHARED_SECRET_BYTES as usize],
    note_plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), DiscoveryError> {
    if !is_trial_decryptable_opaque_payload_len(opaque_payload.len()) {
        return Err(DiscoveryError::MlKem(format!(
            "unsupported opaquePayloadLen {} for ML-KEM-768 note sealing (expected 1088 or 1120)",
            opaque_payload.len()
        )));
    }
    let note_key = derive_bound_hybrid_note_key(
        genesis_hash,
        diversifier,
        pk_d,
        ek_digest,
        opaque_payload,
        ephemeral_key,
        cmx,
        ecdh_shared_secret,
        kem_shared_secret,
    );
    let cipher = ChaCha20Poly1305::new((&note_key).into());
    let enc_ciphertext = cipher
        .encrypt((&NOTE_AEAD_NONCE).into(), note_plaintext)
        .map_err(|_| DiscoveryError::MlKem("hybrid note AEAD encryption failed".to_string()))?;
    assert!(enc_ciphertext.len() == note_plaintext.len() + NOTE_AEAD_TAG_BYTES);
    Ok((enc_ciphertext, note_key))
}

/// Directly trial-decrypts a single Ironwood action's `encCiphertext` using `identity`'s ML-KEM-768
/// decapsulation key without requiring Discovery PIR.
///
/// Supports both:
/// - `opaquePayloadLen == 1,088` (base ML-KEM-768 ciphertext only), and
/// - `opaquePayloadLen == 1,120` (`kem_ct(0..1088) || tag(16) || hint(16)` or
///   `kem_ct(0..1088) || 32 B random filler`).
///
/// Always slices `kem_ct = &payload[0..1088]`, binds the full `payload` bytes
/// (`len(payload) || payload`) into the hybrid note key, and fails closed (`None`) without
/// panicking on wrong keys, dummy throwaway ciphertexts, unsupported payload lengths (e.g. `ZKR1`),
/// or any tampered byte in `kem_ct` or trailing metadata.
pub fn trial_decrypt_opaque_payload(
    identity: &IronwoodWalletIdentity,
    genesis_hash: &[u8; 32],
    action: &OpaqueActionCiphertext<'_>,
) -> Option<DecryptedNote> {
    if !is_trial_decryptable_opaque_payload_len(action.opaque_payload.len()) {
        return None;
    }
    if action.enc_ciphertext.len() < NOTE_AEAD_TAG_BYTES {
        return None;
    }

    let ct_len = u32_to_usize(KEM_CIPHERTEXT_BYTES);
    let kem_ct: &[u8; KEM_CIPHERTEXT_BYTES as usize] =
        action.opaque_payload[0..ct_len].try_into().ok()?;
    let kem_shared_secret = identity.decapsulate(kem_ct).ok()?;
    let ek_digest = identity.ek_digest(genesis_hash);
    let note_key = derive_bound_hybrid_note_key(
        genesis_hash,
        &identity.diversifier,
        &identity.pk_d,
        &ek_digest,
        action.opaque_payload,
        &action.ephemeral_key,
        &action.cmx,
        &action.ecdh_shared_secret,
        &kem_shared_secret,
    );

    let cipher = ChaCha20Poly1305::new((&note_key).into());
    let plaintext = cipher
        .decrypt((&NOTE_AEAD_NONCE).into(), action.enc_ciphertext)
        .ok()?;
    let discovery_metadata = if action.opaque_payload.len() == u32_to_usize(DISCOVERY_ACTION_BYTES)
    {
        let mut meta = [0u8; DISCOVERY_METADATA_BYTES as usize];
        meta.copy_from_slice(&action.opaque_payload[ct_len..]);
        Some(meta)
    } else {
        None
    };

    assert!(plaintext.len() + NOTE_AEAD_TAG_BYTES == action.enc_ciphertext.len());
    Some(DecryptedNote {
        plaintext,
        kem_shared_secret,
        note_key,
        discovery_metadata,
    })
}

/// Directly trial-decrypts all actions in an equal-length `opaquePayloadLen == 1,088` or `1,120`
/// Ironwood bundle for `identity` without requiring Discovery PIR.
///
/// Returns an empty vector (failing closed without panicking) if `actions` is empty, if the bundle
/// does not have uniform `opaquePayloadLen`, or if `opaquePayloadLen` is neither `1,088` nor
/// `1,120` (for example `1,188`-byte `ZKR1` registration bundles).
pub fn trial_decrypt_bundle(
    identity: &IronwoodWalletIdentity,
    genesis_hash: &[u8; 32],
    actions: &[OpaqueActionCiphertext<'_>],
) -> Vec<BundleDecryptedNote> {
    let Some(first) = actions.first() else {
        return Vec::new();
    };
    let bundle_payload_len = first.opaque_payload.len();
    if !is_trial_decryptable_opaque_payload_len(bundle_payload_len) {
        return Vec::new();
    }
    if actions
        .iter()
        .any(|action| action.opaque_payload.len() != bundle_payload_len)
    {
        return Vec::new();
    }

    let mut decrypted = Vec::new();
    for (idx, action) in actions.iter().enumerate() {
        if let Some(note) = trial_decrypt_opaque_payload(identity, genesis_hash, action) {
            let action_index = u32::try_from(idx).expect("bundle action index fits in u32");
            decrypted.push(BundleDecryptedNote { action_index, note });
        }
    }
    assert!(decrypted.len() <= actions.len());
    decrypted
}
