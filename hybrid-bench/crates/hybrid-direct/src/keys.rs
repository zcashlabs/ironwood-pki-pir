//! Key derivation and encodings for Hybrid ML-KEM-768 note delivery.
//!
//! Follows `draft-valargroup-ironwood-hybrid-mlkem768.pdf` (pp. 8-9):
//! - `sk_hybrid` via ZIP 32 `RegKD(HYBRID_KEY_CONTEXT, seed, 65535)` ->
//!   `CKDreg(coin_type')` -> `CKDreg(account')`.
//! - Hybrid FVK `(ak, nk, rivk)` derived from `sk_hybrid` with `use_qsk = false`
//!   (`orchard::keys::FullViewingKey::from(&sk)`).
//! - `d || z = BLAKE2b-512("ZakuraIwHybKemSd", sk_hybrid)` ->
//!   `(ek, dk) = ML-KEM.KeyGen_internal(d, z)`.
//! - `ovk_hybrid = BLAKE2b-256("ZakuraIwHybOvk__", sk_hybrid)`.
//! - 192-byte raw [`HybridViewingKey`] encoding: `ak || nk || rivk || d || z || ovk_hybrid`.

use core::fmt;

use blake2b_simd::Params;
use ml_kem::{
    Decapsulate, DecapsulationKey768, EncapsulationKey768, KeyExport, Seed,
    kem::Ciphertext,
    MlKem768,
};
use orchard::{
    Address,
    keys::{
        FullViewingKey, OutgoingViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey,
    },
};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zip32::{
    ChildIndex,
    registered::{self, PathElement},
};

use crate::constants::{
    EK_LEN, ENTRY_LEN_STRICT, HYBRID_KEY_CONTEXT, HYBRID_VIEWING_KEY_LEN, HYBRID_ZIP_NUMBER,
    KEM_SEED_LEN, OVK_HYBRID_LEN, PERSONAL_KEM_SEED, PERSONAL_OVK_HYBRID, SHARED_SECRET_LEN,
};
use crate::receiver::HybridReceiver;

/// Errors arising during hybrid key derivation or decoding.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KeyError {
    /// Coin type must be strictly less than `2^31`.
    #[error("coin_type {0} must be < 2^31")]
    InvalidCoinType(u32),
    /// Account index must be strictly less than `2^31`.
    #[error("account {0} must be < 2^31")]
    InvalidAccount(u32),
    /// ZIP 32 registered key derivation failed.
    #[error("ZIP 32 registered key derivation failed: {0}")]
    Zip32(#[from] registered::DerivationError),
    /// Derived or provided bytes are not a valid Orchard spending key.
    #[error("bytes are not a valid Orchard spending key")]
    InvalidSpendingKey,
    /// Raw hybrid viewing key encoding did not have exact length 192.
    #[error("invalid hybrid viewing key length: expected {HYBRID_VIEWING_KEY_LEN}, got {0}")]
    InvalidViewingKeyLength(usize),
    /// Embedded 96-byte full viewing key could not be decoded.
    #[error("embedded 96-byte Orchard full viewing key is invalid")]
    InvalidFullViewingKey,
}

/// Hybrid Orchard spending key (`sk_hybrid`, 32 bytes), zeroized on drop.
pub struct HybridSpendingKey {
    bytes: [u8; 32],
    orchard: SpendingKey,
}

impl fmt::Debug for HybridSpendingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HybridSpendingKey(..)")
    }
}

impl Drop for HybridSpendingKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl ZeroizeOnDrop for HybridSpendingKey {}

impl HybridSpendingKey {
    /// Derives `sk_hybrid` from a wallet seed (32..=252 bytes), `coin_type`, and `account`
    /// using ZIP 32 registered key derivation.
    pub fn from_seed(seed: &[u8], coin_type: u32, account: u32) -> Result<Self, KeyError> {
        if coin_type >= (1 << 31) {
            return Err(KeyError::InvalidCoinType(coin_type));
        }
        if account >= (1 << 31) {
            return Err(KeyError::InvalidAccount(account));
        }
        let zip_number = u16::try_from(HYBRID_ZIP_NUMBER).expect("HYBRID_ZIP_NUMBER fits in u16");
        let subpath = [
            PathElement::new(ChildIndex::hardened(coin_type), &[]),
            PathElement::new(ChildIndex::hardened(account), &[]),
        ];
        let xsk = registered::SecretKey::from_subpath(HYBRID_KEY_CONTEXT, seed, zip_number, &subpath)?;
        Self::from_bytes(*xsk.data())
    }

    /// Constructs a [`HybridSpendingKey`] from raw 32 bytes, validating Orchard key rules.
    pub fn from_bytes(mut bytes: [u8; 32]) -> Result<Self, KeyError> {
        let parsed = Option::from(SpendingKey::from_bytes(bytes));
        match parsed {
            Some(orchard) => Ok(Self { bytes, orchard }),
            None => {
                bytes.zeroize();
                Err(KeyError::InvalidSpendingKey)
            }
        }
    }

    /// Returns the raw 32 bytes of `sk_hybrid`.
    #[must_use]
    pub fn to_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Returns the underlying `zakura-orchard` [`SpendingKey`].
    #[must_use]
    pub fn as_orchard(&self) -> &SpendingKey {
        &self.orchard
    }

    /// Derives the corresponding [`HybridViewingKey`] (with `use_qsk = false`).
    #[must_use]
    pub fn to_hybrid_viewing_key(&self) -> HybridViewingKey {
        HybridViewingKey::from_spending_key(self)
    }
}

/// Derives `d || z = BLAKE2b-512("ZakuraIwHybKemSd", sk_hybrid)`.
#[must_use]
pub fn derive_kem_seed(sk_hybrid: &[u8; 32]) -> Zeroizing<[u8; KEM_SEED_LEN]> {
    let hash = Params::new()
        .hash_length(KEM_SEED_LEN)
        .personal(PERSONAL_KEM_SEED)
        .hash(sk_hybrid);
    let mut out = Zeroizing::new([0u8; KEM_SEED_LEN]);
    out.copy_from_slice(hash.as_bytes());
    out
}

/// Derives `ovk_hybrid = BLAKE2b-256("ZakuraIwHybOvk__", sk_hybrid)`.
#[must_use]
pub fn derive_ovk_hybrid(sk_hybrid: &[u8; 32]) -> Zeroizing<[u8; OVK_HYBRID_LEN]> {
    let hash = Params::new()
        .hash_length(OVK_HYBRID_LEN)
        .personal(PERSONAL_OVK_HYBRID)
        .hash(sk_hybrid);
    let mut out = Zeroizing::new([0u8; OVK_HYBRID_LEN]);
    out.copy_from_slice(hash.as_bytes());
    out
}

/// ML-KEM-768 key pair derived deterministically from a 64-byte seed `d || z`.
pub struct KemKeyPair {
    d_z: [u8; KEM_SEED_LEN],
    dk: DecapsulationKey768,
    ek: EncapsulationKey768,
    ek_bytes: [u8; EK_LEN],
}

impl fmt::Debug for KemKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemKeyPair")
            .field("ek_prefix", &hex::encode(&self.ek_bytes[..8]))
            .finish_non_exhaustive()
    }
}

impl Drop for KemKeyPair {
    fn drop(&mut self) {
        self.d_z.zeroize();
    }
}

impl ZeroizeOnDrop for KemKeyPair {}

impl KemKeyPair {
    /// Runs `ML-KEM.KeyGen_internal(d, z)` from the 64-byte seed `d || z`.
    #[must_use]
    pub fn from_seed(d_z: [u8; KEM_SEED_LEN]) -> Self {
        let seed = Seed::from(d_z);
        let dk = DecapsulationKey768::from_seed(seed);
        let ek = dk.encapsulation_key().clone();
        let ek_arr = ek.to_bytes();
        let mut ek_bytes = [0u8; EK_LEN];
        ek_bytes.copy_from_slice(ek_arr.as_slice());
        Self {
            d_z,
            dk,
            ek,
            ek_bytes,
        }
    }

    /// Returns the 64-byte seed `d || z`.
    #[must_use]
    pub fn seed(&self) -> &[u8; KEM_SEED_LEN] {
        &self.d_z
    }

    /// Returns the ML-KEM-768 encapsulation key.
    #[must_use]
    pub fn ek(&self) -> &EncapsulationKey768 {
        &self.ek
    }

    /// Returns the 1,184-byte serialized encapsulation key.
    #[must_use]
    pub fn ek_bytes(&self) -> &[u8; EK_LEN] {
        &self.ek_bytes
    }

    /// Returns the ML-KEM-768 decapsulation key.
    #[must_use]
    pub fn dk(&self) -> &DecapsulationKey768 {
        &self.dk
    }

    /// Decapsulates a 1,088-byte ML-KEM-768 ciphertext using implicit rejection.
    #[must_use]
    pub fn decapsulate(&self, ct: &[u8; ENTRY_LEN_STRICT]) -> Zeroizing<[u8; SHARED_SECRET_LEN]> {
        let ct_arr: &Ciphertext<MlKem768> = ct.as_slice().try_into().expect("length 1088");
        let ss = self.dk.decapsulate(ct_arr);
        let mut out = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        out.copy_from_slice(ss.as_slice());
        out
    }
}

/// Complete hybrid viewing key `(ak, nk, rivk, d || z, ovk_hybrid)` (192-byte raw encoding).
///
/// Holds all capabilities to detect, decrypt, and recover hybrid notes without spending.
/// Secret fields are cleared on drop.
pub struct HybridViewingKey {
    fvk: FullViewingKey,
    external_ivk: PreparedIncomingViewingKey,
    internal_ivk: PreparedIncomingViewingKey,
    kem: KemKeyPair,
    ovk_hybrid: [u8; OVK_HYBRID_LEN],
}

impl fmt::Debug for HybridViewingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridViewingKey")
            .field("ek_prefix", &hex::encode(&self.kem.ek_bytes[..8]))
            .finish_non_exhaustive()
    }
}

impl Drop for HybridViewingKey {
    fn drop(&mut self) {
        self.ovk_hybrid.zeroize();
    }
}

impl ZeroizeOnDrop for HybridViewingKey {}

impl HybridViewingKey {
    /// Derives a [`HybridViewingKey`] from a wallet seed, `coin_type`, and `account`.
    pub fn derive(
        seed: &[u8],
        coin_type: u32,
        account: u32,
    ) -> Result<(HybridSpendingKey, Self), KeyError> {
        let sk = HybridSpendingKey::from_seed(seed, coin_type, account)?;
        let hvk = Self::from_spending_key(&sk);
        Ok((sk, hvk))
    }

    /// Derives a [`HybridViewingKey`] from an existing [`HybridSpendingKey`] with `use_qsk = false`.
    #[must_use]
    pub fn from_spending_key(sk: &HybridSpendingKey) -> Self {
        let fvk = FullViewingKey::from(sk.as_orchard());
        let d_z = derive_kem_seed(sk.to_bytes());
        let ovk = derive_ovk_hybrid(sk.to_bytes());
        Self::from_parts(fvk, *d_z, *ovk)
    }

    /// Builds a [`HybridViewingKey`] from its decoded components.
    #[must_use]
    pub fn from_parts(
        fvk: FullViewingKey,
        d_z: [u8; KEM_SEED_LEN],
        ovk_hybrid: [u8; OVK_HYBRID_LEN],
    ) -> Self {
        let external_ivk = PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External));
        let internal_ivk = PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::Internal));
        let kem = KemKeyPair::from_seed(d_z);
        Self {
            fvk,
            external_ivk,
            internal_ivk,
            kem,
            ovk_hybrid,
        }
    }

    /// Serializes the 192-byte raw encoding: `ak || nk || rivk || d || z || ovk_hybrid`.
    ///
    /// Wrapped in [`Zeroizing`] because the encoding contains secret key material.
    #[must_use]
    pub fn to_raw_bytes(&self) -> Zeroizing<[u8; HYBRID_VIEWING_KEY_LEN]> {
        let mut out = Zeroizing::new([0u8; HYBRID_VIEWING_KEY_LEN]);
        out[0..96].copy_from_slice(&self.fvk.to_bytes());
        out[96..160].copy_from_slice(self.kem.seed());
        out[160..192].copy_from_slice(&self.ovk_hybrid);
        out
    }

    /// Parses the 192-byte raw encoding: `ak || nk || rivk || d || z || ovk_hybrid`.
    ///
    /// Note (per spec p. 9): the raw encoding does not bind `d || z` or `ovk_hybrid` to
    /// the full viewing key.
    pub fn from_raw_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() != HYBRID_VIEWING_KEY_LEN {
            return Err(KeyError::InvalidViewingKeyLength(bytes.len()));
        }
        let fvk_bytes: &[u8; 96] = bytes[0..96].try_into().expect("checked length 192");
        let fvk = FullViewingKey::from_bytes(fvk_bytes).ok_or(KeyError::InvalidFullViewingKey)?;
        let d_z: [u8; KEM_SEED_LEN] = bytes[96..160].try_into().expect("checked length 192");
        let ovk_hybrid: [u8; OVK_HYBRID_LEN] =
            bytes[160..192].try_into().expect("checked length 192");
        Ok(Self::from_parts(fvk, d_z, ovk_hybrid))
    }

    /// Returns the hybrid full viewing key `(ak, nk, rivk)`.
    #[must_use]
    pub fn fvk(&self) -> &FullViewingKey {
        &self.fvk
    }

    /// Returns the prepared external-scope incoming viewing key.
    #[must_use]
    pub fn external_ivk(&self) -> &PreparedIncomingViewingKey {
        &self.external_ivk
    }

    /// Returns the prepared internal-scope incoming viewing key.
    #[must_use]
    pub fn internal_ivk(&self) -> &PreparedIncomingViewingKey {
        &self.internal_ivk
    }

    /// Returns the prepared incoming viewing key for `scope`.
    #[must_use]
    pub fn ivk(&self, scope: Scope) -> &PreparedIncomingViewingKey {
        match scope {
            Scope::External => &self.external_ivk,
            Scope::Internal => &self.internal_ivk,
        }
    }

    /// Returns the account's ML-KEM-768 key pair.
    #[must_use]
    pub fn kem(&self) -> &KemKeyPair {
        &self.kem
    }

    /// Returns the account's ML-KEM-768 encapsulation key.
    #[must_use]
    pub fn ek(&self) -> &EncapsulationKey768 {
        self.kem.ek()
    }

    /// Returns the 1,184-byte serialized ML-KEM-768 encapsulation key.
    #[must_use]
    pub fn ek_bytes(&self) -> &[u8; EK_LEN] {
        self.kem.ek_bytes()
    }

    /// Returns the account's ML-KEM-768 decapsulation key.
    #[must_use]
    pub fn dk(&self) -> &DecapsulationKey768 {
        self.kem.dk()
    }

    /// Decapsulates a 1,088-byte ML-KEM-768 ciphertext once for this account.
    #[must_use]
    pub fn decapsulate(&self, ct: &[u8; ENTRY_LEN_STRICT]) -> Zeroizing<[u8; SHARED_SECRET_LEN]> {
        self.kem.decapsulate(ct)
    }

    /// Returns the raw 32 bytes of `ovk_hybrid`.
    #[must_use]
    pub fn ovk_hybrid_bytes(&self) -> &[u8; OVK_HYBRID_LEN] {
        &self.ovk_hybrid
    }

    /// Returns `ovk_hybrid` as a `zakura-orchard` [`OutgoingViewingKey`].
    #[must_use]
    pub fn ovk_hybrid(&self) -> OutgoingViewingKey {
        OutgoingViewingKey::from(self.ovk_hybrid)
    }

    /// Returns the diversified Ironwood address at `diversifier_index` for `scope`.
    #[must_use]
    pub fn address_at(&self, diversifier_index: u32, scope: Scope) -> Address {
        self.fvk.address_at(diversifier_index, scope)
    }

    /// Returns an external-scope [`HybridReceiver`] at `diversifier_index`.
    #[must_use]
    pub fn external_receiver(&self, diversifier_index: u32) -> HybridReceiver {
        HybridReceiver::from_parts(
            self.address_at(diversifier_index, Scope::External),
            self.kem.ek.clone(),
        )
    }

    /// Returns the account's change receiver: internal scope at diversifier index 0.
    #[must_use]
    pub fn change_receiver(&self) -> HybridReceiver {
        HybridReceiver::from_parts(
            self.address_at(0u32, Scope::Internal),
            self.kem.ek.clone(),
        )
    }
}
