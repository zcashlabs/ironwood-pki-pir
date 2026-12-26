//! Opaque payload construction and genuine throwaway ML-KEM-768 filler generation
//! for `common-hybrid-mlkem`'s `OutputPayloads` + `FillerPayload::Generator` API.
//!
//! Primary standard-relay mode is [`DeliveryMode::Interop1120`] (`1,120 B` =
//! `kem_ct[0..1088] || aux[32]`), accepted by `zakura#3029` standard relay policy.
//! [`DeliveryMode::Strict1088`] (`1,088 B` = `kem_ct`) is mined-only under `zakura#3029`.
//!
//! For every non-hybrid output (ECDH-only, padding, and zero-valued outputs paired with
//! spends), [`throwaway_filler_generator`] produces a fresh genuine ML-KEM-768 ciphertext
//! (`KeyGen + Encaps`) via `FillerPayload::Generator` so payloads do not distinguish
//! payment actions from filler.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use ml_kem::{DecapsulationKey768, Encapsulate, Generate, Kem, MlKem768};
use orchard::{
    Address,
    builder::opaque_payloads::{FillerGenerator, FillerPayload, OutputPayloads},
    bundle::opaque_payloads::{OpaquePayload, OpaquePayloadLen},
    note_encryption::HybridContribution,
};
use rand::{CryptoRng, Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use thiserror::Error;
use zeroize::Zeroize;

use crate::constants::{
    ENTRY_LEN_INTEROP_DISCOVERY, ENTRY_LEN_STRICT, INTEROP_AUX_LEN, standard_payload_len,
    strict_payload_len,
};
use crate::receiver::{EcdhOnlyReceiver, HybridReceiver, ReceiverError};

/// Wire length mode for opaque payloads carrying ML-KEM-768 ciphertexts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryMode {
    /// Primary standard-relay mode (`1,120 B`: `kem_ct[0..1088] || aux[32]`).
    Interop1120,
    /// Mined-only mode under `zakura#3029` relay policy (`1,088 B`: `kem_ct`).
    Strict1088,
}

impl DeliveryMode {
    /// Returns the fixed [`OpaquePayloadLen`] for this mode.
    #[must_use]
    pub fn payload_len(self) -> OpaquePayloadLen {
        match self {
            Self::Strict1088 => strict_payload_len(),
            Self::Interop1120 => standard_payload_len(),
        }
    }

    /// Returns the byte length of each payload in this mode.
    #[must_use]
    pub const fn entry_len(self) -> usize {
        match self {
            Self::Strict1088 => ENTRY_LEN_STRICT,
            Self::Interop1120 => ENTRY_LEN_INTEROP_DISCOVERY,
        }
    }
}

/// A caller-requested output paired with its hybrid or ECDH-only delivery metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum RequestedOutput {
    /// Hybrid ML-KEM-768 payment output.
    Hybrid {
        /// Validated hybrid receiver (`address` + FIPS 203-valid `ek`).
        receiver: HybridReceiver,
        /// Optional 32-byte trailing `tag || hint` for [`DeliveryMode::Interop1120`].
        /// Must be `None` in [`DeliveryMode::Strict1088`].
        aux: Option<[u8; INTEROP_AUX_LEN]>,
    },
    /// ECDH-only payment output (still carries a genuine throwaway ML-KEM-768 ciphertext).
    EcdhOnly {
        /// ECDH-only receiver.
        receiver: EcdhOnlyReceiver,
        /// Optional 32-byte auxiliary field for [`DeliveryMode::Interop1120`].
        /// Must be `None` in [`DeliveryMode::Strict1088`].
        aux: Option<[u8; INTEROP_AUX_LEN]>,
    },
}

impl RequestedOutput {
    /// Convenience constructor for a hybrid output (random `aux` in `Interop1120`).
    #[must_use]
    pub fn hybrid(receiver: HybridReceiver) -> Self {
        Self::Hybrid {
            receiver,
            aux: None,
        }
    }

    /// Convenience constructor for a standard `1,120 B` hybrid output with 32 B `aux`.
    #[must_use]
    pub fn hybrid_with_aux(receiver: HybridReceiver, aux: [u8; INTEROP_AUX_LEN]) -> Self {
        Self::Hybrid {
            receiver,
            aux: Some(aux),
        }
    }

    /// Convenience constructor for an ECDH-only output.
    #[must_use]
    pub fn ecdh_only(receiver: EcdhOnlyReceiver) -> Self {
        Self::EcdhOnly {
            receiver,
            aux: None,
        }
    }

    /// Returns the recipient Ironwood address of this output.
    #[must_use]
    pub fn address(&self) -> Address {
        match self {
            Self::Hybrid { receiver, .. } => receiver.address(),
            Self::EcdhOnly { receiver, .. } => receiver.address(),
        }
    }

    /// Returns the optional 32-byte auxiliary field.
    #[must_use]
    pub fn aux(&self) -> Option<[u8; INTEROP_AUX_LEN]> {
        match self {
            Self::Hybrid { aux, .. } | Self::EcdhOnly { aux, .. } => *aux,
        }
    }
}

/// Errors produced when building hybrid ML-KEM-768 opaque payload plans.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SchemeError {
    /// Receiver validation failed.
    #[error("invalid receiver: {0}")]
    InvalidReceiver(#[from] ReceiverError),
    /// Sender attempted to make an ECDH-only payment to a hybrid receiver address.
    #[error("refusing ECDH-only payment to a hybrid receiver address")]
    EcdhOnlyToHybridReceiver,
    /// Caller supplied a 32-byte `aux` trailer while in `Strict1088` mode.
    #[error("auxiliary 32-byte trailer is not permitted in Strict1088 mode")]
    AuxNotAllowedInStrictMode,
    /// Constructed payload length did not match mode.
    #[error("opaque payload length mismatch")]
    EntryLengthMismatch,
    /// `OutputPayloads::new` rejected the constructed payloads.
    #[error("opaque payload error: {0}")]
    OpaquePayload(String),
}

/// Prepared per-output ML-KEM-768 plan ready to attach to an Ironwood/transaction builder.
#[derive(Debug)]
pub struct PreparedHybridBundle {
    /// Opaque payloads + `FillerPayload::Generator` for padding/dummy actions.
    pub output_payloads: OutputPayloads,
    /// Per-requested-output optional [`HybridContribution`] (`Some` for hybrid, `None` for ECDH-only).
    pub contributions: Vec<Option<HybridContribution>>,
}

/// Builds an [`OpaquePayload`] from a 1,088-byte ML-KEM-768 ciphertext and optional 32-byte `aux`.
pub fn build_entry(
    mode: DeliveryMode,
    ct: &[u8; ENTRY_LEN_STRICT],
    aux: Option<[u8; INTEROP_AUX_LEN]>,
) -> Result<OpaquePayload, SchemeError> {
    match mode {
        DeliveryMode::Strict1088 => {
            if aux.is_some() {
                return Err(SchemeError::AuxNotAllowedInStrictMode);
            }
            OpaquePayload::from_bytes(ct.to_vec()).map_err(|_| SchemeError::EntryLengthMismatch)
        }
        DeliveryMode::Interop1120 => {
            let mut bytes = Vec::with_capacity(ENTRY_LEN_INTEROP_DISCOVERY);
            bytes.extend_from_slice(ct);
            let filler = match aux {
                Some(a) => a,
                None => random_aux_os(),
            };
            bytes.extend_from_slice(&filler);
            OpaquePayload::from_bytes(bytes).map_err(|_| SchemeError::EntryLengthMismatch)
        }
    }
}

/// Builds an [`OpaquePayload`] using `rng` when random `aux` bytes are needed.
pub fn build_entry_with_rng<R: CryptoRng + ?Sized>(
    mode: DeliveryMode,
    ct: &[u8; ENTRY_LEN_STRICT],
    aux: Option<[u8; INTEROP_AUX_LEN]>,
    rng: &mut R,
) -> Result<OpaquePayload, SchemeError> {
    match mode {
        DeliveryMode::Strict1088 => build_entry(mode, ct, aux),
        DeliveryMode::Interop1120 => {
            let resolved_aux = aux.unwrap_or_else(|| random_aux_with_rng(rng));
            build_entry(mode, ct, Some(resolved_aux))
        }
    }
}

/// Generates a genuine throwaway ML-KEM-768 ciphertext (`KeyGen + Encaps`) using OS CSPRNG.
///
/// The temporary decapsulation key and shared secret are immediately dropped and zeroized.
#[must_use]
pub fn generate_throwaway_ciphertext() -> [u8; ENTRY_LEN_STRICT] {
    let (dk, ek) = MlKem768::generate_keypair();
    let (ct, mut ss) = ek.encapsulate();
    let mut out = [0u8; ENTRY_LEN_STRICT];
    out.copy_from_slice(ct.as_slice());
    ss.zeroize();
    drop(dk);
    out
}

/// Generates a genuine throwaway ML-KEM-768 ciphertext using an explicit `CryptoRng`.
#[must_use]
pub fn generate_throwaway_ciphertext_with_rng<R: CryptoRng + ?Sized>(
    rng: &mut R,
) -> [u8; ENTRY_LEN_STRICT] {
    let dk = DecapsulationKey768::generate_from_rng(rng);
    let ek = dk.encapsulation_key();
    let (ct, mut ss) = ek.encapsulate_with_rng(rng);
    let mut out = [0u8; ENTRY_LEN_STRICT];
    out.copy_from_slice(ct.as_slice());
    ss.zeroize();
    drop(dk);
    out
}

/// Generates a full throwaway [`OpaquePayload`] for the given [`DeliveryMode`] using OS CSPRNG.
#[must_use]
pub fn generate_throwaway_entry(mode: DeliveryMode) -> OpaquePayload {
    let ct = generate_throwaway_ciphertext();
    build_entry(mode, &ct, None).expect("valid mode and entry length")
}

/// Returns a [`FillerGenerator`] producing fresh genuine throwaway ML-KEM-768 ciphertexts
/// for every padding/dummy action in an Ironwood variant-2 bundle.
///
/// Note: `orchard`'s `FillerGenerator` passes `&mut dyn rand::Rng`; we derive a fresh
/// `ChaCha20Rng` seed from it on every invocation so generation stays reproducible when
/// callers pass a deterministic builder RNG.
#[must_use]
pub fn throwaway_filler_generator(mode: DeliveryMode) -> FillerGenerator {
    FillerGenerator::new(move |rng: &mut dyn rand::Rng| {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let mut local_rng = ChaCha20Rng::from_seed(seed);
        seed.zeroize();
        let ct = generate_throwaway_ciphertext_with_rng(&mut local_rng);
        build_entry_with_rng(mode, &ct, None, &mut local_rng)
            .expect("throwaway payload matches declared length")
    })
}

/// Returns a [`FillerGenerator`] driven by an explicit deterministic seed (for tests/vectors).
#[must_use]
pub fn throwaway_filler_generator_deterministic(
    mode: DeliveryMode,
    seed: [u8; 32],
) -> FillerGenerator {
    let state = Arc::new(Mutex::new(ChaCha20Rng::from_seed(seed)));
    FillerGenerator::new(move |_rng: &mut dyn rand::Rng| {
        let mut guard = state.lock().expect("filler rng mutex poisoned");
        let ct = generate_throwaway_ciphertext_with_rng(&mut *guard);
        build_entry_with_rng(mode, &ct, None, &mut *guard)
            .expect("throwaway payload matches declared length")
    })
}

/// Validates requested outputs and constructs an [`OutputPayloads`] (wired with
/// [`FillerPayload::Generator`]) together with per-output [`HybridContribution`] values.
///
/// Refuses:
/// - any `aux` trailer in [`DeliveryMode::Strict1088`];
/// - any ECDH-only payment targeting a hybrid receiver in `outputs` or `known_hybrid_addresses`.
pub fn prepare_hybrid_bundle(
    mode: DeliveryMode,
    outputs: &[RequestedOutput],
    known_hybrid_addresses: impl IntoIterator<Item = Address>,
    deterministic_seed: Option<[u8; 32]>,
) -> Result<PreparedHybridBundle, SchemeError> {
    let mut hybrid_addrs: BTreeSet<[u8; 43]> = known_hybrid_addresses
        .into_iter()
        .map(|a| a.to_raw_address_bytes())
        .collect();

    for out in outputs {
        if mode == DeliveryMode::Strict1088 && out.aux().is_some() {
            return Err(SchemeError::AuxNotAllowedInStrictMode);
        }
        if let RequestedOutput::Hybrid { receiver, .. } = out {
            hybrid_addrs.insert(receiver.address().to_raw_address_bytes());
        }
    }

    for out in outputs {
        if let RequestedOutput::EcdhOnly { receiver, .. } = out
            && hybrid_addrs.contains(&receiver.address().to_raw_address_bytes())
        {
            return Err(SchemeError::EcdhOnlyToHybridReceiver);
        }
    }

    let mut det_rng = deterministic_seed.map(ChaCha20Rng::from_seed);
    let mut requested_payloads = Vec::with_capacity(outputs.len());
    let mut contributions = Vec::with_capacity(outputs.len());

    for out in outputs {
        match out {
            RequestedOutput::Hybrid { receiver, aux } => {
                let (ct, ss) = match det_rng.as_mut() {
                    Some(rng) => receiver.encapsulate_with_rng(rng),
                    None => receiver.encapsulate(),
                };
                let payload = match det_rng.as_mut() {
                    Some(rng) => build_entry_with_rng(mode, &ct, *aux, rng)?,
                    None => build_entry(mode, &ct, *aux)?,
                };
                requested_payloads.push(payload);
                contributions.push(Some(HybridContribution::from_bytes(*ss)));
            }
            RequestedOutput::EcdhOnly { aux, .. } => {
                let ct = match det_rng.as_mut() {
                    Some(rng) => generate_throwaway_ciphertext_with_rng(rng),
                    None => generate_throwaway_ciphertext(),
                };
                let payload = match det_rng.as_mut() {
                    Some(rng) => build_entry_with_rng(mode, &ct, *aux, rng)?,
                    None => build_entry(mode, &ct, *aux)?,
                };
                requested_payloads.push(payload);
                contributions.push(None);
            }
        }
    }

    let filler = match det_rng {
        Some(mut rng) => {
            let mut filler_seed = [0u8; 32];
            rng.fill_bytes(&mut filler_seed);
            FillerPayload::Generator(throwaway_filler_generator_deterministic(mode, filler_seed))
        }
        None => FillerPayload::Generator(throwaway_filler_generator(mode)),
    };

    let output_payloads = OutputPayloads::new(mode.payload_len(), requested_payloads, filler)
        .map_err(|e| SchemeError::OpaquePayload(e.to_string()))?;

    Ok(PreparedHybridBundle {
        output_payloads,
        contributions,
    })
}

fn random_aux_os() -> [u8; INTEROP_AUX_LEN] {
    let mut out = [0u8; INTEROP_AUX_LEN];
    rand::rng().fill_bytes(&mut out);
    out
}

fn random_aux_with_rng<R: CryptoRng + ?Sized>(rng: &mut R) -> [u8; INTEROP_AUX_LEN] {
    let mut out = [0u8; INTEROP_AUX_LEN];
    rng.fill_bytes(&mut out);
    out
}
