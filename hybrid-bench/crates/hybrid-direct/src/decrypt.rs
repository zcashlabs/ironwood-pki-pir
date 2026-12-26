//! Receiving (compact 52 B + full, single-ECDH reuse), sender recovery (`ZTxIdIrnPaylLeaf`),
//! and refused-note sweeping for Hybrid ML-KEM-768 on Ironwood opaque payloads.
//!
//! Uses `common-hybrid-mlkem` (`ce744571d1`):
//! - `try_compact_hybrid_or_ecdh_note_decryption` (single Pallas ECDH per `(scope, action)`)
//! - `try_hybrid_or_ecdh_note_decryption` (single Pallas ECDH per `(scope, action)`)
//! - `try_hybrid_output_recovery` and `try_hybrid_output_recovery_with_leaf_hash`
//! - `opaque_payload_leaf_hash` (`ZTxIdIrnPaylLeaf`)
//!
//! The former `enc_tag`-bound `ock'` pruning comparison helpers have been removed:
//! indexers retain opaque payloads / `ZTxIdIrnPaylLeaf` digests.

use blake2b_simd::Params;
use orchard::{
    Action, Address, Note,
    builder::{BuildError, Builder, BundleType, OutputError, SpendError},
    bundle::{BundleVersion, commitments::opaque_payload_leaf_hash},
    keys::{OutgoingViewingKey, Scope},
    note_encryption::{
        CompactAction, DecryptionKind, HybridContribution, IronwoodDomain,
        try_compact_hybrid_note_decryption, try_compact_hybrid_or_ecdh_note_decryption,
        try_hybrid_note_decryption, try_hybrid_or_ecdh_note_decryption,
        try_hybrid_output_recovery, try_hybrid_output_recovery_with_leaf_hash,
    },
    tree::{Anchor, MerklePath},
    value::NoteValue,
};
use thiserror::Error;
use zcash_note_encryption::{
    try_compact_note_decryption, try_note_decryption, try_output_recovery_with_ovk,
};

use crate::constants::{
    ENTRY_LEN_INTEROP_DISCOVERY, ENTRY_LEN_STRICT, PERSONAL_CONTEXT_HASH, PERSONAL_NOTE_KEY,
    PERSONAL_OCK, hybrid_context,
};
use crate::keys::HybridViewingKey;
use crate::receiver::HybridReceiver;
use crate::scheme::{DeliveryMode, RequestedOutput, SchemeError, prepare_hybrid_bundle};

/// Which opaque payload lengths the scanner decapsulates for ML-KEM-768.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanMode {
    /// Strict spec mode: decapsulate only `1,088 B` payloads.
    Strict1088,
    /// Primary standard-relay mode: decapsulate both `1,088 B` and `1,120 B` (`payload[0..1088]`).
    Interop1120,
}

impl ScanMode {
    /// Returns `true` if `len` is a decapsulatable payload length under this mode.
    #[must_use]
    pub const fn accepts_len(self, len: usize) -> bool {
        match self {
            Self::Strict1088 => len == ENTRY_LEN_STRICT,
            Self::Interop1120 => len == ENTRY_LEN_STRICT || len == ENTRY_LEN_INTEROP_DISCOVERY,
        }
    }
}

/// Result of full-action trial decryption with a [`HybridViewingKey`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanOutcome {
    /// Valid hybrid ML-KEM-768 note. Credit to spendable balance.
    CreditedHybrid {
        /// Key scope that decrypted the note.
        scope: Scope,
        /// Decrypted note.
        note: Note,
        /// Recipient address.
        address: Address,
        /// 512-byte note memo.
        memo: [u8; 512],
    },
    /// Valid coinbase output with no opaque payload (variant 0). Credit to spendable balance.
    CreditedCoinbase {
        /// Key scope that decrypted the note.
        scope: Scope,
        /// Decrypted note.
        note: Note,
        /// Recipient address.
        address: Address,
        /// 512-byte note memo.
        memo: [u8; 512],
    },
    /// ECDH-only payment sent to a hybrid receiver address.
    /// MUST NOT be credited to spendable balance; show distinctly and allow sweeping.
    RefusedEcdhOnly {
        /// Key scope that decrypted the note.
        scope: Scope,
        /// Decrypted note.
        note: Note,
        /// Recipient address.
        address: Address,
        /// 512-byte note memo.
        memo: [u8; 512],
    },
    /// Action does not pay this account.
    NotForAccount,
}

impl ScanOutcome {
    /// Returns `true` if the note MUST be credited to spendable balance.
    #[must_use]
    pub const fn is_spendable(&self) -> bool {
        matches!(
            self,
            Self::CreditedHybrid { .. } | Self::CreditedCoinbase { .. }
        )
    }

    /// Returns `true` if this is a refused ECDH-only note sent to a hybrid receiver.
    #[must_use]
    pub const fn is_refused(&self) -> bool {
        matches!(self, Self::RefusedEcdhOnly { .. })
    }

    /// Returns the decrypted note, if any.
    #[must_use]
    pub fn note(&self) -> Option<&Note> {
        match self {
            Self::CreditedHybrid { note, .. }
            | Self::CreditedCoinbase { note, .. }
            | Self::RefusedEcdhOnly { note, .. } => Some(note),
            Self::NotForAccount => None,
        }
    }
}

/// Result of compact `52 B` trial decryption with a [`HybridViewingKey`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompactScanOutcome {
    /// Valid hybrid ML-KEM-768 note detected from compact `148 B` action + opaque payload.
    CreditedHybrid {
        /// Key scope that decrypted the note.
        scope: Scope,
        /// Decrypted note.
        note: Note,
        /// Recipient address.
        address: Address,
    },
    /// Valid coinbase output with no opaque payload (variant 0).
    CreditedCoinbase {
        /// Key scope that decrypted the note.
        scope: Scope,
        /// Decrypted note.
        note: Note,
        /// Recipient address.
        address: Address,
    },
    /// Refused ECDH-only payment detected statelessly in the compact single-ECDH pass.
    RefusedEcdhOnly {
        /// Key scope that decrypted the note.
        scope: Scope,
        /// Decrypted note.
        note: Note,
        /// Recipient address.
        address: Address,
    },
    /// Action does not pay this account.
    NotForAccount,
}

impl CompactScanOutcome {
    /// Returns `true` if the note MUST be credited to spendable balance.
    #[must_use]
    pub const fn is_spendable(&self) -> bool {
        matches!(
            self,
            Self::CreditedHybrid { .. } | Self::CreditedCoinbase { .. }
        )
    }

    /// Returns `true` if this is a refused ECDH-only note sent to a hybrid receiver.
    #[must_use]
    pub const fn is_refused(&self) -> bool {
        matches!(self, Self::RefusedEcdhOnly { .. })
    }

    /// Returns the decrypted note, if any.
    #[must_use]
    pub fn note(&self) -> Option<&Note> {
        match self {
            Self::CreditedHybrid { note, .. }
            | Self::CreditedCoinbase { note, .. }
            | Self::RefusedEcdhOnly { note, .. } => Some(note),
            Self::NotForAccount => None,
        }
    }
}

/// Scans a full Ironwood action using **single-ECDH reuse** per `(scope, action)`.
///
/// Decapsulates `payload[0..1088]` at most once per account, then calls
/// [`try_hybrid_or_ecdh_note_decryption`] for External then Internal scope.
#[must_use]
pub fn scan_action<T>(
    hvk: &HybridViewingKey,
    action: &Action<T>,
    payload: Option<&[u8]>,
    is_coinbase: bool,
    mode: ScanMode,
) -> ScanOutcome {
    let contribution = decapsulate_if_accepted(hvk, payload, mode);
    scan_action_with_contribution(hvk, action, payload, contribution.as_ref(), is_coinbase)
}

/// Scans a full Ironwood action using an optional pre-decapsulated [`HybridContribution`]
/// and single-ECDH reuse (`try_hybrid_or_ecdh_note_decryption`).
#[must_use]
pub fn scan_action_with_contribution<T>(
    hvk: &HybridViewingKey,
    action: &Action<T>,
    payload: Option<&[u8]>,
    contribution: Option<&HybridContribution>,
    is_coinbase: bool,
) -> ScanOutcome {
    let context = hybrid_context();
    let domain = IronwoodDomain::for_action(action);
    let mut ordinary_match: Option<(Scope, Note, Address, [u8; 512])> = None;

    for scope in [Scope::External, Scope::Internal] {
        let ivk = hvk.ivk(scope);
        if let (Some(full_payload), Some(contrib)) = (payload, contribution) {
            if let Some((note, address, memo, kind)) =
                try_hybrid_or_ecdh_note_decryption(ivk, action, full_payload, contrib, &context)
            {
                match kind {
                    DecryptionKind::Hybrid => {
                        return ScanOutcome::CreditedHybrid {
                            scope,
                            note,
                            address,
                            memo,
                        };
                    }
                    DecryptionKind::EcdhOnly if ordinary_match.is_none() => {
                        ordinary_match = Some((scope, note, address, memo));
                    }
                    DecryptionKind::EcdhOnly => {}
                }
            }
        } else if ordinary_match.is_none()
            && let Some((note, address, memo)) = try_note_decryption(&domain, ivk, action)
        {
            ordinary_match = Some((scope, note, address, memo));
        }
    }

    match ordinary_match {
        Some((scope, note, address, memo)) if is_coinbase && payload.is_none() => {
            ScanOutcome::CreditedCoinbase {
                scope,
                note,
                address,
                memo,
            }
        }
        Some((scope, note, address, memo)) => ScanOutcome::RefusedEcdhOnly {
            scope,
            note,
            address,
            memo,
        },
        None => ScanOutcome::NotForAccount,
    }
}

/// Bench-only naive dual-ECDH full scanner (calls `try_hybrid_note_decryption` and
/// `try_note_decryption` separately, performing two Pallas ECDH operations per scope).
#[doc(hidden)]
#[must_use]
pub fn scan_action_naive_dual_ecdh<T>(
    hvk: &HybridViewingKey,
    action: &Action<T>,
    payload: Option<&[u8]>,
    contribution: Option<&HybridContribution>,
    is_coinbase: bool,
) -> ScanOutcome {
    let context = hybrid_context();
    let domain = IronwoodDomain::for_action(action);
    let mut ordinary_match: Option<(Scope, Note, Address, [u8; 512])> = None;

    for scope in [Scope::External, Scope::Internal] {
        let ivk = hvk.ivk(scope);
        if let (Some(full_payload), Some(contrib)) = (payload, contribution)
            && let Some((note, address, memo)) =
                try_hybrid_note_decryption(ivk, action, full_payload, contrib, &context)
        {
            return ScanOutcome::CreditedHybrid {
                scope,
                note,
                address,
                memo,
            };
        }
        if ordinary_match.is_none()
            && let Some((note, address, memo)) = try_note_decryption(&domain, ivk, action)
        {
            ordinary_match = Some((scope, note, address, memo));
        }
    }

    match ordinary_match {
        Some((scope, note, address, memo)) if is_coinbase && payload.is_none() => {
            ScanOutcome::CreditedCoinbase {
                scope,
                note,
                address,
                memo,
            }
        }
        Some((scope, note, address, memo)) => ScanOutcome::RefusedEcdhOnly {
            scope,
            note,
            address,
            memo,
        },
        None => ScanOutcome::NotForAccount,
    }
}

/// Scans a compact `148 B` Ironwood action using **single-ECDH reuse** per `(scope, action)`.
///
/// Decapsulates `payload[0..1088]` at most once per account, then calls
/// [`try_compact_hybrid_or_ecdh_note_decryption`] for External then Internal scope.
#[must_use]
pub fn scan_compact_action(
    hvk: &HybridViewingKey,
    action: &CompactAction,
    payload: Option<&[u8]>,
    is_coinbase: bool,
    mode: ScanMode,
) -> CompactScanOutcome {
    let contribution = decapsulate_if_accepted(hvk, payload, mode);
    scan_compact_action_with_contribution(hvk, action, payload, contribution.as_ref(), is_coinbase)
}

/// Scans a compact `148 B` Ironwood action using an optional pre-decapsulated
/// [`HybridContribution`] and single-ECDH reuse (`try_compact_hybrid_or_ecdh_note_decryption`).
#[must_use]
pub fn scan_compact_action_with_contribution(
    hvk: &HybridViewingKey,
    action: &CompactAction,
    payload: Option<&[u8]>,
    contribution: Option<&HybridContribution>,
    is_coinbase: bool,
) -> CompactScanOutcome {
    let context = hybrid_context();
    let domain = IronwoodDomain::for_compact_action(action);
    let mut ordinary_match: Option<(Scope, Note, Address)> = None;

    for scope in [Scope::External, Scope::Internal] {
        let ivk = hvk.ivk(scope);
        if let (Some(full_payload), Some(contrib)) = (payload, contribution) {
            if let Some((note, address, kind)) = try_compact_hybrid_or_ecdh_note_decryption(
                ivk,
                action,
                full_payload,
                contrib,
                &context,
            ) {
                match kind {
                    DecryptionKind::Hybrid => {
                        return CompactScanOutcome::CreditedHybrid {
                            scope,
                            note,
                            address,
                        };
                    }
                    DecryptionKind::EcdhOnly if ordinary_match.is_none() => {
                        ordinary_match = Some((scope, note, address));
                    }
                    DecryptionKind::EcdhOnly => {}
                }
            }
        } else if ordinary_match.is_none()
            && let Some((note, address)) = try_compact_note_decryption(&domain, ivk, action)
        {
            ordinary_match = Some((scope, note, address));
        }
    }

    match ordinary_match {
        Some((scope, note, address)) if is_coinbase && payload.is_none() => {
            CompactScanOutcome::CreditedCoinbase {
                scope,
                note,
                address,
            }
        }
        Some((scope, note, address)) => CompactScanOutcome::RefusedEcdhOnly {
            scope,
            note,
            address,
        },
        None => CompactScanOutcome::NotForAccount,
    }
}

/// Bench-only naive dual-ECDH compact scanner (calls `try_compact_hybrid_note_decryption`
/// and `try_compact_note_decryption` separately, performing two Pallas ECDH operations per scope).
#[doc(hidden)]
#[must_use]
pub fn scan_compact_action_naive_dual_ecdh(
    hvk: &HybridViewingKey,
    action: &CompactAction,
    payload: Option<&[u8]>,
    contribution: Option<&HybridContribution>,
    is_coinbase: bool,
) -> CompactScanOutcome {
    let context = hybrid_context();
    let domain = IronwoodDomain::for_compact_action(action);
    let mut ordinary_match: Option<(Scope, Note, Address)> = None;

    for scope in [Scope::External, Scope::Internal] {
        let ivk = hvk.ivk(scope);
        if let (Some(full_payload), Some(contrib)) = (payload, contribution)
            && let Some((note, address)) =
                try_compact_hybrid_note_decryption(ivk, action, full_payload, contrib, &context)
        {
            return CompactScanOutcome::CreditedHybrid {
                scope,
                note,
                address,
            };
        }
        if ordinary_match.is_none()
            && let Some((note, address)) = try_compact_note_decryption(&domain, ivk, action)
        {
            ordinary_match = Some((scope, note, address));
        }
    }

    match ordinary_match {
        Some((scope, note, address)) if is_coinbase && payload.is_none() => {
            CompactScanOutcome::CreditedCoinbase {
                scope,
                note,
                address,
            }
        }
        Some((scope, note, address)) => CompactScanOutcome::RefusedEcdhOnly {
            scope,
            note,
            address,
        },
        None => CompactScanOutcome::NotForAccount,
    }
}

fn decapsulate_if_accepted(
    hvk: &HybridViewingKey,
    payload: Option<&[u8]>,
    mode: ScanMode,
) -> Option<HybridContribution> {
    payload
        .filter(|e| mode.accepts_len(e.len()))
        .map(|e| {
            let ct: &[u8; ENTRY_LEN_STRICT] = e[..ENTRY_LEN_STRICT]
                .try_into()
                .expect("accepts_len guarantees >= 1088");
            let ss = hvk.decapsulate(ct);
            HybridContribution::from_bytes(*ss)
        })
}

/// Result of sender-side output recovery with `ovk_hybrid` (requires zero KEM secrets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryOutcome {
    /// Recovered a hybrid output via `try_hybrid_output_recovery` or
    /// `try_hybrid_output_recovery_with_leaf_hash`.
    Hybrid {
        /// Recovered note.
        note: Note,
        /// Recipient address.
        address: Address,
        /// 512-byte note memo.
        memo: [u8; 512],
    },
    /// Recovered an ordinary ECDH-only output via `try_output_recovery_with_ovk`.
    Ordinary {
        /// Recovered note.
        note: Note,
        /// Recipient address.
        address: Address,
        /// 512-byte note memo.
        memo: [u8; 512],
    },
    /// Action could not be recovered with `ovk_hybrid`.
    NotRecovered,
}

/// Recovers an output sent with `ovk_hybrid` using the full opaque payload (requires zero KEM secret).
#[must_use]
pub fn recover_output<T>(
    ovk_hybrid: &OutgoingViewingKey,
    action: &Action<T>,
    payload: Option<&[u8]>,
) -> RecoveryOutcome {
    let context = hybrid_context();
    if let Some(full_payload) = payload
        && let Some((note, address, memo)) =
            try_hybrid_output_recovery(ovk_hybrid, action, full_payload, &context)
    {
        return RecoveryOutcome::Hybrid {
            note,
            address,
            memo,
        };
    }

    recover_ordinary(ovk_hybrid, action)
}

/// Recovers an output sent with `ovk_hybrid` using only its retained 32-byte
/// `ZTxIdIrnPaylLeaf` digest (requires zero raw payload bytes and zero KEM secret).
#[must_use]
pub fn recover_output_with_leaf_hash<T>(
    ovk_hybrid: &OutgoingViewingKey,
    action: &Action<T>,
    leaf_hash: Option<&[u8; 32]>,
) -> RecoveryOutcome {
    let context = hybrid_context();
    if let Some(leaf) = leaf_hash
        && let Some((note, address, memo)) =
            try_hybrid_output_recovery_with_leaf_hash(ovk_hybrid, action, leaf, &context)
    {
        return RecoveryOutcome::Hybrid {
            note,
            address,
            memo,
        };
    }

    recover_ordinary(ovk_hybrid, action)
}

fn recover_ordinary<T>(ovk_hybrid: &OutgoingViewingKey, action: &Action<T>) -> RecoveryOutcome {
    let domain = IronwoodDomain::for_action(action);
    if let Some((note, address, memo)) = try_output_recovery_with_ovk(
        &domain,
        ovk_hybrid,
        action,
        action.cv_net(),
        &action.encrypted_note().out_ciphertext,
    ) {
        return RecoveryOutcome::Ordinary {
            note,
            address,
            memo,
        };
    }
    RecoveryOutcome::NotRecovered
}

/// Errors returned while preparing a sweep transaction for a refused ECDH-only note.
#[derive(Debug, Error)]
pub enum SweepError {
    /// Fee exceeds or equals the refused note value.
    #[error("fee {fee} exceeds refused note value {note_value}")]
    InsufficientValue {
        /// Value of the refused note.
        note_value: u64,
        /// Requested sweep fee.
        fee: u64,
    },
    /// Hybrid payload construction failed.
    #[error("opaque payload scheme error: {0}")]
    Scheme(#[from] SchemeError),
    /// Adding the refused note spend failed.
    #[error("spend error: {0}")]
    Spend(#[from] SpendError),
    /// Adding the swept hybrid output failed.
    #[error("output error: {0}")]
    Output(#[from] OutputError),
    /// Orchard builder failed.
    #[error("builder error: {0}")]
    Build(#[from] BuildError),
}

/// Prepares an Ironwood v3 opaque-payload [`Builder`] that sweeps a refused ECDH-only note
/// into a hybrid receiver (defaults to `hvk.change_receiver()` if `to` is `None`), using
/// `ovk_hybrid`, `add_hybrid_output`, and `FillerPayload::Generator`.
pub fn prepare_refused_note_sweep(
    hvk: &HybridViewingKey,
    refused_note: Note,
    merkle_path: MerklePath,
    anchor: Anchor,
    fee: u64,
    to: Option<HybridReceiver>,
    mode: DeliveryMode,
) -> Result<Builder, SweepError> {
    let note_value = refused_note.value().inner();
    if fee >= note_value {
        return Err(SweepError::InsufficientValue { note_value, fee });
    }
    let output_value = NoteValue::from_raw(note_value - fee);
    let target = to.unwrap_or_else(|| hvk.change_receiver());
    let plan = prepare_hybrid_bundle(
        mode,
        &[RequestedOutput::hybrid(target.clone())],
        core::iter::empty(),
        None,
    )?;
    let contrib = plan
        .contributions
        .into_iter()
        .next()
        .flatten()
        .expect("hybrid output produces HybridContribution");

    let version = BundleVersion::ironwood_v3();
    let mut builder = Builder::new(BundleType::DEFAULT, version, version.default_flags(), anchor)?;
    builder.add_spend(hvk.fvk().clone(), refused_note, merkle_path)?;
    builder.add_hybrid_output(
        Some(hvk.ovk_hybrid()),
        target.address(),
        output_value,
        [0u8; 512],
        contrib,
        hybrid_context(),
    )?;
    builder.enable_opaque_payloads(plan.output_payloads)?;
    Ok(builder)
}

/// Computes `payload_leaf_hash = BLAKE2b-256("ZTxIdIrnPaylLeaf", entry)`.
#[must_use]
pub fn derive_entry_hash(entry: &[u8]) -> [u8; 32] {
    opaque_payload_leaf_hash(entry)
        .as_bytes()
        .try_into()
        .expect("hash length is 32")
}

/// Computes `context_hash = BLAKE2b-256("ZcashIwDlvHybCtx", context)`.
#[must_use]
pub fn derive_context_hash(context: &[u8]) -> [u8; 32] {
    blake2b_256(PERSONAL_CONTEXT_HASH, &[context])
}

/// Computes the hybrid note key `K = BLAKE2b-256("ZcashIwDlvHybKDF", ...)`.
#[must_use]
pub fn derive_hybrid_note_key(
    native_key: &[u8; 32],
    ephemeral_key: &[u8; 32],
    ss: &[u8; 32],
    cmx: &[u8; 32],
    entry_hash: &[u8; 32],
    context_hash: &[u8; 32],
) -> [u8; 32] {
    blake2b_256(
        PERSONAL_NOTE_KEY,
        &[native_key, ephemeral_key, ss, cmx, entry_hash, context_hash],
    )
}

/// Computes `ock' = BLAKE2b-256("ZcashIwDlvHybOck", ock || payload_leaf_hash || context_hash)`.
#[must_use]
pub fn derive_ock_entry_hash_bound(
    ock: &[u8; 32],
    entry_hash: &[u8; 32],
    context_hash: &[u8; 32],
) -> [u8; 32] {
    blake2b_256(PERSONAL_OCK, &[ock, entry_hash, context_hash])
}

fn blake2b_256(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 32] {
    let mut state = Params::new()
        .hash_length(32)
        .personal(personal)
        .to_state();
    for part in parts {
        state.update(part);
    }
    state
        .finalize()
        .as_bytes()
        .try_into()
        .expect("hash length is 32")
}
