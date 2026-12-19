# Hinoki (`IronwoodJoinSplit`) Compatibility & Migration Guide

This document tracks exactly what **stays invariant** and what **must change** in this repository (`ironwood-pki-pir`) and its three companion draft ZIPs when the Ironwood pool transitions from classical 1-in-1-out `IronwoodAction` bundles to **Hinoki 2-in-2-out `IronwoodJoinSplit`** bundles with proof-bound spend authorization.

---

## 1. Executive Summary

Because neither classical Ironwood nor Hinoki constrains ML-KEM or `vOpaquePayloads` inside the ZK circuit—and because Hinoki preserves the existing 43-byte `(d, pk_d)` Ironwood receiver format—**the entire PIR layer, outset direct trial decryption, address format, table geometry, adaptive span sealing, lossless overflow, and HTTP protocols remain unchanged**.

Five concrete integration seams **do** change under Hinoki:

| # | Area | Today (1-in-1-out Action) | Under Hinoki (2-in-2-out `IronwoodJoinSplit`) | Impact |
| --- | --- | --- | --- | --- |
| 1 | **`vOpaquePayloads` indexing** | 1 payload per `Action` (`nPayloads == nActions`) | 2 payloads per `JoinSplit`, 1 per output (`nPayloads == 2 * nJoinSplits`) | Coordinate rename (`action_index -> output_index`), RPC parser, relay bundler |
| 2 | **Proving pipeline & PCZT** | Halo2 proof is independent of `sighash`; re-sign only after editing `vOpaquePayloads` | PQ proof binds `sighash` (including the opaque payload digest); editing `vOpaquePayloads` invalidates the proof | Finalize PKI lookup + `ML-KEM.Encaps` + dummies **before** proving / hardware wallet signing |
| 3 | **Block output ceiling** | `ZIP218_BLOCK_ACTIONS_MAX = 330` actions/block | `HINOKI_BLOCK_OUTPUTS_MAX = 2 * max_joinsplits_per_block` (lower due to larger PQ proofs) | Update per-block cap constant, `DISCOVERY_SPAN_ENTRIES_HARD_MAX`, and spam cost model |
| 4 | **Key hierarchy & viewing keys** | `derive_account_kem_root` takes a generic 32-byte account secret | Hinoki derives `ivk`/`fvk` from `sk` via BLAKE3; `kem_root` must sit at the **viewing-key** level | Enables watch-only PQ scanning via `(ivk, kem_root)` without spending authority `sk` |
| 5 | **Note-encryption KDF** | Hybrid KDF mixes `ecdh_ss` + `ml_kem_ss` + `epk` + `cmx` + `vOpaquePayloads[i]` | Hybrid works as-is; if `epk`/ECDH is later retired, switch KDF domain to pure ML-KEM | Local wallet KDF version bump only; zero PIR or wire-format change |

---

## 2. What Does NOT Change (Preserved Invariants)

The following components are completely insulated from the Action -> JoinSplit transition:

- **No circuit constraints on ML-KEM or `vOpaquePayloads`:** Note confidentiality stays outside the ZK statement; pool soundness depends only on Hinoki's BLAKE3-derived `ivk`/`rcm`, 2-in-2-out integer value balance, and BLAKE3 note commitment tree.
- **79-byte `ShortReceiver` (`d(11) || pk_d(32) || D(32) || rank_index(4)`):** Hinoki retains 43-byte Ironwood `(d, pk_d)` addresses, so `ShortReceiver` and `KeyDigest` are unchanged byte-for-byte.
- **PKI Registry PIR (`/registry/v1`, `ZKR1`):** `1,188 B` `ZKR1` actions, FIPS 203 § 7.2 coefficient check (`< 3,329`), `1,220 B` `DataEntry`, `6` slots/row, `24,576` keys/table, direct `O(1)` lookup, and `1,000`-block finality are unchanged.
- **Payment Discovery PIR (`/discovery/v1`, prefix-free `1,120 B`) & direct trial decryption:** `kem_ct(1,088) || tag(16) || hint(16)` (with `kem_ct` at offset `0` so non-PIR wallets trial-decrypt `1,088 B` and `1,120 B` payloads identically), `1,132 B` `DiscoveryEntry`, `7` slots/row (`268 B` trailing `0x00` pad), adaptive count-or-day sealing (`10,000` actions or `3,456` blocks), lossless per-span overflow (`/discovery/v1/overflow/{session_id}`), and cold-tier archival recovery are unchanged.
- **Opaque payload digest tree:** Remains a BLAKE2b-256 commitment over `opaquePayloadLen` and per-payload `payload_hash` values (`ZTxIdIrnDlvEHash` / `ZTxIdIrnDlvrHash`), just committed over `2 * nJoinSplits` payloads instead of `nActions`.

---

## 3. Detailed Breakdown of Required Changes

### 3.1 Action-Indexed -> Output-Indexed `vOpaquePayloads` (`2 * nJoinSplits`)

In 1-in-1-out Ironwood, one action equals one output (`nPayloads == nActions`). In Hinoki, one `IronwoodJoinSplit` consumes 2 inputs and creates **2 outputs**, so a bundle with `m` JoinSplits carries **`2 * m` equal-length opaque payloads** (`vOpaquePayloads[0 .. 2*m - 1]`).

**How bundle shapes map onto Hinoki JoinSplits:**

| Use Case | Classical Ironwood (1-in-1-out) | Hinoki (`IronwoodJoinSplit`, 2-in-2-out) |
| --- | --- | --- |
| Standard PQ payment (Bob + change/dummy) | 2 Actions (`opaquePayloadLen = 1,120`) | **1 JoinSplit** (`2` outputs, `opaquePayloadLen = 1,120`) |
| Self-registration (1 or 2 diversified keys) | 2 Actions (`opaquePayloadLen = 1,188`) | **1 JoinSplit** (`2` outputs: 2x `ZKR1`, or 1x `ZKR1` + 1x non-`ZKR1` pad) |
| Benefactor relay full batch (`8` keys) | 8 Actions (`opaquePayloadLen = 1,188`) | **4 JoinSplits** (`8` outputs, all `ZKR1`, zero wasted padding) |
| Mixed payment (Bob PQ + Charlie legacy + change) | 3 Actions (`opaquePayloadLen = 1,120`) | **2 JoinSplits** (`4` outputs: Bob, Charlie throwaway, change, 4th throwaway dummy) |

**Required code & spec updates:**
- **Canonical ordering & coordinates:** Replace `(height, tx_index, action_index)` terminology with `(height, tx_index, output_index)` (still `u32` little-endian; wire size of `DiscoveryEntry` stays `1,132 B`).
- **Node RPC adapter (`crates/discovery/src/chain.rs`):** Update `parse_rpc_block_json` to read `vOpaquePayloads` (and legacy `vDelivery`) from Hinoki JoinSplit bundles (`joinsplits` / bundle-level `vOpaquePayloads` array of length `2 * nJoinSplits`), preserving strict `(tx_index, output_index)` ordering and skipping coinbase `tx[0]`.
- **Benefactor relay (`crates/relay`):** Ensure batch planning rounds partial flushes (`k` keys, `1 <= k <= 8`) to `ceil(k / 2)` JoinSplits, filling any odd trailing output slot (`2 * ceil(k / 2) - k` = 0 or 1 slot) with a non-`"ZKR1"` padding entry so no junk key is permanently ranked.
- **ZIP 317 Rev 4 fee helper (`crates/protocol/src/delivery.rs`):** Update `zip317_opaque_payload_logical_actions` (`500 B` quantum) to accept `outputs_count = 2 * joinsplits_count` (and account for whatever base logical-action weight Hinoki assigns per JoinSplit).

### 3.2 Proof-Bound `sighash` -> Pre-Proving `vOpaquePayloads` Pipeline

Under classical Ironwood, `vOpaquePayloads` only affects `txid` / `sighash` (RedPallas signatures), so a proof can be generated before `vOpaquePayloads` is finalized.

Under Hinoki, **spend authorization moves inside the ZK proof** (binding `sighash` as a public input). Any modification to `vOpaquePayloads` changes the opaque payload digest -> `txid` -> `sighash`, invalidating the Hinoki proof.

**Mandatory transaction construction order under Hinoki:**
1. Resolve recipient `ek` via `/registry/v1` PKI PIR (or parse `req-pqek` / full-key hybrid address) and verify `KeyDigest`.
2. Run `ML-KEM.Encaps(ek) -> (kem_ct, ss)` for every PQ output.
3. Generate genuine throwaway ML-KEM-768 ciphertexts for every legacy, non-PQ change, or dummy padding output so all `2 * m` payloads share `opaquePayloadLen = 1,120` (or `1,088` for base-only bundles).
4. Assemble the complete `vOpaquePayloads` vector and compute the opaque payload digest.
5. Compute `txid` / `sighash` committing to the opaque payload digest.
6. **Now** generate the Hinoki JoinSplit proof(s) (on the host wallet or hardware signer).

**Required tooling updates:**
- **PCZT format:** Add a dedicated `vOpaquePayloads` / `opaquePayloadLen` field to the Ironwood PCZT bundle before the Prover role executes, so hardware wallets and external provers commit to the exact opaque payload digest inside the Hinoki proof.
- **Benefactor relay (`crates/relay`):** Sort and finalize all `ZKR1` outputs + any odd-slot non-`"ZKR1"` padding *before* running the Hinoki prover for the relay's funding JoinSplits.

### 3.3 Block Output Ceiling & Adaptive Span Recalibration

Hinoki PQ proofs (e.g., BitZ/BEEP/WHIR-class proofs) are substantially larger than classical 2,272-byte Halo2 proofs. Under a 2 MB block cap, `HINOKI_BLOCK_OUTPUTS_MAX = 2 * HINOKI_BLOCK_JOINSPLITS_MAX` will be lower than ZIP 218's `330` actions/block.

**Impact on protocol constants (`crates/protocol/src/constants.rs`):**
- Replace `ZIP218_BLOCK_ACTIONS_MAX` with `HINOKI_BLOCK_OUTPUTS_MAX` once Hinoki's consensus block limit is fixed.
- `DISCOVERY_SPAN_ENTRIES_HARD_MAX = DISCOVERY_SPAN_ENTRIES_TARGET + HINOKI_BLOCK_OUTPUTS_MAX - 1` strictly **decreases** (stays well below `10,329` and far below `28,672` physical row slots).
- `DISCOVERY_OVERFLOW_BYTES_MAX = DISCOVERY_SPAN_ENTRIES_HARD_MAX * 1,132` strictly **decreases**.
- **Anti-spam improvement:** Every spam `ZKR1` or `1,120 B` output now requires generating a heavier Hinoki PQ proof in addition to paying ZIP 317 Rev 4 delivery fees, making both PKI DRAM stuffing and single-tag Discovery flooding strictly more expensive.

### 3.4 Key Hierarchy Alignment for Watch-Only Wallets

Hinoki derives `ivk` and `ak` from `sk` via BLAKE3 inside the circuit. An incoming viewing key (`ivk`) alone cannot decapsulate ML-KEM ciphertexts, because `dk_i` is independent of Pallas scalars.

**Required alignment (`crates/protocol/src/discovery.rs` & Discovery ZIP):**
- Specify the exact ZIP 32 / Hinoki key-tree input feeding `derive_account_kem_root(account_secret, genesis_hash)`:
  - Derive `kem_root` from the **Full Viewing Key (`fvk`) / Incoming Viewing Key root** (which is itself BLAKE3-derived from `sk`), **not** directly from raw spending-only key material.
  - Extend Unified Full Viewing Keys (UFVKs) / Unified Incoming Viewing Keys (UIVKs) with an optional 32-byte `kem_root` component so **watch-only wallets and dedicated scanners** can run Discovery PIR, decapsulate `kem_ct`, and decrypt incoming PQ notes **without ever holding spending authority `sk`**.
  - Define outgoing recovery (`outCiphertext` / `ovk`) under Hinoki so a holder of `ovk` can recover sent hybrid/PQ notes using only symmetric PQ-safe keys without needing `dk_recipient`.

### 3.5 Hybrid KDF -> Pure ML-KEM Transition Path

Today `derive_bound_hybrid_note_key` (`crates/discovery/src/wallet.rs`) binds:
```text
genesis_hash || d || pk_d || ek_digest || len(vOpaquePayloads[i]) || vOpaquePayloads[i] || epk || cmx || ecdh_ss || ml_kem_ss
```
- While Hinoki keeps `ephemeralKey` (`epk`) for hybrid compatibility, **nothing changes**.
- If a later upgrade retires Pallas `epk` / ECDH note encryption completely (pure PQ note encryption), wallets bump the local KDF domain separator (e.g., `.../v2/bound-pq-note-key\0`) and omit `epk` and `ecdh_ss`, keeping `genesis_hash || d || pk_d || ek_digest || len(vOpaquePayloads[i]) || vOpaquePayloads[i] || cmx || ml_kem_ss`.
- **Zero changes** are needed to `vOpaquePayloads`, PKI PIR, or Discovery PIR.

---

## 4. Repository Touchpoint Map

| File / Crate | Change Needed for Hinoki |
| --- | --- |
| `crates/protocol/src/constants.rs` | Swap `ZIP218_BLOCK_ACTIONS_MAX` for `HINOKI_BLOCK_OUTPUTS_MAX`; add Hinoki bundle variant constant |
| `crates/protocol/src/delivery.rs` | Update ZIP 317 Rev 4 fee calculation for `2 * nJoinSplits` outputs + Hinoki JoinSplit base weight |
| `crates/protocol/src/discovery.rs` | Rename `action_index` doc/field semantics to `output_index`; pin `derive_account_kem_root` input to Hinoki UFVK/UIVK root |
| `crates/state/src/state.rs` | Accept `(tx_index, output_index)` from Hinoki bundles (no state-machine logic change) |
| `crates/discovery/src/chain.rs` | Parse Hinoki `joinsplits` / `2 * nJoinSplits` `vOpaquePayloads` entries from `getblock` JSON-RPC |
| `crates/discovery/src/wallet.rs` | Add UFVK/UIVK-backed `kem_root` constructor; add pure-PQ KDF variant if `epk` is later retired |
| `crates/relay/src/relay.rs` | Plan `ceil(k / 2)` Hinoki JoinSplits (`1..=4` JoinSplits for `1..=8` keys) with non-`ZKR1` odd-slot pad; finalize `vOpaquePayloads` before proving |
| `crates/vopr/src/prng.rs` | Emit even-length `2 * m` JoinSplit output arrays in simulated blocks |
| `docs/zips/draft-ford-ironwood-mlkem-pki-pir.md` | Note `(tx_index, output_index)` compatibility with `IronwoodJoinSplit` |
| `docs/zips/draft-ford-ironwood-mlkem-payment-discovery-pir.md` | Pin `kem_root` to Hinoki viewing-key hierarchy; update `output_index` & block cap once Hinoki spec freezes |
| `docs/zips/draft-ford-pq-onboarding-and-benefactor-relays.md` | Document `ceil(k / 2)` JoinSplit relay batching and pre-proving `vOpaquePayloads` rule |

---

## 5. Readiness Checklist

- [ ] **Once Hinoki's consensus spec freezes:** record `HINOKI_BUNDLE_VARIANT`, `HINOKI_BLOCK_JOINSPLITS_MAX`, and `HINOKI_BLOCK_OUTPUTS_MAX = 2 * HINOKI_BLOCK_JOINSPLITS_MAX`.
- [ ] **Node RPC (`zakura` / `zebra`):** confirm exact `getblock(..., 2)` JSON schema for Hinoki JoinSplit `vOpaquePayloads` arrays (`2 * m` entries per bundle) and update `crates/discovery/src/chain.rs`.
- [ ] **ZIP 32 / Viewing Keys:** finalize the BLAKE3 derivation path from Hinoki `sk -> fvk/ivk -> kem_root` and UFVK/UIVK encoding for watch-only PQ scanning.
- [ ] **PCZT & Hardware Wallets:** require `vOpaquePayloads` finalization before the Hinoki Prover step so `sighash` commits to the opaque payload digest without re-proving.
- [ ] **Re-run VOPR:** run seeded `ironwood-pki-vopr` with Hinoki `2 * m` JoinSplit block generators and updated `HINOKI_BLOCK_OUTPUTS_MAX` bounds.
