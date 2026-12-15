# ZIP-XXXY: Zero-ZEC PQ Onboarding and Benefactor Registration Relays

```text
ZIP: XXXY
Title: Zero-ZEC PQ Onboarding and Benefactor Registration Relays
Owners: Zcash PQ Working Group (Draft)
Status: Draft
Category: Wallet / Ecosystem
Created: 2026-12-15
License: MIT
```

> **Companion Ecosystem Specification:**
> Separates **wallet onboarding UX** and **optional non-custodial registration sponsorship** from the minimal deterministic registry in [ZIP-XXXX](./zip-xxxx-ironwood-mlkem-pki-pir.md). Receiving post-quantum private ZEC never requires prior on-chain registration or waiting for a finalized `rank_index`.

---

## 1. Operational Constants (Explicit Numeric Bounds)

Every wallet delay, confirmation threshold, and relay resource bound is explicitly valued (derived from [ZIP-XXXX](./zip-xxxx-ironwood-mlkem-pki-pir.md) NU9 per-Ironwood-action constants where applicable):

```rust
// --- Derived from ZIP-XXXX (NU9 per-action ZKR1 = 1,188 B) ---
const SOLO_ENVELOPE_BURN_ZAT: u64           = REGISTRATION_ACTION_BYTES as u64 * OPAQUE_BYTE_BURN_ZAT; // 95,040 zat
const FULL_BATCH_BUNDLE_BYTES: u32          = BUNDLE_REGISTRATION_ACTIONS_MAX * REGISTRATION_ACTION_BYTES; // 9,504 B
const FULL_BATCH_ENVELOPE_BURN_ZAT: u64     = FULL_BATCH_BUNDLE_BYTES as u64 * OPAQUE_BYTE_BURN_ZAT;   // 760,320 zat

// --- Wallet confirmation & delay bounds ---
const SHORT_ADDRESS_CONFIRMATIONS_MIN: u32  = 10;     // ~12.5 min @ 75s blocks for everyday 79 B QR
const PERMANENT_QR_CONFIRMATIONS_MIN: u32   = 1_000;  // Matches ZIP-XXXX FINALITY_DEPTH_BLOCKS (engraved/printed QR)
const GIFT_SWEEP_CONFIRMATIONS_MIN: u32     = 10;     // Gift claim settled before presenting funds as claimed
const SELF_REG_DELAY_BLOCKS_MIN: u32        = 10;     // Minimum random delay after receiving funds
const SELF_REG_DELAY_BLOCKS_MAX: u32        = 100;    // Maximum random delay (~2 hours)

// --- Benefactor relay bounds (statically allocated at startup) ---
const RELAY_QUEUE_ENTRIES_MAX: u32          = 1_024;  // Fixed ring capacity (~1.2 MiB); reject HTTP 503 when full
const RELAY_BATCH_ENTRIES_MIN: u32          = 4;      // Wait for >= 4 keys unless hold deadline expires
const RELAY_BATCH_ENTRIES_MAX: u32          = 8;      // Matches ZIP-XXXX BUNDLE_REGISTRATION_ACTIONS_MAX
const RELAY_HOLD_SECONDS_MAX: u32           = 300;    // Flush partial batch after 5 minutes
const RELAY_POW_DIFFICULTY_BITS_MIN: u32    = 20;     // Minimum stateless PoW for open public relays
const RELAY_POW_CHALLENGE_SECONDS: u32      = 600;    // Challenge expiry window
const RELAY_CLIENT_SUBMISSIONS_PER_HOUR: u32 = 2;     // Per-client quota to resist hourly budget exhaustion
const RELAY_HOURLY_BURN_ZAT_MAX: u64        = 50_000_000; // Default 0.5 ZEC/hr operator cap (~526 keys/hr)
```

---

## 2. Decoupling First Payment from Short-QR Finality

Because [ZIP-XXXX](./zip-xxxx-ironwood-mlkem-pki-pir.md) puts a 4-byte `rank_index` inside the 79-byte short receiver (`d || pk_d || digest || rank_index`), a wallet does not know its permanent `rank_index` until its registration transaction confirms. Wallets bridge that window seamlessly using four cleanly separated paths:

| Path | Mechanism | When Used | Custody / Privacy |
|---|---|---|---|
| **A. Full-key PQ payment request** *(Default for 0-ZEC & pre-confirmation)* | Wallet generates `(receiver, ek, dk)` locally and encodes `receiver` + full `ek` using a [ZIP 321](https://zips.z.cash/zip-0321) required parameter `req-pqek` (1,579 unpadded Base64url chars) over messaging, NFC, URI, or animated QR. Legacy wallets fail closed. | Brand-new 0-ZEC wallets, one-off private payments, and while awaiting `SHORT_ADDRESS_CONFIRMATIONS_MIN` | Zero chain bloat; zero third-party trust; immediate PQ privacy at second 0. |
| **B. Sweepable payment link** *(Pre-wallet gift onboarding)* | Benefactor funds a single-use gift account ([ZIP 324](https://zips.z.cash/zip-0324)-style bearer link). Recipient installs a wallet, generates an **independent** permanent seed/receiver/KEM keypair, sweeps the gift to their own shielded receiver, waits `GIFT_SWEEP_CONFIRMATIONS_MIN = 10` blocks, and registers a fresh permanent `ek` separately later. | Sending ZEC before recipient has created a wallet | Gift creator holds spend authority until sweep settles; permanent `ek` is never revealed to gift creator. |
| **C. Permissionless Benefactor Relay** *(Sponsored static 79 B QR)* | Recipient sends **only `ek`** over an anonymizing transport (Tor/mixnet) to a relay. Relay validates FIPS 203, checks chain + mempool for duplicates, accumulates `4..=8` keys (or flushes at `RELAY_HOLD_SECONDS_MAX = 300 s`), sorts ascending by `digest`, and broadcasts one dedicated NU9 Ironwood bundle carrying `1..=8` `ZKR1` actions (`1,188 B` each) funded from its own shielded balance. | Sponsored onboarding for reusable static 79 B QR codes | **Zero custody:** relay never sees `receiver`, `dk`, or funds. Privacy comes from Tor/mixnet (since every `ek` is public on-chain), not batch mixing alone. |
| **D. Delayed shielded self-registration** *(Trustless static 79 B QR)* | Funded wallet chooses a uniform random delay in `SELF_REG_DELAY_BLOCKS_MIN..=SELF_REG_DELAY_BLOCKS_MAX` (`10..=100` blocks) and broadcasts a dedicated shielded Ironwood self-send carrying a 1-action `ZKR1` payload (`1,188 B`, `SOLO_ENVELOPE_BURN_ZAT` burn). | Funded wallets wanting zero relay involvement | Highest independence; no relay learns `ek`. |

### Confirming `rank_index` Before Unlocking the 79-Byte QR

After broadcasting (via Path C or Path D):
1. Once the registration block reaches `SHORT_ADDRESS_CONFIRMATIONS_MIN = 10` confirmations (or `PERMANENT_QR_CONFIRMATIONS_MIN = 1,000` for permanently printed/engraved signage), the wallet determines its `rank_index` from the canonical chain/map and verifies it with one PIR lookup against `/registry/v1` confirming `entry.ek == own_ek && entry.rank_index == rank_index`.
2. Only after that self-check passes does the wallet display the 79-byte short QR `receiver || digest || rank_index`.
3. If an extreme reorg (`> 10` and `< 1,000` blocks) shifts an unfinalized `rank_index`, senders checking `SHA-256(... || ek) == digest` fail safely with zero fund loss, and the recipient's wallet automatically updates to the new `rank_index`.

---

## 3. Benefactor Relay Intake and Budget-Drain Defense

Relays are **strictly non-authoritative** transaction-funding queues. Relay acceptance means only "queued"; canonical on-chain inclusion in [ZIP-XXXX](./zip-xxxx-ironwood-mlkem-pki-pir.md) is the sole definition of registration.

- **Admission controls (pluggable per operator):**
  - **Open public relays:** Stateless PoW (`>= RELAY_POW_DIFFICULTY_BITS_MIN = 20`, expiring in `600 s`, bound to `relay_id || network || expires_unix || digest`) **plus** per-client hourly quota (`RELAY_CLIENT_SUBMISSIONS_PER_HOUR = 2`) and global hourly burn cap (`RELAY_HOURLY_BURN_ZAT_MAX`), preventing a single attacker from cheaply draining a sponsor's entire hourly budget.
  - **Wallet providers / exchanges:** Single-use sponsorship authorizations or **RFC 9474 Blind RSA Privacy Pass** tokens ([RFC 9576](https://www.rfc-editor.org/rfc/rfc9576.html)). Under [RFC 9474 §7](https://www.rfc-editor.org/rfc/rfc9474.html#section-7), Blind RSA hides token identity unconditionally against retroactive Harvest-Now-Decrypt-Later unlinking; PQ blind signatures are only required once CRQCs threaten redemption-time forgery.
- **Deduplication & multi-relay failover:** Relays MUST check recent blocks and mempool before broadcasting to avoid wasting burn on duplicates. If a relay times out (`> RELAY_HOLD_SECONDS_MAX`), the wallet submits the same `ek` to another relay or self-registers.
- **Funding source:** Under NU9's per-Ironwood-action `opaque_bytes` model, registration bundles are **shielded Ironwood bundles** by default, hiding sponsor funding history while never mixing payment actions into registration bundles.

---

## 4. Hard Wallet Privacy and Custody Prohibitions

> **Unconditional Normative Rules (MUST NOT):**
> 1. **MUST NOT** piggyback a `ZKR1` registration action inside a payment transaction paying that recipient (permanently links the payment to the registered key and fingerprints wallet behavior).
> 2. **MUST NOT** hand bearer payment-link spend keys, gift mnemonics, or decapsulation keys to a third-party batcher (enables theft, competing-claim griefing, and extra per-input action fees).
> 3. **MUST NOT** embed key registration inside a gift sweep transaction (exposes `ek` to the gift creator).
> 4. **MUST NOT** self-fund individual user registrations from transparent UTXOs (links transparent UTXO graph directly to `ek`).
> 5. **MUST NOT** downgrade an unsupported PQ payment request to classical non-PQ note encryption.

---

## References

- [ZIP-XXXX: On-Chain ML-KEM PKI PIR Registry for Ironwood](./zip-xxxx-ironwood-mlkem-pki-pir.md)
- [RFC 9474: RSA Blind Signatures](https://www.rfc-editor.org/rfc/rfc9474.html)
- [RFC 9576: The Privacy Pass Architecture](https://www.rfc-editor.org/rfc/rfc9576.html)
- [ZIP 321: Payment Request URIs](https://zips.z.cash/zip-0321)
- [ZIP 324: URI-Encapsulated Payments](https://zips.z.cash/zip-0324)
