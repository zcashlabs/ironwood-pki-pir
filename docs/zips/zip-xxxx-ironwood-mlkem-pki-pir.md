# ZIP-XXXX: On-Chain ML-KEM PKI PIR Registry for Ironwood

```text
ZIP: XXXX
Title: On-Chain ML-KEM PKI PIR Registry for Ironwood
Owners: Zcash PQ Working Group (Draft)
Status: Draft
Category: Standards / Consensus / Network
Created: 2026-12-15
License: MIT
```

> **Design Principle (TigerStyle):**
> **One data structure, one lookup path, `O(1)` private retrieval forever.** Canonical Zcash blocks append validated ML-KEM-768 encapsulation keys (`ek`) carried in NU9 per-Ironwood-action `opaque_bytes` into directly addressed 32 MiB PIR data tables (`rank_index -> table, row, slot`). A 4-byte `rank_index` inside the 79-byte short address eliminates sorted directories, boundary indices, recent-digest tails, and scaling cliffs completely.

---

## Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [RFC 2119](https://datatracker.ietf.org/doc/html/rfc2119).

Integer types are explicitly sized (`u8`, `u32`, `u64`). Division intent is stated explicitly via `div_floor(a, b)` and `div_exact(a, b)`. Identifiers distinguish `index` (0-based), `count` (1-based quantity), and `bytes` (octet length), with units/qualifiers last.

- **Ironwood receiver (`receiver`)**: The 43-byte canonical Ironwood receiver `d(11) || pk_d(32)`.
- **Encapsulation key (`ek`)**: A 1,184-byte ML-KEM-768 encapsulation key conforming to [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf).
- **Key digest (`digest`)**: The 32-byte network-separated SHA-256 commitment to `ek`.
- **Canonical rank (`rank_index`)**: The 0-based `u32` position of a unique valid `ek` in earliest canonical blockchain appearance order `(height, tx_index, action_index)`.
- **Data table**: A fixed-geometry 32 MiB PIR table directly addressed by `rank_index` (`table_index`, `row_index`, `slot_index`), holding `24,576` entries.
- **NU9 per-action `opaque_bytes`**: The per-Ironwood-action authenticated public delivery field (`CompactSize(length) || opaque_bytes`) proposed for non-coinbase Ironwood bundles via a [ZIP 248](https://zips.z.cash/zip-0248) bundle variant.

---

## Abstract

Today's Ironwood shielded receiver `(d, pk_d)` is 43 bytes—compact enough for small QR codes and clean copy-paste UX. Post-quantum note confidentiality using ML-KEM-768 requires a **1,184-byte** encapsulation key (`ek`), inflating a naive QR address by ~28x.

This ZIP specifies a minimal, bounded, **chain-derived ML-KEM PKI PIR registry** (`/registry/v1`) and a companion **NU9 Payment Discovery PIR** (`/discovery/v1`) riding directly on NU9's per-Ironwood-action `opaque_bytes` field:

1. **On-chain `ek`-only publication (`ZKR1`):** Each registration action carries a single `1,188`-byte payload (`"ZKR1"(4) || ek(1,184)`) inside an Ironwood action's `opaque_bytes` (`<= 2,048` B per action). A benefactor batch transaction is a multi-action Ironwood bundle of `1..=8` `ZKR1` actions. Ironwood receivers `(d, pk_d)` are never published on-chain. Every independent publisher transforms canonical Zcash blocks into byte-identical PIR tables with zero external consensus.
2. **Consensus-enforced resource pricing:** To defend against archival bloat and ~5.77x permanent PIR DRAM amplification (including zero-cost miner stuffing), this spec recommends a **`2,048 B/action`** cap (future-proofing ML-KEM-1024 `1,568 B + header`), a **`32 KiB/block`** opaque-bytes cap, and an **`80 zatoshi/byte`** unconditional burn (or equivalent consensus fee weight).
3. **Direct-addressed dense PIR (`O(1)` lookup forever):** Short PQ receivers carry `receiver(43) || digest(32) || rank_index(4)` (`79` bytes before Unified Address framing). Senders compute `(table_index, row_index, slot_index)` directly from `rank_index`, issue **one** single-server PIR query (`~38.5 KB`), and authenticate `ek` against the full 32-byte `digest`. There are **no** sorted directories, **no** boundary indices, **no** recent-digest tails, and **no** scaling cliff (`u32` supports `4.29` billion keys in `O(1)`).
4. **Finality-aligned sealing & truncate-and-replay recovery:** Tables seal at Zebra's finality depth (`FINALITY_DEPTH_BLOCKS = 1,000`), so sealed tables are genuinely immutable (eliminating `recovery_epoch` and `HTTP 410`). Publishers publish unconditionally every 4 blocks into a static 2-slot ring buffer (`[active, previous]`), using a fixed `1,001`-entry ring buffer for truncate-and-replay reorg recovery.
5. **Companion Payment Discovery PIR (`ZKD1`):** Payment actions may carry `"ZKD1"(4) || tag(16) || kem_ct(1,088) || hint(12)` (`1,120` B) in `opaque_bytes`, indexed per `128`-block epoch (`7` slots/row, `8,192` B rows) so wallets with independent per-address ML-KEM keys can privately discover payments without trial-decapsulating every output on-chain.

Zero-ZEC onboarding (`req-pqek` full-key links used prior to confirmation, sweepable gift links) and optional non-custodial benefactor relays are specified in [ZIP-XXXY](./zip-xxxy-pq-onboarding-and-benefactor-relays.md).

---

## Motivation

Adding ML-KEM-768 note encryption to Ironwood creates four engineering constraints against today's Zcash chain:

1. **Address compactness:** Embedding `1,184` raw bytes into every static QR code produces dense, fragile ~2,000-character codes.
2. **Decentralized availability without external consensus:** Any off-chain key directory either forces a trusted singleton writer or requires an external consensus protocol. Zcash blocks already provide global canonical ordering.
3. **Private `O(1)` retrieval without gigabyte downloads:** Plaintext `GET /key/{digest}` reveals who a sender is paying; downloading all registered keys (`~1.18 GB` per million users) breaks mobile wallets. Single-server PIR hides the queried key among `24,576` keys in a single `~38.5 KB` exchange.
4. **Permanent DRAM DoS defense:** Each on-chain 1,184-byte key permanently consumes `~6.67 KiB` (`6,834` bytes, ~5.77x amplification) of resident DRAM on every PIR query server. Voluntary mempool policy cannot stop a colluding miner from stuffing PIR DRAM at zero cost; explicit opaque-byte pricing and strict per-action/per-block caps are required.

---

## Protocol Constants and Compile-Time Bounds

All constants use explicit widths and units-last naming. Rationale for every operational parameter is stated inline.

```rust
// --- Cryptographic & wire sizes (bytes) ---
const KEY_BYTES: u32                        = 1_184; // FIPS 203 ML-KEM-768 encapsulation key
const ML_KEM_1024_KEY_BYTES: u32            = 1_568; // FIPS 203 ML-KEM-1024 key/ciphertext size
const RECEIVER_BYTES: u32                   = 43;    // Ironwood d(11) || pk_d(32)
const DIGEST_BYTES: u32                     = 32;    // SHA-256
const RANK_INDEX_BYTES: u32                 = 4;     // u32 LE (4,294,967,296 max keys)
const SHORT_RECEIVER_BYTES: u32             = 79;    // receiver(43) || digest(32) || rank_index(4)
const ROW_BYTES: u32                        = 8_192; // Fixed PIR row width (native P8 profile)

// --- NU9 per-Ironwood-action ZKR1 & consensus economic bounds ---
const REGISTRATION_MAGIC: [u8; 4]           = *b"ZKR1";
const REGISTRATION_HEADER_BYTES: u32        = 4;     // magic only; 1 key per Ironwood action
const REGISTRATION_ACTION_BYTES: u32        = 1_188; // 4 + 1_184
const ACTION_OPAQUE_BYTES_MAX: u32          = 2_048; // Per-action cap (fits ML-KEM-1024 + framing)
const BUNDLE_REGISTRATION_ACTIONS_MAX: u32  = 8;     // Benefactor batch = 1..=8 ZKR1 actions/bundle
const BLOCK_OPAQUE_BYTES_MAX: u32           = 32_768;// 32 KiB/block: <= 27 keys/blk, <= 13.78 GB/yr
const OPAQUE_BYTE_BURN_ZAT: u64             = 80;    // ~0.00095 ZEC/key; ~950 ZEC/1M spam keys; ~30.2 ZEC/day

// --- Fixed PKI PIR table geometry (native P8 reinspiring profile: 32 MiB raw -> 160.17 MiB prepared) ---
const TABLE_ROWS_COUNT: u32                 = 4_096;
const DATA_ENTRY_BYTES: u32                 = 1_220; // digest(32) || ek(1184) || rank_index(4)
const DATA_ROW_ENTRIES_COUNT_MAX: u32       = 6;     // 7,320 B entries (89.36% fill) + 872 B strict 0x00 pad
const DATA_TABLE_ENTRIES_COUNT_MAX: u32     = 24_576;// 4,096 * 6

// --- Payment Discovery PIR (ZKD1) ---
const DISCOVERY_MAGIC: [u8; 4]              = *b"ZKD1";
const DISCOVERY_TAG_BYTES: u32              = 16;    // Truncated domain-separated SHA-256 tag
const KEM_CIPHERTEXT_BYTES: u32             = 1_088; // FIPS 203 ML-KEM-768 ciphertext
const DISCOVERY_HINT_BYTES: u32             = 12;    // Compact note/channel hint
const DISCOVERY_ACTION_BYTES: u32           = 1_120; // 4 + 16 + 1_088 + 12
const DISCOVERY_ENTRY_BYTES: u32            = 1_128; // tag(16) || kem_ct(1088) || hint(12) || h(4) || tx(4) || act(4)
const DISCOVERY_ROW_ENTRIES_COUNT_MAX: u32  = 7;     // 7,896 B entries (96.39% fill) + 296 B strict 0x00 pad
const DISCOVERY_EPOCH_BLOCKS: u32           = 32;    // Sized for ZIP 218 (32 * 330 = 10,560 <= 28,672 slots)
const ZIP218_BLOCK_ACTIONS_MAX: u32         = 330;   // OrchardProtocolBlockActionLimit
const ZIP317_DELIVERY_CHUNK_BYTES: u32      = 272;   // ZIP 317 Rev 4 delivery fee chunk size

// --- Deterministic execution, finality, and static memory bounds ---
const CONFIRMATION_DEPTH_BLOCKS: u32        = 2;     // Absorbs routine 1-block tip races
const PUBLISH_INTERVAL_BLOCKS: u32          = 4;     // Deterministic ~5 min tick @ 75s blocks; bounds CPU
const FINALITY_DEPTH_BLOCKS: u32            = 1_000; // Matches Zebra MAX_BLOCK_REORG_HEIGHT -> sealed == final
const BLOCK_STATE_RING_SLOTS_COUNT: u32     = 1_001; // FINALITY_DEPTH_BLOCKS + 1 (keeps h_common inclusive)
const PUBLICATIONS_RETAINED_COUNT: u32      = 2;     // Static ring buffer: [active, previous]
const MUTABLE_TABLES_DIFF_MAX: u32          = 2;     // Up to 2 data tables may differ across a boundary
const REPLAY_BLOCKS_PER_TICK_MAX: u32       = 256;   // Bounded recovery work per tick (>> publish interval)
const DEDUP_PROBE_STEPS_MAX: u32            = 64;    // Bounded open-addressing probe limit (keyed hash)
const QUERY_CONCURRENCY_MAX: u32            = 16;    // Bounded in-flight PIR evaluations per query host
```

### Mandatory Compile-Time Assertions

Implementations MUST enforce these compile-time invariants:

```rust
const_assert!(SHORT_RECEIVER_BYTES == RECEIVER_BYTES + DIGEST_BYTES + RANK_INDEX_BYTES);
const_assert!(REGISTRATION_ACTION_BYTES == REGISTRATION_HEADER_BYTES + KEY_BYTES);
const_assert!(REGISTRATION_ACTION_BYTES <= ACTION_OPAQUE_BYTES_MAX);
const_assert!(ML_KEM_1024_KEY_BYTES + REGISTRATION_HEADER_BYTES <= ACTION_OPAQUE_BYTES_MAX);
const_assert!(BUNDLE_REGISTRATION_ACTIONS_MAX * REGISTRATION_ACTION_BYTES <= BLOCK_OPAQUE_BYTES_MAX);
const_assert!(DATA_ENTRY_BYTES == DIGEST_BYTES + KEY_BYTES + RANK_INDEX_BYTES);
const_assert!(DATA_ROW_ENTRIES_COUNT_MAX * DATA_ENTRY_BYTES <= ROW_BYTES);
const_assert!(DATA_TABLE_ENTRIES_COUNT_MAX == TABLE_ROWS_COUNT * DATA_ROW_ENTRIES_COUNT_MAX);
const_assert!(DISCOVERY_ACTION_BYTES <= ACTION_OPAQUE_BYTES_MAX);
const_assert!(DISCOVERY_ROW_ENTRIES_COUNT_MAX * DISCOVERY_ENTRY_BYTES <= ROW_BYTES);
const_assert!(CONFIRMATION_DEPTH_BLOCKS < FINALITY_DEPTH_BLOCKS);
const_assert!(BLOCK_STATE_RING_SLOTS_COUNT == FINALITY_DEPTH_BLOCKS + 1);
const_assert!(REPLAY_BLOCKS_PER_TICK_MAX > PUBLISH_INTERVAL_BLOCKS);
const_assert!(PUBLICATIONS_RETAINED_COUNT == 2);
```

---

## Specification

### 1. Key Digest and Short PQ Receiver Format

#### 1.1 Key Digest (`digest`)

Given an ML-KEM-768 encapsulation key `ek` (`1,184` bytes) and the network's 32-byte `genesis_hash` in protocol byte order:

```text
digest = SHA-256("zcash/ironwood/registry/v1/ek\0" || genesis_hash || ek)
```

Wallets SHOULD derive distinct ML-KEM keypairs per Zcash network so raw `ek` bytes cannot be correlated across networks.

#### 1.2 Short PQ Receiver (`79` Bytes)

```text
short_pq_receiver = d(11) || pk_d(32) || digest(32) || rank_index(u32 LE, 4)
```

- **Why `rank_index` is included:** Including a 4-byte `rank_index` eliminates sorted directories, boundary indices, recent-digest tails, and multi-query scaling ceilings—reducing every lookup to **one `O(1)` PIR query forever** across up to `4.29` billion keys.
- **Confirmation UX:** A wallet MUST NOT display a short 79-byte QR until its registration transaction is mined and confirmed (recommended minimum: `10` confirmations / ~12.5 minutes for everyday use, or `FINALITY_DEPTH_BLOCKS = 1,000` for permanently engraved/printed material). Prior to confirmation, the wallet receives PQ-private payments immediately using full-key `req-pqek` payment requests (see [ZIP-XXXY](./zip-xxxy-pq-onboarding-and-benefactor-relays.md)). If an extraordinarily rare deep reorg (`> 10` and `< 1,000` blocks) shifts an unfinalized `rank_index`, any sender querying the stale rank immediately detects `SHA-256(... || ek) != digest` and fails safely with zero loss of funds.
- **No on-chain `(d, pk_d)`:** Keeping `(d, pk_d)` off-chain prevents exposing a Pallas discrete-log instance (`pk_d = [ivk] * g_d`) that a future quantum computer could invert to recover `ivk` and link diversified addresses.
- **No registry signature:** The authenticated Unified Address binds `(d, pk_d)` to `digest`. A new [ZIP 316](https://zips.z.cash/zip-0316) receiver typecode MUST be assigned so legacy wallets fail closed rather than downgrading to non-PQ encryption.

---

### 2. On-Chain Per-Action Registration (`ZKR1`) and Deterministic Parsing

Registrations are carried inside the NU9 per-Ironwood-action `vDelivery` field (`draft-valargroup-ironwood-delivery-field`: ZIP 248 `bundleType = 4`, regtest `bundleVariant = 2`, branch ID `0x3d9f4c21`, single `deliveryLen` in `1..=2,048` shared across all actions of a bundle). Each entry is hashed individually via `BLAKE2b-256("ZTxIdIrnDlvEHash", vDelivery[i])` into `ironwood_delivery_digest` (`BLAKE2b-256("ZTxIdIrnDlvrHash", compactSize(deliveryLen) || entry_hash[0..n])`).

```text
registration_action_opaque_bytes = "ZKR1"(4) || ek(1,184)   // exact deliveryLen = 1,188 bytes
```

- **One key per Ironwood action (equal `deliveryLen`):** Every action in a registration bundle shares `deliveryLen = 1,188`, fitting inside `MAX_DELIVERY_LEN = 2,048` and naturally preventing accidental mixing with payment actions (`deliveryLen = 1,120`).
- **Pruning note:** Because `draft-valargroup-ironwood-delivery-field` allows full nodes to prune `vDelivery` after validation, PKI PIR publishers syncing from genesis MUST sync from an unpruned archival node or hash-verified `Final` table snapshots.
- **Batching:** Benefactor relays batch up to `BUNDLE_REGISTRATION_ACTIONS_MAX = 8` distinct keys as `1..=8` `ZKR1` actions within a single dedicated Ironwood bundle, sorted ascending by `digest`. Publishers MUST accept unsorted bundles and process actions in strict canonical `(height, tx_index, action_index)` order.
- **Pure, bounded, non-recursive parsing (untrusted chain bytes = handled operating error, NEVER crash):**

| Condition | Required Publisher Action |
|---|---|
| Unrecognized magic (e.g., `ZKD1` payment discovery, empty, or future version before activation height) | Ignore silently |
| Magic == `"ZKR1"` and `len != REGISTRATION_ACTION_BYTES` (`1,188`) | Skip action; increment malformed counter; continue block |
| `ek` fails [FIPS 203 §7.2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=45) modulus check (any 12-bit LE coeff `>= 3,329` in `ek[0..1152]`) | Skip action; increment malformed counter; continue block |
| `digest` already present in deduplication index | Ignore duplicate (earliest canonical occurrence keeps its `rank_index`) |

- Any future registration version (`ZKR2`, e.g., ML-KEM-1024 `1,572 B`) MUST define an explicit consensus activation height so independent publishers never diverge.

---

### 3. Consensus Resource Pricing and DoS Bounds

Because ZIP 317 is conventional mempool policy rather than consensus, relying on mempool policy alone permits a colluding miner to stuff permanent PIR DRAM at zero cost.

1. **Consensus rules (scheme-agnostic on the NU9 `opaque_bytes` field):**
   - **Per-action cap:** `opaque_bytes.len() <= ACTION_OPAQUE_BYTES_MAX` (`2,048` bytes).
   - **Per-block cap:** Sum of `opaque_bytes.len()` across all actions in a block `<= BLOCK_OPAQUE_BYTES_MAX` (`32,768` bytes = `32 KiB`; fits at most `27` `ZKR1` registration actions/block = `32,076` bytes).
   - **Consensus-enforced burn (recommended):** Every action carrying `B > 0` opaque bytes burns at least `B * OPAQUE_BYTE_BURN_ZAT` (`80 zat/byte`, Network Sustainability Mechanism style) in addition to ordinary action fees. All opaque bytes are priced, including malformed or duplicate entries. *(Note: If NU9 ships without a consensus byte burn, each `ZKR1` action still incurs an Ironwood logical action fee + circuit proof, though `5,000 zat/action` alone is ~19x cheaper than `80 zat/B` against permanent PIR DRAM amplification and should be weighed explicitly.)*
2. **PIR publishers:** MUST index every valid canonical `ZKR1` action mined on-chain irrespective of extra miner fee.

#### Verified Four-Resource Bounds (75 s Block Spacing, `420,480` Blocks/Year)

| Metric | Exact Value | Calculation |
|---|---:|---|
| Honest 1-key `ZKR1` action burn (`1,188 B`) | `95,040 zat` (`~0.00095 ZEC`) | `1,188 * 80` |
| 8-action batch burn (`9,504 B`) | `95,040 zat/key` (+ shared tx overhead) | `8 * 1,188 * 80 / 8` |
| Spamming `1,000,000` fake keys (`+6.41 GiB` RAM) | **`950.4 ZEC` burned** | `1_000_000 * 95_040 zat` |
| Saturating `32 KiB/block` for 24 hours (`1,152` blks) | **`30.20 ZEC/day` burned** | `32_768 * 80 * 1_152` |
| Worst-case annual opaque chain growth | **`13.78 GB/year`** (`12.83 GiB/yr`) | `32_768 * 420_480` |
| Worst-case annual keys & PIR DRAM growth | **`11.35M keys/yr` -> `72.26 GiB/yr`** | `ceil(27 * 420_480 / 24_576) = 462 tables * 160.17 MiB` |
| PIR DRAM per registered key | **`6.67 KiB/key`** (`5.77x` vs `1,184 B`) | `160.17 MiB / 24_576` |

---

### 4. Deterministic State Machine, Finality & Recovery

#### 4.1 Single Mutable State Owner & Unconditional Tick Publication

The publisher is a single-owner deterministic state machine:

```text
Canonical Blocks (up to anchor_height) -> Valid Unique (digest, ek) -> Contiguous rank_index [0..N) -> Immutable Publication
```

- **Unconditional deterministic publication:** Let `anchor_height = tip_height - CONFIRMATION_DEPTH_BLOCKS`. A publication is emitted **unconditionally** at every height where `(anchor_height - REGISTRY_ACTIVATION_HEIGHT) % PUBLISH_INTERVAL_BLOCKS == 0`, regardless of whether new registrations arrived or a reorg occurred.
  - *Why unconditional:* Conditional publication depends on local publisher history (breaking determinism across restarts) and lets a malicious server replay an old map indefinitely. Unconditional tick publishing makes the map a pure function of canonical chain state and gives wallets a strict freshness check (`anchor_height` MUST be within one `PUBLISH_INTERVAL_BLOCKS` tick of the node's `tip - CONFIRMATION_DEPTH_BLOCKS`).
- **Mid-catch-up rule:** During startup or reorg catch-up, the publisher processes at most `REPLAY_BLOCKS_PER_TICK_MAX = 256` blocks per tick, advances `catch_up_target_height` monotonically (never lowering it below an active catch-up target or published anchor), and serves `HTTP 503` (never partial state) until caught up to the latest publication tick.

#### 4.2 Truncate-and-Replay Reorg Recovery (Fixed 44 KiB Ring Buffer)

Because canonical chain history is a prefix tree, any reorganization that removes block `h` necessarily removes every block `> h` on the displaced branch; no later duplicate on the displaced branch can survive independently.

Durable state consists strictly of:
1. An append-only store `entries[0..total_entries_count)` of `(digest, ek)` records.
2. A **fixed-size ring buffer** `block_state[BLOCK_STATE_RING_SLOTS_COUNT]` (`1,001` slots = `~44 KiB`), indexed by `height % BLOCK_STATE_RING_SLOTS_COUNT`, where each slot stores:
   ```rust
   struct BlockState {
       height: u32,
       total_entries_count: u32,
       running_hash: [u8; 32],
   }
   ```
   where `running_hash` updates on every accepted `digest`:
   ```text
   running_hash_next = SHA-256("zcash/ironwood/registry/v1/hash\0" || running_hash_prev || digest)
   ```
3. An in-memory **startup-keyed** open-addressing deduplication hash table `digest -> rank_index` using a random per-process SipHash seed, bounded probe limit `DEDUP_PROBE_STEPS_MAX = 64`, and Knuth backward-shift deletion on reorg eviction (preventing offline `ek`-grinding hash-table DoS).

**Reorg procedure at common ancestor `h_common` (`h_common >= anchor_height - FINALITY_DEPTH_BLOCKS`):**
1. Assert `block_state[h_common % BLOCK_STATE_RING_SLOTS_COUNT].height == h_common` and assert no `"final"` table would be mutated.
2. Restore `target_count = block_state[slot].total_entries_count` and `running_hash = block_state[slot].running_hash` (preserving element `h_common` inclusively).
3. For `rank_index` in `target_count..total_entries_count`: delete `entries[rank_index].digest` from the keyed dedup table.
4. Truncate `entries` to `target_count` and invalidate ring slots for heights `> h_common`.
5. Replay replacement blocks `(h_common + 1)..=anchor_height` in canonical order.

Because `FINALITY_DEPTH_BLOCKS = 1,000` equals Zebra's `MAX_BLOCK_REORG_HEIGHT`, a table whose closing height satisfies `close_height <= anchor_height - FINALITY_DEPTH_BLOCKS` is **genuinely final**—no `recovery_epoch` or `HTTP 410` machinery is required.

#### 4.3 Operator-Configured Static Startup Memory

Operators configure `data_tables_capacity_max` at process startup (e.g., `64` tables = `1.57M` keys = `~10.3 GiB` RAM, or `512` tables = `12.58M` keys = `~80.1 GiB` RAM). All PIR table buffers, the static 2-slot publication ring (`[active, previous]`, reserving `MUTABLE_TABLES_DIFF_MAX = 2` mutable staging slots = `~320 MiB` overhead for table-boundary crossings), and the `QUERY_CONCURRENCY_MAX = 16` evaluation scratch buffers are **allocated once at startup**—zero steady-state heap allocation on hot paths.

---

### 5. Fixed-Geometry PIR Storage (`/registry/v1`)

#### 5.1 PIR Scheme & Network/CPU Budget

`/registry/v1` uses the **native P8 `reinspiring` single-server PIR profile** (`4,096` rows x `8,192` bytes = `32 MiB` raw table; `160.17 MiB` prepared server memory; `45,056 B` public setup; `28,212 B` encrypted request; `10,292 B` encrypted reply -> **`38,504 B` warm lookup**).

- **Per-tick publisher CPU (incremental only):** Sealed tables are never re-hashed or re-prepared. Each 4-block tick prepares only the `<= 2` modified unsealed data tables (~1-2 s total CPU on a multi-core publisher).
- **Per-query server CPU:** One 32 MiB matrix-vector scan; `QUERY_CONCURRENCY_MAX = 16` with pre-allocated scratch buffers bounds worst-case tail latency and memory cleanly (`HTTP 429` backpressure when full).

#### 5.2 Direct-Addressed Dense Data Tables (`rank_index -> table, row, slot`)

Every entry has one exact physical address determined purely from `rank_index`:

```rust
table_index   = div_floor(rank_index, DATA_TABLE_ENTRIES_COUNT_MAX);
rank_in_table = rank_index % DATA_TABLE_ENTRIES_COUNT_MAX;
row_index     = div_floor(rank_in_table, DATA_ROW_ENTRIES_COUNT_MAX);
slot_index    = rank_in_table % DATA_ROW_ENTRIES_COUNT_MAX;
```

- **Entry layout (`1,220` bytes, self-verifying):**
  ```text
  digest(32) || ek(1184) || rank_index(u32 LE, 4)
  ```
- **Row layout (`8,192` bytes):**
  - Bytes `0..7,320`: `6` fixed `1,220`-byte slots (`slot_index` `0..6`, `89.36%` fill). Existing entries **never move** during append. Occupancy is determined solely by `total_entries_count` (no sentinel digest).
  - Bytes `7,320..8,192`: **`872` bytes of strict `0x00` padding** (and all unoccupied slots MUST be `0x00`).

#### 5.3 Map Document (`/registry/v1/map`)

Published unconditionally at every 4-block tick. Compact canonical JSON (no whitespace) whose HTTP response header `X-Map-Sha256` is the SHA-256 of the response body:
- `protocol`: `"ironwood-registry-pir-v1"`
- `profile`: `"reinspiring-two-mask-p8-g27x1-m22-dq28-r10-v1"`
- `network`, `genesis_hash`, `activation_height`
- `anchor_height`, `anchor_hash`
- `total_entries_count`, `running_hash` *(replaces separate checkpoint objects — cross-checkable every tick)*
- `tables[]`: ordered by `table_index`, each carrying `(table_index, entries_count, state: "open"|"closed"|"final", rows_sha256, public_sha256, session_id)`

`session_id` is content-addressed over `(protocol, genesis_hash, table_index, rows_sha256, public_sha256)`. Sealed (`"final"`) tables keep the same `session_id` forever.

---

### 6. Companion Payment Discovery PIR (`/discovery/v1`, Regtest POC)

A PKI registry alone does not solve note scanning when a wallet uses independent ML-KEM keypairs per address. Using the same NU9 per-Ironwood-action `opaque_bytes` field and native P8 `reinspiring` engine:

- **On-chain payment action (`ZKD1`, `1,120 B`):** `"ZKD1"(4) || tag(16) || kem_ct(1,088) || hint(12)` *(POC discriminator; a production wallet standard may pad to uniform length and omit plaintext type prefixes to reduce wallet fingerprinting).*
- **First-contact tag (binds off-chain `(d, pk_d)`):**
  ```text
  first_contact_tag = SHA-256("zcash/ironwood/discovery/v1/tag0\0" || genesis_hash || d || pk_d || ek_digest)[0..16]
  ```
- **Follow-up channel tag:**
  ```text
  channel_tag = SHA-256("zcash/ironwood/discovery/v1/tagn\0" || genesis_hash || shared_secret || counter_u64_le)[0..16]
  ```
- **Epoch table layout:** Blocks are grouped into fixed `DISCOVERY_EPOCH_BLOCKS = 32` epochs (~13.3 min at 25 s target spacing). Under ZIP 218 (`330` Ironwood actions/block), worst-case epoch traffic is `32 * 330 = 10,560` actions — well under one `32 MiB` P8 table's `28,672` slots (`4,096 x 7`, average `2.58` entries/row). Each `DiscoveryEntry` (`1,128 B`: `tag(16) || kem_ct(1,088) || hint(12) || height(4) || tx_index(4) || action_index(4)`) maps deterministically to `row = SHA-256("zcash/ironwood/discovery/v1/row\0" || genesis_hash || epoch_id_u32_le || tag)[0..2] % 4096`. Each `8,192 B` row holds up to `7` entries (`7,896 B`, `96.39%` fill) + `296 B` strict `0x00` padding, with explicit overflow counting and `1,001`-slot finality/reorg recovery.
- **Entry authentication & dummy ciphertexts:** Retrieved entries can be authenticated individually against `ironwood_delivery_digest` using `deliveryLen` and the bundle's sibling `entry_hash`es. Non-payment/dummy actions in a payment bundle MUST carry genuine ML-KEM-768 ciphertexts encapsulated to fresh throwaway keys (not uniform random bytes, which are statistically distinguishable with TVD >= 0.80 due to `q = 3,329` rounding). Hybrid note KDFs MUST bind the full `vDelivery[i]` bytes, `ephemeralKey`, and `cmx`.

---

### 7. Client Lookup Protocol & Exact Privacy Scope

#### 7.1 `O(1)` PKI Lookup Procedure (One Uniform Path)

Given an uncached short address `receiver(43) || digest(32) || rank_index(4)`:

1. Fetch `GET /registry/v1/map`. Verify canonical JSON, `X-Map-Sha256`, `genesis_hash`, `anchor_hash` against an independent chain view, and freshness (`anchor_height` within one `PUBLISH_INTERVAL_BLOCKS` tick of `tip - CONFIRMATION_DEPTH_BLOCKS`).
2. Assert `rank_index < total_entries_count` (if false, key is not yet confirmed in this tick — fail cleanly and retry after next tick).
3. Compute `(table_index, row_index, slot_index)` directly from `rank_index`.
4. Fetch `GET /registry/v1/public/{session_id}` (`45,056 B`, cached permanently for `"final"` tables).
5. Send **one** `POST /registry/v1/query` (`28,212 B` request -> `10,292 B` reply) for `(session_id, row_index)`.
6. Decrypt the `8,192`-byte row, extract `entry = row[slot_index]`, and verify:
   - All unoccupied slots (determined by `table.entries_count`) and trailing padding bytes `7,320..8,192` are `0x00`,
   - `entry.rank_index == rank_index` and `entry.digest == digest`,
   - `entry.ek` passes FIPS 203 §7.2 modulus check,
   - `SHA-256("zcash/ironwood/registry/v1/ek\0" || genesis_hash || entry.ek) == digest`.
7. On `HTTP 409` (`stale_routing`) across a 4-block publication boundary, refetch the map and retry once. Cache `(digest -> ek)` locally forever so repeat payments make **zero** PIR requests.

#### 7.2 Honest Privacy & Threat Model Scope

No cover-traffic theater is claimed where none exists; the exact guarantees are:

| Threat / Dimension | Guarantee | Explicit Limit / Mitigation |
|---|---|---|
| **Honest-but-curious PIR server** | Exact `row_index`, `slot_index`, `digest`, and `ek` are computationally hidden among all `entries_count` keys in `table_index` (up to `24,576` keys for closed/final tables). | Server observes `table_index` (the `24,576`-key registration-era bucket), client IP, and query timing. Mitigate IP/timing via Tor/mixnet and local caching; note small open tables have smaller anonymity sets until they fill. |
| **Active malicious PIR server (tampering)** | Cannot substitute a fake `ek` (full 32-byte `digest` verification catches any modification). | An active server can withhold entries (detected via stale `anchor_height` or cross-checking `running_hash` across independent publishers) or corrupt chosen rows to observe whether a client retries (`HTTP 409` / verification retry). |
| **Chain observers** | Only `ek` is published on-chain; `(d, pk_d)` is never published. | Observers see all registered `ek` values and batch timing; companion note-encryption spec MUST enforce §8.1. |

---

### 8. Registry Invariants (Normative Paired Assertions)

Every invariant is checked on **both** write/publish and load/read paths, covering positive and negative space:

| # | Invariant | Producer Check (Publisher) | Consumer Check (Query Host / Wallet) |
|---|---|---|---|
| I1 | **Contiguous unique ranks:** `0..total_entries_count` with zero gaps and zero duplicate `digest` | Ingestion & dedup table | Map table count sum == `total_entries_count` |
| I2 | **Direct-slot bijection:** Entry at `(t, r, s)` has `entry.rank_index == t*24576 + r*6 + s` | Data row build | Wallet after PIR decrypt |
| I3 | **Strict zero padding (negative space):** Every unoccupied slot (for `rank >= table.entries_count`) and bytes `7,320..8,192` MUST be `0x00` | Before `rows_sha256` | Query host on table load & wallet after PIR decrypt |
| I4 | **Digest integrity:** `SHA-256(domain \|\| genesis \|\| ek) == entry.digest` and FIPS-203 valid | Ingestion & table build | Wallet after PIR decrypt |
| I5 | **Finality monotonicity:** Once `close_height <= anchor_height - FINALITY_DEPTH_BLOCKS`, `rows_sha256` and `session_id` never change | Tick publish | Query host rejects mutation of `"final"` table |
| I6 | **Map freshness & running hash:** `running_hash` matches sequential hash of `entries[0..total_entries_count)` at `anchor_height` | Every 4-block tick | Cross-publisher comparison & wallet freshness bound |

#### 8.1 Hard Downstream Invariants for Companion PQ Note Encryption

Because `ek` is published on-chain in plaintext, the companion PQ note-encryption specification MUST enforce:
1. **First-contact discovery tags MUST bind off-chain `(d, pk_d)`** (never derivable from public `ek` alone, which would enable global first-payment surveillance).
2. **ML-KEM ciphertext anonymity (key-privacy):** Observers holding public on-chain `ek` values MUST NOT be able to test whether a ciphertext was encapsulated to a given `ek`.
3. **Context binding:** AEAD/KDF MUST bind `(receiver, ek, network, protocol_version)` and never downgrade unsupported PQ receivers to classical ECDH.

---

## 9. Deterministic Simulation ("PIR-VOPR")

The reference implementation ships a single-threaded, 64-bit-seed deterministic simulator (`crates/vopr`) asserting byte-for-byte equivalence between production publisher/query-host state machines and minimal genesis-replay reference oracles after every simulated tick:

- Random block streams (`0..27` `ZKR1` actions/block, mixed with `ZKD1` and malformed actions), invalid FIPS-203 keys, duplicates, and offline hash-collision attempts against the keyed dedup table.
- Exact boundary crossings: slot `5 -> 6`, table `24,575 -> 24,576` (verifying `MUTABLE_TABLES_DIFF_MAX = 2`), Discovery epoch `128`-block transitions, and finality transition at `FINALITY_DEPTH_BLOCKS = 1,000`.
- Reorgs of depth `1..=1,000` (+ depth `1,001` rejection), verifying `block_state` ring buffer inclusive truncation of `h_common`, `running_hash` restoration, and duplicate replay.
- Crash/restart recovery, staggered independent publishers verifying byte-identical maps and `running_hash`, `HTTP 409` retries across 4-block ticks, `HTTP 503` catch-up enforcement, and `QUERY_CONCURRENCY_MAX` backpressure.

---

## References

- [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf)
- [RFC 2119: Key words for use in RFCs to Indicate Requirement Levels](https://datatracker.ietf.org/doc/html/rfc2119)
- [TigerStyle Engineering Philosophy](https://github.com/tigerbeetle/tigerbeetle/blob/main/docs/TIGER_STYLE.md)
- [ZIP 248: Transaction Format Extensibility](https://zips.z.cash/zip-0248)
- [ZIP 316: Unified Addresses and Unified Viewing Keys](https://zips.z.cash/zip-0316)
- [ZIP 2005: Ironwood Quantum Recoverability](https://zips.z.cash/zip-2005)
- [ZIP-XXXY: Zero-ZEC PQ Onboarding and Benefactor Registration Relays](./zip-xxxy-pq-onboarding-and-benefactor-relays.md)
