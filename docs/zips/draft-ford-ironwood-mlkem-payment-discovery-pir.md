    ZIP: Unassigned
    Title: Private Payment Discovery PIR, Bucket-Row Segments, and Seed Recovery for Ironwood
    Owners: Ryan Quinn Ford <ryan@zcashlabs.com>
    Status: Draft
    Category: Standards / Wallet / Ecosystem
    Created: 2026-12-21
    License: MIT


# Terminology

The key words "MUST", "MUST NOT", "SHOULD", and "MAY" in this document are to
be interpreted as described in BCP 14 [^BCP14] when, and only when, they appear
in all capitals.

The terms "Mainnet" and "Testnet" are to be interpreted as described in
§ 3.12 ‘Mainnet and Testnet’ of the Zcash Protocol Specification
[^protocol-networks]. The term "network upgrade" is to be interpreted as
described in ZIP 200 [^zip-0200]. The terms "v7 transaction", "bundle type",
and "bundle variant" are to be interpreted as described in ZIP 248 [^zip-0248].
The term "*Ironwood pool*" is to be interpreted as described in ZIP 229
[^zip-0229]. The terms "opaque payload", "opaque payload bytes", and
"discovery metadata" are to be interpreted as described in the draft Opaque
Action Payloads for Ironwood ZIP [^opaque-payloads]. The terms "Ironwood
receiver", "encapsulation key", "key digest", "short PQ receiver", and "query
host" are to be interpreted as described in the companion ML-KEM-768 Key
Registry ZIP [^pki-pir].

The notation `||` denotes byte concatenation. Fixed-width integer encodings are
little-endian unless stated otherwise. `SHA-256(x)` denotes the 32-byte SHA-256
digest of byte sequence $x$. `BLAKE2b-256(p, x)` and `BLAKE2b-512(p, x)` denote
unkeyed BLAKE2b digests of output length 32 and 64 bytes respectively with
16-byte personalization $p$.

This document defines the following terms:

Hybrid secret key

: A 32-byte network-separated secret $\underline{\mathsf{sk\_hybrid}}$ derived
  under the wallet's isolated ZIP 32 hybrid key subtree, from which ML-KEM-768
  seeds and `ovk_hybrid` are deterministically derived.

Discovery tag

: A 32-byte (256-bit) non-zero pseudorandom tag carried in the trailing 32 bytes
  of a `1,120`-byte opaque payload so that the recipient can
  retrieve its ciphertext and compact action fields privately via PIR without
  scanning compact blocks or running blind trial decapsulation.

Adaptive discovery span

: A contiguous inclusive block range
  $[\mathsf{start\_height}, \mathsf{end\_height}]$ indexed into deterministic
  bucket-row segment tables (`4k8`, `4,096` rows of `8,192` bytes, `6` entries
  per row), sealed when its total indexed action count reaches `3,072` or its
  block length reaches `3,456` (one day at 25-second spacing).

Bucket-row segment

: One `32 MiB` raw (`~160.17 MiB` prepared) native P8 `reinspiring` table
  identified by `(bucket, segment, seed)` within an adaptive discovery span.
  Every bucket contains between `1` and `8` segments; hits, misses, and dummy lookups emit identical query transcripts.

Discovery publisher

: Any party that derives deterministic Discovery PIR bucket-row tables
  and `/discovery/v1/map` documents from canonical Zcash blocks without
  coordinating with other publishers.


# Abstract

Adding ML-KEM-768 post-quantum confidentiality to *Ironwood pool* note
encryption requires recipients to obtain a 1,088-byte ML-KEM-768 ciphertext
$\underline{\mathsf{kem\_ct}}$ for each incoming payment before they can derive
the symmetric note-encryption key and decrypt `encCiphertext`. Base ML-KEM-768
wallets that do not use PIR remain fully supported at outset via direct trial
decapsulation of `vOpaquePayloads[i][0..1088]` from `1,088`-byte or
`1,120`-byte opaque payloads. However, as shielded volume or per-wallet address
counts grow, downloading compact blocks and opaque payloads for every action
imposes heavy bandwidth and CPU costs—and recovering a sent note's memo without
leaking interest requires avoiding plain `GetTransaction` fetches.

This ZIP specifies Payment Discovery PIR (`ironwood-discovery-pir/v1`,
`/discovery/v1`), deterministic ML-KEM-768 seed derivation aligned with
`common-hybrid-mlkem`, and offline seed recovery riding on Opaque Action
Payloads for Ironwood [^opaque-payloads]:

* **Trial-decryption-compatible payload layout (`opaquePayloadLen = 1120`).**
  Each payment payload places the FIPS 203 ML-KEM-768 ciphertext first,
  followed by a 32-byte prefix-free discovery tag:
  `kem_ct(1088) || tag(32)`. Non-PIR wallets trial-decapsulate
  bytes `0..1088` directly—even inside mixed `1,120`-byte bundles—without
  implementing Discovery PIR. Non-payment actions carry genuine throwaway
  ML-KEM-768 ciphertexts plus 32 random filler bytes.
* **Self-contained `1,288`-byte `DiscoveryEntry` (zero compact blocks, zero
  `GetTransaction`).** Each PIR slot packs the `1,120`-byte opaque payload,
  chain coordinates `(height, tx_index, action_index)`, global Ironwood
  commitment-tree position `action_pos`, and the `148`-byte compact action
  prefix (`nullifier || cmx || ephemeral_key || encCiphertext[0..52]`). Clients
  perform compact `52`-byte hybrid trial decryption locally and hand matched
  `action_pos` values to `wallet-pir` Enhance PIR (`/enhance/v1/query`, `653 B`)
  to retrieve full notes, memos, and `outCiphertext` privately—with zero
  compact-block scans and zero `GetTransaction` calls.
* **Bucket-row `4k8` segments.**
  Spans partition entries into `n_buckets` power-of-two buckets (`1..=64`),
  search placement seeds `0..64` for collision-free packing (`<= 6` entries per
  row), and spill only colliding buckets deterministically into up to `8`
  segments (`MAX_SEGMENTS = 8`). Duplicate tags remain intact in ordinal order; `epoch_id` is mixed into
  placement; and hits, misses, and dummy lookups produce identical query counts.
* **Canonical `common-hybrid-mlkem` KDF and NU9 payload commitments.** Uses
  `ZTxIdIrnPaylLeaf` / `ZTxIdIrnPaylList` (`0..=2,048 B`) and
  `ironwood-hybrid-mlkem768-v1` personalizations (`ZakuraIwHybKemSd`,
  `ZakuraIwHybOvk__`, `ZcashIwDlvHybCtx`, `ZcashIwDlvHybKDF`,
  `ZcashIwDlvHybOck`), documenting both account-level derivation and optional
  per-diversifier derivation.
* **Independent of PKI Registry PIR.** Discovery PIR works identically whether
  senders obtain $\underline{\mathsf{ek}}$ from a full-key hybrid address /
  `req-pqek` URI (Phase 1) or from a 79-byte short PQ receiver via PKI Registry
  PIR (Phase 2) [^pki-pir].

This ZIP does not change Zcash consensus rules or the Ironwood circuit.


# Motivation

Post-quantum note confidentiality works at outset without any PIR
infrastructure: a wallet can publish its full encapsulation key in its address
and directly trial-decapsulate every on-chain ML-KEM-768 ciphertext. Scaling
post-quantum receipt to mobile light wallets and multi-address accounts poses
four design challenges:

1. **Zero compact-block downloads and zero `GetTransaction` leakage.** Fetching
   `1,120`-byte opaque payloads plus `148`-byte compact actions for every
   on-chain action imposes up to `1.45 GB/day` under ZIP 218 saturation. Even
   after a discovery match, calling `GetTransaction` reveals which exact
   transaction belongs to the wallet. Packing `action_pos` and the `148`-byte
   compact prefix directly inside each `1,288`-byte `DiscoveryEntry` eliminates
   both compact-block scanning and `GetTransaction`: wallets hand matched
   `action_pos` values to `wallet-pir` Enhance PIR (`/enhance/v1/query`),
   recover mixed-transaction ids via Transparent Txid Display PIR when needed,
   and resolve spend state/witnesses via Nullifier PIR or on-demand witness
   queries.
2. **Eliminating public overflow lists and collision metadata leakage.**
   A single-table `7`-slot overflow design forces every wallet to download a
   public overflow file that grows to `~11 MiB` under targeted single-tag
   flooding. Using `4k8` bucket-row segment tables (`n_buckets <= 64`, `MAX_SEEDS = 64`,
   `MAX_SEGMENTS = 8`), every valid entry—including duplicate tags in canonical
   order—lives inside uniform `4,096 x 8,192 B` PIR tables.
3. **Adaptive sealing at 25-second block spacing.** Under ZIP 218 [^zip-0218],
   330 Ironwood actions per block can occur every 25 seconds (`3,456`
   blocks/day). Sealing spans at `3,072` indexed actions (75% of one
   `4,096`-row table at mean load `1` entry/row) or `3,456` blocks keeps
   low-traffic overhead to one span per day while splitting cleanly under
   sustained saturation.
4. **Offline and seed-restoring wallets.** Because hybrid note encryption binds
   the ML-KEM shared secret into the note key, `encCiphertext` cannot be
   decrypted without `kem_ct`. Deterministic key derivation plus archival
   `"final"` Discovery PIR spans (or direct ML-KEM trial decapsulation over an
   archival full node) guarantee complete seed recovery.


# Threat Model

## Adversaries

* A *curious or malicious discovery query host* observes all incoming PIR
  requests, setup fetches, timing, and client IP addresses, and may attempt to
  withhold spans, replay stale maps, serve tampered rows, or induce retries.
* A *passive chain observer* archives every on-chain transaction, any public
  `ZKR1` encapsulation key from [^pki-pir], and every `opaquePayloadLen = 1120`
  opaque payload, and may hold a future cryptographically relevant quantum
  computer (CRQC) capable of breaking Pallas discrete logarithms.
* A *spam or targeted-collision adversary* pays transaction fees to flood one
  discovery tag or random tags with `opaquePayloadLen = 1120` actions to force
  bucket segmentation or increase span count.
* A *network reorg or copy-paste adversary* triggers reorganizations up to node
  finality depth or copies a valid `vOpaquePayloads[i]` entry into an unrelated
  transaction action.

## What this protocol guarantees

* **Private single-server retrieval:** Under the security of the native P8
  `reinspiring` PIR scheme, a query host cannot determine which of the 4,096
  rows in a `(bucket, segment)` table a client queried.
* **Uniform hit/miss transcripts with zero overflow list:** Every client scans
  all segments in its bucket (issuing one query per segment and sending dummy
  lookups to preserve equal query counts when desired). Hits, misses, and
  duplicate-tag floods reveal no overflow fetch and no extra round-trip.
* **Zero `GetTransaction` metadata leak on matches:** Matching entries already
  contain `action_pos`, `nullifier`, `cmx`, `ephemeral_key`, and
  `encCiphertext[0..52]`. Full note/memo/outCiphertext recovery proceeds via
  `wallet-pir` Enhance PIR (`/enhance/v1/query`, `653 B`), never raw
  `GetTransaction`.
* **Cross-span unlinkability:** Mixing `epoch_id` into the placement hash
  ensures that polling the same `tag` across different spans maps to unrelated
  buckets and row indices.
* **Deterministic cross-publisher agreement:** Independent publishers following
  canonical Zcash blocks derive byte-identical segment tables, `running_hash`
  commitments, and `session_id` values with zero coordination.

## What this protocol does not guarantee

* **Network-layer anonymity:** A query host observes client IP addresses, query
  counts, timing, and which span/segment IDs a client polls. Wallets SHOULD
  use Tor or an equivalent anonymizing transport and SHOULD batch/pad polling
  schedules.
* **Protection against an adversary holding the recipient's full public
  address:** Anyone who obtains the complete receiver
  $(\underline{\mathsf{d}}, \underline{\mathsf{pk\_d}}, \underline{\mathsf{D}})$
  can compute `tag_0` and observe first-contact actions directed to that
  address. Subsequent payments using bilateral `tag_c` ($c \ge 1$) are
  unlinkable to third parties.
* **Availability if all archival copies of `vOpaquePayloads` are pruned:** If
  every full node and archival Discovery PIR host discards historical
  `vOpaquePayloads` data, wallets that were offline throughout that window
  cannot recover the affected `kem_ct` from the chain alone.


# Privacy Implications

## First-contact tag binding

Because encapsulation keys $\underline{\mathsf{ek}}$ may be published on-chain
by [^pki-pir], deriving a first-contact tag solely from
$\underline{\mathsf{ek}}$ or $\underline{\mathsf{D}}$ would allow passive
observers to link first-contact payments to registrations. Binding the
off-chain Ironwood receiver $(\underline{\mathsf{d}}, \underline{\mathsf{pk\_d}})$
into `tag_0` prevents chain observers who lack the recipient's out-of-band
address from computing `tag_0`.

## Equal-length bundles and genuine throwaway dummies

Under [^opaque-payloads], every action in an Ironwood bundle shares one
`opaquePayloadLen`. Because uniform random bytes are statistically
distinguishable from genuine ML-KEM-768 ciphertexts due to compression modulo
$q = 3329$, non-payment actions such as change outputs or legacy outputs in a
bundle MUST carry genuine ML-KEM-768 ciphertexts encapsulated to fresh
throwaway keys, followed by 32 random filler bytes when
`opaquePayloadLen = 1120`.

## Prefix-free uniform payloads and shared anonymity set

Aligned with [^opaque-payloads], payment payloads carry no cleartext magic
prefix: every `opaquePayloadLen = 1120` entry consists solely of
`kem_ct(1088) || tag(32)`. Placing `kem_ct` at byte offset `0` lets
non-PIR wallets trial-decapsulate `vOpaquePayloads[i][0..1088]` identically
across both `1,088`-byte and `1,120`-byte bundles. Under the 500-byte fee unit
of [^opaque-payloads], `1,088` and `1,120` bytes incur the same fee (`4`
logical actions per Action), allowing PIR and non-PIR payments to share one
`1,120`-byte anonymity set. Optional `ZKR1` registrations use
`opaquePayloadLen = 1188` [^pki-pir], so discovery indexers select payment
payloads cleanly by length (`opaquePayloadLen == 1120`).

## Scope-salted placement and duplicate-tag preservation

Because `epoch_id` enters `zcash/ironwood/discovery/v1/place\0`, a repeated
`tag` (such as a public donation address `tag_0`) maps to unrelated buckets
and rows in each span, preventing bucket-correlation across spans. All
duplicate-tag entries are preserved in strictly non-decreasing
`(height, tx_index, action_index)` order so zero legitimate payments are
silently overwritten.


# Requirements

1. **Deterministic derivation:** A wallet restored from its seed phrase and
   network identifier MUST regenerate the exact same ML-KEM-768 keypairs,
   `ovk_hybrid`, and discovery tags.
2. **Trial-decryption compatibility at outset:** Placing `kem_ct` at bytes
   `0..1088` MUST allow non-PIR wallets to trial-decapsulate
   `opaquePayloadLen = 1120` payloads directly, including inside mixed bundles.
3. **Self-contained entries:** Every `1,288`-byte `DiscoveryEntry`
   MUST carry `action_pos`, `nullifier`, `cmx`, `ephemeral_key`, and
   `encCiphertext[0..52]` so wallets execute zero compact-block scans and zero
   `GetTransaction` calls on matches.
4. **Fixed bucket-row segments:** Publishers MUST place every valid entry into
   deterministic `4k8` bucket-row segment tables (`MAX_BUCKETS = 64`,
   `MAX_SEEDS = 64`, `MAX_SEGMENTS = 8`), failing closed rather than dropping
   an entry if a bucket exceeds `8` segments.
5. **Fail-closed untrusted I/O:** Publishers and clients MUST bound HTTP
   response sizes, verify `X-Map-Sha256`, `public_sha256`, strict `0x00` PIR
   row padding, canonical `(bucket, segment)` contiguity, and trusted chain
   freshness without panicking.
6. **Canonical `common-hybrid-mlkem` KDF:** Note-key and outgoing-cipher-key
   derivation MUST bind `ZTxIdIrnPaylLeaf` (`leaf_hash`) and `context_hash`
   using the exact `ironwood-hybrid-mlkem768-v1` personalizations.


# Non-requirements

* Replacing classical Ironwood note commitments, nullifiers, or zero-knowledge
  circuits.
* Requiring PKI Registry PIR [^pki-pir] or Discovery PIR to send or receive
  base ML-KEM-768 payments.
* Providing consensus-enforced archival storage of `vOpaquePayloads` across
  pruned full nodes.
* Providing a multi-server PIR protocol or hiding which span IDs a wallet polls.


# Specification

## Deterministic ML-KEM-768 keypair derivation from seed

To stay aligned with `common-hybrid-mlkem` (`ironwood-hybrid-mlkem768-v1`),
wallets derive the 64-byte FIPS 203 `(d || z)` seed and `ovk_hybrid` from the
isolated ZIP 32 hybrid secret $\underline{\mathsf{sk\_hybrid}}$:

$$\underline{\mathsf{kem\_seed}} = \mathsf{BLAKE2b\text{-}512}(\text{"ZakuraIwHybKemSd"},\; \underline{\mathsf{sk\_hybrid}} \mathbin{\|} \mathsf{scope}_{\text{u8}} \mathbin{\|} \mathsf{diversifier\_index}_{\text{u32 LE}})$$

$$\underline{\mathsf{ovk\_hybrid}} = \mathsf{BLAKE2b\text{-}256}(\text{"ZakuraIwHybOvk\_\_"},\; \underline{\mathsf{sk\_hybrid}})$$

In **account-level mode** (minimal trial-decryption cost, one ML-KEM
decapsulation per account across both external and internal scopes), wallets
set `scope = 0` and `diversifier_index = 0` (matching the base
`common-hybrid-mlkem` profile). In **optional per-diversifier mode** (for
unlinkable diversified ML-KEM keys with Discovery PIR), wallets pass each
address's `(scope, diversifier_index)` where `scope` is `0` (external) or `1`
(internal), aligned with ZIP 32 / ZIP 333 [^zip-0333].

Pass `d = kem_seed[0..32]` and `z = kem_seed[32..64]` to FIPS 203
`ML-KEM.KeyGen_internal(d, z)` [^fips-203] to obtain $(\underline{\mathsf{ek}}, \underline{\mathsf{dk}})$.
Wallets MUST NOT persist raw random ML-KEM keypairs without seed derivation for
any seed-recoverable address.

## On-chain opaque payload encoding (`opaquePayloadLen = 1120`)

Discovery-enabled payment actions ride in the NU9 Ironwood opaque payload
vector `vOpaquePayloads` [^opaque-payloads] (`0..=2,048` bytes consensus range,
`ZTxIdIrnPaylLeaf` / `ZTxIdIrnPaylList` digest commitments)
with `opaquePayloadLen = 1120` and no cleartext type prefix:

| Offset | Field | Length (bytes) | Encoding |
| --- | --- | ---: | --- |
| `0..1088` | `kem_ct` | 1,088 | FIPS 203 ML-KEM-768 ciphertext |
| `1088..1120` | `tag` | 32 | Non-zero 256-bit discovery tag (`DiscoveryTag`) |
| **Total** | | **1,120** | Exact action `vOpaquePayloads[i]` length |

Every discovery publisher tracks each block's starting global Ironwood
commitment-tree size `trees.ironwood.size` and advances `action_pos` across
coinbase, Variant 0, and Variant 2 bundles in strict `(tx_index, action_index)`
order. For each non-coinbase Variant 2 action:

1. If `len(vOpaquePayloads[i]) != 1120`, ignore the action silently (still
   advancing `action_pos`).
2. Reject all-zero `tag` (ensuring no valid occupied slot can collide with an
   empty all-zero slot).
3. Extract `kem_ct`, `tag`, `(height, tx_index, action_index)`, global
   `action_pos`, `nullifier`, `cmx`, `ephemeral_key`, and
   `encCiphertext[0..52]` into a `1,288`-byte `DiscoveryEntry`.

## Discovery tag derivation

### First-contact tag (`tag_0`)

For the initial payment to a recipient's PQ receiver
$(\underline{\mathsf{d}}, \underline{\mathsf{pk\_d}}, \underline{\mathsf{D}})$:

$$\mathsf{tag}_0 = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/first-contact\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \underline{\mathsf{d}} \mathbin{\|} \underline{\mathsf{pk\_d}} \mathbin{\|} \underline{\mathsf{D}})$$

### Bilateral follow-up channel tag (`tag_c`)

Once a sender and recipient establish a shared 32-byte ML-KEM-768 secret
$\underline{\mathsf{ss}}$ from a first-contact payment, subsequent payments
along that bilateral channel SHOULD use monotonic counter $c \ge 1$:

$$\mathsf{tag}_c = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/channel\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \underline{\mathsf{ss}} \mathbin{\|} c_{\text{u64 LE}})$$

## Adaptive count-or-day span sealing and reorganizations

A discovery publisher partitions canonical blocks from `activation_height` onward into
contiguous, non-overlapping adaptive spans indexed by zero-based `epoch_id`:

| Parameter | Value | Meaning |
| --- | ---: | --- |
| `DISCOVERY_SPAN_ENTRIES_TARGET` | `3,072` | Indexed discovery actions sealing a span (75% of 4,096 rows) |
| `DISCOVERY_SPAN_BLOCKS_MAX` | `3,456` | Maximum blocks per span (1 day at 25 s spacing) |
| `DISCOVERY_SPAN_ENTRIES_HARD_MAX` | `3,401` | Hard cap (`3,072 + 330 - 1` actions in closing block) |
| `DISCOVERY_MAX_BUCKETS` | `64` | Maximum power-of-two buckets per span |
| `DISCOVERY_MAX_SEEDS` | `64` | Placement seeds searched per scope / segment (`0..64`) |
| `DISCOVERY_MAX_SEGMENTS` | `8` | Maximum segments per bucket before failing closed |
| `FINALITY_DEPTH_BLOCKS` | `1,000` | Finality depth matching node rollback ceiling |

### Deterministic close-after-ingest rule

Blocks are NEVER split across two spans:

1. Block `height = activation_height` opens span `epoch_id = 0` with
   `closed = false`.
2. Each subsequent block either opens `epoch_id + 1` (if the previous span is
   closed) or extends `end_height = h`.
3. After ingesting all valid `1,120`-byte discovery actions of block `h`, set
   `closed = true` iff `entries_count >= 3,072` or
   `(h - start_height + 1) >= 3,456`.

### Span lifecycle states

Every span descriptor's state is a pure function of
`(start_height, end_height, entries_count, anchor_height)`:

* `"open"`: unsealed (`entries_count < 3,072` and length `< 3,456`); MUST be
  the last span with `end_height == anchor_height`.
* `"closed"`: sealed and `end_height + 1,000 > anchor_height`.
* `"final"`: sealed and `end_height + 1,000 <= anchor_height` (immutable
  forever).

### Sequential commitment and reorg recovery

The publisher maintains a sequential commitment over every accepted
`1,288`-byte `DiscoveryEntry` in canonical chain order:

$$\underline{\mathsf{H}}_0 = 0^{32}, \qquad \underline{\mathsf{H}}_{k+1} = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/hash\textbackslash0"} \mathbin{\|} \underline{\mathsf{H}}_k \mathbin{\|} \mathsf{encode}(\mathsf{entry}_k))$$

A fixed 1,001-slot finality ring buffer indexed by `height mod 1001` enables
exact rollback and replay for reorganizations up to `FINALITY_DEPTH_BLOCKS`
while keeping `catching_up = true` (HTTP `503`) until replay completes and all
segment tables for `anchor_height = tip - 2` (3 inclusive confirmations) are
prepared.

## `DiscoveryEntry` and `4k8` bucket-row segment tables

Each segment table uses the native P8 `reinspiring` `4k8` geometry:
`4,096` rows of `8,192` bytes (`33,554,432` bytes raw, `~160.17 MiB` prepared).

### `DiscoveryEntry` layout (1,288 bytes)

| Offset | Field | Length (bytes) | Encoding |
| --- | --- | ---: | --- |
| `0..1088` | `kem_ciphertext` | 1,088 | FIPS 203 ML-KEM-768 ciphertext |
| `1088..1120` | `tag` | 32 | Non-zero 256-bit `DiscoveryTag` |
| `1120..1124` | `height` | 4 | `u32` LE block height |
| `1124..1128` | `tx_index` | 4 | `u32` LE non-coinbase transaction index |
| `1128..1132` | `action_index` | 4 | `u32` LE Ironwood action index in bundle |
| `1132..1140` | `action_pos` | 8 | `u64` LE global Ironwood note tree position |
| `1140..1172` | `nullifier` | 32 | Action input nullifier |
| `1172..1204` | `cmx` | 32 | Extracted note commitment |
| `1204..1236` | `ephemeral_key` | 32 | Ephemeral public key `ephemeralKey` |
| `1236..1288` | `enc_ciphertext_prefix` | 52 | Compact `encCiphertext[0..52]` prefix |
| **Total** | | **1,288** | Fixed slot size |

Each `8,192`-byte row holds up to **6** contiguous entries
(`6 * 1,288 = 7,728` bytes), followed by **464** bytes of mandatory `0x00`
padding (`7,728..8,192`). Clients MUST reject any decrypted row with non-zero
padding bytes or gaps between occupied slots.

### Scope-salted bucket-row placement

For a span with `entries_count` valid entries:

1. If `entries_count == 0`, publish `n_buckets = 1`, `scope_seed = 0`, and
   `tables = []`.
2. Choose `n_buckets` as the smallest power of two in `1..=64` such that
   `ceil(entries_count / 4096) <= n_buckets`.
3. Define the placement hash:
   $$\mathsf{h}(\mathsf{seed}, \mathsf{tag}) = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/place\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \mathsf{epoch\_id}_{\text{LE}} \mathbin{\|} \mathsf{seed}_{\text{LE}} \mathbin{\|} \mathsf{tag})$$
   $$\mathsf{bucket} = \mathsf{u32\_LE}(h[4..8]) \bmod \mathsf{n\_buckets}, \qquad \mathsf{row} = \mathsf{u32\_LE}(h[0..4]) \bmod 4096$$
4. Search `seed` in `0..64` for a placement where every `(bucket, row)` holds
   at most `6` entries. If found, set `scope_seed = seed` and emit one segment
   (`segment = 0, seed`) per bucket `0..n_buckets`.
5. Otherwise set `scope_seed = 0`, partition entries into buckets under seed
   `0`, and inside each bucket pack entries across segments `0, 1, ...` up to
   `DISCOVERY_MAX_SEGMENTS = 8` (searching `seed in 0..64` per segment to
   minimize spill while preserving ordinal order of duplicate tags). If any
   bucket exceeds `8` segments, fail closed.

### Content-addressed segment `session_id`

Each `(bucket, segment)` table has a deterministic content-addressed identifier:

$$\mathsf{session\_id} = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/session\textbackslash0"} \mathbin{\|} \text{"ironwood-discovery-pir/v1\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \mathsf{epoch\_id}_{\text{LE}} \mathbin{\|} \mathsf{bucket}_{\text{LE}} \mathbin{\|} \mathsf{segment}_{\text{LE}} \mathbin{\|} \mathsf{seed}_{\text{LE}} \mathbin{\|} \underline{\mathsf{rows\_sha256}} \mathbin{\|} \underline{\mathsf{public\_sha256}})$$

## HTTP wire protocol (`/discovery/v1`)

Query hosts retain a static 2-slot publication ring (`[active, previous]`) and
MUST return HTTP `503 Service Unavailable` before the first publication or
while catching up after a reorganization. All entries reside inside fixed `4k8` segment tables.

### `GET /discovery/v1/map`

Returns canonical compact JSON (`Cache-Control: no-store`,
`X-Map-Sha256: <64-char lowercase hex>`) containing:

* `protocol`: `"ironwood-discovery-pir/v1"`
* `profile`: `"reinspiring-two-mask-p8-g27x1-m22-dq28-r10-v1"`
* `genesis_hash`, `activation_height`, `span_blocks_max` (`3456`),
  `span_entries_target` (`3072`)
* `anchor_height`, `anchor_hash`, `total_entries_count`, `running_hash`
* `epochs`: contiguous array of span descriptors, each containing `epoch_id`,
  `start_height`, `end_height`, `entries_count`, `state`, `n_buckets`,
  `scope_seed`, and `tables` (sorted strictly by contiguous `(bucket, segment)`,
  each containing `bucket`, `segment`, `seed`, `entries_count`, `rows_sha256`,
  `public_sha256`, and `session_id`).

### `GET /discovery/v1/setup/{session_id}`

Returns the exact `45,056`-byte native P8 public setup for `session_id`
(`Cache-Control: public, max-age=31536000, immutable`), HTTP `400` on invalid
hex, HTTP `409 Conflict` if unknown/evicted, or HTTP `503` while catching up.

### `POST /discovery/v1/query/{session_id}`

Accepts an exact `28,212`-byte `application/octet-stream` body
(`"ZDQ1"(4) || session_id(32) || nonce(16) || p8_query(28,160)`). Returns HTTP
`200 OK` with an exact `10,292`-byte reply echoing the 52-byte header followed
by the `10,240`-byte encrypted reply, HTTP `409` for evicted `session_id`, HTTP
`400`/`413` for malformed framing, HTTP `429` under overload, or HTTP `503`
while catching up.

## Client scanning, Enhance PIR handoff, and canonical hybrid KDF

Given watched tags and an independently trusted chain view
$(h_{\text{tip}}, \underline{\mathsf{anchor\_hash}})$:

1. **Map and freshness verification.** Fetch `GET /discovery/v1/map` (bounded
   at 4 MiB). Verify `X-Map-Sha256`, canonical compact JSON round-trip, span
   contiguity, `(bucket, segment)` contiguity, `session_id` derivations,
   `genesis_hash`, `anchor_hash`, and freshness (`anchor_height` within one
   tick lag of `tip - 2`).
2. **Bucket-row segment queries.** For each unscanned non-empty span and each
   watched `tag`, compute `bucket` using `scope_seed` and `n_buckets`. For
   every segment in that bucket, compute `row_index` using that segment's
   `seed`, fetch/verify the `45,056`-byte public setup, send one
   `POST /discovery/v1/query/{session_id}`, verify strict `0x00` row padding,
   and collect all entries with `entry.tag == tag`. Wallets send dummy bucket
   lookups when padding query counts across spans or clients.
3. **Local compact `52`-byte trial decryption (zero compact blocks).** For
   each matched `DiscoveryEntry`, decapsulate `kem_ciphertext` (`0..1088`) with
   $\underline{\mathsf{dk}}$, compute the classical note key `native_key` from
   `(ivk, ephemeral_key)`, compute the leaf hash and context hash using
   `common-hybrid-mlkem`:
   $$\mathsf{leaf\_hash} = \mathsf{BLAKE2b\text{-}256}(\text{"ZTxIdIrnPaylLeaf"},\; \mathsf{opaque\_payload})$$
   $$\mathsf{context\_hash} = \mathsf{BLAKE2b\text{-}256}(\text{"ZcashIwDlvHybCtx"},\; \text{"ironwood-hybrid-mlkem768-v1"})$$
   $$\underline{\mathsf{note\_key}} = \mathsf{BLAKE2b\text{-}256}(\text{"ZcashIwDlvHybKDF"},\; \mathsf{native\_key} \mathbin{\|} \mathsf{ephemeral\_key} \mathbin{\|} \underline{\mathsf{ss}} \mathbin{\|} \mathsf{cmx} \mathbin{\|} \mathsf{leaf\_hash} \mathbin{\|} \mathsf{context\_hash})$$
   and trial-decrypt the embedded `52`-byte `enc_ciphertext_prefix` locally.
4. **Private memo and `outCiphertext` retrieval (zero `GetTransaction`).** On
   a compact `52`-byte match, hand `entry.action_pos` directly to `wallet-pir`
   Enhance PIR (`/enhance/v1/query`, `653 B`) to privately retrieve the full
   encrypted note, memo, and `outCiphertext`—never calling `GetTransaction`.
   For mixed transparent+shielded transactions needing a display txid, use
   `wallet-pir` Transparent Txid Display PIR; on spend, resolve nullifier status
   and commitment witness via Nullifier PIR or on-demand witness fetch.
5. **Sender outgoing recovery (`outCiphertext`).** Using
   `ovk_hybrid = BLAKE2b-256("ZakuraIwHybOvk__", sk_hybrid)`, derive `ock'` from
   the classical `ock`, `leaf_hash`, and `context_hash`:
   $$\underline{\mathsf{ock}}' = \mathsf{BLAKE2b\text{-}256}(\text{"ZcashIwDlvHybOck"},\; \mathsf{ock} \mathbin{\|} \mathsf{leaf\_hash} \mathbin{\|} \mathsf{context\_hash})$$
   and decrypt `(pk_d || note_key)` from `outCiphertext` without decapsulating
   `kem_ct`. (Indexers retain `vOpaquePayloads` for Enhance PIR and discovery
   lookups, so `leaf_hash` stays available across sender recovery.)
6. **Follow-up chaining.** When `tag_0` or `tag_c` matches, add
   `channel_tag(ss, c + 1)` to the watched tag set and scan forward.

## Offline recovery, archival retention, and seed restoration

Once a span reaches `"final"`, its raw `32 MiB` segment tables are immutable.
Cold archival Discovery PIR hosts retain `"final"` spans on NVMe or object
storage and serve them over the identical `/discovery/v1` protocol. If no
archival Discovery PIR host holds a historical span, any wallet can fall back
to direct ML-KEM trial decapsulation over an archival full node retaining
`vOpaquePayloads`. Seed restoration initializes external and internal gap-limit
windows (e.g., $G = 20$, aligned with ZIP 333 [^zip-0333]), derives
`sk_hybrid`-rooted keypairs and `tag_0` values, scans all spans from birthday
height onward, advances gap windows on hits, and chains `tag_c` forward until
a full pass finds no new matches.


# Rationale

## Why bucket-row segments

Separate public overflow files add traffic spikes during collisions and grow
under targeted single-tag flooding. Bucket-row segment tables (`n_buckets <= 64`, `MAX_SEEDS = 64`,
`MAX_SEGMENTS = 8`) eliminate separate public overflow downloads, keep
duplicate tags intact in canonical ordinal order, and enforce identical query
counts across hits, misses, and dummy lookups.

## Why `1,288`-byte entries pair with Enhance PIR

Keeping only `kem_ct || tag || coords` forced every matching wallet to
download compact blocks (for `ephemeral_key`, `cmx`, `encCiphertext[0..52]`)
and call `GetTransaction` (for the memo and `outCiphertext`). Expanding each
slot by `156` bytes (`action_pos` + `148`-byte compact prefix) keeps the exact
same **6 slots per `8,192`-byte row** geometry
(`7,728 B + 464 B` zero pad) while eliminating both compact-block downloads
and `GetTransaction` leakage via `wallet-pir` Enhance PIR (`/enhance/v1/query`).

## High-volume RAM scaling trade-off

Each `4k8` ReInSPIRing table consumes `~160.17 MiB` of prepared server RAM.
Because every Ironwood discovery entry embeds a full `1,088`-byte ML-KEM-768
ciphertext (`1,288 B` total slot), a span seals at `3,072` entries (`~17%`
raw slot fill to keep seed-retry collisions low). At sustained high shielded
volume, Ironwood Discovery PIR without ratcheting therefore uses substantially
more server RAM per action than compact `144`-byte repeat-channel entries. Future reductions—such as pairing a Receiver-style directory with
compact companion tables, or ratcheting repeat bilateral payments to a shorter
`opaquePayloadLen`—remain open optimizations outside this draft.

## Why classical ECDH-only trial decryption is never used

Because `note_key` binds both `native_key` and `ml_kem_ss`, an ECDH-only
fallback would break harvest-now-decrypt-later security. Non-PIR wallets run
direct **ML-KEM trial decapsulation** over `vOpaquePayloads[i][0..1088]`, while
PIR wallets run Discovery PIR + Enhance PIR with zero compact blocks
and zero `GetTransaction`.


# Security Considerations

* **Untrusted inputs and streaming bounds.** Publishers MUST reject all-zero
  tags and fail closed if any bucket exceeds `8` segments. Clients MUST bound
  HTTP reads (`4 MiB` map, `45,056 B` setup, `10,292 B` query reply), verify
  strict `0x00` row padding, verify `session_id` content hashes, and fail
  closed on any mismatch.
* **No `GetTransaction` fallback on matches.** Clients using private mode MUST
  fetch full notes and memos via Enhance PIR (`/enhance/v1/query`) by
  `action_pos`, avoiding plain `GetTransaction` correlation.
* **Secret redaction.** Wallet implementations MUST NOT log or serialize
  `sk_hybrid`, `kem_seed`, `dk`, or `ss` in debug output.


# Deployment

This optional wallet extension requires activation of Opaque Action Payloads
for Ironwood [^opaque-payloads]. Base ML-KEM-768 wallets using direct trial
decapsulation work immediately without Discovery PIR. Hosts MAY be
co-located with PKI Registry PIR (`/registry/v1`) and Enhance PIR
(`/enhance/v1`) inside `pir-query-server`.


# Reference implementation

The `ironwood-discovery-pir/v1` protocol, `4k8` bucket-row segment
publisher, canonical `common-hybrid-mlkem` KDF, `ironwood-shared/store`
publication store, and unified `pir-publisher` / `pir-query-server` host wiring
are implemented as Draft PRs in `valargroup/wallet-pir`:

* <https://github.com/valargroup/wallet-pir/pull/497> (`zakura-server-chain` NU9 decoding + `action_pos`)
* <https://github.com/valargroup/wallet-pir/pull/498> (`ironwood-shared` protocol + `store`)
* <https://github.com/valargroup/wallet-pir/pull/499> (`ironwood-publisher` bucket-row & PKI publisher)
* <https://github.com/valargroup/wallet-pir/pull/500> (`pir-publisher` & `pir-query-server` host integration)


# Test Vectors

The reference implementation includes deterministic test coverage for:

* `ZTxIdIrnPaylLeaf` / `ZTxIdIrnPaylList` digest checks and
  `common-hybrid-mlkem` KDF / `ock'` outgoing recovery.
* `1,288`-byte `DiscoveryEntry` encoding/decoding, `6`-slot row packing with
  strict `464`-byte `0x00` padding, and `EnhancePirHandoff` field preservation.
* Deterministic `4k8` bucket-row placement (`n_buckets <= 64`,
  `MAX_SEEDS = 64`, `MAX_SEGMENTS = 8`), forced `6 + 2 = 8` duplicate-tag
  segment spilling, reorg rollback/genesis-replay parity, and live native P8
  HTTP round-trips inside `pir-query-server` verifying `404` on removed routes.


# Open Issues

* **Repeat-channel ratcheting and RAM efficiency.** Evaluate shrinking
  repeat bilateral payments below `1,120` bytes (or separating tag lookup from
  ciphertext fetch via a Receiver-style directory + companion table) to lower
  prepared server RAM at high daily volume.
* **Prefix-free `opaquePayloadLen = 1120` vs. explicit namespace prefix.**
  Coordinate with [^opaque-payloads] on whether length-based selection remains
  preferred as future opaque payload schemes emerge.
* **ZIP 32 / ZIP 333 key-hierarchy alignment.** Finalize per-diversifier vs.
  account-level `ZakuraIwHybKemSd` defaults and external/internal gap limits.
* **Archival retention for `vOpaquePayloads` and `"final"` spans.** Coordinate
  minimum retention windows for indexers and cold-tier archival Discovery PIR
  hosts.


# References

[^BCP14]: [Information on BCP 14 — "RFC 2119: Key words for use in RFCs to Indicate Requirement Levels" and "RFC 8174: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words"](https://www.rfc-editor.org/info/bcp14)

[^protocol-networks]: [Zcash Protocol Specification. Section 3.12: Mainnet and Testnet](protocol/protocol.pdf#networks)

[^fips-203]: [NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard. August 2024.](https://doi.org/10.6028/NIST.FIPS.203)

[^zip-0200]: [ZIP 200: Network Upgrade Mechanism](zip-0200.rst)

[^zip-0218]: [ZIP 218: 25-second Block Target Spacing](zip-0218.md)

[^zip-0229]: [ZIP 229: Version 6 Transaction Format](zip-0229.md)

[^zip-0248]: [ZIP 248: Extensible Transaction Format](zip-0248.rst)

[^zip-0333]: [ZIP 333: Account-Level Receiver Discovery](zip-0333.md)

[^opaque-payloads]: [Draft ZIP: Opaque Action Payloads for Ironwood](https://github.com/valargroup/zips/blob/roman/mac/claude/ironwood-delivery-zip/zips/draft-valargroup-ironwood-delivery-field.md)

[^pki-pir]: [Draft ZIP: On-Chain ML-KEM-768 Key Registry and PIR Lookup for Ironwood](draft-ford-ironwood-mlkem-pki-pir.md)

[^pq-onboarding]: [Draft ZIP: Zero-Balance Post-Quantum Onboarding and Self-Funded Key Registration](draft-ford-pq-onboarding.md)
