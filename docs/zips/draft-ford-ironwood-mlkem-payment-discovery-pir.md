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
host" are to be interpreted as described in the companion ML-KEM-1024 Key
Registry ZIP [^pki-pir].

The notation `||` denotes byte concatenation. Fixed-width integer encodings are
little-endian unless stated otherwise. `SHA-256(x)` denotes the 32-byte SHA-256
digest of byte sequence $x$. `BLAKE2b-256(p, x)` and `BLAKE2b-512(p, x)` denote
unkeyed BLAKE2b digests of output length 32 and 64 bytes respectively with
16-byte personalization $p$.

This document defines the following terms:

Hybrid secret key

: A 32-byte network-separated secret $\underline{\mathsf{sk\_hybrid}}$ derived
  under the wallet's isolated ZIP 32 hybrid key subtree, from which ML-KEM-1024
  seeds and `ovk_hybrid` are deterministically derived.

Discovery tag

: A 32-byte (256-bit) non-zero pseudorandom tag carried in the trailing 32 bytes
  of a fixed `1,600`-byte opaque payload so that the recipient can retrieve its
  ciphertext and compact action fields privately via PIR without scanning
  compact blocks or running blind trial decapsulation.

Adaptive discovery span

: A contiguous inclusive block range
  $[\mathsf{start\_height}, \mathsf{end\_height}]$ indexed into deterministic
  bucket-row segment tables (`4k8`, `4,096` rows of `8,192` bytes, `4` entries
  per row), sealed when its total indexed action count reaches `2,048` or its
  block length reaches `3,456` (one day at 25-second spacing).

Bucket-row segment

: One `32 MiB` raw (`~160.17 MiB` prepared) native P8 `reinspiring` table
  identified by `(bucket, segment, seed)` within an adaptive discovery span.
  Every bucket contains between `1` and `8` segments; hits, misses, and dummy
  lookups emit identical query transcripts.

Discovery publisher

: Any party that derives deterministic Discovery PIR bucket-row tables
  and `/discovery/v1/map` documents from canonical Zcash blocks without
  coordinating with other publishers.


# Abstract

Adding ML-KEM-1024 post-quantum confidentiality to *Ironwood pool* note
encryption requires recipients to obtain a 1,568-byte ML-KEM-1024 ciphertext
$\underline{\mathsf{kem\_ct}}$ for each incoming payment before they can derive
the symmetric note-encryption key and decrypt `encCiphertext`. Base ML-KEM-1024
wallets that do not use PIR remain fully supported at outset via direct trial
decapsulation of `vOpaquePayloads[i][0..1568]` from fixed `1,600`-byte opaque
payloads. However, as shielded volume or per-wallet address counts grow,
downloading compact blocks and opaque payloads for every action (`1,748` bytes
per action) imposes heavy bandwidth and CPU costs—and recovering a sent note's
memo without leaking interest requires avoiding plain `GetTransaction` fetches.

This ZIP specifies Payment Discovery PIR (`ironwood-discovery-pir/v1`,
`/discovery/v1`), deterministic ML-KEM-1024 seed derivation aligned with
`ironwood-hybrid-mlkem1024-v1`, and offline seed recovery riding on the fixed
`1,600`-byte Opaque Action Payloads for Ironwood [^opaque-payloads]:

* **Trial-decryption-compatible fixed payload layout (1,600 bytes).**
  Each payment payload places the FIPS 203 ML-KEM-1024 ciphertext first,
  followed by a 32-byte prefix-free discovery tag:
  `kem_ct(1,568) || tag(32)`. Non-PIR wallets trial-decapsulate bytes
  `0..1568` directly without implementing Discovery PIR. Non-payment actions
  carry genuine throwaway ML-KEM-1024 ciphertexts plus 32 random filler bytes.
* **Self-contained 1,768-byte DiscoveryEntry (zero compact blocks, zero GetTransaction).** Each PIR slot packs the `1,600`-byte opaque payload,
  chain coordinates `(height, tx_index, action_index)`, global Ironwood
  commitment-tree position `action_pos`, and the `148`-byte compact action
  prefix (`nullifier || cmx || ephemeral_key || encCiphertext[0..52]`). Clients
  perform compact `52`-byte hybrid trial decryption locally and hand matched
  `action_pos` values to `wallet-pir` Enhance PIR (`/enhance/v1/query`, `653 B`)
  to retrieve full notes, memos, and `outCiphertext` privately—with zero
  compact-block scans and zero `GetTransaction` calls.
* **Per-tag capped 4k8 bucket-row segments plus lossless public spill.**
  Spans partition entries into exact `n_buckets` power-of-two buckets
  (`1..=64`), admit at most `K = 4` entries per tag into primary PIR tables
  (`DISCOVERY_TAG_CAP_PER_SPAN = 4`), search placement seeds `0..64` for
  collision-free packing (`<= 4` entries per row, mean load $\lambda = 0.50$,
  64-seed overflow probability $1.15 \times 10^{-19}$), pack up to `8`
  segments per bucket (`MAX_SEGMENTS = 8`, smallest-seed min-spill
  tie-breaking), and place any excess (5th+ duplicate tag or post-segment-7
  overflow) into a canonical, bounded Public Spill File (`<= 4,202,536 B`)
  served at `GET /discovery/v1/spill/{spill_sha256}` and fetched uniformly by
  every wallet whenever `spill_entries_count > 0`. Every accepted entry is
  always recoverable regardless of tag distribution, and hits, misses, and
  dummy lookups produce identical query transcripts.
* **Canonical ironwood-hybrid-mlkem1024-v1 KDF and NU9 payload commitments.**
  Uses `ZTxIdIrnPaylLeaf` / `ZTxIdIrnPaylList` (fixed `1,600` bytes, no length
  prefix) and personalizations `ZakuraIwHybKemSd`, `ZakuraIwHybOvk__`,
  `ZcashIwDlvHybCtx`, `ZcashIwDlvHybKDF`, and `ZcashIwDlvHybOck`, documenting
  both account-level derivation and optional per-diversifier derivation.
* **Independent of PKI Registry PIR.** Discovery PIR works identically whether
  senders obtain $\underline{\mathsf{ek}}$ from a full-key hybrid address /
  `req-pqek` URI (Phase 1) or from a 79-byte short PQ receiver via PKI Registry
  PIR (Phase 2) [^pki-pir].

This ZIP does not change Zcash consensus rules or the Ironwood circuit.


# Motivation

Post-quantum note confidentiality works at outset without any PIR
infrastructure: a wallet can publish its full encapsulation key in its address
and directly trial-decapsulate every on-chain ML-KEM-1024 ciphertext. Scaling
post-quantum receipt to mobile light wallets and multi-address accounts poses
four design challenges:

1. **Zero compact-block downloads and zero GetTransaction leakage.** Fetching
   `1,600`-byte opaque payloads plus `148`-byte compact actions (`1,748` bytes
   per action) imposes up to `1.99 GB/day` under ZIP 218 saturation. Even after
   a discovery match, calling `GetTransaction` reveals which exact transaction
   belongs to the wallet. Packing `action_pos` and the `148`-byte compact
   prefix directly inside each `1,768`-byte `DiscoveryEntry` eliminates both
   compact-block scanning and `GetTransaction`: wallets hand matched
   `action_pos` values to `wallet-pir` Enhance PIR (`/enhance/v1/query`),
   recover mixed-transaction ids via Transparent Txid Display PIR when needed,
   and resolve spend state/witnesses via Nullifier PIR or on-demand witness
   queries.
2. **Bounding per-tag table occupancy without dropping entries or halting.**
   An unbounded duplicate-tag flood against a single tag would exhaust an
   8-segment bucket and halt publication for every wallet. Enforcing a per-tag
   primary admission cap of `K = 4` inside `4k8` bucket-row segment tables
   (`n_buckets <= 64`, `MAX_SEEDS = 64`, `MAX_SEGMENTS = 8`) paired with a
   lossless, bounded Public Spill File (`<= 4,202,536 B`) fetched uniformly by
   all wallets whenever non-empty guarantees that publication succeeds for
   arbitrary tag distributions without losing a single payment or revealing
   whether a wallet matched a spilled tag.
3. **Adaptive sealing at 25-second block spacing.** Under ZIP 218 [^zip-0218],
   330 Ironwood actions per block can occur every 25 seconds (`3,456`
   blocks/day). Sealing spans at `2,048` indexed actions (mean load `0.50`
   entries/row on a `4,096`-row, `4`-slot table) or `3,456` blocks keeps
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
  `ZKR1` encapsulation key from [^pki-pir], and every fixed `1,600`-byte
  opaque payload, and may hold a future cryptographically relevant quantum
  computer (CRQC) capable of breaking Pallas discrete logarithms.
* A *spam or targeted-collision adversary* pays transaction fees to flood one
  discovery tag or random tags with Variant 2 actions to force bucket
  segmentation or increase span count.
* A *network reorg or copy-paste adversary* triggers reorganizations up to node
  finality depth or copies a valid `vOpaquePayloads[i]` entry into an unrelated
  transaction action.

## What this protocol guarantees

* **Private single-server retrieval:** Under the security of the native P8
  `reinspiring` PIR scheme, a query host cannot determine which of the 4,096
  rows in a `(bucket, segment)` table a client queried.
* **Uniform hit/miss transcripts with bounded uniform spill fetch:** Every
  client scans all segments in its bucket (issuing one query per segment and
  sending dummy lookups to preserve equal query counts when desired). Whenever
  a span has `spill_entries_count > 0`, every wallet fetches the canonical
  public spill file uniformly regardless of its watched tags, so hits, misses,
  and duplicate-tag floods reveal no recipient-dependent round-trip.
* **Zero GetTransaction metadata leak on matches:** Matching entries already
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
* **Availability if all archival copies of vOpaquePayloads are pruned:** If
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

## Fixed-length bundles and genuine throwaway dummies

Under [^opaque-payloads], every Variant 2 Ironwood action carries a fixed
`1,600`-byte opaque payload with no bundle-level length prefix. Because uniform
random bytes are statistically distinguishable from genuine ML-KEM-1024
ciphertexts due to compression modulo $q = 3329$, non-payment actions such as
change outputs, classical-address payments, and dummy outputs MUST carry
genuine ML-KEM-1024 ciphertexts encapsulated to fresh throwaway keys, followed
by 32 random filler bytes.

## Prefix-free uniform payloads and shared anonymity set

Aligned with [^opaque-payloads], payment payloads carry no cleartext magic
prefix: every payment entry consists solely of `kem_ct(1,568) || tag(32)`.
Placing `kem_ct` at byte offset `0` lets non-PIR wallets trial-decapsulate
`vOpaquePayloads[i][0..1568]` directly. Under the flat `5` logical-action fee
per Action of [^opaque-payloads], PIR and non-PIR payments share one exact
`1,600`-byte anonymity set. Optional `ZKR1` key registrations use
`"ZKR1"(4) || ek(1,568) || 0x00^28` [^pki-pir] inside the same fixed
`1,600`-byte slot; discovery indexers skip every `"ZKR1"`-prefixed entry
(including malformed `"ZKR1"` entries).

## Scope-salted placement and duplicate-tag preservation

Because `epoch_id` enters `zcash/ironwood/discovery/v1/place\0`, a repeated
`tag` (such as a public donation address `tag_0`) maps to unrelated buckets
and rows in each span, preventing bucket-correlation across spans. All
duplicate-tag entries are preserved in strictly non-decreasing
`(height, tx_index, action_index)` order so zero legitimate payments are
silently overwritten.


# Requirements

1. **Deterministic derivation:** A wallet restored from its seed phrase and
   network identifier MUST regenerate the exact same ML-KEM-1024 keypairs,
   `ovk_hybrid`, and discovery tags.
2. **Trial-decryption compatibility at outset:** Placing `kem_ct` at bytes
   `0..1568` MUST allow non-PIR wallets to trial-decapsulate fixed
   `1,600`-byte payloads directly.
3. **Self-contained entries:** Every `1,768`-byte `DiscoveryEntry` MUST carry
   `action_pos`, `nullifier`, `cmx`, `ephemeral_key`, and
   `encCiphertext[0..52]` so wallets execute zero compact-block scans and zero
   `GetTransaction` calls on matches.
4. **Lossless bounded bucket-row plus spill placement:** Publishers MUST place
   every valid entry into deterministic `4k8` bucket-row segment tables
   (`K = 4` per tag in primary tables, `MAX_BUCKETS = 64`, `MAX_SEEDS = 64`,
   `MAX_SEGMENTS = 8`) or the span's canonical Public Spill File
   (`<= 4,202,536 B`), preserving `entries_count == pir_entries_count + spill_entries_count`
   so publication never drops an entry or halts on adversarial tag distributions.
5. **Fail-closed untrusted I/O:** Publishers and clients MUST bound HTTP
   response sizes, verify `X-Map-Sha256`, `public_sha256`, strict `0x00` PIR
   row padding, canonical `(bucket, segment)` contiguity, and trusted chain
   freshness without panicking.
6. **Canonical ironwood-hybrid-mlkem1024-v1 KDF:** Note-key and
   outgoing-cipher-key derivation MUST bind `ZTxIdIrnPaylLeaf` (`leaf_hash`)
   and `context_hash` using the exact `ironwood-hybrid-mlkem1024-v1`
   personalizations.


# Non-requirements

* Replacing classical Ironwood note commitments, nullifiers, or zero-knowledge
  circuits.
* Requiring PKI Registry PIR [^pki-pir] or Discovery PIR to send or receive
  base ML-KEM-1024 payments (specified in [^hybrid-mlkem1024]).
* Providing consensus-enforced archival storage of `vOpaquePayloads` across
  pruned full nodes.
* Providing a multi-server PIR protocol or hiding which span IDs a wallet polls.


# Specification

## Deterministic ML-KEM-1024 keypair derivation from seed

To stay aligned with `ironwood-hybrid-mlkem1024-v1`, wallets derive the 32-byte
hybrid secret key under:

```text
RegKD("Zakura Ironwood hybrid ML-KEM-1024 note delivery", seed, 65535)
    / coin_type' / account'  ->  sk_hybrid
```

From $\underline{\mathsf{sk\_hybrid}}$, wallets derive the 64-byte FIPS 203
`(d || z)` seed and `ovk_hybrid`:

In account-level mode (the canonical base profile matching
`draft-ford-ironwood-hybrid-mlkem1024.md`, with one ML-KEM decapsulation per
account across both external and internal scopes), wallets hash the exact
32-byte $\underline{\mathsf{sk\_hybrid}}$ with no extra inputs:

$$\underline{\mathsf{kem\_seed}} = \mathsf{BLAKE2b\text{-}512}(\text{"ZakuraIwHybKemSd"},\; \underline{\mathsf{sk\_hybrid}})$$

In optional per-diversifier mode (for unlinkable diversified ML-KEM keys with
Discovery PIR), wallets use the distinct personalization `"ZakuraIwDivKemSd"`
and append each address's `(scope, diversifier_index)` where `scope` is `0`
(external) or `1` (internal), aligned with ZIP 32 / ZIP 333 [^zip-0333]:

$$\underline{\mathsf{kem\_seed\_div}} = \mathsf{BLAKE2b\text{-}512}(\text{"ZakuraIwDivKemSd"},\; \underline{\mathsf{sk\_hybrid}} \mathbin{\|} \mathsf{scope}_{\text{u8}} \mathbin{\|} \mathsf{diversifier\_index}_{\text{u32 LE}})$$

$$\underline{\mathsf{ovk\_hybrid}} = \mathsf{BLAKE2b\text{-}256}(\text{"ZakuraIwHybOvk\_\_"},\; \underline{\mathsf{sk\_hybrid}})$$

Pass `d = kem_seed[0..32]` and `z = kem_seed[32..64]` to FIPS 203
`ML-KEM.KeyGen_internal(d, z)` [^fips-203] to obtain
$(\underline{\mathsf{ek}}, \underline{\mathsf{dk}})$ (`ek = 1,568` bytes).
Wallets MUST NOT persist raw random ML-KEM keypairs without seed derivation for
any seed-recoverable address.

## On-chain opaque payload encoding (fixed `1,600` bytes)

Discovery-enabled payment actions ride in the NU9 Ironwood Variant 2 opaque
payload vector `vOpaquePayloads` [^opaque-payloads] (fixed `1,600` bytes per
Action, no bundle-level length prefix, `ZTxIdIrnPaylLeaf` / `ZTxIdIrnPaylList`
digest commitments without a list length prefix) with no cleartext type prefix:

| Offset | Field | Length (bytes) | Encoding |
| --- | --- | ---: | --- |
| `0..1568` | `kem_ct` | 1,568 | FIPS 203 ML-KEM-1024 ciphertext |
| `1568..1600` | `tag` | 32 | Non-zero 256-bit discovery tag (`DiscoveryTag`) |
| **Total** | | **1,600** | Fixed action `vOpaquePayloads[i]` length |

Every discovery publisher tracks each block's starting global Ironwood
commitment-tree size `trees.ironwood.size` and advances `action_pos` across
coinbase (including any consensus-valid ordinary Variant 2 coinbase, which is
skipped without failing block ingestion), Variant 0, Variant 2, and any
unknown future `bundleVariant` bundles (skipped while advancing `action_pos`
rather than stalling block ingestion) in strict `(tx_index, action_index)`
order. For Variant `(4, 2)` wire framing (`n * 1,600` bytes with no length
prefix), publishers and Enhance-compatible readers validate outer ZIP 248 maps
and recompute the Variant-2 `txid` commitment using `ZTxIdIrnPaylLeaf`,
`ZTxIdIrnPaylList`, and `ZTxIdIrnV2Effect`. For each non-coinbase Variant 2
action:

1. Reject any Variant 2 bundle whose action payload length is not `1,600` bytes.
2. If `vOpaquePayloads[i][0..4] == "ZKR1"`, skip the action (still advancing
   `action_pos`), even if trailing bytes or FIPS 203 coefficients are malformed.
3. Reject all-zero `tag` (ensuring no valid occupied slot can collide with an
   empty all-zero slot).
4. Extract `kem_ct`, `tag`, `(height, tx_index, action_index)`, global
   `action_pos`, `nullifier`, `cmx`, `ephemeral_key`, and
   `encCiphertext[0..52]` into a `1,768`-byte `DiscoveryEntry`.

**Sender `"ZKR1"` prefix-avoidance rule.** Because discovery indexers skip
every payload whose first 4 bytes equal `"ZKR1"` (`2^-32` probability for a
uniform ciphertext prefix), a sender constructing a payment payload MUST check
`kem_ct[0..4]` after `ML-KEM.Encaps`. If `kem_ct[0..4] == "ZKR1"`, the sender
MUST re-encapsulate with fresh randomness until `kem_ct[0..4] != "ZKR1"` before
writing the opaque payload.

## Discovery tag derivation

### First-contact tag (`tag_0`)

For the initial payment to a recipient's PQ receiver
$(\underline{\mathsf{d}}, \underline{\mathsf{pk\_d}}, \underline{\mathsf{D}})$:

$$\mathsf{tag}_0 = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/first-contact\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \underline{\mathsf{d}} \mathbin{\|} \underline{\mathsf{pk\_d}} \mathbin{\|} \underline{\mathsf{D}})$$

### Bilateral follow-up channel tag (`tag_c`)

Once a sender and recipient establish a shared 32-byte ML-KEM-1024 secret
$\underline{\mathsf{ss}}$ from a first-contact payment, subsequent payments
along that bilateral channel SHOULD use monotonic counter $c \ge 1$:

$$\mathsf{tag}_c = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/channel\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \underline{\mathsf{ss}} \mathbin{\|} c_{\text{u64 LE}})$$

### Private self-change tag (`change_tag`)

For shielded change outputs paying back to the sender's own wallet without
exposing a reusable public `tag_0`, wallets derive a dedicated change-tag key
from $\underline{\mathsf{sk\_hybrid}}$ using personalization
`"ZakuraIwChgTagKy"`:

$$\underline{\mathsf{change\_tag\_key}} = \mathsf{BLAKE2b\text{-}256}(\text{"ZakuraIwChgTagKy"},\; \underline{\mathsf{sk\_hybrid}})$$

and assign monotonic counter $k \ge 0$ to each self-change output:

$$\mathsf{change\_tag}_k = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/change\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \underline{\mathsf{change\_tag\_key}} \mathbin{\|} k_{\text{u64 LE}})$$

During seed restoration, wallets scan `change_tag_k` sequentially with a
gap-limit window (e.g., $G = 20$), advancing the window whenever a match
authenticates under the wallet's own keys.

## Adaptive count-or-day span sealing and reorganizations

A discovery publisher partitions canonical blocks from `activation_height`
onward into contiguous, non-overlapping adaptive spans indexed by zero-based
`epoch_id`:

| Parameter | Value | Meaning |
| --- | ---: | --- |
| `DISCOVERY_SPAN_ENTRIES_TARGET` | `2,048` | Indexed discovery actions sealing a span ($\lambda = 0.50$ over 4,096 rows) |
| `DISCOVERY_SPAN_BLOCKS_MAX` | `3,456` | Maximum blocks per span (1 day at 25 s spacing) |
| `DISCOVERY_SPAN_ENTRIES_HARD_MAX` | `2,377` | Hard cap (`2,048 + 330 - 1` actions in closing block) |
| `DISCOVERY_MAX_BUCKETS` | `64` | Maximum power-of-two buckets per span |
| `DISCOVERY_MAX_SEEDS` | `64` | Placement seeds searched per scope / segment (`0..64`) |
| `DISCOVERY_MAX_SEGMENTS` | `8` | Maximum segments per bucket before spilling to public spill file |
| `DISCOVERY_TAG_CAP_PER_SPAN` | `4` | Per-tag primary PIR table admission cap (`K = 4`) |
| `DISCOVERY_SPILL_BYTES_MAX` | `4,202,536` | Upper bound on one span's public spill file (`2,377 * 1,768 B`) |
| `FINALITY_DEPTH_BLOCKS` | `1,000` | Finality depth matching node rollback ceiling |

### Deterministic close-after-ingest rule

Blocks are NEVER split across two spans:

1. Block `height = activation_height` opens span `epoch_id = 0` with
   `closed = false`.
2. Each subsequent block either opens `epoch_id + 1` (if the previous span is
   closed) or extends `end_height = h`.
3. After ingesting all valid discovery actions of block `h`, set
   `closed = true` iff `entries_count >= 2,048` or
   (`entries_count > 0` and `(h - start_height + 1) >= 3,456`). Empty spans do
   NOT seal on the 1-day (`3,456`-block) timer, preventing idle chains from
   accumulating empty span descriptors indefinitely.

### Span lifecycle states

Every span descriptor's state is a pure function of
`(start_height, end_height, entries_count, anchor_height)`:

* `"open"`: unsealed (`entries_count < 2,048` and length `< 3,456`); MUST be
  the last span with `end_height == anchor_height`.
* `"closed"`: sealed and `end_height + 1,000 > anchor_height`.
* `"final"`: sealed and `end_height + 1,000 <= anchor_height` (immutable
  forever).

### Sequential commitment and reorg recovery

The publisher maintains a sequential commitment over every accepted
`1,768`-byte `DiscoveryEntry` in canonical chain order:

$$\underline{\mathsf{H}}_0 = 0^{32}, \qquad \underline{\mathsf{H}}_{k+1} = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/hash\textbackslash0"} \mathbin{\|} \underline{\mathsf{H}}_k \mathbin{\|} \mathsf{encode}(\mathsf{entry}_k))$$

A fixed 1,001-slot finality ring buffer indexed by `height mod 1001` enables
exact rollback and replay for reorganizations up to `FINALITY_DEPTH_BLOCKS`
while keeping `discovery_catching_up = true` (HTTP `503` on `/discovery/v1/*`
only, independent of `registry_catching_up` on `/registry/v1/*`) until replay
completes and all segment tables for `anchor_height = tip - 2` (3 inclusive
confirmations) are prepared. If a reorganization rolls back past
`activation_height`, the publisher resets to its pre-activation state cleanly.

Publishers and query hosts grow the span list dynamically (removing any fixed
span-count cap) using a Head + Chunks map layout (`256` descriptors per chunk)
and maintain a bounded LRU cache of prepared segment tables with off-lock
preprocessing. Multi-year span compaction into a cold v2 archive tier is noted
as future work outside this specification.

## `DiscoveryEntry` and `4k8` bucket-row segment tables

Each segment table uses the native P8 `reinspiring` `4k8` geometry:
`4,096` rows of `8,192` bytes (`33,554,432` bytes raw, `~160.17 MiB` prepared).

### `DiscoveryEntry` layout (1,768 bytes)

| Offset | Field | Length (bytes) | Encoding |
| --- | --- | ---: | --- |
| `0..1568` | `kem_ciphertext` | 1,568 | FIPS 203 ML-KEM-1024 ciphertext |
| `1568..1600` | `tag` | 32 | Non-zero 256-bit `DiscoveryTag` |
| `1600..1604` | `height` | 4 | `u32` LE block height |
| `1604..1608` | `tx_index` | 4 | `u32` LE non-coinbase transaction index |
| `1608..1612` | `action_index` | 4 | `u32` LE Ironwood action index in bundle |
| `1612..1620` | `action_pos` | 8 | `u64` LE global Ironwood note tree position |
| `1620..1652` | `nullifier` | 32 | Action input nullifier |
| `1652..1684` | `cmx` | 32 | Extracted note commitment |
| `1684..1716` | `ephemeral_key` | 32 | Ephemeral public key `ephemeralKey` |
| `1716..1768` | `enc_ciphertext_prefix` | 52 | Compact `encCiphertext[0..52]` prefix |
| **Total** | | **1,768** | Fixed slot size |

Each `8,192`-byte row holds up to **4** contiguous entries
(`4 * 1,768 = 7,072` bytes), followed by **1,120** bytes of mandatory `0x00`
padding (`7,072..8,192`). Clients MUST reject any decrypted row with non-zero
padding bytes or gaps between occupied slots.

### Scope-salted bucket-row placement

For a span with `entries_count` valid entries (in canonical
`(height, tx_index, action_index)` order):

1. If `entries_count == 0`, publish `n_buckets = 1`, `scope_seed = 0`,
   `pir_entries_count = 0`, `spill_entries_count = 0`,
   `spill_sha256 = SHA-256("")`, and `tables = []`.
2. Enforce `entries_count <= DISCOVERY_SPAN_ENTRIES_HARD_MAX (2,377)`.
3. **Per-tag admission cap (`K = 4`).** Admit the first `4` entries per
   distinct `tag` into primary PIR placement; route the 5th and subsequent
   entries for any tag directly to the canonical Public Spill File.
4. Choose `n_buckets` as the exact smallest power of two in `1..=64` such that
   `ceil(entries_count / 2,048) <= n_buckets` (`discovery_n_buckets_for(entries_count)`).
   Clients and verifiers MUST reject any descriptor whose `n_buckets` does not
   equal this exact value.
5. Define the placement hash:
   $$\mathsf{h}(\mathsf{seed}, \mathsf{tag}) = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/place\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \mathsf{epoch\_id}_{\text{LE}} \mathbin{\|} \mathsf{seed}_{\text{LE}} \mathbin{\|} \mathsf{tag})$$
   $$\mathsf{bucket} = \mathsf{u32\_LE}(h[4..8]) \bmod \mathsf{n\_buckets}, \qquad \mathsf{row} = \mathsf{u32\_LE}(h[0..4]) \bmod 4096$$
6. Search `seed` in `0..64` (smallest seed wins) for a placement of all
   primary entries where every `(bucket, row)` holds at most `4` entries. If
   found, set `scope_seed = seed` and emit one segment (`segment = 0, seed`)
   per bucket `0..n_buckets`.
7. Otherwise fix `scope_seed = 0`, partition primary entries into buckets
   under seed `0`, and inside each bucket pack up to `DISCOVERY_MAX_SEGMENTS = 8`
   segments:
   * Segment `0` uses fixed seed `0`.
   * Spill segments `1..=7` pick the smallest `seed in 0..64` that fits all
     remaining entries, or else the smallest `seed` minimizing leftover spill
     count.
   * Any entries still remaining after segment `7` move to the Public Spill
     File (never halting publication).
8. Sort all spilled entries canonically by `(tag, height, tx_index, action_index)`,
   encode contiguous `1,768`-byte `DiscoveryEntry` records (at most
   `4,202,536` bytes), and compute `spill_sha256` (`SHA-256("")` when empty).
   Enforce `entries_count == pir_entries_count + spill_entries_count`.

### Native P8 deterministic seeds and profile

Production maps report `profile = "reinspiring-two-mask-p8-g27x1-m22-dq28-r10-v1"`.
Test-only mock engines report `"mock-insecure-test-p8-v1"` and MUST be rejected
by production clients and query hosts. For the production native P8 profile,
data-independent seeds are derived as:

$$\mathsf{seed}(\mathsf{purpose}) = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/native-p8\textbackslash0"} \mathbin{\|} \text{"ironwood-discovery-pir/v1\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \mathsf{purpose})$$

with `purpose` equal to `"query-masks"` or `"packing-setup"`.

### Content-addressed segment `session_id`

Each `(bucket, segment)` table has a deterministic content-addressed identifier:

$$\mathsf{session\_id} = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/session\textbackslash0"} \mathbin{\|} \text{"ironwood-discovery-pir/v1\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \mathsf{epoch\_id}_{\text{LE}} \mathbin{\|} \mathsf{bucket}_{\text{LE}} \mathbin{\|} \mathsf{segment}_{\text{LE}} \mathbin{\|} \mathsf{seed}_{\text{LE}} \mathbin{\|} \underline{\mathsf{rows\_sha256}} \mathbin{\|} \underline{\mathsf{public\_sha256}})$$

## HTTP wire protocol (`/discovery/v1`)

Query hosts retain a static 2-slot publication ring (`[active, previous]`) and
MUST return HTTP `503 Service Unavailable` on `/discovery/v1/*` before the
first Discovery publication or while `discovery_catching_up` is set (leaving
`/registry/v1/*` unaffected).

### `GET /discovery/v1/map`

Uses a Head + Chunks representation (`MAP_CHUNK_DESCRIPTORS_MAX = 256` span
descriptors per chunk) so the map head stays bounded as spans accumulate.
Returns canonical compact JSON (`Cache-Control: no-store`,
`X-Map-Sha256: <64-char lowercase hex>`) with keys emitted in the exact order:

* `protocol`: `"ironwood-discovery-pir/v1"`
* `profile`: `"reinspiring-two-mask-p8-g27x1-m22-dq28-r10-v1"` (or
  `"mock-insecure-test-p8-v1"` in non-production tests only)
* `genesis_hash`, `activation_height`, `span_blocks_max` (`3456`),
  `span_entries_target` (`2048`)
* `anchor_height`, `anchor_hash`, `total_entries_count` (`u64`), `running_hash`
* `chunk_size` (`256`), `chunks_count`, `chunk_sha256s` (ordered by
  `chunk_id = 0, 1, ...`), `tail_chunk_id` (`u32` or `null`)
* `epochs`: inline array of span descriptors for the tail chunk (at most `256`
  entries, empty iff `chunks_count == 0`). Each descriptor emits keys in the
  exact order: `epoch_id`, `start_height`, `end_height`, `entries_count`,
  `pir_entries_count`, `spill_entries_count`, `spill_sha256`, `state`,
  `n_buckets`, `scope_seed`, and `tables` (sorted strictly by contiguous
  `(bucket, segment)`, each containing `bucket`, `segment`, `seed`,
  `entries_count`, `rows_sha256`, `public_sha256`, and `session_id`).

### `GET /discovery/v1/map/chunks/{chunk_id}`

Accepts a canonical unsigned decimal `chunk_id` (HTTP `400` otherwise) and
returns compact canonical JSON with keys in the exact order `protocol`,
`genesis_hash`, `chunk_id`, `chunk_size` (`256`), and `epochs` (up to `256`
contiguous span descriptors). Returns
`Cache-Control: public, max-age=31536000, immutable` when every span in the
chunk is `"final"`, or `Cache-Control: no-store` otherwise. Returns HTTP `404`
if `chunk_id >= chunks_count`, or HTTP `503` while `discovery_catching_up` is
set. Clients MUST verify the SHA-256 against `chunk_sha256s[chunk_id]`.

### `GET /discovery/v1/spill/{spill_sha256}`

Accepts a 64-character lowercase hex `spill_sha256` (HTTP `400` otherwise) and
returns the exact `spill_entries_count * 1,768`-byte canonical Public Spill
File (`application/octet-stream`, `Cache-Control: public, max-age=31536000, immutable`),
HTTP `409 Conflict` if unknown or evicted from the `[active, previous]` ring,
or HTTP `503` while `discovery_catching_up` is set.

### `GET /discovery/v1/setup/{session_id}`

Returns the exact `45,056`-byte native P8 public setup for `session_id`
(`Cache-Control: public, max-age=31536000, immutable`), HTTP `400` on invalid
hex, HTTP `409 Conflict` if unknown/evicted, or HTTP `503` while
`discovery_catching_up` is set.

### `POST /discovery/v1/query/{session_id}`

Accepts an exact `28,212`-byte `application/octet-stream` body
(`"ZDQ1"(4) || session_id(32) || nonce(16) || p8_query(28,160)`). Returns HTTP
`200 OK` with an exact `10,292`-byte reply echoing the 52-byte header followed
by the `10,240`-byte encrypted reply, HTTP `409` for evicted `session_id`, HTTP
`400`/`413` for malformed framing, HTTP `429` under overload, or HTTP `503`
while `discovery_catching_up` is set.

## Client scanning, Enhance PIR handoff, and canonical hybrid KDF

Given watched tags and an independently trusted chain view
$(h_{\text{tip}}, \underline{\mathsf{anchor\_hash}})$:

1. **Map and freshness verification.** Fetch `GET /discovery/v1/map` (bounded
   at `4 MiB`). Verify `X-Map-Sha256`, `profile == "reinspiring-two-mask-p8-g27x1-m22-dq28-r10-v1"`
   (rejecting test-only profiles), canonical compact JSON round-trip, span
   contiguity, exact `n_buckets == discovery_n_buckets_for(entries_count)`,
   `entries_count == pir_entries_count + spill_entries_count`,
   `(bucket, segment)` contiguity, `session_id` derivations, `genesis_hash`,
   `anchor_hash`, and freshness (`anchor_height` within one tick lag of
   `tip - 2`). Fetch any needed older chunks from
   `GET /discovery/v1/map/chunks/{chunk_id}` and verify against
   `chunk_sha256s`.
2. **Bucket-row segment queries and uniform spill fetch.** For each unscanned
   non-empty span and each watched `tag`, compute `bucket` using `scope_seed`
   and `n_buckets`. For every segment in that bucket, compute `row_index` using
   that segment's `seed`, fetch/verify the `45,056`-byte public setup, send one
   `POST /discovery/v1/query/{session_id}`, verify strict `0x00` row padding
   (`1,120` trailing bytes), and collect all entries with `entry.tag == tag`.
   Whenever `spill_entries_count > 0`, wallets MUST uniformly fetch
   `GET /discovery/v1/spill/{spill_sha256}` (bounded at `4,202,536 B`), verify
   its exact byte length, SHA-256, canonical sort order, and height bounds
   `[start_height, end_height]`, and scan it locally for watched tags. Wallets
   send dummy bucket lookups when padding query counts across spans or clients.
3. **Local compact 52-byte trial decryption (zero compact blocks).** For
   each matched `DiscoveryEntry`, decapsulate `kem_ciphertext` (`0..1568`) with
   $\underline{\mathsf{dk}}$, compute the classical note key `native_key` from
   `(ivk, ephemeral_key)`, compute the leaf hash and context hash:
   $$\mathsf{leaf\_hash} = \mathsf{BLAKE2b\text{-}256}(\text{"ZTxIdIrnPaylLeaf"},\; \mathsf{opaque\_payload})$$
   $$\mathsf{context\_hash} = \mathsf{BLAKE2b\text{-}256}(\text{"ZcashIwDlvHybCtx"},\; \text{"ironwood-hybrid-mlkem1024-v1"})$$
   $$\underline{\mathsf{note\_key}} = \mathsf{BLAKE2b\text{-}256}(\text{"ZcashIwDlvHybKDF"},\; \mathsf{native\_key} \mathbin{\|} \mathsf{ephemeral\_key} \mathbin{\|} \underline{\mathsf{ss}} \mathbin{\|} \mathsf{cmx} \mathbin{\|} \mathsf{leaf\_hash} \mathbin{\|} \mathsf{context\_hash})$$
   and trial-decrypt the embedded `52`-byte `enc_ciphertext_prefix` locally.
4. **Mandatory full 580 B Poly1305 authentication (Enhance PIR or `GetTransaction`).**
   The compact `52`-byte prefix is a fast filter only and is NOT authenticated.
   Before accepting a matched note, updating wallet balances, or advancing
   ratchet state, a wallet MUST retrieve the full `580`-byte `encCiphertext`
   (together with memo and `outCiphertext`) and verify its Poly1305
   authentication tag via *either*:
   * `wallet-pir` Enhance PIR (`/enhance/v1/query`, `653 B`) keyed by
     `entry.action_pos` (recommended private path, zero `GetTransaction`
     leakage), or
   * `GetTransaction` (when privacy against the lightwalletd/node operator is
     not required), verifying the retrieved opaque payload matches
     `ZTxIdIrnPaylList` in the transaction ID commitment.
   For mixed transparent+shielded transactions needing a display txid, use
   `wallet-pir` Transparent Txid Display PIR; on spend, resolve nullifier status
   and commitment witness via Nullifier PIR or on-demand witness fetch.
5. **Sender outgoing recovery (outCiphertext).** Using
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
to direct ML-KEM-1024 trial decapsulation over an archival full node retaining
`vOpaquePayloads`. Seed restoration initializes external and internal gap-limit
windows (e.g., $G = 20$, aligned with ZIP 333 [^zip-0333]), derives
`sk_hybrid`-rooted keypairs and `tag_0` values, scans all spans from birthday
height onward, advances gap windows on hits, and chains `tag_c` forward until
a full pass finds no new matches.


# Rationale

## Why bucket-row segments

Separate public overflow files add traffic spikes during collisions and grow
under targeted single-tag flooding. Bucket-row segment tables
(`n_buckets <= 64`, `MAX_SEEDS = 64`, `MAX_SEGMENTS = 8`) eliminate separate
public overflow downloads, keep duplicate tags intact in canonical ordinal
order, and enforce identical query counts across hits, misses, and dummy
lookups.

## Why `1,768`-byte entries and a `2,048` span target

Each `1,768`-byte `DiscoveryEntry` packs the `1,600`-byte opaque payload,
`12`-byte coordinates, `8`-byte `action_pos`, and `148`-byte compact action
prefix. Four entries fit inside one `8,192`-byte row (`4 * 1,768 = 7,072`
bytes plus `1,120` bytes of mandatory `0x00` padding), eliminating both
compact-block downloads and `GetTransaction` leakage via `wallet-pir` Enhance
PIR (`/enhance/v1/query`).

Sealing each span at `DISCOVERY_SPAN_ENTRIES_TARGET = 2,048` sets mean row load
to $\lambda = 2{,}048 / 4{,}096 = 0.50$ entries/row. Under a Poisson
approximation for uniform tags:

* $P(X \ge 5 \mid \lambda = 0.50) = 1.72 \times 10^{-4}$ per row.
* Expected overflowing rows across 4,096 rows: `0.705` rows per seed.
* Single-seed collision-free probability: $e^{-0.705} = 49.4\%$.
* Probability all `MAX_SEEDS = 64` seeds fail:
  $(1 - 0.494)^{64} = 1.15 \times 10^{-19}$.

Lowering the target from higher densities keeps almost every honest span in a
single segment (`segment = 0`) while keeping hard cap
`2,048 + 330 - 1 = 2,377` well below table capacity.

## High-volume RAM scaling trade-off

Each `4k8` ReInSPIRing table consumes `~160.17 MiB` of prepared server RAM.
Because every Ironwood discovery entry embeds a full `1,568`-byte ML-KEM-1024
ciphertext (`1,768 B` total slot), a span seals at `2,048` entries (`12.5%`
raw slot fill across `16,384` slots, `~80.1 KiB` prepared RAM per entry) to
keep 64-seed overflow negligible. Under the fixed `1,600`-byte ZIP 317 fee
policy of [^opaque-payloads] (`5 LA/action`), each payment action costs `5,000`
zatoshis under ZIP 2009 (`1,000 zat/LA`) or `25,000` zatoshis under currently
active ZIP 317 (`5,000 zat/LA`). At sustained high shielded volume (`557`
spans/day at ZIP 218 saturation, `57.02 ZEC/day` under ZIP 2009 or `285.12 ZEC/day`
under active ZIP 317), Ironwood Discovery PIR without ratcheting uses
substantially more server RAM per action than compact repeat-channel entries.
Future reductions—such as pairing a Receiver-style directory with compact
companion tables, or ratcheting repeat bilateral payments to omit `kem_ct`—and
compacting older spans into a v2 archive tier remain open optimizations outside
this draft.

## Why classical ECDH-only trial decryption is never used

Because `note_key` binds both `native_key` and `ml_kem_ss`, an ECDH-only
fallback would break harvest-now-decrypt-later security. Non-PIR wallets run
direct **ML-KEM-1024 trial decapsulation** over `vOpaquePayloads[i][0..1568]`,
while PIR wallets run Discovery PIR + Enhance PIR with zero compact blocks and
zero `GetTransaction`.


# Security Considerations

* **Untrusted inputs and streaming bounds.** Publishers MUST reject all-zero
  tags, skip `"ZKR1"`-prefixed actions without indexing them as discovery
  entries, enforce `K = 4` per-tag primary admission with lossless bounded
  spilling (`<= 4,202,536 B`), and preserve
  `entries_count == pir_entries_count + spill_entries_count`. Clients MUST
  bound HTTP reads (`4 MiB` map/chunks, `4,202,536 B` spill file, `45,056 B`
  setup, `10,292 B` query reply), verify strict `0x00` row padding (`1,120`
  trailing bytes), verify `session_id` and `spill_sha256` content hashes, and
  fail closed on any mismatch.
* **Mandatory full-ciphertext authentication.** Because `encCiphertext[0..52]`
  carries no Poly1305 tag, wallets MUST authenticate the full `580`-byte note
  via Enhance PIR (`/enhance/v1/query` by `action_pos`, recommended to avoid
  `GetTransaction` correlation) or `GetTransaction` (checking
  `ZTxIdIrnPaylList`) before accepting funds or updating wallet state.
* **Secret redaction.** Wallet implementations MUST NOT log or serialize
  `sk_hybrid`, `kem_seed`, `dk`, or `ss` in debug output.


# Deployment

This optional wallet extension requires activation of Opaque Action Payloads
for Ironwood [^opaque-payloads]. Base ML-KEM-1024 wallets using direct trial
decapsulation work immediately without Discovery PIR. Hosts MAY be co-located
with PKI Registry PIR (`/registry/v1`) and Enhance PIR (`/enhance/v1`) inside
`pir-query-server`.


# Reference implementation

The `ironwood-discovery-pir/v1` protocol, `4k8` bucket-row segment publisher,
canonical `ironwood-hybrid-mlkem1024-v1` KDF, `ironwood-shared/store`
publication store, and unified `pir-publisher` / `pir-query-server` host wiring
are implemented as Draft PRs in `valargroup/wallet-pir`:

* <https://github.com/valargroup/wallet-pir/pull/497> (`zakura-server-chain` NU9 decoding + `action_pos`)
* <https://github.com/valargroup/wallet-pir/pull/498> (`ironwood-shared` protocol + `store`)
* <https://github.com/valargroup/wallet-pir/pull/499> (`ironwood-publisher` bucket-row & PKI publisher)
* <https://github.com/valargroup/wallet-pir/pull/500> (`pir-publisher` & `pir-query-server` host integration)


# Test Vectors

The reference implementation includes deterministic test coverage for:

* Fixed `1,600`-byte `ZTxIdIrnPaylLeaf` / `ZTxIdIrnPaylList` (no length
  prefix) digest checks and `ironwood-hybrid-mlkem1024-v1` KDF / `ock'`
  outgoing recovery.
* `1,768`-byte `DiscoveryEntry` encoding/decoding, `4`-slot row packing with
  strict `1,120`-byte `0x00` padding, and `EnhancePirHandoff` field
  preservation.
* Deterministic `4k8` bucket-row placement with per-tag cap `K = 4` and
  lossless bounded Public Spill File (`n_buckets <= 64`, `MAX_SEEDS = 64`,
  `MAX_SEGMENTS = 8`, `DISCOVERY_SPAN_ENTRIES_TARGET = 2,048`,
  `DISCOVERY_SPILL_BYTES_MAX = 4,202,536 B`), duplicate-tag stress tests
  (including 33, 340, and 2,377 entries), reorg rollback/genesis-replay parity,
  and live native P8 HTTP round-trips inside `pir-query-server` verifying `404`
  on removed routes and `200 OK` on chunk/spill routes.

Frozen cross-implementation hex vectors (generated from `ironwood-shared` with
`genesis_hash = 0x10^32`, `epoch_id = 0`, `public_sha256 = 0x30^32`, and 10
entries sharing `tag = 0x55^32` at `height = 100`, `tx_index = 0..10`,
`action_index = 0`, `action_pos = 1000 + 2 * tx_index`,
`kem_ct = 0x56^1568`, `nullifier = 0x58^32`, `cmx = 0x59^32`,
`ephemeral_key = 0x5a^32`, `enc_ciphertext_prefix = 0x5b^52`):

| Field | Value |
| --- | --- |
| Placement summary | `n_buckets = 1`, `scope_seed = 0`, `seg0_seed = 0`, `pir = 4`, `spill = 6` |
| `seg0.rows_sha256` | `e890de9fa08e8b70a1ff68e36a07ee5b314dc2356f1cf044e2398b815815b930` |
| `spill_sha256` | `2ff514d9b875691bf1ee99cd4aec111b933bc99dd9d29fa4893d7354ad929256` |
| `seg0.session_id` | `f5395e650107f981c489a053b0380014a0000ba85f0e8ed6f163808522e02203` |


# Open Issues

* **Bilateral follow-up channel (`tag_c`) design hazards.** The current
  bilateral follow-up tag construction (`tag_c` chained from `ss`) remains an
  open design problem prior to standardization across five areas:
  1. *Dust-driven watched-tag inflation:* Any sender with a recipient's address
     can send small dust payments using `tag_0` to force the wallet to expand
     its watched `tag_c` set across counterparties.
  2. *Query-count leakage and per-span query budgets:* Varying the number of
     watched `tag_c` values leaks wallet activity unless wallets enforce a fixed
     per-span query budget padded with dummy queries.
  3. *Lookahead and fixed-point rescanning:* Out-of-order confirmations or
     missing intermediate payments require bounded lookahead windows and
     multi-pass fixed-point rescanning across spans.
  4. *Decrypt-gated ratcheting:* Advancing `c` only after full `580`-byte
     Poly1305 authentication (never on an unauthenticated `52`-byte prefix) is
     required to prevent spoofed tags from desynchronizing channel state.
  5. *Sender seed-restore loss of `ss`:* Because `ss` is ephemeral to the
     sender's encapsulation unless recovered from sender outgoing storage, a
     sender restoring from seed cannot recompute `tag_c` for historical
     bilateral channels without persisting or re-deriving `ss`.
* **Repeat-channel ratcheting and RAM efficiency.** Evaluate separating tag
  lookup from ciphertext fetch via a Receiver-style directory + companion table
  (or introducing a future compact repeat-channel bundle variant) to lower
  prepared server RAM at high daily volume.
* **Multi-year v2 archive tier.** Define a compact cold-tier archive format for
  compacting large numbers of `"final"` spans once map chunks grow beyond
  convenient mobile sync budgets.
* **Prefix-free 1,600-byte payment payloads vs. ZKR1 magic.** Coordinate
  with [^opaque-payloads] on reserving `"ZKR1"` with `0x00^28` trailer versus
  explicit namespace separation as future opaque payload schemes emerge.
* **ZIP 32 / ZIP 333 key-hierarchy alignment.** Finalize per-diversifier
  (`"ZakuraIwDivKemSd"`) vs. account-level (`"ZakuraIwHybKemSd"`) defaults
  and external/internal gap limits.
* **Static first-contact `tag_0` reuse and `aux` uniformity.** Multiple
  first-contact payments to the same receiver currently reuse a static 32-byte
  `tag_0` inside `aux`, which breaks the base hybrid ZIP's assumption that
  the trailing 32 auxiliary bytes are uniformly indistinguishable from random
  filler. Evaluate candidate mitigations (such as per-payment blinded or
  ephemeral discovery tags, or dedicated first-contact ratcheting derived
  from sender-supplied randomness or an oblivious counter) before
  standardization.
* **Archival retention for vOpaquePayloads and "final" spans.** Coordinate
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

[^opaque-payloads]: [Draft ZIP: Opaque Action Payloads for Ironwood](https://github.com/zcash/zips/pull/1605)

[^hybrid-mlkem1024]: [Draft ZIP: Hybrid ML-KEM-1024 Note Encryption for Ironwood](draft-ford-ironwood-hybrid-mlkem1024.md)

[^pki-pir]: [Draft ZIP: On-Chain ML-KEM-1024 Key Registry and PIR Lookup for Ironwood](draft-ford-ironwood-mlkem-pki-pir.md)
