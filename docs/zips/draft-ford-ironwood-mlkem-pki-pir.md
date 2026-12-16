    ZIP: Unassigned
    Title: On-Chain ML-KEM-768 Key Registry and PIR Lookup for Ironwood
    Owners: Ryan Quinn Ford <ryan@zcashlabs.com>
    Status: Draft
    Category: Standards / Wallet / Ecosystem
    Created: 2026-12-15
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
[^zip-0229]. The terms "Ironwood delivery bundle", "delivery entry", and
"delivery bytes" are to be interpreted as described in the draft Ironwood
Opaque Delivery Field ZIP [^ironwood-delivery].

The notation `||` denotes byte concatenation. For non-negative integers $a$
and $b > 0$, $\lfloor a / b \rfloor$ denotes integer floor division and
$a \bmod b$ denotes the remainder. Fixed-width integer encodings are
little-endian unless stated otherwise. `SHA-256(x)` denotes the 32-byte
SHA-256 digest of byte sequence $x$.

This document defines the following terms:

Ironwood receiver

: The 43-byte canonical Ironwood shielded receiver
  $\underline{\mathsf{d}} \mathbin{\|} \underline{\mathsf{pk_d}}$, consisting
  of an 11-byte diversifier and a 32-byte diversified transmission key as
  defined for the Orchard protocol in § 5.6.4.2 of the Zcash Protocol
  Specification [^protocol-orchard-addr].

Encapsulation key

: A 1,184-byte ML-KEM-768 public encapsulation key $\underline{\mathsf{ek}}$
  conforming to FIPS 203 [^fips-203], including the § 7.2 input validation
  check that every 12-bit coefficient of $\hat{t}$ is strictly less than
  $q = 3329$.

Key digest

: The 32-byte network-separated commitment
  $\underline{\mathsf{D}} = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/registry/v1/ek\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \underline{\mathsf{ek}})$.

Canonical rank

: The zero-based 32-bit unsigned integer $\mathsf{rank\_index}$ assigned to
  each distinct valid encapsulation key in earliest canonical blockchain
  appearance order $(\mathsf{height}, \mathsf{tx\_index}, \mathsf{action\_index})$.

Short PQ receiver

: A 79-byte receiver payload
  $\underline{\mathsf{d}} \mathbin{\|} \underline{\mathsf{pk_d}} \mathbin{\|} \underline{\mathsf{D}} \mathbin{\|} \mathsf{rank\_index}$,
  carrying the classical Ironwood receiver off-chain together with the key
  digest and canonical rank needed for private retrieval of
  $\underline{\mathsf{ek}}$.

Registry publisher

: Any party that derives deterministic PIR tables and map documents from
  canonical Zcash blocks without coordinating with other publishers.

Query host

: An HTTP server serving prepared PIR tables, public setup parameters, and
  map documents under `/registry/v1` (and optionally `/discovery/v1`).

Companion onboarding specification

: The companion draft ZIP specifying zero-balance payment requests
  (`req-pqek`), sweepable payment links, and non-custodial benefactor
  registration relays [^pq-onboarding].


# Abstract

Adding post-quantum note confidentiality to the *Ironwood pool* with
ML-KEM-768 requires senders to obtain a 1,184-byte encapsulation key
$\underline{\mathsf{ek}}$ for each recipient. Embedding $\underline{\mathsf{ek}}$
directly in every static QR code expands a 43-byte Ironwood receiver by roughly
28 times. Storing keys in an off-chain directory solves address size only by
introducing a trusted singleton writer or an external consensus protocol, and
plain key lookups reveal whom a sender intends to pay.

This ZIP specifies a deterministic, chain-derived public key registry and
single-server Private Information Retrieval (PIR) lookup protocol
(`/registry/v1`) riding on the NU9 Ironwood delivery field [^ironwood-delivery]:

* **Chain-derived `ek`-only publication (`ZKR1`).** Registration actions carry
  only `"ZKR1" || ek` (1,188 bytes) inside an Ironwood delivery bundle.
  Ironwood receivers $(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}})$ are
  never published on-chain. Every independent publisher deterministically
  maps canonical blocks to byte-identical PIR tables.
* **Direct-addressed $O(1)$ PIR retrieval.** A 79-byte short PQ receiver
  carries a 4-byte $\mathsf{rank\_index}$ alongside the 32-byte key digest
  $\underline{\mathsf{D}}$. Senders compute the exact `(table, row, slot)`
  coordinates locally, execute a single native P8 PIR query (38,504 bytes on
  the wire), and authenticate the returned key against $\underline{\mathsf{D}}$.
  There is no sorted directory, boundary index, or multi-level lookup cliff.
* **Finality-aligned sealing.** Tables become immutable once their closing
  block is at least 1,000 blocks below the publication anchor, matching the
  finality depth of current Zcash full nodes and permitting permanent client
  caching of public setup material for finalized tables.
* **Companion Payment Discovery PIR (`ZKD1`, `/discovery/v1`).** To support
  end-to-end private note discovery without trial-decapsulating every on-chain
  output against independent per-address ML-KEM keys, this ZIP also specifies
  an adaptive count-or-day span discovery PIR profile (sealing at 10,000
  entries or 3,456 blocks, i.e., one day at 25-second spacing, sized for the
  ZIP 218 block action limit [^zip-0218]).

This ZIP does not change Zcash consensus rules, the Ironwood circuit, or note
commitments. Receiving post-quantum private payments prior to on-chain key
registration is specified in the companion onboarding ZIP [^pq-onboarding].


# Motivation

An adversary capable of computing discrete logarithms on the Pallas curve
(such as a future quantum computer) who learns one of a recipient's Ironwood
addresses can recover the incoming viewing key behind it and retroactively
decrypt every ECDH-only note sent to any diversified address under that key.
ZIP 2005 [^zip-2005] provides quantum recoverability of funds, but does not
protect note confidentiality against such an adversary.

Deriving note encryption keys from a hybrid of ECDH and ML-KEM-768 [^fips-203]
addresses harvest-now-decrypt-later confidentiality, and the Ironwood Opaque
Delivery Field ZIP [^ironwood-delivery] provides a per-action delivery entry
(`vDelivery`, up to 2,048 bytes) for carrying KEM ciphertexts without fixing a
scheme in consensus. Using standard (non-diversified) ML-KEM-768 avoids
non-standardized lattice modifications, but introduces two ecosystem problems:

1. **Key distribution without inflating static addresses or introducing a
   trusted directory.** A static QR code carrying a 1,184-byte ML-KEM-768
   encapsulation key exceeds practical scan density for printed signage and
   constrained mobile cameras. An off-chain key-value directory forces either
   a single authoritative operator (which creates censorship and availability
   single points of failure) or an external consensus layer to agree on key
   ordering. Using canonical Zcash blocks as the sole write log lets any number
   of independent publishers derive identical PIR databases.
2. **Private lookup without linear downloads or directory complexity.**
   Fetching keys in plaintext (`GET /key/{digest}`) reveals payment recipients
   to the directory host. Downloading the full registry (~1.18 GB per million
   keys) is prohibitive for mobile wallets. Placing a 4-byte canonical rank in
   the short receiver eliminates sorted PIR directories altogether: every
   lookup takes exactly one 32 MiB table query regardless of total registry
   size, up to $2^{32}$ registered keys.
3. **Private payment discovery under independent keys.** Standard ML-KEM does
   not support key diversification; a wallet with hundreds of unlinkable
   addresses would otherwise run hundreds of decapsulations per on-chain
   action. Indexing delivery entries by discovery tag in adaptive count-or-day
   PIR spans lets recipients discover first-contact and follow-up ciphertexts
   privately without scanning every output with every secret key.


# Threat Model

## Adversaries

* A *future discrete-logarithm adversary* archives the blockchain today, learns
  one or more recipient addresses, and later computes discrete logarithms on
  Pallas.
* A *passive chain observer* sees every on-chain transaction, including all
  `ZKR1` registration entries and `ZKD1` delivery entries.
* An *honest-but-curious query host* follows `/registry/v1` and `/discovery/v1`
  correctly while attempting to infer which encapsulation key or discovery tag
  a client requested.
* An *active malicious query host* may serve stale maps, withhold newly
  registered keys, alter table rows or padding, or corrupt selected rows to
  observe whether a client retries.
* A *spam adversary* submits large numbers of valid or invalid `ZKR1` entries
  on-chain to bloat archival storage or force permanent PIR server memory
  growth.

## What this protocol guarantees

* **Key authenticity.** A malicious query host cannot substitute a different
  encapsulation key for an authenticated short PQ receiver: the client checks
  the full 32-byte digest $\underline{\mathsf{D}}$ over the returned key.
* **No on-chain classical receiver disclosure.** Publishing only
  $\underline{\mathsf{ek}}$ keeps $(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}})$
  off-chain, so the public registry never exposes a Pallas discrete-logarithm
  instance from which a future quantum adversary could recover an incoming
  viewing key, nor a harvestable list of payable addresses to dust.
* **Per-table query privacy.** Under the cryptographic security of the native
  P8 `reinspiring` PIR scheme, an honest-but-curious query host does not learn
  which row, slot, digest, or key within `table_index` was retrieved.
* **Cross-publisher verifiability.** Two honest publishers anchored at the same
  canonical block produce byte-identical tables, `rows_sha256` digests,
  `running_hash` commitments, and `session_id` values.

## What this protocol does not guarantee

* **Table-bucket hiding.** A query host observes `table_index` (the
  24,576-key registration-era bucket), client IP address, and query timing.
  An open table with few registrations offers a correspondingly small anonymity
  set until it fills.
* **Completeness without chain verification.** A single malicious query host
  can withhold recent keys by serving an old map or omitting entries; clients
  detect stale maps by checking `anchor_height` and `anchor_hash` against an
  independent chain view, and detect omission by cross-checking `running_hash`
  across independent publishers.
* **Resistance to active corruption-and-retry probing.** A malicious host can
  corrupt chosen rows and observe whether a client issues a retry or abandons
  the lookup.
* **Consensus-level resistance to permanent PIR DRAM spam.** Consensus does
  not inspect `vDelivery` contents [^ironwood-delivery]. Spam resistance relies
  on transaction fees and any companion resource pricing policy (see
  [Permanent PIR memory amplification]).


# Privacy Implications

## Separation of `ek` from `(d, pk_d)`

Because only $\underline{\mathsf{ek}}$ is published on-chain, a chain observer
scraping the registry cannot derive any recipient's Ironwood receiver
$(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}})$ or associate a
registration with a classical address. However, reusing one
$\underline{\mathsf{ek}}$ across multiple short PQ receivers links those
receivers to anyone who encounters two of them (via identical
$\underline{\mathsf{D}}$ and $\mathsf{rank\_index}$). Unlinkable addresses
require independent ML-KEM-768 keypairs and separate registrations.

## First-contact discovery tags

Because $\underline{\mathsf{ek}}$ is public on-chain, deriving a first-contact
discovery tag from $\underline{\mathsf{ek}}$ alone would allow any chain
observer to link first payments to registered keys globally. This specification
therefore requires first-contact discovery tags to bind the off-chain Ironwood
receiver $(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}})$ in addition to
$\underline{\mathsf{D}}$. A passive observer who sees only the on-chain
registry cannot compute first-contact tags. Anyone who has been given the
recipient's full public address can still compute the first-contact tag for
that address; reusing a public donation address therefore allows holders of
that address to recognize first contacts to it.

## Registration transaction isolation

As noted in the Ironwood Opaque Delivery Field ZIP [^ironwood-delivery],
delivery bytes are public and distinct `deliveryLen` values or cleartext
prefixes fingerprint transactions. A `ZKR1` registration action is
intentionally public, whereas payment actions are private. Mixing a `ZKR1`
registration action into a payment transaction would link the payment directly
to the registered key. Wallets MUST NOT include a `ZKR1` registration action
in a transaction that pays the registrant or spends notes linked to the
registrant (see [^pq-onboarding]).

## Network metadata and reaction attacks

Query hosts observe client network identity and request timing. Wallets SHOULD
route PIR queries over an anonymizing transport (such as Tor) and cache
verified $(\underline{\mathsf{D}} \mapsto \underline{\mathsf{ek}})$ pairs
locally so repeat payments issue zero PIR requests. For Payment Discovery PIR,
an attacker who knows a recipient's address can create actions carrying its
first-contact tag to trigger wallet queries; wallets SHOULD therefore query
discovery epochs on a fixed schedule independent of observed traffic.

## Cleartext `ZKD1` prefix in the discovery profile

The `ZKD1` 4-byte prefix specified in [Companion Payment Discovery PIR] allows
an indexer to distinguish discovery entries cleanly in a proof-of-concept
deployment, but violates the general wallet guidance against public type codes
in delivery bytes [^ironwood-delivery]. A production wallet standard SHOULD
eliminate the cleartext prefix by adopting a uniform bundle `deliveryLen` and
genuine throwaway ML-KEM-768 ciphertexts for non-payment outputs (see
[Open Issues]).


# Requirements

* Any independent publisher syncing canonical Zcash blocks from activation MUST
  produce byte-identical PIR tables, `rows_sha256` digests, `running_hash`
  values, and `session_id` identifiers for a given canonical anchor height.
* On-chain key registrations MUST NOT publish $(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}})$
  and MUST NOT require a consensus change beyond the NU9 Ironwood delivery
  field [^ironwood-delivery].
* Resolving an uncached short PQ receiver MUST require exactly one PIR query
  independent of total registry size (up to $2^{32}$ keys).
* A client MUST authenticate every retrieved encapsulation key against the
  32-byte digest in the recipient's address and reject tampered rows, non-zero
  padding, or stale maps fail-closed.
* Once a table has crossed the finality boundary, its contents and `session_id`
  MUST NOT change, permitting permanent client caching of its public setup.
* Companion Payment Discovery PIR epochs MUST fit worst-case ZIP 218 block
  throughput (330 Ironwood actions per block [^zip-0218]) within a single
  32 MiB PIR table.


# Non-requirements

* Defining a consensus rule that inspects `vDelivery` contents or enforces
  ML-KEM validity in full-node block validation.
* Specifying the full hybrid note-encryption AEAD, outgoing viewing key
  recovery format, or ZIP 316 Unified Address typecode assignment (listed in
  [Open Issues]).
* Specifying zero-balance onboarding URIs (`req-pqek`), sweepable gift links,
  or benefactor relay intake (specified in [^pq-onboarding]).
* Prescribing internal publisher data structures, programming languages, or
  memory-allocation strategies beyond deterministic externally observable
  behavior.


# Specification

## Key digest and short PQ receiver

Let $\underline{\mathsf{genesis\_hash}}$ be the 32-byte genesis block hash of
the active Zcash network in protocol byte order, and let
$\underline{\mathsf{ek}}$ be a 1,184-byte ML-KEM-768 encapsulation key passing
FIPS 203 § 7.2 input validation [^fips-203].

The 32-byte key digest is:

$$\underline{\mathsf{D}} = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/registry/v1/ek\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \underline{\mathsf{ek}})$$

Wallets SHOULD derive distinct ML-KEM-768 keypairs per network so that raw
$\underline{\mathsf{ek}}$ bytes are not correlated across Mainnet and Testnet.

The 79-byte short PQ receiver payload is:

| Bytes | Field | Type | Description |
|------:|-------|------|-------------|
| 11 | `d` | `byte[11]` | Ironwood receiver diversifier. |
| 32 | `pk_d` | `byte[32]` | Ironwood diversified transmission key. |
| 32 | `digest` | `byte[32]` | Network-separated SHA-256 key digest $\underline{\mathsf{D}}$. |
| 4 | `rank_index` | `u32` (LE) | Canonical zero-based registry rank of $\underline{\mathsf{ek}}$. |

Short PQ receivers MUST be carried under a dedicated ZIP 316 Unified Address
receiver typecode (TBD; see [Open Issues]) so legacy wallets fail closed rather
than downgrading to ECDH-only encryption.

A wallet MUST NOT present a short PQ receiver containing `rank_index` until its
registration transaction has reached sufficient confirmations on the canonical
chain and the wallet has verified its key via a self-lookup against
`/registry/v1` (see [^pq-onboarding]).

## On-chain registration encoding (`ZKR1`)

Key registrations are carried in non-coinbase NU9 Ironwood delivery bundles
[^ironwood-delivery] (`bundleType = 4`, regtest placeholder `bundleVariant = 2`,
branch ID `0x3d9f4c21`) with `deliveryLen = 1188`. Each delivery entry in a
registration bundle encodes one key:

| Bytes | Field | Value / Type | Description |
|------:|-------|--------------|-------------|
| 4 | `magic` | `0x5A 0x4B 0x52 0x31` | ASCII `"ZKR1"`. |
| 1,184 | `ek` | `byte[1184]` | ML-KEM-768 encapsulation key. |

Because an Ironwood delivery bundle enforces one `deliveryLen` across all of
its actions [^ironwood-delivery], a batch registration transaction carries
$1 \le k \le 8$ `ZKR1` actions in a single dedicated bundle (with keys SHOULD
be sorted in ascending lexicographical order of $\underline{\mathsf{D}}$ to
avoid leaking submission arrival order).

Publishers scan every non-coinbase Ironwood delivery bundle starting at
`activation_height` in canonical `(height, tx_index, action_index)` order and
apply the following deterministic rules to each delivery entry `vDelivery[i]`:

1. If `vDelivery[i]` has fewer than 4 bytes or its first 4 bytes do not equal
   `"ZKR1"`, ignore it silently.
2. If its first 4 bytes equal `"ZKR1"` and its length is not `1188`, skip it
   and continue processing the block.
3. Validate `ek = vDelivery[i][4..1188]` under FIPS 203 § 7.2 [^fips-203]:
   interpret bytes `0..1152` as 768 little-endian 12-bit unsigned integers and
   require every coefficient $c < 3329$. Bytes `1152..1184` ($\rho$) are
   unconstrained. If validation fails, skip the entry and continue.
4. Compute $\underline{\mathsf{D}}$. If $\underline{\mathsf{D}}$ has already
   been assigned a canonical rank at an earlier canonical position on the
   current chain, ignore the duplicate; the earliest canonical occurrence
   retains its `rank_index`.
5. Otherwise, assign the next contiguous `rank_index` (starting from `0`) and
   update the sequential registry commitment:

$$\underline{\mathsf{running\_hash}}_{n+1} = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/registry/v1/hash\textbackslash0"} \mathbin{\|} \underline{\mathsf{running\_hash}}_n \mathbin{\|} \underline{\mathsf{D}})$$

with $\underline{\mathsf{running\_hash}}_0 = \mathtt{0x00}^{32}$.

Publishers MUST index every valid canonical `ZKR1` entry mined on-chain
irrespective of mempool fee policy. Any future registration version (`ZKR2`,
for example ML-KEM-1024 at `1572` bytes) MUST specify an explicit activation
height so independent publishers cannot diverge.

## Publication cadence, finality, and reorganizations

Let `CONFIRMATION_DEPTH_BLOCKS = 2` (50 seconds at ZIP 218's 25-second target
block spacing [^zip-0218]), `PUBLISH_INTERVAL_BLOCKS = 4` (100 seconds), and
`FINALITY_DEPTH_BLOCKS = 1000` (about 6.9 hours).

* **Anchor height.** Given chain tip height $h_{\text{tip}} \ge \mathsf{activation\_height} + 2$,
  the anchor height is $h_{\text{anchor}} = h_{\text{tip}} - 2$.
* **Unconditional tick publication.** A publisher MUST emit a canonical
  publication at every anchor height satisfying
  $(h_{\text{anchor}} - \mathsf{activation\_height}) \bmod 4 = 0$, whether or
  not new registrations arrived since the previous tick.
* **Catch-up behavior.** While catching up after startup or a chain
  reorganization, a query host MUST return HTTP `503 Service Unavailable`
  rather than serving a partial publication.
* **Reorganization handling.** On a chain reorganization to common ancestor
  height $h_{\text{common}} \ge h_{\text{anchor}} - 1000$, the publisher MUST
  retain all canonical registrations at heights $\le h_{\text{common}}$
  (inclusively), discard registrations from heights $> h_{\text{common}}$,
  restore `running_hash` to its value after block $h_{\text{common}}$, and
  replay the canonical replacement chain before resuming publication.
* **Table lifecycle states.** Let `close_height` be the height of the block
  that filled the 24,576th entry of a table (`entries_count == 24576`). At
  publication anchor $h_{\text{anchor}}$:
  * `"open"`: `entries_count < 24576` (only the highest-indexed table MAY be
    open, and only when the registry is non-empty).
  * `"closed"`: `entries_count == 24576` and
    $h_{\text{anchor}} - \mathsf{close\_height} < 1000$.
  * `"final"`: `entries_count == 24576` and
    $h_{\text{anchor}} - \mathsf{close\_height} \ge 1000$.

Once a table reaches `"final"`, its table bytes, `rows_sha256`, and
`session_id` MUST NOT change. A query host MUST reject any publication attempt
that mutates a `"final"` table.

## Direct-addressed PIR table geometry

The registry uses the native P8 `reinspiring` single-server PIR profile
(`reinspiring-two-mask-p8-g27x1-m22-dq28-r10-v1`):

* `TABLE_ROWS_COUNT = 4096` rows per table.
* `ROW_BYTES = 8192` bytes per row (`TABLE_BYTES = 33,554,432` = 32 MiB raw).
* `P8_PUBLIC_SETUP_BYTES = 45,056` bytes per table.
* `P8_QUERY_REQUEST_BYTES = 28,212` bytes (52-byte header + 28,160-byte PIR
  query payload).
* `P8_QUERY_REPLY_BYTES = 10,292` bytes (52-byte echoed header + 10,240-byte
  PIR reply payload).

Each registry entry (`DataEntry`, 1,220 bytes) is encoded as:

| Bytes | Field | Type | Description |
|------:|-------|------|-------------|
| 32 | `digest` | `byte[32]` | Key digest $\underline{\mathsf{D}}$. |
| 1,184 | `ek` | `byte[1184]` | ML-KEM-768 encapsulation key. |
| 4 | `rank_index` | `u32` (LE) | Canonical rank of this entry. |

Six entries occupy each 8,192-byte row (`DATA_ROW_ENTRIES_COUNT_MAX = 6`,
`DATA_TABLE_ENTRIES_COUNT_MAX = 24,576`):

* Bytes `0..7320`: six consecutive 1,220-byte slots (`slot_index` `0..5`).
* Bytes `7320..8192`: 872 bytes of mandatory `0x00` padding.

Every `rank_index` maps deterministically to a unique physical coordinate:

$$\begin{aligned}
\mathsf{table\_index} &= \lfloor \mathsf{rank\_index} / 24576 \rfloor \\
r_{\text{local}} &= \mathsf{rank\_index} \bmod 24576 \\
\mathsf{row\_index} &= \lfloor r_{\text{local}} / 6 \rfloor \\
\mathsf{slot\_index} &= r_{\text{local}} \bmod 6
\end{aligned}$$

Existing entries never move when new keys are appended. Every unoccupied slot
(where the corresponding global rank is $\ge \mathsf{total\_entries\_count}$)
and all 872 trailing bytes of every row MUST be `0x00`. Both the publisher
(before computing `rows_sha256`) and the query host / client MUST verify this
zero-padding invariant.

## HTTP query protocol (`/registry/v1`)

A query host MUST retain at least the active and immediately preceding
publications (`[active, previous]`) so in-flight client queries across a
4-block tick boundary do not fail unnecessarily.

### `GET /registry/v1/map`

Returns HTTP `200 OK` with `Cache-Control: no-store`, header `X-Map-Sha256`
containing the 64-character lowercase hex SHA-256 of the response body, and a
compact canonical JSON body (no insignificant whitespace) with fields:

* `protocol`: `"ironwood-registry-pir-v1"`
* `profile`: `"reinspiring-two-mask-p8-g27x1-m22-dq28-r10-v1"`
* `network`: network identifier string (e.g. `"main"`, `"test"`, `"regtest"`)
* `genesis_hash`: 64-char lowercase hex
* `activation_height`: `u32`
* `anchor_height`: `u32`
* `anchor_hash`: 64-char lowercase hex
* `total_entries_count`: `u32`
* `running_hash`: 64-char lowercase hex
* `tables`: array of descriptors ordered by `table_index = 0, 1, ...`, each
  containing `table_index`, `entries_count`, `state` (`"open"`, `"closed"`, or
  `"final"`), `rows_sha256`, `public_sha256`, and `session_id`.

Each table's 32-byte `session_id` is content-addressed:

$$\mathsf{session\_id} = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/registry/v1/session\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \mathsf{table\_index}_{\text{LE}} \mathbin{\|} \underline{\mathsf{rows\_sha256}} \mathbin{\|} \underline{\mathsf{public\_sha256}})$$

### `GET /registry/v1/public/{session_id}`

Returns the exact 45,056-byte native P8 public setup for `session_id` with
`Cache-Control: public, max-age=31536000, immutable`, or HTTP `409 Conflict`
if `session_id` is not in the retained publications.

### `POST /registry/v1/query`

Accepts an exact 28,212-byte `application/octet-stream` body consisting of a
52-byte header (`"ZKP1" || session_id(32) || nonce(16)`) followed by a
28,160-byte P8 encrypted query payload. Returns HTTP `200 OK` with an exact
10,292-byte reply (echoing the 52-byte header followed by the 10,240-byte
encrypted reply), HTTP `409 Conflict` for unknown `session_id`, HTTP `413` or
`400` for malformed framing, HTTP `429 Too Many Requests` under overload, or
HTTP `503 Service Unavailable` while catching up.

## Client lookup procedure

Given an uncached short PQ receiver
$(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}}, \underline{\mathsf{D}}, \mathsf{rank\_index})$
and an independently trusted chain view $(h_{\text{tip}}, \underline{\mathsf{anchor\_hash}})$:

1. Fetch `GET /registry/v1/map` with a bounded response read. Verify
   `X-Map-Sha256`, compact canonical JSON round-trip, `genesis_hash`,
   `anchor_hash`, and freshness: `anchor_height` MUST equal the latest
   4-block publication tick at or below $h_{\text{tip}} - 2$ (allowing at most
   one tick of lag).
2. Verify `rank_index < total_entries_count`. If not, fail cleanly (the key is
   not yet confirmed at this tick).
3. Compute `(table_index, row_index, slot_index)` from `rank_index`.
4. Obtain the 45,056-byte public setup for `tables[table_index].session_id`
   (from local cache if `"final"`, otherwise via `GET /registry/v1/public/{session_id}`),
   and verify its exact length and `public_sha256`.
5. Send one encrypted `POST /registry/v1/query` for `row_index`. On HTTP `409`
   across a publication boundary, refetch the map and retry at most once.
6. Decrypt the 8,192-byte row, verify strict `0x00` padding on all unoccupied
   slots and trailing bytes `7320..8192`, extract `slot_index`, and verify:
   * `entry.rank_index == rank_index`,
   * `entry.digest == D`,
   * `entry.ek` passes FIPS 203 § 7.2 validation,
   * $\mathsf{SHA\text{-}256}(\text{"zcash/ironwood/registry/v1/ek\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \mathsf{entry.ek}) = \underline{\mathsf{D}}$.
7. Cache $(\underline{\mathsf{D}} \mapsto \mathsf{entry.ek})$ locally.

## Companion Payment Discovery PIR (`ZKD1`, `/discovery/v1`)

To support end-to-end private note discovery alongside `/registry/v1`, a
companion discovery PIR profile indexes NU9 delivery entries carrying ML-KEM-768
ciphertexts across deterministic adaptive count-or-day spans:

* **Discovery delivery entry (`ZKD1`, `deliveryLen = 1120`):**
  `"ZKD1"(4) || tag(16) || kem_ct(1088) || hint(12)`. Non-payment actions in
  the same equal-length delivery bundle MUST carry genuine ML-KEM-768
  ciphertexts encapsulated to fresh throwaway keys rather than uniform random
  bytes [^ironwood-delivery].
* **Tag derivation:**
  * First-contact tag (binds off-chain receiver):
    $$\mathsf{tag}_0 = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/first-contact\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \underline{\mathsf{d}} \mathbin{\|} \underline{\mathsf{pk_d}} \mathbin{\|} \underline{\mathsf{D}})[0..16]$$
  * Bilateral follow-up channel tag for counter $c \ge 1$:
    $$\mathsf{tag}_c = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/channel\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \underline{\mathsf{ss}} \mathbin{\|} c_{\text{u64 LE}})[0..16]$$
* **Adaptive count-or-day span sealing:** Span `0` opens at
  `activation_height`. Blocks are never split across spans. After ingesting
  all valid `ZKD1` actions of block $h$ into the active span `epoch_id`
  (covering inclusive heights $[\mathsf{start\_height}, h]$), that span seals
  (`closed = true`) if and only if either:
  * its accepted entry count reaches `DISCOVERY_SPAN_ENTRIES_TARGET = 10000`, or
  * its block length $h - \mathsf{start\_height} + 1$ reaches
    `DISCOVERY_SPAN_BLOCKS_MAX = 3456` (one day at ZIP 218 25-second spacing).

  When a span is sealed, the next block $h + 1$ opens span `epoch_id + 1` with
  `start_height = h + 1`. Because each block contains at most 330 Ironwood
  actions under ZIP 218 [^zip-0218], every span holds at most
  `DISCOVERY_SPAN_ENTRIES_HARD_MAX = 10329` accepted entries ($9999 + 330$).
  A sealed span enters `"final"` once
  $\mathsf{end\_height} + 1000 \le \mathsf{anchor\_height}$. Every span's
  inclusive `(start_height, end_height)` range is advertised contiguously in
  `/discovery/v1/map` alongside `span_blocks_max = 3456` and
  `span_entries_target = 10000`, allowing wallets to verify every span's state
  and contiguity directly from the map.
* **Span PIR table geometry:** Each 1,128-byte `DiscoveryEntry`
  (`tag(16) || kem_ct(1088) || hint(12) || height(4) || tx_index(4) || action_index(4)`)
  in span `epoch_id` is placed in row:
  $$\mathsf{row\_index} = \mathsf{u32\_LE}(\mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/row\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \mathsf{epoch\_id}_{\text{LE}} \mathbin{\|} \mathsf{tag})[0..4]) \bmod 4096$$
  Each 8,192-byte row holds up to 7 contiguous entries (`7,896` bytes) followed
  by 296 bytes of strict `0x00` padding (and all unoccupied slots `0x00`). If
  a row already holds 7 entries, excess entries increment an explicit per-span
  `overflow_count` reported in `/discovery/v1/map`.
* **Entry authentication and action-bound KDF.** Recipients can authenticate
  any PIR-retrieved delivery entry against a trusted transaction's
  `ironwood_delivery_digest` using `deliveryLen` and the bundle's sibling
  32-byte `entry_hash` values [^ironwood-delivery]. Hybrid note key derivation
  MUST bind the full `vDelivery[i]` bytes together with `ephemeralKey`, `cmx`,
  the ECDH shared secret, and the ML-KEM-768 shared secret.
* **HTTP routes (`/discovery/v1`).** Mirrors `/registry/v1` with
  `GET /discovery/v1/map`, `GET /discovery/v1/setup/{session_id}`, and
  `POST /discovery/v1/query/{session_id}` (52-byte header `"ZDQ1" || session_id || nonce`).


# Rationale

## Direct rank addressing instead of a PIR directory

An alternative design omits `rank_index` from the 79-byte receiver and uses a
sorted PIR directory (`D -> rank_index`) to locate keys before querying the
dense data table. While that allows a wallet to print its short address prior
to on-chain confirmation, it introduces a second PIR table family, public
boundary-index downloads, linear directory-query growth as the registry scales,
and continuous rebuild churn on the open directory.

Including a 4-byte `rank_index` in the short receiver eliminates the directory
entirely: every uncached lookup takes exactly one PIR query across up to
$2^{32}$ keys, and every server holds only one uniform table structure. The
cost—waiting until registration confirms before displaying the static 79-byte
QR code—is absorbed cleanly by full-key `req-pqek` payment requests for
immediate zero-balance receipt [^pq-onboarding].

## Publishing `ek` alone instead of `(d, pk_d, ek)`

Row packing does not favor publishing `(d, pk_d, ek)`: an ML-KEM-768 key alone
is 1,184 bytes, so seven entries cannot fit in an 8,192-byte row regardless
($7 \times 1184 = 8288 > 8192$). Both `ek`-only (1,220 bytes) and
`(d, pk_d, ek)` (1,263 bytes) pack six entries per row. Publishing only `ek`
therefore costs zero storage efficiency while keeping Pallas discrete-logarithm
instances off-chain and allowing third-party benefactors to publish `ek`
without learning the recipient's Ironwood receiver.

## Adaptive count-or-day Discovery PIR spans under ZIP 218

Under ZIP 218 [^zip-0218], a block contains at most 330 Ironwood actions at a
25-second target block spacing (3,456 blocks and 1,140,480 actions per day).
Fixed-length epochs face a sharp trade-off: a 128-block epoch can receive up
to 42,240 actions under block saturation (exceeding the 28,672 total slots of
one 32 MiB P8 table), whereas a fixed 32-block epoch creates 108 mostly-empty
tables per day (`506.8 GiB` of 30-day resident server RAM and `271 MB/mo` of
mobile bandwidth per watched tag at 10,000 payments/day).

Sealing each Discovery span adaptively at `10,000` accepted entries or `3,456`
blocks (whichever occurs first at a block boundary) solves both regimes
simultaneously without introducing publisher divergence:

* **Low-to-moderate traffic (10,000 payments/day):** produces 1 span per day
  (`4.69 GiB` of 30-day resident server RAM and `2.5 MB/mo` of mobile
  bandwidth per watched tag—a ~100x reduction compared to fixed 32-block
  epochs).
* **Sustained ZIP 218 saturation (330 actions/block):** seals a new span every
  31 blocks (`<= 10,329` accepted entries per span, an average of 2.52 entries
  per 7-slot row), bounding table fill and row overflow identically to short
  fixed epochs while preserving 100% deterministic chain-derived span
  boundaries across independent publishers and reorgs.

## Unconditional tick publication and finality-aligned sealing

Publishing unconditionally every 4 blocks ensures that the map document is a
pure function of canonical chain state independent of local publisher restart
history, and lets wallets enforce a strict freshness bound against stale-map
replay. Aligning table sealing (`FINALITY_DEPTH_BLOCKS = 1000`) with Zebra's
`MAX_BLOCK_REORG_HEIGHT` ensures that `"final"` tables never rewind, removing
the need for `recovery_epoch` counters or `HTTP 410` invalidation flows.

## Permanent PIR memory amplification

Each prepared 32 MiB native P8 `reinspiring` table occupies approximately
160.17 MiB of resident server memory (`~6.67 KiB` per registered key, a 5.77x
amplification over the 1,184-byte key). Under the draft ZIP 317 Revision 4 fee
formula in [^ironwood-delivery] (counting each started 272 bytes as one
additional logical action, at ZIP 2009's 1,000-zatoshi marginal fee
[^zip-2009]), a 1,188-byte `ZKR1` action counts as $1 + \lceil 1188 / 272 \rceil = 6$
logical actions (6,000 zatoshis):

* Registering 1,000,000 spam keys (`+6.41 GiB` of permanent PIR server RAM)
  costs 60 ZEC under conventional fee policy, or 0 ZEC for a colluding miner
  because ZIP 317 is not enforced by consensus.
* Saturating ZIP 218's 330 Ironwood actions per block at 25-second spacing
  would add up to 1,140,480 keys per day (~7.26 GiB/day, ~2.59 TiB/year of
  permanent PKI PIR RAM) at 68.43 ZEC/day.

By contrast, Payment Discovery PIR epochs are ephemeral and can be expired once
old epochs fall outside the wallet sync window. Relying on ZIP 317 Revision 4
directly requires no additional consensus rule beyond the NU9 Ironwood delivery
field, keeps honest benefactor sponsorship inexpensive (6 ZEC per 100,000
users), and imposes a 60 ZEC conventional fee per million spam keys plus one
shielded proof per action. Whether miner-bypassed stuffing warrants any future
consensus-level bound remains an open operational question (see [Open Issues]).


# Security Considerations

* **Untrusted chain and HTTP inputs.** Publishers MUST treat all on-chain
  `vDelivery` bytes as untrusted: malformed lengths, invalid FIPS 203
  coefficients, and duplicates MUST be handled deterministically without
  aborting ingestion. Clients MUST cap HTTP response body sizes while streaming
  (4 MiB for maps, 45,056 bytes for setups, 10,292 bytes for query replies)
  before allocation or JSON parsing, and MUST treat any non-200 HTTP status or
  malformed map semantics as a recoverable error rather than panicking.
* **Keyed deduplication against offline key grinding.** Because an adversary
  can grind arbitrary valid ML-KEM-768 keys offline to trigger hash-table
  collisions, publishers SHOULD use a startup-keyed hash function with bounded
  lookup work for in-memory deduplication.
* **Archival availability under `vDelivery` pruning.** Because
  [^ironwood-delivery] permits full nodes to prune delivery entries after
  validation, a new PKI registry publisher syncing from activation MUST sync
  from an unpruned archival node or verify downloaded `"final"` table snapshots
  against canonical `rows_sha256` and `running_hash` commitments.
* **Downstream KEM anonymity.** Because $\underline{\mathsf{ek}}$ is public
  on-chain, the companion hybrid note-encryption scheme MUST ensure ciphertext
  key-privacy so that an observer holding every registered
  $\underline{\mathsf{ek}}$ cannot test whether a ciphertext was encapsulated
  to a particular key.


# Deployment

This protocol requires activation of the NU9 Ironwood Opaque Delivery Field
[^ironwood-delivery] (which builds on ZIP 248 v7 transactions [^zip-0248]).
No additional consensus upgrade is required to deploy `/registry/v1` and
`/discovery/v1` on regtest or Testnet once NU9 delivery bundles are available,
unless a consensus-enforced registration burn or cap is adopted separately.
Wallets MUST NOT display short PQ receivers before at least one independent
query host is operational on the target network and a ZIP 316 receiver typecode
is assigned.


# Reference implementation

A TigerStyle Rust reference workspace implementing `/registry/v1`,
`/discovery/v1`, the benefactor relay, the NU9 `BLAKE2b-256` delivery digest,
native P8 `reinspiring` HTTP hosts/clients, an end-to-end ML-KEM-768 regtest
wallet proof-of-concept, and a seeded deterministic simulation harness (VOPR)
is maintained at:

* <https://github.com/zcashlabs/ironwood-pki-pir>


# Test Vectors

The reference implementation includes deterministic test coverage for:

* All three frozen `ironwood_delivery_digest` vectors (`deliveryLen` = 1, 3,
  1,088) from [^ironwood-delivery], plus single-entry authentication via
  sibling `entry_hash` values.
* FIPS 203 § 7.2 modulus boundary checks ($c = 3328$ accepted, $c = 3329$
  rejected) and `ZKR1` / `ZKD1` action codecs.
* Direct-addressed slot bijection across row (`5 -> 6`) and table
  (`24,575 -> 24,576`) boundaries, strict `0x00` negative-space padding,
  depth-1,000 reorg truncation/replay, and live native P8 HTTP round-trips.

Frozen cross-implementation hex vectors for `KeyDigest`, `ShortReceiver`,
`MapDocument`, and `DiscoveryEntry` will be added before this draft moves to
Proposed status.


# Open Issues

* **Miner-bypassed PKI DRAM stuffing.** ZIP 317 Revision 4 [^ironwood-delivery]
  prices `ZKR1` registrations at 6,000 zatoshis per key (60 ZEC per million
  spam keys) under conventional mempool policy, with zero extra consensus
  changes. Evaluate whether a colluding miner bypassing conventional fees poses
  a practical operational risk at deployment scale.
* **Archival availability of pruned `vDelivery` entries.** Decide whether
  `ZKR1` registrations remain in prunable `vDelivery` (relying on archival
  nodes and verified `"final"` table snapshots) or require a non-prunable
  on-chain facility.
* **ZIP 316 Unified Address receiver typecode.** Assign a formal ZIP 316
  [^zip-0316] receiver typecode for the 79-byte short PQ receiver and define
  its interaction with legacy Ironwood receivers in the same Unified Address.
* **Removing the cleartext `ZKD1` prefix.** Replace the 4-byte `"ZKD1"` POC
  discriminator with a prefix-free uniform delivery layout (such as 32-byte
  tag + 1,088-byte ML-KEM-768 ciphertext = 1,120 bytes) aligned with the wallet
  guidance of [^ironwood-delivery].
* **Trusted chain freshness for `/discovery/v1`.** Add the same
  `(anchor_height, anchor_hash)` freshness verification required for
  `/registry/v1` to `DiscoveryPirClient`.
* **Deterministic recovery of diversified ML-KEM keypairs.** Specify seed-based
  derivation and restoration of independent per-address ML-KEM-768 keypairs and
  discovery channel counters.
* **PIR profile agility.** Specify how a future PIR profile or ML-KEM-1024
  (`ZKR2`) version activates at an explicit block height without invalidating
  existing `"final"` v1 tables.


# References

[^BCP14]: [Information on BCP 14 — "RFC 2119: Key words for use in RFCs to Indicate Requirement Levels" and "RFC 8174: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words"](https://www.rfc-editor.org/info/bcp14)

[^protocol-networks]: [Zcash Protocol Specification. Section 3.12: Mainnet and Testnet](protocol/protocol.pdf#networks)

[^protocol-orchard-addr]: [Zcash Protocol Specification. Section 5.6.4.2: Orchard Raw Payment Addresses](protocol/protocol.pdf#orchardpaymentaddrencoding)

[^fips-203]: [NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard. August 2024.](https://doi.org/10.6028/NIST.FIPS.203)

[^zip-0200]: [ZIP 200: Network Upgrade Mechanism](zip-0200.rst)

[^zip-0218]: [ZIP 218: 25-second Block Target Spacing](zip-0218.md)

[^zip-0229]: [ZIP 229: Version 6 Transaction Format](zip-0229.md)

[^zip-0248]: [ZIP 248: Extensible Transaction Format](zip-0248.rst)

[^zip-0316]: [ZIP 316: Unified Addresses and Unified Viewing Keys](zip-0316.rst)

[^zip-2005]: [ZIP 2005: Ironwood Quantum Recoverability](zip-2005.md)

[^zip-2009]: [ZIP 2009: Reduce Marginal Fee to 1000 Zatoshis and Raise the Weight Ratio Cap to 10](zip-2009.md)

[^ironwood-delivery]: [Draft ZIP: Ironwood Opaque Delivery Field](https://github.com/valargroup/zips/blob/roman/mac/claude/ironwood-delivery-zip/zips/draft-valargroup-ironwood-delivery-field.md)

[^pq-onboarding]: [Draft ZIP: Zero-Balance Post-Quantum Onboarding and Non-Custodial Registration Relays](draft-ford-pq-onboarding-and-benefactor-relays.md)
