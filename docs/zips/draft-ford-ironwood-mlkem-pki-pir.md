    ZIP: Unassigned
    Title: On-Chain ML-KEM-1024 Key Registry and PIR Lookup for Ironwood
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
Action Payloads for Ironwood ZIP [^opaque-payloads].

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

: A 1,568-byte ML-KEM-1024 public encapsulation key $\underline{\mathsf{ek}}$
  conforming to FIPS 203 [^fips-203], including the § 7.2 input validation
  check that every 12-bit coefficient of $\hat{t}$ (all 1,024 coefficients) is
  strictly less than $q = 3329$.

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
  (`req-pqek`), sweepable payment links, and self-funded `ZKR1` key
  registration [^pq-onboarding].

Companion payment discovery specification

: The companion draft ZIP specifying Payment Discovery PIR
  (`ironwood-discovery-pir/v1`, `/discovery/v1`, fixed `1,600`-byte payloads
  with `kem_ct(1,568) || tag(32)` for direct trial-decryption compatibility),
  `4k8` bucket-row segment tables, Enhance PIR handoff, deterministic
  ML-KEM-1024 seed derivation, and offline seed restoration
  [^payment-discovery].


# Abstract

Adding post-quantum note confidentiality to the *Ironwood pool* with
ML-KEM-1024 requires senders to obtain a 1,568-byte encapsulation key
$\underline{\mathsf{ek}}$ for each recipient. Base ML-KEM-1024 wallets can
ship immediately with zero registry infrastructure by publishing
$\underline{\mathsf{ek}}$ directly inside the recipient's address or payment
request [^pq-onboarding]. However, embedding $\underline{\mathsf{ek}}$
directly in every static QR code expands a 43-byte Ironwood receiver by roughly
37 times (`1,612`-byte raw hybrid receiver, `~2,620`-character ZIP 316 Unified
Address). Storing keys in an off-chain directory solves address size only by
introducing a trusted singleton writer or an external consensus protocol, and
plain key lookups reveal whom a sender intends to pay.

This ZIP specifies an optional Phase-2 wallet extension: a deterministic,
chain-derived public key registry and single-server Private Information
Retrieval (PIR) lookup protocol (`/registry/v1`) riding on the fixed
`1,600`-byte Opaque Action Payloads for Ironwood [^opaque-payloads]:

* **Chain-derived ek-only publication (ZKR1).** Registration actions carry
  `"ZKR1"(4) || ek(1,568) || 0x00^28` (`1,600` bytes) inside
  `vOpaquePayloads`. Ironwood receivers
  $(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}})$ are never published
  on-chain. Every independent publisher deterministically maps canonical blocks
  to byte-identical PIR tables.
* **Direct-addressed $O(1)$ PIR retrieval.** A 79-byte short PQ receiver
  carries a 4-byte $\mathsf{rank\_index}$ alongside the 32-byte key digest
  $\underline{\mathsf{D}}$. Senders compute the exact `(table, row, slot)`
  coordinates locally, execute a single native P8 PIR query (`38,504` bytes on
  the wire), and authenticate the returned key against $\underline{\mathsf{D}}$.
  There is no sorted directory, boundary index, or multi-level lookup cliff.
  Direct full-key addresses and `req-pqek` URIs remain supported alongside
  short receivers for wallets that do not implement PKI PIR.
* **Finality-aligned sealing.** Tables become immutable once their closing
  block is at least 1,000 blocks below the publication anchor, matching the
  finality depth of current Zcash full nodes and permitting permanent client
  caching of public setup material for finalized tables.
* **Companion Payment Discovery PIR (/discovery/v1).** Optional
  recipient-side ciphertext discovery over fixed `1,600`-byte payloads
  (`kem_ct(1,568) || tag(32)`), `4k8` bucket-row segment tables, Enhance PIR
  handoff, deterministic ML-KEM-1024 derivation, and offline seed recovery are
  specified in the companion Payment Discovery PIR ZIP [^payment-discovery].

This ZIP does not change Zcash consensus rules, the Ironwood circuit, or note
commitments. Receiving post-quantum private payments directly with full public
keys (prior to or without on-chain key registration) is specified in the
companion onboarding ZIP [^pq-onboarding].


# Motivation

An adversary capable of computing discrete logarithms on the Pallas curve
(such as a future quantum computer) who learns one of a recipient's Ironwood
addresses can recover the incoming viewing key behind it and retroactively
decrypt every ECDH-only note sent to any diversified address under that key.
ZIP 2005 [^zip-2005] provides quantum recoverability of funds, but does not
protect note confidentiality against such an adversary.

Deriving note encryption keys from a hybrid of ECDH and ML-KEM-1024 [^fips-203]
addresses harvest-now-decrypt-later confidentiality, and Opaque Action Payloads
for Ironwood [^opaque-payloads] provides a fixed `1,600`-byte per-action opaque
payload (`vOpaquePayloads`, with no per-bundle length prefix) for carrying KEM
ciphertexts without fixing a scheme in consensus. Base ML-KEM-1024 works with
zero extra infrastructure by embedding $\underline{\mathsf{ek}}$ directly in
full-key addresses and running direct trial decapsulation. As wallets scale to
static printed QR codes and mobile light clients, however, standard
(non-diversified) ML-KEM-1024 introduces three optional UX and performance
challenges:

1. **Key distribution without inflating static addresses or introducing a
   trusted directory.** A static QR code carrying a 1,568-byte ML-KEM-1024
   encapsulation key exceeds practical scan density for printed signage and
   constrained mobile cameras. An off-chain key-value directory forces either
   a single authoritative operator (which creates censorship and availability
   single points of failure) or an external consensus layer to agree on key
   ordering. Using canonical Zcash blocks as the sole write log lets any number
   of independent publishers derive identical PIR databases.
2. **Private lookup without linear downloads or directory complexity.**
   Fetching keys in plaintext (`GET /key/{digest}`) reveals payment recipients
   to the directory host. Downloading the full registry (`~1.57 GB` per million
   keys) is prohibitive for mobile wallets. Placing a 4-byte canonical rank in
   the short receiver eliminates sorted PIR directories altogether: every
   lookup takes exactly one `32 MiB` table query regardless of total registry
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
  `ZKR1` registration payloads and payment opaque payloads.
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
  $\underline{\mathsf{ek}}$ keeps
  $(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}})$ off-chain, so the
  public registry never exposes a Pallas discrete-logarithm instance from which
  a future quantum adversary could recover an incoming viewing key, nor a
  harvestable list of payable addresses to dust.
* **Per-table query privacy.** Under the cryptographic security of the native
  P8 `reinspiring` PIR scheme, an honest-but-curious query host does not learn
  which row, slot, digest, or key within `table_index` was retrieved.
* **Cross-publisher verifiability.** Two honest publishers anchored at the same
  canonical block produce byte-identical tables, `rows_sha256` digests,
  `running_hash` commitments, and `session_id` values.

## What this protocol does not guarantee

* **Table-bucket hiding.** A query host observes `table_index` (the
  20,480-key registration-era bucket), client IP address, and query timing.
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
  not inspect `vOpaquePayloads` contents [^opaque-payloads]. Spam resistance
  relies on transaction fees and any companion resource pricing policy (see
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
require independent ML-KEM-1024 keypairs and separate registrations.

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

As noted in Opaque Action Payloads for Ironwood [^opaque-payloads], opaque
payload bytes are public, and cleartext prefixes fingerprint transactions. A
`ZKR1` registration action is intentionally public, whereas payment actions are
private. Mixing a `ZKR1` registration action into a payment transaction would
link the payment directly to the registered key. Wallets MUST NOT include a
`ZKR1` registration action in a transaction that pays the registrant or spends
notes linked to the registrant (see [^pq-onboarding]).

## Network metadata and reaction attacks

Query hosts observe client network identity and request timing. Wallets SHOULD
route PIR queries over an anonymizing transport (such as Tor) and cache
verified $(\underline{\mathsf{D}} \mapsto \underline{\mathsf{ek}})$ pairs
locally so repeat payments issue zero PIR requests. For Payment Discovery PIR,
an attacker who knows a recipient's address can create actions carrying its
first-contact tag to trigger wallet queries; wallets SHOULD therefore query
discovery spans on a fixed schedule independent of observed traffic.


# Requirements

* Any independent publisher syncing canonical Zcash blocks from activation MUST
  produce byte-identical PIR tables, `rows_sha256` digests, `running_hash`
  values, and `session_id` identifiers for a given canonical anchor height.
* On-chain key registrations MUST NOT publish
  $(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}})$ and MUST NOT require
  a consensus change beyond Opaque Action Payloads for Ironwood
  [^opaque-payloads].
* Resolving an uncached short PQ receiver MUST require exactly one PIR query
  independent of total registry size (up to $2^{32}$ keys).
* A client MUST authenticate every retrieved encapsulation key against the
  32-byte digest in the recipient's address and reject tampered rows, non-zero
  padding, or stale maps fail-closed.
* Once a table has crossed the finality boundary, its contents and `session_id`
  MUST NOT change, permitting permanent client caching of its public setup.
* Companion Payment Discovery PIR spans MUST fit worst-case ZIP 218 block
  throughput (330 Ironwood actions per block [^zip-0218]) within uniform
  `32 MiB` `4k8` PIR segment tables.


# Non-requirements

* Defining a consensus rule that inspects `vOpaquePayloads` contents or enforces
  ML-KEM validity in full-node block validation.
* Requiring PKI Registry PIR for base ML-KEM-1024 payments (direct full-key
  hybrid addresses and `req-pqek` URIs work without this registry).
* Specifying the full hybrid note-encryption AEAD, outgoing viewing key
  recovery format (specified in [^hybrid-mlkem1024]), or ZIP 316 Unified Address typecode assignment (listed in
  [Open Issues]).
* Specifying zero-balance onboarding URIs (`req-pqek`), sweepable gift links,
  or self-funded `ZKR1` registration workflows (specified in [^pq-onboarding]).
* Prescribing internal publisher data structures, programming languages, or
  memory-allocation strategies beyond deterministic externally observable
  behavior.


# Specification

## Key digest and short PQ receiver

Let $\underline{\mathsf{genesis\_hash}}$ be the 32-byte genesis block hash of
the active Zcash network in protocol byte order, and let
$\underline{\mathsf{ek}}$ be a 1,568-byte ML-KEM-1024 encapsulation key passing
FIPS 203 § 7.2 input validation [^fips-203].

The 32-byte key digest is:

$$\underline{\mathsf{D}} = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/registry/v1/ek\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \underline{\mathsf{ek}})$$

Wallets SHOULD derive distinct ML-KEM-1024 keypairs per network so that raw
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
than downgrading to ECDH-only encryption. When rendered as a static QR code,
wallets MUST encode the exact UTF-8 textual address string (such as the
uppercase Bech32m Unified Address matching clipboard export, `164` characters)
rather than raw 79-byte binary octets, ensuring stock mobile cameras and QR
alphanumeric mode decode it reliably.

A wallet MUST NOT present a short PQ receiver containing `rank_index` until its
registration transaction has reached sufficient confirmations on the canonical
chain and the wallet has verified its key via a self-lookup against
`/registry/v1` (see [^pq-onboarding]).

## On-chain registration encoding (`ZKR1`)

Key registrations are carried in non-coinbase NU9 Ironwood opaque-payload
bundles [^opaque-payloads] (`bundleType = 4`, regtest placeholder
`bundleVariant = 2`, branch ID `0x3d9f4c21`), where every action carries a
fixed `1,600`-byte entry in `vOpaquePayloads` with no bundle-level length
prefix. Each registration action encodes one key:

| Bytes | Field | Value / Type | Description |
|------:|-------|--------------|-------------|
| 4 | `magic` | `0x5A 0x4B 0x52 0x31` | ASCII `"ZKR1"`. |
| 1,568 | `ek` | `byte[1568]` | ML-KEM-1024 encapsulation key. |
| 28 | `padding` | `0x00^28` | Mandatory zero trailer. |

The strict 28-byte trailing zero check separates `ZKR1` registrations from
uniform `1,600`-byte payment discovery payloads (`kem_ct(1,568) || tag(32)`)
with a $2^{-256}$ random collision probability (combined with the 4-byte
`"ZKR1"` magic). A batch registration transaction carries $1 \le k \le 8$ `ZKR1`
actions in a single dedicated bundle. Wallets SHOULD sort keys in ascending
lexicographical order of $\underline{\mathsf{D}}$ to avoid leaking submission
arrival order.

Publishers scan every non-coinbase Ironwood Variant 2 bundle starting at
`activation_height` in canonical `(height, tx_index, action_index)` order
(skipping coinbase transactions cleanly without stalling block ingestion even
if consensus accepts an ordinary Variant 2 coinbase) and apply the following
deterministic rules to each `1,600`-byte entry `vOpaquePayloads[i]`:

1. If `vOpaquePayloads[i]` does not begin with `"ZKR1"`, ignore it silently.
2. If its first 4 bytes equal `"ZKR1"` and trailing bytes `1572..1600` are not
   all `0x00`, skip it and continue processing the block (and do NOT index it as
   a discovery payload).
3. Validate `ek = vOpaquePayloads[i][4..1572]` under FIPS 203 § 7.2 [^fips-203]:
   interpret bytes `0..1536` as 1,024 little-endian 12-bit unsigned integers
   and require every coefficient $c < 3329$. Bytes `1536..1568` ($\rho$) are
   unconstrained. If validation fails, skip the entry and continue (and do NOT
   index it as a discovery payload).
4. Compute $\underline{\mathsf{D}}$. If $\underline{\mathsf{D}}$ has already
   been assigned a canonical rank at an earlier canonical position on the
   current chain, ignore the duplicate; the earliest canonical occurrence
   retains its `rank_index`.
5. Otherwise, assign the next contiguous `rank_index` (starting from `0`) and
   update the sequential registry commitment:

$$\underline{\mathsf{running\_hash}}_{n+1} = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/registry/v1/hash\textbackslash0"} \mathbin{\|} \underline{\mathsf{running\_hash}}_n \mathbin{\|} \underline{\mathsf{D}})$$

with $\underline{\mathsf{running\_hash}}_0 = \mathtt{0x00}^{32}$.

Publishers MUST index every valid canonical `ZKR1` entry mined on-chain
irrespective of mempool fee policy. Any future registration version (`ZKR2`)
MUST specify an explicit activation height so independent publishers cannot
diverge.

## Publication cadence, finality, and reorganizations

Let `CONFIRMATION_DEPTH_BLOCKS = 2` (50 seconds at ZIP 218's 25-second target
block spacing [^zip-0218]), `PUBLISH_INTERVAL_BLOCKS = 4` (100 seconds), and
`FINALITY_DEPTH_BLOCKS = 1000` (about 6.9 hours).

* **Anchor height.** Given chain tip height $h_{\text{tip}} \ge \mathsf{activation\_height} + 2$,
  the anchor height is $h_{\text{anchor}} = h_{\text{tip}} - 2$. Because a block
  at height $h$ is included once $h \le h_{\text{anchor}}$ ($h_{\text{tip}} - h \ge 2$),
  first publication occurs at **3 inclusive confirmations** (two blocks mined
  after inclusion), aligned to the next 4-block tick.
* **Unconditional tick publication.** A publisher MUST emit a canonical
  publication at every anchor height satisfying
  $(h_{\text{anchor}} - \mathsf{activation\_height}) \bmod 4 = 0$, whether or
  not new registrations arrived since the previous tick.
* **Archival block source.** Because full nodes MAY prune `vOpaquePayloads`
  bytes after validation [^opaque-payloads] or bound historical tree-replay
  depth, a publisher syncing from `activation_height` MUST read canonical
  blocks from an unpruned archival node or block archive that retains
  `vOpaquePayloads` bytes for every block since `activation_height`.
* **Catch-up behavior.** While catching up after startup or a chain
  reorganization, a query host MUST return HTTP `503 Service Unavailable`
  rather than serving a partial or intermediate-replay publication. The
  publication gate MUST remain closed until replay reaches the target canonical
  anchor and all native P8 sessions for that anchor are prepared.
* **Reorganization handling.** On a chain reorganization to common ancestor
  height $h_{\text{common}} \ge h_{\text{anchor}} - 1000$, the publisher MUST
  retain all canonical registrations at heights $\le h_{\text{common}}$
  (inclusively), discard registrations from heights $> h_{\text{common}}$,
  restore `running_hash` to its value after block $h_{\text{common}}$, and
  replay the canonical replacement chain before resuming publication.
* **Table lifecycle states.** Let `close_height` be the height of the block
  that filled the 20,480th entry of a table (`entries_count == 20480`). At
  publication anchor $h_{\text{anchor}}$:
  * `"open"`: `entries_count < 20480` (only the highest-indexed table MAY be
    open, and only when the registry is non-empty).
  * `"closed"`: `entries_count == 20480` and
    $h_{\text{anchor}} - \mathsf{close\_height} < 1000$.
  * `"final"`: `entries_count == 20480` and
    $h_{\text{anchor}} - \mathsf{close\_height} \ge 1000$.

Once a table reaches `"final"`, its table bytes, `rows_sha256`, and
`session_id` MUST NOT change. A query host MUST reject any publication attempt
that mutates a `"final"` table.

## Direct-addressed PIR table geometry

The registry uses the native P8 `reinspiring` single-server PIR profile
(`reinspiring-two-mask-p8-g27x1-m22-dq28-r10-v1`):

* `TABLE_ROWS_COUNT = 4096` rows per table.
* `ROW_BYTES = 8192` bytes per row (`TABLE_BYTES = 33,554,432` = `32 MiB` raw).
* `P8_PUBLIC_SETUP_BYTES = 45,056` bytes per table.
* `P8_QUERY_REQUEST_BYTES = 28,212` bytes (52-byte header + 28,160-byte PIR
  query payload).
* `P8_QUERY_REPLY_BYTES = 10,292` bytes (52-byte echoed header + 10,240-byte
  PIR reply payload).

Each registry entry (`DataEntry`, 1,604 bytes) is encoded as:

| Bytes | Field | Type | Description |
|------:|-------|------|-------------|
| 32 | `digest` | `byte[32]` | Key digest $\underline{\mathsf{D}}$. |
| 1,568 | `ek` | `byte[1568]` | ML-KEM-1024 encapsulation key. |
| 4 | `rank_index` | `u32` (LE) | Canonical rank of this entry. |

Five entries occupy each 8,192-byte row (`DATA_ROW_ENTRIES_COUNT_MAX = 5`,
`DATA_TABLE_ENTRIES_COUNT_MAX = 20,480`):

* Bytes `0..8020`: five consecutive 1,604-byte slots (`slot_index` `0..4`).
* Bytes `8020..8192`: 172 bytes of mandatory `0x00` padding.

Every `rank_index` maps deterministically to a unique physical coordinate:

$$\begin{aligned}
\mathsf{table\_index} &= \lfloor \mathsf{rank\_index} / 20480 \rfloor \\
r_{\text{local}} &= \mathsf{rank\_index} \bmod 20480 \\
\mathsf{row\_index} &= \lfloor r_{\text{local}} / 5 \rfloor \\
\mathsf{slot\_index} &= r_{\text{local}} \bmod 5
\end{aligned}$$

Existing entries never move when new keys are appended. Every unoccupied slot
(where the corresponding global rank is $\ge \mathsf{total\_entries\_count}$)
and all 172 trailing bytes of every row MUST be `0x00`. Both the publisher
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
   slots and trailing bytes `8020..8192`, extract `slot_index`, and verify:
   * `entry.rank_index == rank_index`,
   * `entry.digest == D`,
   * `entry.ek` passes FIPS 203 § 7.2 validation (all 1,024 coefficients `< 3329`),
   * $\mathsf{SHA\text{-}256}(\text{"zcash/ironwood/registry/v1/ek\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \mathsf{entry.ek}) = \underline{\mathsf{D}}$.
7. Cache $(\underline{\mathsf{D}} \mapsto \mathsf{entry.ek})$ locally.

## Companion Payment Discovery PIR (`/discovery/v1`)

Optional recipient-side discovery of ML-KEM-1024 ciphertexts over fixed
`1,600`-byte payloads (`kem_ct(1,568) || tag(32)`), deterministic ML-KEM-1024
keypair derivation from seed, adaptive count-or-day spans (`2,048` indexed
actions or `3,456` blocks), `4k8` bucket-row segment tables, trusted map
freshness verification, canonical `ironwood-hybrid-mlkem1024-v1` KDF, Enhance
PIR handoff, and offline/archival seed restoration are specified normatively in
the companion Payment Discovery PIR ZIP [^payment-discovery].

PKI Registry PIR hosts MAY co-locate `/discovery/v1` endpoints alongside
`/registry/v1`, sharing the same native P8 `reinspiring` engine and static
2-slot publication ring model while keeping `ZKR1` registrations and payment
discovery entries strictly isolated.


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

Row packing strongly favors publishing `ek` alone under ML-KEM-1024:

* `ek`-only `DataEntry`: $32 + 1{,}568 + 4 = 1{,}604\text{ B}$. Five entries
  occupy $5 \times 1{,}604 = 8{,}020 \le 8{,}192\text{ B}$ (**5 slots/row**,
  `20,480` keys/table).
* `(d, pk_d, ek)` `DataEntry`: $43 + 32 + 1{,}568 + 4 = 1{,}647\text{ B}$.
  Five entries need $5 \times 1{,}647 = 8{,}235 > 8{,}192\text{ B}$, dropping
  capacity to **4 slots/row** (`16,384` keys/table).

Publishing `ek` alone therefore yields **25% higher table density** (20% less
permanent PIR server RAM per key) while keeping Pallas discrete-logarithm
instances off-chain and preventing public registry scrapers from learning
payable receivers.

## Adaptive count-or-day Discovery PIR spans under ZIP 218

Under ZIP 218 [^zip-0218], a block contains at most 330 Ironwood actions at a
25-second target block spacing (3,456 blocks and 1,140,480 actions per day).
Sealing each Discovery span adaptively at `2,048` accepted entries or `3,456`
blocks (whichever occurs first at a block boundary) keeps mean row load at
`0.50` entries per row inside 4-slot `4k8` bucket-row segment tables
(64-seed overflow probability $1.15 \times 10^{-19}$ for uniform tags) while
preserving deterministic chain-derived span boundaries across independent
publishers and reorgs.

## Unconditional tick publication and finality-aligned sealing

Publishing unconditionally every 4 blocks ensures that the map document is a
pure function of canonical chain state independent of local publisher restart
history, and lets wallets enforce a strict freshness bound against stale-map
replay. Aligning table sealing (`FINALITY_DEPTH_BLOCKS = 1000`) with Zebra's
`MAX_BLOCK_REORG_HEIGHT` ensures that `"final"` tables never rewind, removing
the need for `recovery_epoch` counters or `HTTP 410` invalidation flows.

## Permanent PIR memory amplification

Each prepared `32 MiB` native P8 `reinspiring` table occupies approximately
`160.17 MiB` of resident server memory (`~8.01 KiB` per registered key across
`20,480` keys, a `5.23x` amplification over the 1,568-byte key). Under the
fixed `1,600`-byte ZIP 317 fee policy in [^opaque-payloads] (flat `5` logical
actions per Action: $1 + \lceil 1600 / 500 \rceil = 5$, at ZIP 2009's
1,000-zatoshi marginal fee [^zip-2009]), a `ZKR1` registration action costs
`5,000` zatoshis:

* Registering 1,000,000 spam keys (`+7.64 GiB` of permanent PIR server RAM)
  costs `50 ZEC` under conventional fee policy (`5 ZEC` per 100,000 users), or
  `0 ZEC` for a colluding miner because ZIP 317 is not enforced by consensus.
* Saturating ZIP 218's 330 Ironwood actions per block at 25-second spacing
  would add up to 1,140,480 keys per day (`~8.71 GiB/day`, `~3.10 TiB/year` of
  permanent PKI PIR RAM) at `57.02 ZEC/day`.

By contrast, Payment Discovery PIR spans are ephemeral and can be expired once
old spans fall outside the wallet sync window. Relying on ZIP 317 directly
requires no additional consensus rule beyond Opaque Action Payloads for
Ironwood, prices solo self-funded `ZKR1` registration at `5,000` zatoshis
(`40,000` zatoshis for an 8-action batch), and imposes a `50 ZEC` conventional
fee per million spam keys plus one shielded proof per action. Whether
miner-bypassed stuffing warrants any future consensus-level bound remains an
open operational question (see [Open Issues]).


# Security Considerations

* **Untrusted chain and HTTP inputs.** Publishers MUST treat all on-chain
  `vOpaquePayloads` bytes as untrusted: malformed `"ZKR1"` trailing bytes,
  invalid FIPS 203 coefficients, and duplicates MUST be handled
  deterministically without aborting ingestion. Clients MUST cap HTTP response
  body sizes while streaming (`4 MiB` for maps, `45,056` bytes for setups,
  `10,292` bytes for query replies) before allocation or JSON parsing, and MUST
  treat any non-200 HTTP status or malformed map semantics as a recoverable error
  rather than panicking.
* **Keyed deduplication against offline key grinding.** Because an adversary
  can grind arbitrary valid ML-KEM-1024 keys offline to trigger hash-table
  collisions, publishers SHOULD use a startup-keyed hash function with bounded
  lookup work for in-memory deduplication.
* **Archival availability under vOpaquePayloads pruning.** Because
  [^opaque-payloads] permits full nodes to prune opaque payloads after
  validation, a new PKI registry publisher syncing from activation MUST sync
  from an unpruned archival node or verify downloaded `"final"` table snapshots
  against canonical `rows_sha256` and `running_hash` commitments.
* **Downstream KEM anonymity.** Because $\underline{\mathsf{ek}}$ is public
  on-chain, the companion hybrid note-encryption scheme MUST ensure ciphertext
  key-privacy so that an observer holding every registered
  $\underline{\mathsf{ek}}$ cannot test whether a ciphertext was encapsulated
  to a particular key.


# Deployment

This optional Phase-2 extension requires activation of Opaque Action Payloads
for Ironwood [^opaque-payloads] (which builds on ZIP 248 v7 transactions
[^zip-0248]). Base ML-KEM-1024 wallets using full public keys in addresses can
deploy ahead of PKI Registry PIR without waiting for `/registry/v1` hosts. No
additional consensus upgrade is required to deploy `/registry/v1` and
`/discovery/v1` on regtest or Testnet once NU9 opaque-payload bundles are
available, unless a consensus-enforced registration burn or cap is adopted
separately. Wallets MUST NOT display short PQ receivers before at least one
independent query host is operational on the target network and a ZIP 316
receiver typecode is assigned.


# Reference implementation

The PKI Registry (`/registry/v1`), Payment Discovery PIR (`/discovery/v1`,
`ironwood-discovery-pir/v1`), NU9 `BLAKE2b-256` opaque payload commitments
(`ZTxIdIrnPaylLeaf` / `ZTxIdIrnPaylList`, fixed `1,600` bytes without length
prefix), native P8 `reinspiring` HTTP hosts/clients, and
`ironwood-shared/store` publication store are implemented as Draft PRs in
`valargroup/wallet-pir`:

* <https://github.com/valargroup/wallet-pir/pull/497> (`zakura-server-chain` NU9 decoding)
* <https://github.com/valargroup/wallet-pir/pull/498> (`ironwood-shared` protocol and `store`)
* <https://github.com/valargroup/wallet-pir/pull/499> (`ironwood-publisher` PKI and Discovery publisher)
* <https://github.com/valargroup/wallet-pir/pull/500> (`pir-publisher` and `pir-query-server` host integration)


# Test Vectors

The reference implementation includes deterministic test coverage for:

* Fixed `1,600`-byte opaque-payload digest vectors (`ZTxIdIrnPaylLeaf` /
  `ZTxIdIrnPaylList` without length prefix) aligned with `common#1005` and
  [^opaque-payloads], plus single-payload authentication via sibling individual
  payload hashes.
* FIPS 203 § 7.2 modulus boundary checks across all 1,024 coefficients
  ($c = 3328$ accepted, $c = 3329$ rejected) and `ZKR1` (`0x00^28` trailer) /
  prefix-free payment discovery action codecs.
* Direct-addressed slot bijection across row (`4 -> 5`) and table
  (`20,479 -> 20,480`) boundaries, strict `0x00` negative-space padding,
  depth-1,000 reorg truncation/replay, and live native P8 HTTP round-trips.

Frozen cross-implementation hex vectors for `KeyDigest`, `ShortReceiver`,
`MapDocument`, and `DiscoveryEntry` will be added before this draft moves to
Proposed status.


# Open Issues

* **Miner-bypassed PKI DRAM stuffing.** The flat `5` logical-action fee policy
  in [^opaque-payloads] prices `ZKR1` registrations at `5,000` zatoshis per key
  (`50 ZEC` per million spam keys) under conventional mempool policy, with zero
  extra consensus changes. Evaluate whether a colluding miner bypassing
  conventional fees poses a practical operational risk at deployment scale.
* **Archival availability of pruned vOpaquePayloads entries.** Decide whether
  `ZKR1` registrations remain in prunable `vOpaquePayloads` (relying on
  archival nodes and verified `"final"` table snapshots) or require a
  non-prunable on-chain facility.
* **ZIP 316 Unified Address receiver typecode.** Assign a formal ZIP 316
  [^zip-0316] receiver typecode for the 79-byte short PQ receiver and define
  its interaction with legacy Ironwood receivers in the same Unified Address.
* **PIR profile agility.** Specify how a future PIR profile or registration
  version (`ZKR2`) activates at an explicit block height without invalidating
  existing `"final"` v1 tables.
* **Self-funded `ZKR1` change-output privacy.** Coordinate with
  [^pq-onboarding] on how wallets handle leftover value from a self-funded
  shielded `ZKR1` registration transaction without mixing a payment payload
  into a dedicated registration bundle or degrading payload uniformity.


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

[^opaque-payloads]: [Draft ZIP: Opaque Action Payloads for Ironwood](https://github.com/zcash/zips/pull/1605)

[^hybrid-mlkem1024]: [Draft ZIP: Hybrid ML-KEM-1024 Note Encryption for Ironwood](draft-ford-ironwood-hybrid-mlkem1024.md)

[^pq-onboarding]: [Draft ZIP: Zero-Balance Post-Quantum Onboarding and Self-Funded Key Registration](draft-ford-pq-onboarding.md)

[^payment-discovery]: [Draft ZIP: Private Payment Discovery PIR, Bucket-Row Segments, and Seed Recovery for Ironwood](draft-ford-ironwood-mlkem-payment-discovery-pir.md)
