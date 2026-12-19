    ZIP: Unassigned
    Title: Private Payment Discovery PIR, Lossless Overflow, and Seed Recovery for Ironwood
    Owners: Ryan Quinn Ford <ryan@zcashlabs.com>
    Status: Draft
    Category: Standards / Wallet / Ecosystem
    Created: 2026-12-16
    License: MIT


# Terminology

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" in this
document are to be interpreted as described in BCP 14 [^BCP14] when, and only
when, they appear in all capitals.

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

Account KEM root

: A 32-byte network-separated secret derived from an account's Ironwood root
  secret and $\underline{\mathsf{genesis\_hash}}$, from which all diversified
  ML-KEM-768 keypairs for that account are deterministically derived.

Discovery tag

: A 16-byte (128-bit) pseudorandom tag carried in the trailing 32-byte
  discovery metadata of an opaque payload so that the recipient can retrieve
  its ML-KEM-768 ciphertext privately via PIR without blind trial decapsulation.

Adaptive discovery span

: A contiguous inclusive block range
  $[\mathsf{start\_height}, \mathsf{end\_height}]$ indexed into one 32 MiB
  Discovery PIR table and one companion lossless overflow list, sealed
  deterministically when its total indexed action count reaches 10,000 or its
  block length reaches 3,456 (one day at 25-second spacing).

Overflow list

: The canonical sequence of 1,132-byte `DiscoveryEntry` records whose target
  PIR row already held 7 entries during span ingestion, committed by
  `overflow_sha256` and served alongside the PIR table so zero payments are
  ever lost to row collisions.

Discovery publisher

: Any party that derives deterministic Discovery PIR tables, overflow lists,
  and `/discovery/v1/map` documents from canonical Zcash blocks without
  coordinating with other publishers.


# Abstract

Adding ML-KEM-768 post-quantum confidentiality to *Ironwood pool* note
encryption requires recipients to obtain a 1,088-byte ML-KEM-768 ciphertext
$\underline{\mathsf{kem\_ct}}$ for each incoming payment before they can derive
the symmetric note-encryption key and decrypt `encCiphertext`. Unlike classical
elliptic-curve viewing keys, ML-KEM does not support key diversification across
unlinkable addresses: a wallet with hundreds of independent addresses would
otherwise have to run hundreds of ML-KEM decapsulations per on-chain action or
leak its addresses to an indexing server. Furthermore, if a recipient is offline
longer than a server's hot memory window or restores a wallet from a seed
phrase, both deterministic keypair regeneration and lossless ciphertext
availability are required to recover funds.

This ZIP specifies an optional wallet-side Payment Discovery PIR performance
extension (`/discovery/v1`), lossless overflow handling, deterministic
diversified ML-KEM-768 keypair derivation, and offline seed recovery riding on
Opaque Action Payloads for Ironwood [^opaque-payloads]. Base ML-KEM-768 wallets
that do not implement PIR remain fully supported at outset via direct trial
decapsulation of the leading 1,088 bytes of any `opaquePayloadLen = 1088` or
`opaquePayloadLen = 1120` payload:

* **Trial-decryption-compatible payload layout (`opaquePayloadLen = 1120`).**
  Each opaque payload places the FIPS 203 ML-KEM-768 ciphertext first, followed
  by 32 bytes of prefix-free discovery metadata:
  `kem_ct(1088) || tag(16) || hint(16)`. Because `kem_ct` always occupies bytes
  `0..1088`, non-PIR wallets can trial-decapsulate payments directly—even inside
  mixed `1,120`-byte bundles—without implementing Discovery PIR. Non-payment
  actions in the same bundle carry genuine throwaway ML-KEM-768 ciphertexts.
* **Independent of PKI Registry PIR.** Discovery PIR works identically whether
  senders obtain $\underline{\mathsf{ek}}$ directly from a full-key hybrid
  address / `req-pqek` URI (Phase 1, no registry required) or from a 79-byte
  short PQ receiver via PKI Registry PIR (Phase 2) [^pki-pir].
* **Deterministic diversified ML-KEM-768 derivation.** Network-separated
  `BLAKE2b-256` / `BLAKE2b-512` derivation producing the 64-byte FIPS 203
  `(d || z)` seed for `ML-KEM-768.KeyGen_internal` per `(scope, diversifier_index)`,
  enabling full 24-word seed restoration of every address keypair and discovery
  tag.
* **First-contact and bilateral channel discovery tags.** Off-chain-bound
  128-bit first-contact tags (`tag_0`) preventing chain observers holding
  public $\underline{\mathsf{ek}}$ values from computing a recipient's
  tag, plus ratcheted follow-up tags (`tag_c`) derived from the established
  ML-KEM shared secret.
* **Adaptive count-or-day span sealing.** Deterministic block-aligned spans
  that seal at 10,000 total indexed actions or 3,456 blocks (one day at
  ZIP 218's 25-second block spacing [^zip-0218]), reducing server RAM and
  mobile scan bandwidth by roughly 100x at realistic volume while splitting
  cleanly under sustained block saturation.
* **Lossless bounded per-span overflow (`GET /discovery/v1/overflow/{session_id}`).**
  Counting overflow toward the 10,000-action seal threshold bounds every span's
  overflow list to at most 10,329 entries even under single-tag flood spam,
  while ensuring zero legitimate payments are ever dropped by 7-slot row
  collisions.
* **Authenticated retrieval, action-bound hybrid KDF, and cold-tier recovery.**
  Trusted chain freshness checks on `/discovery/v1/map`, single-payload
  authentication against the bundle's opaque payload digest, hybrid note-key
  derivation binding full `vOpaquePayloads[i]` bytes, and cold archival PIR plus
  archival full-node trial-decryption recovery for long-offline and
  seed-restoring wallets.

This ZIP does not change Zcash consensus rules or the Ironwood circuit.


# Motivation

Post-quantum note confidentiality works at outset without any PIR
infrastructure: a wallet can publish its full encapsulation key in its address
and directly trial-decapsulate every on-chain ML-KEM-768 ciphertext. However,
scaling post-quantum receipt to mobile light wallets and multi-address accounts
introduces four performance and recovery challenges that this optional
extension addresses:

1. **Standard ML-KEM cannot be diversified, and naive scanning is bandwidth-heavy.**
   In Sapling and Orchard, a single incoming viewing key `ivk` trial-decrypts
   payments sent to any number of unlinkable diversified addresses `(d, pk_d)`.
   Standard FIPS 203 ML-KEM-768 has no analogous viewing key: unlinkable
   addresses require independent `(dk_i, ek_i)` keypairs. Even with a single
   key, downloading every `1,120`-byte opaque payload imposes up to `1.45 GB/day`
   under ZIP 218 saturation; with multiple active keys, blind trial
   decapsulation also scales linearly in wallet address count.
2. **Fixed short epochs fail at 25-second block spacing.** Under ZIP 218
   [^zip-0218], 330 Ironwood actions per block can occur every 25 seconds
   (3,456 blocks per day). A fixed 32-block epoch avoids table saturation under
   worst-case spam, but creates 108 mostly-empty 32 MiB tables per day
   (`506.8 GiB` of 30-day resident server RAM and `271 MB/mo` of mobile
   bandwidth per watched tag at 10,000 payments/day). Adaptive count-or-day
   sealing collapses both costs by ~100x while preserving full saturation
   headroom.
3. **Lossless discovery is mandatory for payment safety.** Dropping the 8th
   entry when 8 actions hash into one 7-slot PIR row would allow birthday
   collisions—or an adversary targeting a victim's `first_contact_tag`—to make
   valid on-chain payments invisible to PIR clients. A deterministic,
   content-addressed per-span overflow list eliminates payment loss completely.
4. **Offline and seed-restoring wallets cannot fall back to classical ECDH-only
   trial decryption.** Because hybrid note encryption mixes `ml_kem_ss` into the
   symmetric note key, `encCiphertext` is unrecoverable without `kem_ct` from
   `vOpaquePayloads`. Seed recovery therefore requires deterministic derivation
   of every diversified `(dk_i, ek_i)` together with either archival Discovery
   PIR spans or direct ML-KEM trial decapsulation against an unpruned archival
   node retaining `vOpaquePayloads`.


# Threat Model

## Adversaries

* A *curious or malicious discovery query host* observes all incoming PIR
  requests, setup fetches, overflow fetches, timing, and client IP addresses,
  and may attempt to withhold spans, replay stale maps, serve tampered rows or
  overflow bytes, or induce retries.
* A *passive chain observer* archives every on-chain transaction, any public
  `ZKR1` encapsulation key from [^pki-pir], and every `opaquePayloadLen = 1120`
  opaque payload, and may hold a future cryptographically relevant
  quantum computer (CRQC) capable of breaking Pallas discrete logarithms.
* A *spam or targeted-collision adversary* pays transaction fees to flood a
  single discovery tag or random tags with `opaquePayloadLen = 1120` actions to
  trigger row overflows, inflate overflow lists, or exhaust publisher RAM.
* A *sender-side or network reorg adversary* triggers chain reorganizations up
  to full-node rollback limits or copies a valid `vOpaquePayloads[i]` entry into an
  unrelated transaction action.

## What this protocol guarantees

* **Private single-server retrieval:** Under the security of the native P8
  `reinspiring` PIR scheme, a query host cannot determine which of the 4,096
  rows in a span a client queried.
* **Zero dropped payments:** Every on-chain `opaquePayloadLen = 1120` discovery
  action in a span is retrievable either in its deterministic 7-slot PIR row or
  in the span's authenticated overflow list, even under adversarial single-tag
  flooding.
* **Bounded overflow under spam:** Counting both PIR-placed and overflowed
  actions toward the 10,000-action span seal threshold bounds every span's
  overflow list to at most 10,329 entries (~11.1 MiB) regardless of attacker
  tag distribution.
* **Deterministic cross-publisher agreement:** Independent publishers following
  canonical Zcash blocks derive byte-identical PIR tables, overflow payloads,
  `running_hash` commitments, and `session_id` values with zero coordination.
* **Complete seed recoverability and direct trial-decryption compatibility:**
  Given the account seed and access to either cold archival `"final"` Discovery
  PIR spans or an unpruned archival full node retaining `vOpaquePayloads`, a
  restored wallet recovers every diversified ML-KEM keypair, discovery tag, and
  incoming payment—and any non-PIR wallet can trial-decapsulate
  `vOpaquePayloads[i][0..1088]` directly.

## What this protocol does not guarantee

* **Network-layer anonymity:** A query host observes client IP addresses, query
  counts, timing, and which span IDs a client polls. Wallets SHOULD use Tor or
  an equivalent anonymizing transport and SHOULD batch/pad polling schedules.
* **Protection against an adversary holding the recipient's full public
  address:** Anyone who obtains the complete receiver
  $(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}}, \underline{\mathsf{D}})$
  can compute `tag_0` and observe first-contact payment actions directed to
  that address. Subsequent payments using bilateral `tag_c` ($c \ge 1$) are
  unlinkable to third parties.
* **Availability if all archival copies of `vOpaquePayloads` are pruned:** If every
  full node prunes `vOpaquePayloads` for an historical block and no archival
  Discovery PIR host retains the corresponding `"final"` span, recipients who
  were offline during that window cannot recover the affected `kem_ct` from the
  chain alone (see [Offline recovery, archival retention, and seed restoration]).


# Privacy Implications

## First-contact tag binding

Because encapsulation keys $\underline{\mathsf{ek}}$ may be published on-chain
by [^pki-pir] (or shared across public channels), deriving a first-contact tag
solely from $\underline{\mathsf{ek}}$ or $\underline{\mathsf{D}}$ would let any
passive chain observer precompute every registered user's tag and link all
first-contact payments to their registrations. Binding the off-chain Ironwood
receiver $(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}})$ into `tag_0`
ensures that chain observers who never received the recipient's out-of-band
address cannot compute `tag_0`.

## Equal-length bundles and genuine throwaway dummies

Under [^opaque-payloads], every action in an Ironwood bundle shares one
`opaquePayloadLen`. Because uniform random bytes are statistically
distinguishable from genuine ML-KEM-768 ciphertexts (total variation distance
$\ge 0.80$ due to compression modulo $q = 3329$), non-payment actions such as
change outputs or legacy outputs in a bundle MUST carry genuine ML-KEM-768
ciphertexts encapsulated to fresh throwaway keys, followed by 32 random bytes
of trailing filler when `opaquePayloadLen = 1120`.

## Overflow list privacy

When `overflow_count > 0` for a span, every wallet scanning that span downloads
the exact same public overflow payload (identical bytes for all clients,
typically 0 bytes under low traffic or ~17 KB at 10,000 random entries), so
downloading the overflow list reveals nothing about which tag a wallet is
seeking.

## Prefix-free uniform payloads and shared anonymity set with non-PIR wallets

Aligned with the wallet guidance of [^opaque-payloads], payment payloads carry
no cleartext magic prefix: every `opaquePayloadLen = 1120` entry consists
solely of `kem_ct(1088) || tag(16) || hint(16)`. Placing `kem_ct` at byte
offset `0` lets non-PIR wallets trial-decapsulate `vOpaquePayloads[i][0..1088]`
identically across both `1,088`-byte and `1,120`-byte bundles. Furthermore,
under the 500-byte fee unit of [^opaque-payloads], `1,088` and `1,120` bytes
carry the exact same fee (`4` logical actions per Action), allowing non-PIR
wallets to pad trailing bytes `1088..1120` with random filler so PIR and
non-PIR payments share one `1,120`-byte anonymity set. Because optional `ZKR1`
registrations use `opaquePayloadLen = 1188` [^pki-pir], discovery indexers
select payment payloads cleanly by length (`opaquePayloadLen == 1120`) without
trial-parsing. Whether a future version should add an explicit namespace prefix
remains listed in [Open Issues].


# Requirements

1. **Deterministic derivation:** A wallet restored solely from its seed phrase
   and network identifier MUST regenerate the exact same `(dk_i, ek_i)`
   keypairs and `first_contact_tag` values for every `(scope, diversifier_index)`.
2. **Trial-decryption compatibility at outset:** Placing `kem_ct` at bytes
   `0..1088` MUST allow base ML-KEM-768 wallets without Discovery PIR to
   trial-decapsulate `opaquePayloadLen = 1120` payloads directly, including in
   mixed bundles paying both PIR and non-PIR recipients.
3. **Adaptive deterministic spans:** Independent discovery publishers MUST
   seal spans strictly at block boundaries using only canonical chain data,
   achieving `<= 1` table/day at low volume and `<= 10,329` indexed actions per
   table under ZIP 218 block saturation.
4. **Lossless retrieval:** No on-chain `opaquePayloadLen = 1120` payment action
   may be silently dropped due to row collisions; PIR plus the span's
   authenticated overflow list MUST return every matching entry.
5. **Fail-closed untrusted I/O:** Publishers and clients MUST bound all
   streamed HTTP responses, verify `X-Map-Sha256`, `public_sha256`,
   `overflow_sha256`, strict `0x00` PIR row padding, and trusted chain
   freshness without panicking.
6. **Action-bound hybrid decryption:** Recipients MUST bind the full
   `vOpaquePayloads[i]` bytes, `ephemeralKey`, `cmx`, `ecdh_ss`, and `ml_kem_ss`
   into hybrid note-key derivation so misdelivered or copied payloads fail
   decryption.


# Non-requirements

* Replacing classical Ironwood note commitments, nullifiers, or zero-knowledge
  circuits.
* Requiring PKI Registry PIR [^pki-pir] or Discovery PIR to send or receive
  base ML-KEM-768 payments.
* Providing consensus-enforced archival storage of `vOpaquePayloads` across
  all pruned full nodes.
* Providing a multi-server PIR protocol or hiding which span IDs a wallet polls.


# Specification

## Deterministic ML-KEM-768 keypair derivation from seed

To guarantee lossless 24-word seed recovery across independent per-address
ML-KEM-768 keypairs, wallets MUST derive each address's FIPS 203 ML-KEM-768
seed deterministically from the account's Ironwood root secret and network
genesis hash.

### Account KEM root

Given a 32-byte account-level Ironwood root secret $\underline{\mathsf{sk\_acct}}$
(derived from the wallet seed under ZIP 32 account derivation) and the 32-byte
network $\underline{\mathsf{genesis\_hash}}$ in protocol byte order:

$$\underline{\mathsf{kem\_root}} = \mathsf{BLAKE2b\text{-}256}(\text{"Zcash\_Irn\_KEMRot"},\; \underline{\mathsf{sk\_acct}} \mathbin{\|} \underline{\mathsf{genesis\_hash}})$$

Including $\underline{\mathsf{genesis\_hash}}$ guarantees that Mainnet, Testnet,
and Regtest wallets derived from the same seed never share ML-KEM keypairs.

### Per-address FIPS 203 seed `(d || z)`

Define the 1-byte address scope $\mathsf{scope} \in \{0, 1\}$, where `0` denotes
external receiving addresses and `1` denotes internal (change/private) addresses,
aligned with ZIP 32 / ZIP 333 [^zip-0333]. For a 32-bit unsigned
$\mathsf{diversifier\_index}$ corresponding to the Ironwood diversified
receiver $(\underline{\mathsf{d}}_i, \underline{\mathsf{pk\_d}}_i)$:

$$\underline{\mathsf{kem\_seed}}_i = \mathsf{BLAKE2b\text{-}512}(\text{"Zcash\_Irn\_KEMKey"},\; \underline{\mathsf{kem\_root}} \mathbin{\|} \mathsf{scope}_{\text{u8}} \mathbin{\|} \mathsf{diversifier\_index}_{\text{u32 LE}})$$

Wallets MUST pass the 64-byte $\underline{\mathsf{kem\_seed}}_i$ as
$d = \underline{\mathsf{kem\_seed}}_i[0..32]$ and
$z = \underline{\mathsf{kem\_seed}}_i[32..64]$ to FIPS 203
`ML-KEM.KeyGen_internal(d, z)` [^fips-203] to obtain the exact 1,184-byte
encapsulation key $\underline{\mathsf{ek}}_i$ and corresponding decapsulation
key $\underline{\mathsf{dk}}_i$.

Wallets MUST NOT persist raw random ML-KEM keypairs without seed derivation
for any address intended to be recoverable from a seed phrase.

## On-chain opaque payload encoding (`opaquePayloadLen = 1120`)

Discovery-enabled payment actions ride in the NU9 Ironwood opaque payload
vector `vOpaquePayloads` [^opaque-payloads] with `opaquePayloadLen = 1120` and
no cleartext type prefix. Placing `kem_ct` first preserves direct trial
decapsulation for base ML-KEM-768 wallets that do not implement Discovery PIR:

| Offset | Field | Length (bytes) | Encoding |
| --- | --- | ---: | --- |
| `0..1088` | `kem_ct` | 1,088 | FIPS 203 ML-KEM-768 ciphertext |
| `1088..1104` | `tag` | 16 | 128-bit discovery tag (`DiscoveryTag`, first 16 B of discovery metadata) |
| `1104..1120` | `hint` | 16 | 128-bit encrypted note/recovery hint (last 16 B of discovery metadata) |
| **Total** | | **1,120** | Exact action `vOpaquePayloads[i]` length |

Base ML-KEM-768 wallets without Discovery PIR scan any bundle with
`opaquePayloadLen = 1088` or `opaquePayloadLen = 1120` by decapsulating
`vOpaquePayloads[i][0..1088]`, binding the full `vOpaquePayloads[i]` bytes into
the hybrid note-key KDF below, and ignoring any trailing 32-byte metadata. When
a sender pays a non-PIR recipient inside a `1,120`-byte bundle, the sender
fills `vOpaquePayloads[i][1088..1120]` with 32 fresh random bytes.

Every discovery publisher scans all non-coinbase transactions in each canonical
block from `activation_height` onward in strict `(tx_index, action_index)`
order:

1. If `len(vOpaquePayloads[i]) != 1120`, ignore the action silently (this
   includes `1,088`-byte base-only bundles, `1,188`-byte `"ZKR1"` registration
   actions, and empty opaque payload bundles).
2. Extract `kem_ct = vOpaquePayloads[i][0..1088]`,
   `tag = vOpaquePayloads[i][1088..1104]`, and
   `hint = vOpaquePayloads[i][1104..1120]`, and construct the 1,132-byte
   `DiscoveryEntry` by stamping `(height, tx_index, action_index)`. If all
   1,132 bytes are zero (impossible for any valid `height >= 1` or non-zero
   field), count as malformed and skip.
3. Otherwise index the entry into the active adaptive discovery span.

Non-payment actions (such as change outputs, legacy-recipient outputs, or
padding actions) in the same equal-length `opaquePayloadLen = 1120` Ironwood
bundle MUST carry a genuine ML-KEM-768 ciphertext encapsulated to a fresh
throwaway keypair followed by 32 fresh random bytes (`tag` and `hint`).

## Discovery tag derivation

### First-contact tag (`tag_0`)

For the initial payment to a recipient's PQ receiver
$(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}}, \underline{\mathsf{D}})$
(whether delivered via a direct full-key hybrid address, a `req-pqek` payment
request [^pq-onboarding], or a Phase-2 79-byte short receiver [^pki-pir]):

$$\mathsf{tag}_0 = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/first-contact\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \underline{\mathsf{d}} \mathbin{\|} \underline{\mathsf{pk_d}} \mathbin{\|} \underline{\mathsf{D}})[0..16]$$

### Bilateral follow-up channel tag (`tag_c`)

Once a sender and recipient establish a shared 32-byte ML-KEM-768 secret
$\underline{\mathsf{ss}}$ from a first-contact payment, subsequent payments
along that bilateral channel SHOULD use monotonic counter $c \ge 1$:

$$\mathsf{tag}_c = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/channel\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \underline{\mathsf{ss}} \mathbin{\|} c_{\text{u64 LE}})[0..16]$$

Because $\underline{\mathsf{ss}}$ is known only to the sender and recipient,
third parties holding the recipient's public address cannot compute $\mathsf{tag}_c$
for $c \ge 1$.

## Adaptive count-or-day span sealing and reorganizations

Discovery PIR partitions canonical blocks from `activation_height` onward into
contiguous, non-overlapping adaptive spans indexed by zero-based `epoch_id`:

| Parameter | Value | Meaning |
| --- | ---: | --- |
| `DISCOVERY_SPAN_ENTRIES_TARGET` | `10,000` | Total discovery actions (PIR + overflow) sealing a span |
| `DISCOVERY_SPAN_BLOCKS_MAX` | `3,456` | Maximum blocks per span (1 day at ZIP 218 25 s spacing) |
| `DISCOVERY_SPAN_ENTRIES_HARD_MAX` | `10,329` | Hard cap (`9,999 + 330` ZIP 218 actions in closing block) |
| `DISCOVERY_OVERFLOW_BYTES_MAX` | `11,692,428` | Hard byte cap on one span's overflow list (`10,329 * 1,132`) |
| `FINALITY_DEPTH_BLOCKS` | `1,000` | Finality depth matching Zebra and Zakura rollback ceiling |

### Deterministic close-after-ingest rule

Blocks are NEVER split across two spans:

1. Block `height = activation_height` opens span `epoch_id = 0` with
   `start_height = activation_height`, `end_height = activation_height`, and
   `closed = false`.
2. For each subsequent block $h > \mathsf{activation\_height}$:
   * If the latest span has `closed == true`, open a new span `epoch_id + 1`
     with `start_height = h`, `end_height = h`, `closed = false`.
   * Otherwise extend the current open span by setting `end_height = h`.
3. Ingest all `opaquePayloadLen = 1120` discovery actions of block $h$ into the
   active span.
4. After ingesting block $h$, let
   $\mathsf{total\_indexed} = \mathsf{entries\_count} + \mathsf{overflow\_count}$
   be the span's cumulative discovery actions (both PIR-placed and overflowed).
   Set `closed = true` if and only if:
   $$\mathsf{total\_indexed} \ge 10000 \quad\text{or}\quad (h - \mathsf{start\_height} + 1) \ge 3456$$

### Span lifecycle states

Every span descriptor's lifecycle state is a pure deterministic function of
`(start_height, end_height, entries_count, overflow_count, anchor_height)`:

* `"open"`: span is not sealed (`total_indexed < 10000` and
  `end_height - start_height + 1 < 3456`); MUST be the last span in the map
  with `end_height == anchor_height`.
* `"closed"`: span is sealed and
  `end_height + FINALITY_DEPTH_BLOCKS > anchor_height`.
* `"final"`: span is sealed and
  `end_height + FINALITY_DEPTH_BLOCKS <= anchor_height`.

Once a span reaches `"final"`, its `start_height`, `end_height`,
`rows_sha256`, `overflow_sha256`, and `session_id` MUST NEVER mutate.

### Sequential commitment and reorg recovery

The publisher maintains a sequential commitment across every accepted and
overflowed `DiscoveryEntry` in canonical chain order:

$$\underline{\mathsf{H}}_0 = 0^{32}, \qquad \underline{\mathsf{H}}_{k+1} = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/hash\textbackslash0"} \mathbin{\|} \underline{\mathsf{H}}_k \mathbin{\|} \mathsf{encode}(\mathsf{entry}_k))$$

The publisher maintains a fixed 1,001-slot finality ring buffer indexed by
`height mod 1001` recording `(height, block_hash, epoch_id, epoch_closed_after_block, total_entries_count, total_overflow_count, running_hash)`.
On a reorganization to inclusive common ancestor $h_{\text{common}}$ within
`FINALITY_DEPTH_BLOCKS` of tip:

1. Verify no rolled-back block in $(h_{\text{common}} + 1)..h_{\text{tip}}$
   belongs to a `"final"` span before mutating any state.
2. Pop PIR entries and overflow entries back to the ancestor slot's counts,
   restoring per-row occupancy counts and marking modified spans dirty.
3. Reset any spans opened strictly above $h_{\text{common}}$ and restore the
   ancestor span's `(end_height, closed)` flags without touching any `"final"`
   span.
4. Set `catching_up = true` (returning HTTP `503`) until replay reaches the new
   canonical chain anchor and all native P8 sessions for that anchor are
   prepared.

Publishers syncing from `activation_height` (or across spans older than a
node's historical replay window) MUST read canonical blocks from an unpruned
archival node or block archive retaining `vOpaquePayloads` bytes for every
block in their indexing window, and MUST keep the publication gate closed
(returning HTTP `503`) throughout cold startup replay. Because blocks are
indexed up to $h_{\text{anchor}} = h_{\text{tip}} - 2$, a newly mined payment
first becomes discoverable at **3 inclusive confirmations** (two blocks mined
after inclusion), aligned to the next publication tick.

## PIR table geometry and lossless per-span overflow

Each Discovery PIR span uses the native P8 `reinspiring` geometry: 4,096 rows
of 8,192 bytes (`33,554,432` bytes raw, `~160.17 MiB` prepared in RAM).

### `DiscoveryEntry` layout (1,132 bytes)

The first 1,120 bytes of each `DiscoveryEntry` are the verbatim on-chain
`vOpaquePayloads[i]` bytes (`kem_ct || tag || hint`), followed by the 12-byte
canonical chain coordinate:

| Field | Length (bytes) | Encoding |
| --- | ---: | --- |
| `kem_ct` | 1,088 | FIPS 203 ML-KEM-768 ciphertext |
| `tag` | 16 | 128-bit `DiscoveryTag` |
| `hint` | 16 | 128-bit encrypted hint bytes |
| `height` | 4 | `u32` little-endian block height |
| `tx_index` | 4 | `u32` little-endian transaction index in block |
| `action_index` | 4 | `u32` little-endian Ironwood action index in bundle |
| **Total** | **1,132** | Fixed slot size |

### Row addressing and strict zero padding

Each valid `DiscoveryEntry` in span `epoch_id` maps deterministically to row:

$$\mathsf{row\_index} = \mathsf{u32\_LE}(\mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/row\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \mathsf{epoch\_id}_{\text{LE}} \mathbin{\|} \mathsf{tag})[0..4]) \bmod 4096$$

Each 8,192-byte row holds up to **7** contiguous entries (`7 * 1,132 = 7,924`
bytes) in canonical arrival order. All unoccupied slots through byte 7,924 and
all trailing 268 bytes (`7,924..8,192`) MUST be strictly `0x00`. Clients MUST
reject any decrypted row containing a non-zero padding byte or a gap between
occupied slots.

### Lossless per-span overflow payload

If `row_index` already holds 7 entries when a valid `DiscoveryEntry` arrives:

1. The entry is NOT placed in the PIR table; instead it is appended to the
   span's lossless overflow list in exact canonical chain order
   `(height, tx_index, action_index)`, and `overflow_count` is incremented.
2. The span's canonical overflow payload is the exact concatenation of its
   `overflow_count` encoded 1,132-byte `DiscoveryEntry` records (0 bytes when
   `overflow_count == 0`).
3. `overflow_sha256` is the SHA-256 digest of that byte sequence
   (`SHA-256("")` when `overflow_count == 0`).

### Content-addressed `session_id`

Each span's `session_id` commits to the protocol, network, span ID, PIR table,
public setup, and lossless overflow payload:

$$\mathsf{session\_id} = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/session\textbackslash0"} \mathbin{\|} \text{"ironwood-discovery-pir/v1\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \mathsf{epoch\_id}_{\text{LE}} \mathbin{\|} \underline{\mathsf{rows\_sha256}} \mathbin{\|} \underline{\mathsf{public\_sha256}} \mathbin{\|} \underline{\mathsf{overflow\_sha256}})$$

## HTTP wire protocol (`/discovery/v1`)

Query hosts retain a static 2-slot publication ring (`[active, previous]`) and
MUST return HTTP `503 Service Unavailable` before the first publication or
while catching up after a reorganization.

### `GET /discovery/v1/map`

Returns canonical compact JSON (`Content-Type: application/json`,
`Cache-Control: no-store`, `X-Map-Sha256: <64-char lowercase hex>`) containing:

* `protocol`: `"ironwood-discovery-pir/v1"`
* `profile`: `"reinspiring-two-mask-p8-g27x1-m22-dq28-r10-v1"`
* `genesis_hash`, `activation_height`, `span_blocks_max` (`3456`),
  `span_entries_target` (`10000`)
* `anchor_height`, `anchor_hash`, `total_entries_count`,
  `total_overflow_count`, `running_hash`
* `epochs`: contiguous array of span descriptors, each containing `epoch_id`,
  `start_height`, `end_height`, `entries_count`, `overflow_count`, `state`,
  `rows_sha256`, `public_sha256`, `overflow_sha256`, and `session_id`.

Clients MUST verify `X-Map-Sha256`, compact canonical JSON round-trip, exact
span contiguity (`epochs[0].start_height == activation_height`,
`epochs[i].start_height == epochs[i-1].end_height + 1`,
`epochs.last().end_height == anchor_height`), every span's lifecycle state and
`session_id`, and `overflow_sha256 == SHA-256("")` whenever
`overflow_count == 0`.

### `GET /discovery/v1/setup/{session_id}`

Returns the exact 45,056-byte native P8 public setup for `session_id`
(`Content-Type: application/octet-stream`,
`Cache-Control: public, max-age=31536000, immutable`), HTTP `400` on invalid
hex, HTTP `404` if unknown, or HTTP `503` while catching up.

### `GET /discovery/v1/overflow/{session_id}`

Returns the exact `overflow_count * 1,132`-byte canonical overflow payload for
`session_id` (`Content-Type: application/octet-stream`,
`Cache-Control: public, max-age=31536000, immutable`), HTTP `400` on invalid
hex, HTTP `404` if unknown, or HTTP `503` while catching up.

### `POST /discovery/v1/query/{session_id}`

Accepts an exact 28,212-byte `application/octet-stream` body consisting of a
52-byte header (`"ZDQ1"(4) || session_id(32) || nonce(16)`) followed by a
28,160-byte P8 encrypted query payload. Returns HTTP `200 OK` with an exact
10,292-byte reply (echoing the 52-byte header followed by the 10,240-byte
encrypted reply), HTTP `409 Conflict` for evicted/unknown `session_id`, HTTP
`400`/`413` for malformed framing, HTTP `429` under overload, or HTTP `503`
while catching up.

## Client scanning, authentication, and action-bound KDF

Given a set of watched tags and an independently trusted chain view
$(h_{\text{tip}}, \underline{\mathsf{anchor\_hash}})$:

1. **Map and freshness verification.** Fetch `GET /discovery/v1/map` with a
   4 MiB streaming cap. Validate all map invariants and verify freshness:
   `genesis_hash` and `anchor_hash` MUST match the trusted chain view, and
   `anchor_height` MUST satisfy
   $h_{\text{tip}} - 6 \le \mathsf{anchor\_height} \le h_{\text{tip}}$.
2. **PIR row query.** For each unscanned span covering heights of interest and
   each watched `tag`, compute `row_index`, obtain and verify the 45,056-byte
   public setup for `session_id`, send one `POST /discovery/v1/query/{session_id}`
   (retrying at most once on HTTP `409`), decrypt the 8,192-byte row, verify
   strict `0x00` padding, verify every matching entry's `height` lies within
   `[start_height, end_height]`, and collect all entries with `entry.tag == tag`.
3. **Lossless overflow merge.** If `overflow_count > 0` for that span, fetch
   `GET /discovery/v1/overflow/{session_id}` (or read from the client's bounded
   `session_id` cache) with a streaming cap of `overflow_count * 1,132` bytes
   (`<= DISCOVERY_OVERFLOW_BYTES_MAX`), verify `SHA-256(body) == overflow_sha256`,
   verify every record's non-zero fields, height bounds, and strict canonical
   chain ordering `(height, tx_index, action_index)`, and append all records
   with `entry.tag == tag`. If `overflow_count == 0`, skip the HTTP request.
4. **Opaque payload authentication.** Before decrypting a note, recipients
   SHOULD authenticate the PIR-retrieved `1,120`-byte opaque payload against
   the transaction's consensus-committed opaque payload digest using
   `opaquePayloadLen = 1120`, `action_index`, and the bundle's sibling 32-byte
   individual payload hashes [^opaque-payloads].
5. **Decapsulation and action-bound hybrid KDF.** Decapsulate `kem_ct`
   (`vOpaquePayloads[i][0..1088]`) with the matching $\underline{\mathsf{dk}}_i$
   to obtain $\underline{\mathsf{ss}}$. Compute the classical ECDH shared
   secret $\underline{\mathsf{ecdh\_ss}}$ using `ivk` and `ephemeralKey`.
   Derive the symmetric note key binding the complete `vOpaquePayloads[i]`
   bytes and action fields:
   $$\underline{\mathsf{note\_key}} = \mathsf{SHA\text{-}256}(\text{"zcash/ironwood/discovery/v1/bound-hybrid-note-key\textbackslash0"} \mathbin{\|} \underline{\mathsf{genesis\_hash}} \mathbin{\|} \underline{\mathsf{d}} \mathbin{\|} \underline{\mathsf{pk_d}} \mathbin{\|} \underline{\mathsf{D}} \mathbin{\|} \mathsf{len}(\mathsf{vOpaquePayloads}[i])_{\text{u64 LE}} \mathbin{\|} \mathsf{vOpaquePayloads}[i] \mathbin{\|} \underline{\mathsf{ephemeralKey}} \mathbin{\|} \underline{\mathsf{cmx}} \mathbin{\|} \underline{\mathsf{ecdh\_ss}} \mathbin{\|} \underline{\mathsf{ss}})$$
   Decrypt `encCiphertext` under $\underline{\mathsf{note\_key}}$ and verify the
   decrypted note commitment matches `cmx`. If `tag` was a `first_contact_tag`
   or `channel_tag(ss, c)`, add `channel_tag(ss, c + 1)` to the watched tag
   set and scan forward. (A non-PIR wallet performing direct trial
   decapsulation executes Step 5 directly on every `opaquePayloadLen = 1088` or
   `1120` action without running Steps 1–4.)
6. **Sender outgoing recovery (`outCiphertext`).** To enable deterministic
   sender recovery from seed without retaining recipient KEM secrets, a sender
   holding an outgoing viewing key `ovk` derives an entry-bound outgoing cipher
   key from the individual payload hash `payload_hash` defined by
   [^opaque-payloads]:
   $$\mathsf{payload\_hash} = \mathsf{BLAKE2b\text{-}256}(\text{"ZTxIdIrnDlvEHash"}, \mathsf{vOpaquePayloads}[i])$$
   $$\underline{\mathsf{ock}}' = \mathsf{BLAKE2b\text{-}256}(\text{"ZcashIwDscvHybOck"}, \underline{\mathsf{ock}} \mathbin{\|} \mathsf{payload\_hash} \mathbin{\|} \underline{\mathsf{genesis\_hash}})$$
   and encrypts $(\underline{\mathsf{pk_d}} \mathbin{\|} \underline{\mathsf{note\_key}})$
   in `outCiphertext` under $\underline{\mathsf{ock}}'$ (in place of
   $(\underline{\mathsf{pk_d}} \mathbin{\|} \underline{\mathsf{esk}})$ under
   $\underline{\mathsf{ock}}$). On seed restore, the sender recomputes
   $\underline{\mathsf{ock}}'$ from the action and `payload_hash` (without
   decapsulating `kem_ct`), recovers $\underline{\mathsf{note\_key}}$, and
   decrypts `encCiphertext`.

## Offline recovery, archival retention, and seed restoration

Because `encCiphertext` cannot be trial-decrypted without `kem_ct`, wallets
that remain offline past a host's hot memory window—or restore from a 24-word
seed phrase—recover through three layered mechanisms:

### Tier 1: Cold archival Discovery PIR (primary mobile path)

Query hosts need only hold recent spans (e.g., 30 days = `~4.69 GiB` at 10,000
payments/day) in hot 160.17 MiB/table resident RAM. Once a span reaches
`"final"`, its raw 32 MiB table and canonical overflow bytes are immutable
(`~11.4 GiB/year` raw at 10,000 payments/day). Archival Discovery PIR hosts
SHOULD retain `"final"` spans on NVMe or object storage and serve them over
the identical `/discovery/v1` protocol (or a dedicated archival base URL).
Under adaptive daily sealing, privately scanning 2 full years of history for
one tag requires `~730 * 83.6 KB = ~61 MB` of PIR traffic.

### Tier 2: Archival full-node `vOpaquePayloads` fallback (infrastructure-independent)

If no archival Discovery PIR host holds a historical span—or if the wallet
operates without Discovery PIR altogether—any wallet can recover 100% of funds
from an unpruned archival full node retaining `vOpaquePayloads`: either match
watched 16-byte tags in `vOpaquePayloads[i][1088..1104]` in $O(1)$ without
trial decapsulation, or run direct ML-KEM trial decapsulation over
`vOpaquePayloads[i][0..1088]` for both `1,088`-byte and `1,120`-byte bundles
(downloading whole blocks or chunks to preserve recipient privacy).

### Deterministic 24-word seed restoration procedure

Given the wallet seed, network $\underline{\mathsf{genesis\_hash}}$, birthday
height $h_{\text{birth}}$, and an external gap limit $G$ (e.g., $G = 20$
aligned with ZIP 333 [^zip-0333]):

1. Derive $\underline{\mathsf{kem\_root}}$ from the account root secret and
   $\underline{\mathsf{genesis\_hash}}$.
2. Initialize external index window $0..(G - 1)$ and internal index window
   $0..(G - 1)$. For each `(scope, idx)`, derive
   $(\underline{\mathsf{d}}_i, \underline{\mathsf{pk\_d}}_i)$,
   $(\underline{\mathsf{dk}}_i, \underline{\mathsf{ek}}_i)$, $\underline{\mathsf{D}}_i$,
   and $\mathsf{tag}_{0,i}$.
3. Scan all spans with `end_height >= h_birth` in chronological order using
   Tier 1 (archival + hot Discovery PIR) or Tier 2 (archival full node).
4. Whenever a payment matches $\mathsf{tag}_{0,i}$:
   * Decapsulate $\underline{\mathsf{ss}}$ and decrypt the note.
   * Advance the gap-limit window past index $i$ (deriving fresh indices up to
     $i + G$ and rescanning any spans from $h_{\text{birth}}$ onward for newly
     derived tags).
   * Add $\mathsf{tag}_1 = \mathsf{channel\_tag}(\underline{\mathsf{ss}}, 1)$
     to the watched set and continue chaining $\mathsf{tag}_{c+1}$ in the
     current and subsequent spans whenever $\mathsf{tag}_c$ matches.
5. Repeat until a full pass through tip discovers no new indices or channel
   counters.


# Rationale

## Adaptive count-or-day sealing vs. fixed epochs

At ZIP 218's 25-second block spacing (3,456 blocks/day, up to 330 Ironwood
actions/block), fixed-length epochs cannot satisfy both low-traffic efficiency
and spam resistance:

* A fixed 128-block epoch admits up to 42,240 actions under block saturation,
  exceeding the 28,672 physical slots (`4,096 * 7`) of one 32 MiB P8 table.
* A fixed 32-block epoch caps saturation load at 10,560 actions, but creates
  108 tables per day (`506.8 GiB` of 30-day server RAM and `271 MB/mo` of
  mobile bandwidth per watched tag at 10,000 payments/day).

Sealing each span at 10,000 indexed actions or 3,456 blocks solves both regimes
deterministically: 10,000 payments/day produces 1 span/day (`4.69 GiB` 30-day
server RAM, `2.5 MB/mo` mobile bandwidth—a ~100x reduction), while 100% block
saturation seals every 31 blocks (`<= 10,329` actions/span, 2.52 avg
entries/row).

## Counting overflow toward the seal threshold

If adaptive sealing checked only PIR-placed `entries_count >= 10000`, an
attacker sending 330 `opaquePayloadLen = 1120` actions per block with the exact
same tag would fill only 7 PIR slots and push 323 entries/block into overflow
across all 3,456 blocks—creating a 1.29 GB overflow list in a single span.
Sealing on `entries_count + overflow_count >= 10000` closes that vector
completely: even under pure single-tag flooding, the span seals after 31 blocks
with at most 10,329 total entries (`<= 11.15 MiB`), while costing the attacker
the full ZIP 317 fee (`4,000 zat/action`, ~45.62 ZEC/day at saturation under
[^opaque-payloads]).

## Why lossless public overflow is practical

At 10,000 uniformly distributed tags across 4,096 rows ($\lambda \approx 2.44$
entries/row), the Poisson tail probability that any row receives 8 or more
entries is $\approx 0.0033$, yielding an expected overflow of ~15 entries
(~17 KB) across the entire 32 MiB table. Serving those ~17 KB verbatim via
`/discovery/v1/overflow/{session_id}` guarantees 100% lossless payment
discovery with negligible bandwidth and zero privacy loss (every client
downloads the identical overflow file).

## Why classical ECDH-only trial decryption cannot be a fallback (and how ML-KEM trial decryption works)

In hybrid PQ note encryption, $\underline{\mathsf{note\_key}}$ MUST depend on
both $\underline{\mathsf{ecdh\_ss}}$ and $\underline{\mathsf{ml\_kem\_ss}}$.
Providing a classical ECDH-only decryption fallback would allow a future CRQC
adversary holding archived `encCiphertext` values to bypass ML-KEM completely.
Direct **ML-KEM trial decapsulation** over `vOpaquePayloads[i][0..1088]` IS
fully supported at outset (for full nodes, single-key wallets, and users who
prefer zero PIR infrastructure), while Discovery PIR plus cheap cold archival
storage of immutable 32 MiB `"final"` spans (`~11.4 GiB/yr` raw at 10K tx/day)
gives mobile and multi-address wallets private, low-bandwidth scanning and seed
recovery.


# Security Considerations

* **Untrusted inputs and streaming bounds.** Publishers MUST treat on-chain
  `vOpaquePayloads` bytes as untrusted without aborting ingestion. Clients MUST
  cap streamed HTTP response sizes before allocation (4 MiB for maps, 45,056
  bytes for setups, `overflow_count * 1,132` capped at `11,692,428` bytes for
  overflow, 10,292 bytes for query replies) and MUST fail closed on any
  integrity or ordering violation.
* **Overflow canonical ordering check.** Clients MUST verify that every record
  in `/discovery/v1/overflow/{session_id}` has strictly increasing
  `(height, tx_index, action_index)` within `[start_height, end_height]`,
  preventing duplicate-injection or out-of-span spoofing by a rogue host.
* **Single-tag spam mitigation.** While an attacker can force a span to seal
  every 31 blocks and produce an ~11.1 MiB overflow payload, doing so requires
  filling 10,329 Ironwood actions (~0.41 ZEC/span under the 500-byte fee policy
  of [^opaque-payloads] plus 10,329 shielded proofs). Clients with strict
  mobile bandwidth caps MAY stream only the 16-byte tags or defer unusually
  large overflow downloads onto Wi-Fi.
* **Archival availability of `vOpaquePayloads`.** Because [^opaque-payloads]
  allows full nodes to prune `vOpaquePayloads` after validation, ecosystem
  operators SHOULD maintain unpruned archival nodes and cold-tier archival
  Discovery PIR hosts so long-offline wallets can always recover historical
  `kem_ct` values.
* **Secret redaction.** Wallet implementations MUST NOT log or serialize
  $\underline{\mathsf{kem\_root}}$, $\underline{\mathsf{kem\_seed}}_i$,
  $\underline{\mathsf{dk}}_i$, or $\underline{\mathsf{ss}}$ in debug output.


# Deployment

This optional wallet performance extension requires activation of Opaque Action
Payloads for Ironwood [^opaque-payloads]. No additional consensus rule is
required beyond [^opaque-payloads], and base ML-KEM-768 wallets using direct
trial decapsulation can operate before any Discovery PIR host is deployed.
Discovery hosts MAY be co-located with PKI Registry PIR hosts [^pki-pir] or
operated independently. Wallets SHOULD NOT expose seed-recoverable PQ receiving
addresses before deterministic ML-KEM keypair derivation and archival retention
policies are in place on the target network.


# Reference implementation

A TigerStyle Rust reference workspace implementing adaptive count-or-day spans,
lossless per-span overflow (`/discovery/v1/overflow/{session_id}`), trusted
map freshness verification, deterministic `BLAKE2b` ML-KEM-768 seed derivation,
action-bound hybrid KDF, real native P8 `reinspiring` HTTP hosts/clients, and
a seeded deterministic simulation harness (VOPR) is maintained at:

* <https://github.com/zcashlabs/ironwood-pki-pir>


# Test Vectors

The reference implementation includes deterministic test coverage for:

* Network-scoped `derive_account_kem_root` and `derive_diversified_kem_seed`
  reproducing identical FIPS 203 ML-KEM-768 keypairs and `first_contact_tag`
  values across simulated seed restoration.
* Adaptive count-triggered sealing (`>= 10,000` actions), daily time-triggered
  sealing (`3,456` blocks), cross-seal-boundary reorgs, `1,000`-block finality,
  and depth-1,000/1,001 reorg boundaries verified byte-for-byte against a
  genesis-replay oracle in `ironwood-pki-vopr`.
* Lossless recovery of 10 colliding payments on one tag (7 via PIR row + 3 via
  authenticated `/discovery/v1/overflow/{session_id}`), trusted map freshness
  accept/reject boundaries, and single-payload authentication against the
  bundle's opaque payload digest.

Frozen cross-implementation hex vectors for `derive_account_kem_root`,
`derive_diversified_kem_seed`, `DiscoveryEntry`, `DiscoveryMapDocument`, and
overflow payloads will be added before this draft moves to Proposed status.


# Open Issues

* **Prefix-free `opaquePayloadLen = 1120` vs. explicit `"ZKD1"` namespace prefix.**
  This specification currently uses prefix-free `opaquePayloadLen = 1120`
  indexing (`kem_ct(1088) || tag(16) || hint(16)`) so that non-PIR wallets can
  trial-decapsulate `vOpaquePayloads[i][0..1088]` directly and payment payloads
  avoid public type codes [^opaque-payloads]. Evaluate with the authors of
  [^opaque-payloads] whether an explicit 4-byte prefix (such as `"ZKD1"`) is
  ever desirable if future protocols also select `opaquePayloadLen = 1120`, or
  whether length-only indexing (and potentially `kem_ct(1088) || tag(32)`
  without `hint`) is preferred.
* **Pruning policy and archival incentives for `vOpaquePayloads`.** Coordinate
  with [^opaque-payloads] on minimum `vOpaquePayloads` retention windows for
  standard nodes and discoverable archival endpoints for cold `"final"`
  Discovery spans.
* **ZIP 32 / ZIP 333 key-hierarchy alignment.** Confirm the exact derivation
  path feeding $\underline{\mathsf{sk\_acct}}$ from a ZIP 32 Ironwood spending
  key and align external/internal gap limits with ZIP 333 [^zip-0333].
* **Compact overflow filtering under spam.** Evaluate optional 16-byte tag-only
  overflow index requests or range-request streaming so constrained mobile
  clients avoid downloading multi-megabyte spam overflow lists over cellular
  connections.
* **Note-encryption cipher and key-privacy proof.** Finalize the AEAD
  construction using $\underline{\mathsf{note\_key}}$ and verify ciphertext
  key-privacy alongside FIPS 203 ML-KEM-768.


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

[^pq-onboarding]: [Draft ZIP: Zero-Balance Post-Quantum Onboarding and Non-Custodial Registration Relays](draft-ford-pq-onboarding-and-benefactor-relays.md)
