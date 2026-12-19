    ZIP: Unassigned
    Title: Zero-Balance Post-Quantum Onboarding and Non-Custodial Registration Relays
    Owners: Ryan Quinn Ford <ryan@zcashlabs.com>
    Status: Draft
    Category: Standards / Wallet / Ecosystem
    Created: 2026-12-15
    License: MIT


# Terminology

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", and
"MAY" in this document are to be interpreted as described in BCP 14 [^BCP14]
when, and only when, they appear in all capitals.

The terms "Mainnet" and "Testnet" are to be interpreted as described in
§ 3.12 ‘Mainnet and Testnet’ of the Zcash Protocol Specification
[^protocol-networks]. The terms "Ironwood receiver", "encapsulation key"
($\underline{\mathsf{ek}}$), "key digest" ($\underline{\mathsf{D}}$),
"canonical rank" ($\mathsf{rank\_index}$), and "short PQ receiver" are to be
interpreted as defined in the companion ML-KEM-768 Key Registry ZIP
[^pki-pir]. The terms "payment request URI" and "required parameter" are to be
interpreted as described in ZIP 321 [^zip-0321]. The terms "opaque payload"
and "opaque payload bytes" are to be interpreted as described in the draft
Opaque Action Payloads for Ironwood ZIP [^opaque-payloads].

This document defines the following terms:

Full-key PQ payment request

: A ZIP 321 payment request URI carrying a recipient address together with the
  mandatory `req-pqek` parameter encoding the recipient's complete 1,184-byte
  ML-KEM-768 encapsulation key, enabling immediate post-quantum private
  payments without prior on-chain key registration.

Benefactor relay

: An optional, strictly non-custodial third-party service that accepts
  ML-KEM-768 encapsulation keys from prospective recipients, validates them,
  batches multiple independent keys into dedicated NU9 Ironwood opaque-payload
  bundles of `ZKR1` actions, and pays transaction fees from its own funds.

Admission proof

: An anti-abuse credential submitted alongside $\underline{\mathsf{ek}}$ to a
  benefactor relay, such as a stateless proof-of-work solution or an RFC 9474
  Blind RSA Privacy Pass token [^rfc-9474] [^rfc-9576].


# Abstract

Base ML-KEM-768 wallets can ship immediately with zero registry infrastructure
by publishing the full 1,184-byte encapsulation key directly in full-key hybrid
addresses or `req-pqek` payment requests. When wallets adopt the optional
Phase-2 ML-KEM-768 Key Registry ZIP [^pki-pir], each 79-byte short PQ receiver
encodes a 4-byte $\mathsf{rank\_index}$ so senders can retrieve the recipient's
encapsulation key in a single $O(1)$ PIR query. Because $\mathsf{rank\_index}$
is determined by canonical on-chain inclusion, a newly created wallet with zero
ZEC cannot pay to register its own key, and even a funded wallet cannot display
a short PQ receiver until its registration confirms.

This ZIP specifies the wallet onboarding mechanisms and optional non-custodial
relay protocol that decouple receiving post-quantum private payments from
on-chain key registration:

* **Full-key PQ payment requests (`req-pqek`).** A required ZIP 321 parameter
  carrying the complete 1,184-byte ML-KEM-768 encapsulation key in 1,579
  unpadded Base64url characters, allowing immediate zero-balance post-quantum
  receipt while ensuring legacy wallets fail closed.
* **Sweepable gift onboarding separation.** Rules separating bearer-funded
  payment links (ZIP 324 [^zip-0324]) from the recipient's permanent keys and
  registration transactions.
* **Non-custodial benefactor registration relays (`/relay/v1`).** An optional
  HTTP intake interface accepting only $\underline{\mathsf{ek}}$ and an
  admission proof—never the recipient's Ironwood receiver, decapsulation key,
  or funds—so sponsors can subsidize static short-QR registrations across
  batched multi-action `ZKR1` bundles without acquiring custody or authority
  over the registry.
* **Confirmation thresholds and wallet privacy rules.** Normative requirements
  for verifying $\mathsf{rank\_index}$ before displaying a short QR code and
  prohibiting registration piggybacking inside payment or gift-sweep
  transactions.


# Motivation

Requiring every new Zcash user to acquire ZEC, broadcast an on-chain
registration transaction, and wait for confirmations before receiving their
first post-quantum private payment would severely degrade onboarding UX and
create unnecessary on-chain registrations for one-off recipients.

At the same time, naive sponsorship models—such as having a sender embed the
recipient's `ZKR1` registration inside the payment transaction itself, or
handing bearer payment-link spend keys to a third-party batching service—either
permanently link payments to registered keys on-chain or introduce custody
theft and competing-claim griefing risks.

Separating immediate payment receipt (`req-pqek`), bearer gift sweeping, and
non-custodial benefactor sponsorship solves zero-balance onboarding cleanly:
users receive post-quantum private funds at second zero over messaging, NFC, or
animated QR codes, and register a reusable 79-byte static QR code only when
needed—either via an independent benefactor relay or via a delayed shielded
self-registration once funded.


# Threat Model

## Adversaries

* A *malicious or compromised benefactor relay* attempts to steal funds,
  redirect payments, censor registrations, link registrants to their Ironwood
  addresses or funding sources, or impersonate the canonical registry.
* A *passive chain observer* inspects on-chain `ZKR1` registration bundles,
  payment transactions, and gift-sweep transactions to link recipients with
  senders or funding history.
* A *gift creator* who generated a bearer payment link retains spending
  authority over the temporary gift account until the recipient's sweep
  confirms, and observes the gift-sweep transaction on-chain.
* A *resource-exhaustion attacker* floods an open public benefactor relay with
  valid or duplicate encapsulation keys to drain the sponsor's ZEC fee budget.

## What this protocol guarantees

* **Zero custody and zero registry authority for relays.** A benefactor relay
  receives only $\underline{\mathsf{ek}}$ and an admission proof. It never
  learns $(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}})$, the
  decapsulation key, wallet seeds, or funds. If a relay censors a submission or
  disappears, the recipient submits the same $\underline{\mathsf{ek}}$ to
  another relay or self-registers without changing their keypair.
* **Fail-closed legacy wallet behavior.** Because `req-pqek` uses the ZIP 321
  `req-` required-parameter prefix [^zip-0321], any wallet that does not
  understand `req-pqek` MUST reject the payment request rather than silently
  downgrading to ECDH-only note encryption.

## What this protocol does not guarantee

* **Hiding `ek` from the chosen relay.** A benefactor relay that receives
  $\underline{\mathsf{ek}}$ can always recognize that key when it appears
  on-chain, even if submitted over Tor. Batching hides neither the key itself
  nor the relay's own knowledge of which keys it submitted; transport anonymity
  protects the requester's network identity, and keeping
  $(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}})$ off-relay keeps the
  recipient's Ironwood receiver hidden from the sponsor.
* **Protection against address substitution on untrusted channels.** Both
  `req-pqek` URIs and short PQ receivers rely on the out-of-band channel used
  to authenticate the recipient's payment request.


# Privacy Implications

* **Transport anonymity for relay submissions.** Wallets SHOULD submit
  $\underline{\mathsf{ek}}$ to benefactor relays over an anonymizing transport
  (such as Tor or a mixnet) and MUST NOT include user identifiers, callback
  addresses, or Ironwood receivers in the submission payload.
* **Timing separation for self-registration.** A funded wallet that registers
  its own key immediately after receiving funds risks timing correlation
  between the funding transaction and the `ZKR1` registration. Wallets
  performing self-registration SHOULD wait a random delay (recommended: 10 to
  100 blocks, or about 4 to 42 minutes at ZIP 218's 25-second target block
  spacing [^zip-0218]) before broadcasting a dedicated shielded registration
  bundle.
* **Batch composition.** Sorting distinct keys in ascending order of
  $\underline{\mathsf{D}}$ inside a benefactor batch avoids leaking queue
  arrival order on-chain, though an untrusted relay can still record timing
  internally.
* **Blind admission tokens.** When wallet providers or exchanges issue
  RFC 9474 Blind RSA Privacy Pass tokens [^rfc-9474] [^rfc-9576] to authorize
  sponsored registrations, blindness protects past token unlinkability
  unconditionally under RFC 9474 § 7 against retroactive quantum unlinking;
  post-quantum blind signatures are needed only once cryptographically
  relevant quantum computers threaten redemption-time forgery.


# Requirements

* A zero-balance wallet MUST be able to receive post-quantum private payments
  immediately without prior on-chain registration or third-party coordination.
* Legacy wallets that do not support `req-pqek` MUST fail closed rather than
  falling back to ECDH-only encryption.
* A benefactor relay MUST NOT require custody of user funds, bearer gift keys,
  decapsulation keys, or Ironwood receivers.
* A registration action (`ZKR1`) MUST NEVER be combined with a payment action
  or gift-sweep transaction.
* A wallet MUST confirm on-chain inclusion and verify its own entry through
  `/registry/v1` before displaying a 79-byte short PQ receiver.


# Non-requirements

* Defining the on-chain `ZKR1` registry state machine, PIR table geometry, or
  `/registry/v1` query protocol (specified in [^pki-pir]).
* Defining a collaborative multi-party reimbursed-sponsorship transaction
  protocol (listed in [Open Issues]).
* Modifying ZIP 324 [^zip-0324] bearer payment link cryptography beyond
  separating permanent post-quantum key generation and registration from the
  gift sweep.


# Specification

## Full-key PQ payment requests (`req-pqek`)

This ZIP defines a required ZIP 321 [^zip-0321] query parameter `req-pqek`:

```text
zcash:<address>?req-pqek=<base64url_ek>[&amount=...][&memo=...]
```

* **Encoding.** `<base64url_ek>` MUST be the exact 1,579-character unpadded
  Base64url encoding (RFC 4648 § 5 [^rfc-4648], alphabet `A-Z`, `a-z`, `0-9`,
  `-`, `_`, no `=` padding) of a 1,184-byte ML-KEM-768 encapsulation key
  $\underline{\mathsf{ek}}$.
* **Canonical decoding and validation.** A sending wallet decoding `req-pqek`
  MUST:
  1. Reject URIs containing duplicate `req-pqek` parameters or unrecognized
     `req-*` parameters.
  2. Reject any `<base64url_ek>` whose length is not exactly 1,579 characters
     or whose Base64url decoding is non-canonical (non-zero trailing unused
     bits in the final character).
  3. Validate the decoded 1,184-byte $\underline{\mathsf{ek}}$ against
     FIPS 203 § 7.2 [^fips-203] (every 12-bit coefficient of $\hat{t}$ strictly
     less than 3,329).
  4. If `<address>` also carries a key digest commitment, verify that
     $\underline{\mathsf{D}}(\underline{\mathsf{ek}})$ equals that digest.
* **Fail-closed downgrade prohibition.** A sending wallet MUST NOT ignore
  `req-pqek` or downgrade a payment request containing `req-pqek` to ECDH-only
  note encryption.

Full-key requests are the RECOMMENDED default for newly initialized zero-balance
wallets, one-off private payments, and receiving funds while an on-chain
registration is awaiting confirmation. Wallets MAY transport `req-pqek` URIs
over messaging, NFC, copy-paste, file exchange, or animated QR codes.

* **Visual QR transport.** Because a full `req-pqek` URI exceeds 1,600
  characters, wallets SHOULD NOT render it as a single dense static QR code.
  When displaying a `req-pqek` request visually, wallets SHOULD wrap the exact
  UTF-8 ZIP 321 URI in a multi-part animated UR fountain code (e.g., `ur:bytes`
  with ~140-byte fragments at 200 ms / 5 fps, keeping each frame at QR Version
  12 or lower at error-correction level M with a 4-module quiet zone) and
  provide a direct copy/share URI action alongside the code.

## Sweepable gift links

When a benefactor funds a single-use bearer gift account (such as a ZIP 324
[^zip-0324] URI-encapsulated payment) for a recipient who does not yet have a
wallet:

1. The recipient's wallet MUST generate an independent permanent seed, Ironwood
   receiver, and ML-KEM-768 keypair unrelated to the bearer gift secret.
2. The wallet sweeps the gift into its own shielded receiver and waits for
   settlement (RECOMMENDED minimum: 10 confirmations) before presenting the
   gift as claimed.
3. The wallet MUST NOT embed a `ZKR1` registration action for its permanent
   $\underline{\mathsf{ek}}$ inside the gift-sweep transaction. Registration
   occurs separately via a benefactor relay or a later delayed shielded
   transaction.

## Confirming `rank_index` before displaying a short PQ receiver

After a wallet's `ZKR1` registration transaction is broadcast (either via a
benefactor relay or self-registration):

1. The wallet MUST continue using `req-pqek` payment requests until the
   registration block reaches confirmation depth. RECOMMENDED thresholds at
   ZIP 218's 25-second target block spacing [^zip-0218] are at least **10
   inclusive confirmations** (~4.2 minutes) for everyday mobile short QR
   display and **1,000 inclusive confirmations** (~6.9 hours,
   `FINALITY_DEPTH_BLOCKS` in [^pki-pir]) before printing or engraving
   permanent physical signage. (First private self-lookup against
   `/registry/v1` becomes possible at **3 inclusive confirmations**, once the
   registration block falls at or below `anchor_height = tip - 2` and a 4-block
   publication tick completes.)
2. Once confirmed, the wallet determines its `rank_index` from the canonical
   chain or `/registry/v1/map` and performs one self-check lookup against
   `/registry/v1` verifying that the returned entry satisfies
   `entry.ek == own_ek` and `entry.rank_index == rank_index`.
3. Only after this self-check succeeds MAY the wallet display its 79-byte short
   PQ receiver.
4. If a reorganization deeper than 10 blocks shifts an unfinalized
   `rank_index`, senders checking $\underline{\mathsf{D}}$ fail safely without
   loss of funds, and the recipient's wallet MUST refresh its displayed
   `rank_index` once the new canonical chain confirms.

## Non-custodial benefactor registration relays (`/relay/v1`)

A benefactor relay is a strictly non-authoritative transaction-funding service.
HTTP `202 Accepted` from a relay means only that $\underline{\mathsf{ek}}$ was
queued for broadcast; canonical on-chain inclusion under [^pki-pir] is the sole
definition of registration.

### `GET /relay/v1/challenge`

For open public relays using stateless proof-of-work admission, returns a
signed challenge JSON object bound to `(relay_id, genesis_hash, expires_unix,
digest, difficulty_bits, mac)` where `mac` is an HMAC-SHA256 tag under a
relay-local secret key. Recommended minimum difficulty is 20 leading zero bits
with a 600-second challenge expiry.

### `POST /relay/v1/submit`

Accepts a bounded JSON request containing ONLY:

* `ek`: 1,579-character unpadded Base64url-encoded ML-KEM-768 encapsulation key,
* admission proof fields (for PoW relays: `challenge` and `nonce`; for
  tokenized relays: an RFC 9474 Blind RSA Privacy Pass token [^rfc-9474]).

A relay MUST reject requests containing unknown fields (in particular any
Ironwood receiver, decapsulation key, mnemonic, or payment-link credential).
Before accepting a submission, the relay MUST:

1. Decode `ek` canonically and verify FIPS 203 § 7.2 modulus bounds.
2. Verify the admission proof and any local rate limit or budget cap.
3. Check the pending queue and current chain/mempool state for duplicate
   $\underline{\mathsf{D}}$; reject already-queued or already-registered keys.

Returns HTTP `202 Accepted` with `{ status: "queued", digest,
queued_entries_count, hold_seconds_max }`, or an explicit `4xx`/`503` error.

### Bundle construction and broadcast

When flushing a batch of $1 \le k \le 8$ queued keys, the relay MUST:

1. Re-check current chain and mempool state and prune any keys already
   registered on-chain or pending in the mempool.
2. Sort the remaining distinct keys in ascending lexicographical order of
   $\underline{\mathsf{D}}$.
3. Construct a dedicated NU9 Ironwood opaque-payload bundle [^opaque-payloads]
   with `opaquePayloadLen = 1188` containing exactly $k$ `ZKR1` actions and
   zero payment discovery actions, funded from the relay's own shielded
   balance.

### Reorganization recovery

A benefactor relay MUST track its broadcast `ZKR1` batch transactions against
the canonical chain. If a chain reorganization orphans a previously broadcast
or unfinalized batch transaction, the relay MUST refresh its shielded funding
note state from the winning chain and re-enqueue any still-unregistered valid
$\underline{\mathsf{ek}}$ entries from the orphaned batch (subject to the
relay's configured queue lifetime) rather than dropping them silently.

## Normative wallet privacy and custody rules

1. A wallet MUST NOT include a `ZKR1` registration action for a recipient's
   $\underline{\mathsf{ek}}$ inside a transaction that pays that recipient.
2. A wallet MUST NOT transmit bearer gift spend keys, seed phrases,
   decapsulation keys, or Ironwood receivers to a benefactor relay.
3. A wallet MUST NOT embed a permanent `ZKR1` registration action inside a
   gift-sweep transaction.
4. A wallet SHOULD NOT fund individual self-registrations from transparent
   UTXOs when shielded funds are available, as transparent inputs link the
   transparent funding graph directly to $\underline{\mathsf{ek}}$.
5. A wallet MUST NOT downgrade a `req-pqek` payment request to ECDH-only
   encryption.


# Rationale

## Why `req-pqek` is the default onboarding path

`req-pqek` completely breaks the circular dependency between needing ZEC to
register a key and needing a registered key to receive post-quantum private
ZEC. One-off recipients (such as invoice payers or infrequent users) may never
need an on-chain `ZKR1` registration at all, avoiding permanent PIR server
memory usage whenever a static 79-byte QR code is unnecessary.

## Why benefactors fund from their own shielded pool instead of sweeping fee vouchers

Allowing a benefactor relay to sweep bearer-funded fee vouchers from users
would let a dishonest operator steal vouchers without publishing keys, allow
competing claims to invalidate batches mid-construction, and add per-input
action overhead and linkable funding relationships. Spending from the
benefactor's own shielded balance keeps the relay completely non-custodial.

## Operational sizing guidance for relay operators (non-normative)

To resist budget-drain attacks while maintaining bounded memory and predictable
latency, open public relay deployments are recommended to use:

* a fixed pending queue capacity (e.g., 1,024 entries, returning HTTP `503`
  when full);
* batch thresholds of 4 to 8 keys with a maximum hold deadline (e.g., 300 s)
  before flushing a partial batch;
* stateless PoW (`>= 20` bits, 600 s expiry) combined with a global hourly fee
  budget cap and per-identity quotas (backed by a trusted proxy boundary or
  authenticated tokens rather than spoofable client headers);
* an in-flight reservation set for flushed digests until mempool or chain
  inclusion is observed, preventing a client from replaying an unexpired PoW
  challenge to trigger duplicate broadcasts.


# Security Considerations

* **Client-quota spoofing on open relays.** Relying on an unauthenticated HTTP
  header (such as `X-Relay-Client-Id`) for per-client submission quotas lets an
  attacker rotate arbitrary header values to bypass the quota. Public relays
  MUST either derive quotas at a trusted network/proxy boundary, require
  authenticated sponsorship tokens (such as RFC 9474 Blind RSA), or rely on
  sufficient PoW difficulty and a strict global hourly fee budget cap.
* **Duplicate broadcast window after flush.** Stateless PoW challenges remain
  valid until expiry. Relays SHOULD record flushed digests in a bounded
  in-flight reservation set until confirmed on-chain or expired, so re-submitted
  proofs cannot trigger duplicate broadcasts and wasted fees.
* **Unresponsive relays.** Because relays are non-authoritative, a wallet whose
  submission does not appear on-chain within the relay's advertised hold window
  plus confirmation margin SHOULD fail over to another relay or self-register.


# Deployment

`req-pqek` payment requests (and direct full-key hybrid addresses) require
wallet support for ZIP 321 [^zip-0321] and the hybrid note-encryption scheme
riding on Opaque Action Payloads for Ironwood [^opaque-payloads]; they work at
outset with zero PKI Registry PIR or relay infrastructure. Benefactor relays
can be deployed permissionlessly by wallet providers, community sponsors, or
exchanges once NU9 and optional PKI Registry PIR [^pki-pir] activate on the
target network.


# Reference implementation

A TigerStyle Rust implementation of the ZIP 321 `req-pqek` codec, stateless
HMAC-SHA256 PoW admission, bounded multi-action `ZKR1` bundle planner, and
optional Axum `/relay/v1` router is maintained in `crates/relay` of:

* <https://github.com/zcashlabs/ironwood-pki-pir>


# Open Issues

* **Reimbursed non-custodial sponsorship.** Evaluate whether a collaborative
  partially constructed transaction (PCZT) flow binding a recipient's fee
  contribution to an exact `ZKR1` batch is needed for self-sustaining paid
  relays.
* **Post-quantum blind admission tokens.** Track post-quantum blind signature
  standards to replace RFC 9474 Blind RSA tokens before cryptographically
  relevant quantum computers threaten redemption-time forgery.
* **Dedicated UR type for `req-pqek`.** Decide whether animated `req-pqek` QR
  codes standardize on generic `ur:bytes` or register a dedicated Zcash UR type
  for hardware-wallet and cross-wallet scanner routing.
* **ZIP 324 PQ extension.** Coordinate with ZIP 324 [^zip-0324] editors on
  explicit post-quantum gift-link semantics and recovery states.


# References

[^BCP14]: [Information on BCP 14 — "RFC 2119: Key words for use in RFCs to Indicate Requirement Levels" and "RFC 8174: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words"](https://www.rfc-editor.org/info/bcp14)

[^protocol-networks]: [Zcash Protocol Specification. Section 3.12: Mainnet and Testnet](protocol/protocol.pdf#networks)

[^fips-203]: [NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard. August 2024.](https://doi.org/10.6028/NIST.FIPS.203)

[^rfc-4648]: [RFC 4648: The Base16, Base32, and Base64 Data Encodings](https://www.rfc-editor.org/rfc/rfc4648.html)

[^rfc-9474]: [RFC 9474: RSA Blind Signatures](https://www.rfc-editor.org/rfc/rfc9474.html)

[^rfc-9576]: [RFC 9576: The Privacy Pass Architecture](https://www.rfc-editor.org/rfc/rfc9576.html)

[^zip-0218]: [ZIP 218: 25-second Block Target Spacing](zip-0218.md)

[^zip-0321]: [ZIP 321: Payment Request URIs](zip-0321.rst)

[^zip-0324]: [ZIP 324: URI-Encapsulated Payments](zip-0324.rst)

[^opaque-payloads]: [Draft ZIP: Opaque Action Payloads for Ironwood](https://github.com/valargroup/zips/blob/roman/mac/claude/ironwood-delivery-zip/zips/draft-valargroup-ironwood-delivery-field.md)

[^pki-pir]: [Draft ZIP: On-Chain ML-KEM-768 Key Registry and PIR Lookup for Ironwood](draft-ford-ironwood-mlkem-pki-pir.md)
