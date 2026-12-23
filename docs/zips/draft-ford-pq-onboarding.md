    ZIP: Unassigned
    Title: Zero-Balance Post-Quantum Onboarding and Self-Funded Key Registration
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
[^protocol-networks]. The terms "Ironwood receiver", "encapsulation key"
($\underline{\mathsf{ek}}$), "key digest" ($\underline{\mathsf{D}}$),
"canonical rank" ($\mathsf{rank\_index}$), and "short PQ receiver" are to be
interpreted as defined in the companion ML-KEM-1024 Key Registry ZIP
[^pki-pir]. The terms "payment request URI" and "required parameter" are to be
interpreted as described in ZIP 321 [^zip-0321]. The terms "opaque payload"
and "opaque payload bytes" are to be interpreted as described in the draft
Opaque Action Payloads for Ironwood ZIP [^opaque-payloads].

This document defines the following terms:

Full-key PQ payment request

: A ZIP 321 payment request URI carrying a recipient address together with the
  mandatory `req-pqek` parameter encoding the recipient's complete 1,568-byte
  ML-KEM-1024 encapsulation key, enabling immediate post-quantum private
  payments without prior on-chain key registration.

Self-funded registration

: A dedicated shielded NU9 Ironwood Variant 2 transaction (fixed `1,600`-byte
  payload per action) carrying one or more `"ZKR1"(4) || ek(1,568) || 0x00^28`
  actions funded by the registrant's own shielded balance after a random timing
  delay.


# Abstract

Base ML-KEM-1024 wallets ship immediately with zero registry infrastructure by
publishing the full 1,568-byte encapsulation key directly in full-key hybrid
addresses (`1,612` bytes raw, `~2,620`-character ZIP 316 Unified Address) or
`req-pqek` payment requests. When wallets adopt the optional Phase-2
ML-KEM-1024 Key Registry ZIP [^pki-pir], each 79-byte short PQ receiver encodes
a 4-byte $\mathsf{rank\_index}$ so senders can retrieve the recipient's
encapsulation key in a single $O(1)$ PIR query. Because $\mathsf{rank\_index}$
is determined by canonical on-chain inclusion, a newly created wallet with zero
ZEC cannot register its own key, and even a funded wallet cannot display a
short PQ receiver until its registration confirms.

This ZIP specifies the wallet onboarding mechanisms that decouple receiving
post-quantum private payments from self-funded on-chain key registration:

* **Full-key PQ payment requests (req-pqek).** A required ZIP 321 parameter
  carrying the complete 1,568-byte ML-KEM-1024 encapsulation key in `2,091`
  unpadded Base64url characters (`~2,221`-byte URI, `~16` animated Keystone UR
  frames), allowing immediate zero-balance post-quantum receipt while ensuring
  legacy wallets fail closed.
* **Sweepable gift onboarding separation.** Rules separating bearer-funded
  payment links (ZIP 324 [^zip-0324]) from the recipient's permanent keys and
  self-funded registration transactions.
* **Self-funded ZKR1 registration isolation and timing.** Requirements for
  waiting a random delay after funding, isolating `ZKR1` registration bundles
  from payment and gift-sweep transactions, and confirming `rank_index` via
  self-lookup against `/registry/v1` before displaying a short QR code.


# Motivation

Requiring every new Zcash user to acquire ZEC, broadcast an on-chain
registration transaction, and wait for confirmations before receiving their
first post-quantum private payment would degrade onboarding UX and create
unnecessary on-chain registrations for one-off recipients.

Similarly, embedding a recipient's `ZKR1` registration inside a payment or
gift-sweep transaction permanently links that payment or funding source to the
public registration key on-chain.

Separating immediate payment receipt (`req-pqek`), bearer gift sweeping, and
delayed self-funded `ZKR1` registration solves zero-balance onboarding cleanly
with zero third-party relay services: users receive post-quantum private funds
immediately over messaging, NFC, or animated QR codes, and register a reusable
79-byte static QR code from their own shielded balance only when needed.


# Threat Model

## Adversaries

* A *passive chain observer* inspects on-chain `ZKR1` registration bundles,
  payment transactions, and gift-sweep transactions to link recipients with
  senders or funding history.
* A *gift creator* who generated a bearer payment link retains spending
  authority over the temporary gift account until the recipient's sweep
  confirms, and observes the gift-sweep transaction on-chain.
* An *untrusted URI sender* delivers malformed or duplicate `req-pqek`
  parameters attempting to trigger downgrade to ECDH-only encryption.

## What this protocol guarantees

* **Immediate zero-balance receipt without third parties.** A new wallet
  generates its ML-KEM-1024 keypair locally and accepts post-quantum private
  payments immediately via `req-pqek`.
* **Fail-closed legacy wallet behavior.** Because `req-pqek` uses the ZIP 321
  `req-` required-parameter prefix [^zip-0321], any wallet that does not
  understand `req-pqek` MUST reject the payment request rather than silently
  downgrading to ECDH-only note encryption.
* **No registration-to-payment linkability in the same transaction.** Isolating
  `ZKR1` bundles from payment and gift-sweep transactions prevents direct
  on-chain linkage of a payment output to a registered key.

## What this protocol does not guarantee

* **Protection against address substitution on untrusted channels.** Both
  `req-pqek` URIs and short PQ receivers rely on the out-of-band channel used
  to authenticate the recipient's payment request.
* **Zero-balance static 79-byte QR registration.** Users who want a compact
  79-byte short PQ receiver must fund a dedicated shielded `ZKR1` transaction
  (a real 2-action tx = `10` logical actions: `10,000` zatoshis at ZIP 2009's
  `1,000` zat/LA, or `50,000` zatoshis at currently active ZIP 317's `5,000`
  zat/LA, under the flat `5 LA/action` fee policy of [^opaque-payloads]).


# Privacy Implications

* **Timing separation for self-registration.** A funded wallet that registers
  its own key immediately after receiving funds risks timing correlation
  between the funding transaction and the `ZKR1` registration. Wallets
  performing self-registration SHOULD wait a random delay (recommended: 10 to
  100 blocks, or about 4 to 42 minutes at ZIP 218's 25-second target block
  spacing [^zip-0218]) before broadcasting a dedicated shielded registration
  bundle.
* **Shielded funding only.** Self-registrations funded from transparent UTXOs
  link the transparent funding graph directly to $\underline{\mathsf{ek}}$.
  Wallets SHOULD fund `ZKR1` transactions exclusively from shielded notes.
* **Batch ordering.** When a wallet registers multiple keys in one dedicated
  `ZKR1` bundle (`1..=8` actions: `5 LA` incremental per action; `40 LA` for
  an 8-action bundle = `40,000` zatoshis under ZIP 2009 or `200,000` zatoshis
  under active ZIP 317, or `45 LA` = `45,000` / `225,000` zatoshis with one
  funding/change action), sorting distinct keys in ascending order of
  $\underline{\mathsf{D}}$ avoids leaking local key-generation order.


# Requirements

* A zero-balance wallet MUST be able to receive post-quantum private payments
  immediately without prior on-chain registration or third-party coordination.
* Legacy wallets that do not support `req-pqek` MUST fail closed rather than
  falling back to ECDH-only encryption.
* A registration action (`ZKR1`) MUST NEVER be combined with a payment action
  or gift-sweep transaction.
* A wallet MUST confirm on-chain inclusion and verify its own entry through
  `/registry/v1` before displaying a 79-byte short PQ receiver.


# Non-requirements

* Defining the on-chain `ZKR1` registry state machine, PIR table geometry, or
  `/registry/v1` query protocol (specified in [^pki-pir]).
* Defining third-party sponsored or custodial registration relay services.
* Modifying ZIP 324 [^zip-0324] bearer payment link cryptography beyond
  separating permanent post-quantum key generation and registration from the
  gift sweep.


# Specification

## Full-key PQ payment requests (`req-pqek`)

This ZIP defines a required ZIP 321 [^zip-0321] query parameter `req-pqek`:

```text
zcash:<address>?req-pqek=<base64url_ek>[&amount=...][&memo=...]
```

* **Encoding.** `<base64url_ek>` MUST be the exact `2,091`-character unpadded
  Base64url encoding (RFC 4648 § 5 [^rfc-4648], alphabet `A-Z`, `a-z`, `0-9`,
  `-`, `_`, no `=` padding) of a 1,568-byte ML-KEM-1024 encapsulation key
  $\underline{\mathsf{ek}}$.
* **Canonical decoding and validation.** A sending wallet decoding `req-pqek`
  MUST:
  1. Validate the `<address>` Bech32m human-readable part against the allowed
     set (`u`, `utest`, `uregtest`, and temporary prototype HRPs `upq`,
     `utestpq`, `uregtestpq`). ZIP 316 Unified Address typecodes are the
     normative target encoding; standalone `upq`/`utestpq`/`uregtestpq` are
     temporary prototype and regtest encodings only.
  2. Reject URIs containing an `address` query parameter, any `.`-indexed
     parameter (such as `req-pqek.1`), duplicate `req-pqek` parameters, or
     unrecognized `req-*` parameters.
  3. Reject any `<base64url_ek>` whose length is not exactly `2,091` characters
     or whose Base64url decoding is non-canonical (non-zero trailing unused
     bits in the final character).
  4. Validate the decoded 1,568-byte $\underline{\mathsf{ek}}$ against
     FIPS 203 § 7.2 [^fips-203] (every 12-bit coefficient of $\hat{t}$ — all
     1,024 coefficients — strictly less than 3,329).
  5. If `<address>` also carries a key digest commitment, verify that
     $\underline{\mathsf{D}}(\underline{\mathsf{ek}})$ equals that digest.
* **Fail-closed downgrade prohibition.** A sending wallet MUST NOT ignore
  `req-pqek` or downgrade a payment request containing `req-pqek` (or an
  address carrying an external hybrid receiver derived from the wallet's hybrid
  ZIP 32 subtree) to classical ECDH-only note encryption.

Full-key requests are the RECOMMENDED default for newly initialized
zero-balance wallets, one-off private payments, and receiving funds while an
on-chain registration is awaiting confirmation.

* **Visual QR transport.** Because a full `req-pqek` URI is `~2,221` bytes,
  wallets SHOULD NOT render it as a single dense static QR code. When
  displaying a `req-pqek` request visually, wallets SHOULD wrap the exact UTF-8
  ZIP 321 URI in a multi-part animated UR fountain code (e.g., `ur:bytes` with
  `~140`-byte fragments — `~16` Keystone UR frames — at `200 ms` / `5 fps`,
  keeping each frame at QR Version 12 or lower at error-correction level M with
  a 4-module quiet zone) and provide a direct copy/share URI action alongside
  the code.

## Sweepable gift links

When a sender funds a single-use bearer gift account (such as a ZIP 324
[^zip-0324] URI-encapsulated payment) for a recipient who does not yet have a
wallet:

1. The recipient's wallet MUST generate an independent permanent seed, Ironwood
   receiver (from the isolated hybrid ZIP 32 subtree matching
   [^hybrid-mlkem1024]), and ML-KEM-1024 keypair unrelated to the bearer gift
   secret.
2. The wallet sweeps the gift into its own shielded receiver and waits for
   settlement (RECOMMENDED minimum: 10 confirmations) before presenting the
   gift as claimed.
3. The wallet MUST NOT embed a `ZKR1` registration action for its permanent
   $\underline{\mathsf{ek}}$ inside the gift-sweep transaction. Registration
   occurs later in a separate, delayed self-funded shielded transaction.

## Self-funded `ZKR1` registration and confirming `rank_index`

When a funded wallet chooses to register a reusable 79-byte short PQ receiver:

1. Wait a random delay of 10 to 100 blocks (~4 to 42 minutes at ZIP 218's
   25-second spacing [^zip-0218]) after the funding note confirms.
2. Construct a dedicated NU9 Ironwood Variant 2 bundle [^opaque-payloads] with
   fixed `1,600`-byte payloads containing $1 \le k \le 8$ sorted `ZKR1` actions
   (`"ZKR1"(4) || ek(1,568) || 0x00^28`) and zero payment outputs to the
   registrant.
3. Continue using `req-pqek` payment requests until the registration block
   reaches confirmation depth. Distinguish *rank confirmation finality*
   (`FINALITY_DEPTH_BLOCKS = 1,000` confirmations of the registration block
   itself) from *table sealing immutability* (1,000 confirmations of the block
   that closed the enclosing 20,480-key table in [^pki-pir]). RECOMMENDED
   thresholds at 25-second spacing are at least **10 inclusive confirmations**
   (~4.2 minutes) for everyday mobile short QR display and **1,000 inclusive
   confirmations** (~6.9 hours) before printing or engraving permanent physical
   signage. (First confirmation lookup against `/registry/v1` becomes possible
   at **3 inclusive confirmations**, once the registration block falls at or
   below `anchor_height = tip - 2` and a 4-block publication tick completes.)
4. Once confirmed, query `GET /registry/v1/rank/{digest}` (or read the
   canonical chain) to obtain a candidate `rank_index`, and then perform one
   mandatory private PIR self-lookup against `/registry/v1/query` verifying
   `entry.ek == own_ek` and `entry.rank_index == rank_index`.
5. Only after this private PIR self-check succeeds MAY the wallet display its
   79-byte short PQ receiver (normatively a `164`-character ZIP 316 Unified
   Address; standalone `upq`/`utestpq`/`uregtestpq` Bech32m is temporary
   prototype encoding only). If a reorganization shifts an unfinalized
   `rank_index`, senders checking $\underline{\mathsf{D}}$ fail safely
   without loss of funds or ECDH downgrade, and the recipient refreshes its
   displayed `rank_index` after confirmation.

## Normative wallet privacy rules

1. A wallet MUST NOT include a `ZKR1` registration action for a recipient's
   $\underline{\mathsf{ek}}$ inside a transaction that pays that recipient.
2. A wallet MUST NOT embed a permanent `ZKR1` registration action inside a
   gift-sweep transaction.
3. A wallet SHOULD NOT fund self-registrations from transparent UTXOs when
   shielded funds are available.
4. A wallet MUST NOT downgrade a `req-pqek` payment request to ECDH-only
   encryption.


# Rationale

## Why `req-pqek` is the default onboarding path

`req-pqek` breaks the circular dependency between needing ZEC to register a key
and needing a registered key to receive post-quantum private ZEC. One-off
recipients never need an on-chain `ZKR1` registration at all, avoiding
permanent PIR server memory whenever a static 79-byte QR code is unnecessary.

## Why registration stays self-funded and isolated

Self-funded `ZKR1` registration keeps the ecosystem stack small and avoids
extra anti-abuse, token, or relay infrastructure. With `req-pqek` handling
immediate zero-balance onboarding and ZIP 317 pricing a solo self-funded
`ZKR1` registration (a 2-action tx: funding/change plus registration) at `10`
logical actions (`10,000` zatoshis under ZIP 2009's `1,000` zat/LA or `50,000`
zatoshis under currently active ZIP 317's `5,000` zat/LA; `5 LA` incremental
per `ZKR1` action; `40 LA` for an 8-action bundle, or `45 LA` with a
funding/change action), funding registration from a user's own shielded balance
avoids introducing third-party operator trust boundaries.


# Security Considerations

* **Strict req-pqek canonicalization.** Rejecting non-canonical Base64url
  padding bits, duplicate `req-pqek` keys, unknown `req-*` keys, and invalid
  FIPS 203 coefficients prevents parser-differential bypasses.
* **Timing linkage.** Self-registrations broadcast immediately after receiving
  a funding transaction can be correlated by chain observers; the recommended
  10-to-100-block random delay reduces trivial timing linkage.
* **Reorg safety.** Because senders verify $\underline{\mathsf{D}}$ on every
  PIR lookup, a shifted unfinalized `rank_index` causes a safe lookup error
  rather than misdirected encryption.


# Deployment

`req-pqek` payment requests (and direct full-key hybrid addresses) require only
wallet support for ZIP 321 [^zip-0321] and hybrid note encryption [^hybrid-mlkem1024] riding on
Opaque Action Payloads for Ironwood [^opaque-payloads]; they work at outset
with zero registry or PIR infrastructure. Self-funded `ZKR1` registration
becomes usable once optional PKI Registry PIR (`/registry/v1`, [^pki-pir]) is
deployed on the target network.


# Reference implementation

The `req-pqek` ZIP 321 codec, FIPS 203 encapsulation-key validator, and `ZKR1`
registration encoding are implemented in `ironwood-shared` in Draft PR #498 of
`valargroup/wallet-pir`:

* <https://github.com/valargroup/wallet-pir/pull/498>


# Open Issues

* **Dedicated UR type for req-pqek.** Decide whether animated `req-pqek` QR
  codes standardize on generic `ur:bytes` or register a dedicated Zcash UR type
  for hardware-wallet and cross-wallet scanner routing.
* **ZIP 324 PQ extension.** Coordinate with ZIP 324 [^zip-0324] editors on
  explicit post-quantum gift-link semantics and recovery states.
* **Self-funded `ZKR1` change-output handling.** Specify how a wallet handles
  leftover value when self-funding a dedicated shielded `ZKR1` registration
  transaction without mixing a payment payload into the `ZKR1` bundle (for
  example, pre-splitting an exact-value note, emitting a separate change
  transaction, or burning bounded dust).


# References

[^BCP14]: [Information on BCP 14 — "RFC 2119: Key words for use in RFCs to Indicate Requirement Levels" and "RFC 8174: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words"](https://www.rfc-editor.org/info/bcp14)

[^protocol-networks]: [Zcash Protocol Specification. Section 3.12: Mainnet and Testnet](protocol/protocol.pdf#networks)

[^fips-203]: [NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard. August 2024.](https://doi.org/10.6028/NIST.FIPS.203)

[^rfc-4648]: [RFC 4648: The Base16, Base32, and Base64 Data Encodings](https://www.rfc-editor.org/rfc/rfc4648.html)

[^zip-0218]: [ZIP 218: 25-second Block Target Spacing](zip-0218.md)

[^zip-0321]: [ZIP 321: Payment Request URIs](zip-0321.rst)

[^zip-0324]: [ZIP 324: URI-Encapsulated Payments](zip-0324.rst)

[^opaque-payloads]: [Draft ZIP: Opaque Action Payloads for Ironwood](https://github.com/zcash/zips/pull/1605)

[^hybrid-mlkem1024]: [Draft ZIP: Hybrid ML-KEM-1024 Note Encryption for Ironwood](draft-ford-ironwood-hybrid-mlkem1024.md)

[^pki-pir]: [Draft ZIP: On-Chain ML-KEM-1024 Key Registry and PIR Lookup for Ironwood](draft-ford-ironwood-mlkem-pki-pir.md)
