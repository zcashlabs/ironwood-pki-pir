    ZIP: Unassigned
    Title: Hybrid ML-KEM-1024 Note Encryption for Ironwood
    Owners: Ryan Quinn Ford <ryan@zcashlabs.com>
            Roman Akhtariev <roman@valargroup.dev>
    Status: Draft
    Category: Standards / Wallet / Ecosystem
    Created: 2026-12-23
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
[^zip-0229]. The terms "opaque payload" and "opaque payload bytes" are to be
interpreted as described in Opaque Action Payloads for Ironwood
[^opaque-payloads].

The notation `||` denotes byte concatenation. Fixed-width integer encodings
are little-endian unless stated otherwise. `BLAKE2b-256(p, x)` and
`BLAKE2b-512(p, x)` denote unkeyed BLAKE2b digests with 16-byte personalization
`p` and output lengths of 32 and 64 bytes respectively.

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
  check on all 1,024 12-bit polynomial coefficients.

Hybrid receiver

: An Ironwood receiver derived from a wallet's hybrid spending key paired with
  that account's ML-KEM-1024 encapsulation key
  ($\mathtt{0x01} \mathbin{\|} \underline{\mathsf{d}} \mathbin{\|} \underline{\mathsf{pk_d}} \mathbin{\|} \underline{\mathsf{ek}}$,
  1,612 bytes raw).

Opaque payload

: The fixed 1,600-byte byte string `vOpaquePayloads[i]` carried for action
  `i` in an Ironwood opaque-payload bundle [^opaque-payloads]. Under this ZIP,
  it consists of a 1,568-byte ML-KEM-1024 ciphertext followed by 32 auxiliary
  bytes.

Throwaway payload

: An opaque payload whose leading 1,568 bytes are a genuine ML-KEM-1024
  ciphertext encapsulated to a freshly generated ephemeral key pair whose
  decapsulation key and shared secret are immediately discarded, followed by
  32 cryptographically random bytes.

Refused note

: A valid ECDH-only Ironwood note sent to an address derived from a hybrid
  spending key in any transaction other than a payload-free coinbase
  transaction. Wallets MUST NOT count refused notes as spendable balance.

Compact trial decryption

: Trial decryption performed over a 148-byte compact Ironwood action
  (`nullifier`, `cmx`, `ephemeralKey`, and the first 52 bytes of
  `encCiphertext`) together with the action's 1,600-byte opaque payload,
  checking note plaintext parsing and re-derivation of `cmx` and
  `ephemeralKey` without downloading the full transaction.


# Abstract

This ZIP specifies post-quantum hybrid note encryption for the Ironwood
shielded pool by combining classical Pallas ECDH with NIST FIPS 203 ML-KEM-1024
[^fips-203] over the fixed 1,600-byte per-action payload container defined by
Opaque Action Payloads for Ironwood [^opaque-payloads]. Each payload holds a
1,568-byte ML-KEM-1024 ciphertext followed by 32 auxiliary bytes that are
uniform random bytes by default and may carry an optional companion protocol's
fixed-length field (such as a Payment Discovery PIR tag [^payment-discovery]).
All 1,600 bytes are bound into the note encryption key and outgoing cipher key
through the consensus `ZTxIdIrnPaylLeaf` digest.

The base protocol requires no Private Information Retrieval (PIR) servers, no
on-chain key registries, and no consensus changes beyond [^opaque-payloads].
It derives hybrid accounts in an isolated ZIP 32 registered subtree
(`use_qsk = false`), supports single-ECDH compact (52-byte) and full trial
decryption over opt-in `CompactTxStreamer` gRPC extensions, detects and
quarantines ECDH-only downgrade payments statelessly with a coinbase
exemption, and recovers sent payments and change from `ovk_hybrid` alone
without retaining decapsulation keys.


# Motivation

An Ironwood note is encrypted to its recipient under a key derived from an
ECDH key agreement on the Pallas curve [^protocol-ibsd]. An adversary who
archives the blockchain today and later computes discrete logarithms on
Pallas—for example with a cryptographically relevant quantum computer
(CRQC)—can recover the incoming viewing key of any known address and decrypt
every historical note sent to it, including its value and memo. This is a
harvest-now-decrypt-later attack. While ZIP 2005 [^zip-2005] addresses
recoverability of funds if discrete logarithms break, the confidentiality of
notes already written to the chain cannot be restored retroactively.

Opaque Action Payloads for Ironwood [^opaque-payloads] attaches a fixed
1,600-byte opaque entry to every action of an Ironwood Variant 2 bundle and
commits to it in the transaction identifier and signature digest without
parsing its contents in consensus. Consensus therefore remains decoupled from
key-encapsulation mechanics and wallet discovery protocols. This ZIP defines
one interoperable wallet standard on top of that container so independent
wallets agree on key derivation, receiver encodings, payload formatting,
scanning, downgrade handling, and sender recovery.

ML-KEM-1024 (NIST FIPS 203, Category 5) provides standardized, publicly
analyzed IND-CCA security with implicit rejection and verifies ciphertext
validity internally before releasing a shared secret. Wallet AEAD code never
receives an unverified KEM output, eliminating ciphertext-validity timing
oracles in downstream symmetric decryption. Its 1,568-byte ciphertext fits
inside the 1,600-byte container with 32 bytes remaining for uniform auxiliary
data (used by default for randomness or optionally by companion discovery
protocols [^payment-discovery]). ML-KEM-1024 has no native address
diversification; one encapsulation key serves all diversified addresses of a
single account, while separate ZIP 32 account indices provide unlinkable
identities at linear scanning cost.


# Threat Model

## Adversaries

* A *future discrete-logarithm adversary* archives the blockchain today, learns
  one or more recipient addresses, and later computes discrete logarithms on
  Pallas.
* A *passive chain observer* inspects every public transaction field, including
  all 1,600-byte opaque payloads in Ironwood Variant 2 bundles.
* A *careless or hostile sender* attempts to send an ECDH-only note to a hybrid
  receiver, omits a hybrid ciphertext, or crafts malformed encapsulation keys
  and ciphertexts.
* An *honest-but-curious light-client server* (`CompactTxStreamer`) observes
  which gRPC RPCs, height ranges, pool-type flags, and full transactions a
  wallet requests.
* A *viewing-key holder* receives an exported classical full viewing key,
  incoming viewing key, outgoing viewing key, or 192-byte hybrid viewing key.

## What stays confidential

For a hybrid note—whether a payment or the sender's own change—the following
properties hold against a future discrete-logarithm adversary that knows the
recipient's address:

* **Note plaintext confidentiality.** Value, memo, diversifier, and note
  randomness remain hidden. The note key $\underline{\mathsf{K}}$ hashes the
  Pallas ECDH-derived key together with the 32-byte ML-KEM-1024 shared secret
  $\underline{\mathsf{ss}}$. Recovering $\underline{\mathsf{ss}}$ requires
  the recipient's decapsulation key $\underline{\mathsf{dk}}$ or a break of
  ML-KEM-1024. The decapsulation key derives from the hybrid spending key,
  which an address does not reveal.
* **Action-to-address unlinkability.** The commitments `cv_net`, `cmx`, and
  `ephemeralKey` reveal no test without the note plaintext, and the 52-byte
  compact prefix of `encCiphertext` is encrypted under $\underline{\mathsf{K}}$
  like the remainder of the ciphertext.
* **Ciphertext key-privacy (assumption).** Under the assumption that FIPS 203
  ML-KEM-1024 ciphertexts do not reveal the encapsulation key for which they
  were created (see [Key anonymity]), an observer cannot test whether an opaque
  payload targets a known $\underline{\mathsf{ek}}$.
* **Outgoing path confidentiality.** Every payment and change output built by
  a hybrid account encrypts `outCiphertext` under a key derived from
  `ovk_hybrid`, which hashes `sk_hybrid` rather than the exported full viewing
  key. Outputs to ECDH-only receivers remain exposed through the recipient's
  own key.

These claims rest on `sk_hybrid`, which never enters an Ironwood spend proof.
Under the Recovery Protocol of ZIP 2005 [^zip-2005], keys derived under this
ZIP are witnesses for recovery proofs; once any note of the account is
recovered that way, confidentiality of the account's hybrid notes and sent
outputs also rests on that protocol's zero-knowledge property.

Against a passive chain observer today:

* Every action of a Variant 2 bundle carries one genuine 1,568-byte
  ML-KEM-1024 ciphertext plus 32 uniform auxiliary bytes, regardless of whether
  the action is a hybrid payment, an ECDH-only payment, change, or a padding
  output.
* Under the key-privacy assumption above, payloads do not distinguish hybrid
  payments from throwaway payloads and cannot be linked to a known
  $\underline{\mathsf{ek}}$.

## What stays exposed

This ZIP protects note encryption only. The following remain exposed:

* **ECDH-only payments to hybrid receivers.** A careless or hostile sender, or
  a coinbase transaction (which cannot carry opaque payloads), can still
  encrypt a note with Pallas ECDH alone. A future discrete-logarithm adversary
  knowing the address derives the incoming viewing key and reads such notes.
  Refusing the note does not hide its plaintext. Because shielded coinbase
  outputs are publicly decryptable under the all-zero outgoing viewing key
  [^zip-0213], mining to a hybrid receiver exposes that scope's incoming
  viewing key and all refused notes of that scope; hybrid notes remain
  protected.
* **Outputs sent to ECDH-only receivers.** These notes use ECDH alone and
  remain readable by a future discrete-logarithm adversary who learns the
  recipient's address.
* **Linkability of hybrid receivers within one account.** Every diversified
  address of one hybrid account shares the same ML-KEM-1024 encapsulation key
  $\underline{\mathsf{ek}}$. Anyone who sees two hybrid receivers from the
  same account can link them immediately without a quantum computer. Unlinkable
  identities require separate ZIP 32 account indices (and separate scanning).
* **Protocol membership of the bundle.** A Variant 2 bundle carrying 1,600-byte
  opaque payloads is distinguishable on-chain from Variant 0 bundles.
* **Public transaction metadata and classical cryptography.** Transparent
  inputs and outputs, value balances, fees, action counts, timing, nullifiers,
  randomized verification keys, spend authorization, value commitments, and
  proof systems remain classical and outside the scope of this ZIP.

## Capabilities of each key

| Holder of | Finds and reads hybrid notes | Finds ECDH-only notes to hybrid receivers | Recovers outputs sent under this ZIP | Spends |
| --- | --- | --- | --- | --- |
| Seed or `sk_hybrid` | Yes | Yes | Yes | Yes |
| `HybridViewingKey` (192 B) | Yes | Yes | Yes | No |
| Hybrid full viewing key alone | No | Yes | No | No |
| Hybrid incoming viewing key alone | No | Yes (own scope) | No | No |
| `ovk_hybrid` alone | No | No | Yes (payments and change) | No |
| Ordinary account keys | No | No | No | No (of hybrid notes) |

A holder of only the hybrid full viewing key can derive hybrid addresses
(not full hybrid receivers, since it lacks $\underline{\mathsf{ek}}$) and
detect ECDH-only notes sent to them, but cannot read hybrid notes or recover
sent outputs. A payment processor given only an incoming viewing key cannot
detect hybrid payments at all. Because a future discrete-logarithm adversary
learns at most the incoming viewing key from an address, that row bounds what
such an adversary gains.

`ovk_hybrid` covers both payments and change. Exporting `ovk_hybrid`
standalone without exposing change is left to [Open Issues]; within the
192-byte `HybridViewingKey`, the internal incoming viewing key already reads
change.


# Privacy Implications

* **Shared fixed-length anonymity set.** Every Ironwood Variant 2 bundle carries
  1,600-byte payloads. Base direct-scanning hybrid payments, optional Payment
  Discovery PIR payments [^payment-discovery], and optional `ZKR1` key
  registrations [^pki-pir] all share this exact payload size.
* **Intra-bundle uniformity.** Genuine throwaway ML-KEM-1024 ciphertexts and
  32 random auxiliary bytes hide which actions inside a bundle carry hybrid
  payments, ECDH-only payments, change, or dummy spends.
* **Per-account key linkability.** Diversifying $(\underline{\mathsf{d}},
  \underline{\mathsf{pk_d}})$ within one account does not diversify
  $\underline{\mathsf{ek}}$. Users requiring unlinkable public receivers use
  distinct hardened account indices under the registered ZIP 32 subtree.
* **Refused-note sweep linkage.** Sweeping a refused ECDH-only note creates a
  standard on-chain spend linking that note to the sweeping transaction.
* **Light-client server visibility.** A wallet calling `GetBlockRange` with
  `PoolType.IRONWOOD_OPAQUE_PAYLOADS` downloads all Variant 2 opaque payloads
  across the requested height range, hiding which specific actions match the
  wallet. Fetching full transactions afterward to recover memos reveals
  interest in the matched transaction unless deferred, batched, or routed over
  an anonymizing transport (or replaced by optional Payment Discovery PIR
  [^payment-discovery]).


# Requirements

* A sender and recipient implementing this ZIP MUST be able to send, detect,
  and decrypt hybrid notes in the Ironwood pool using only Opaque Action
  Payloads for Ironwood [^opaque-payloads] with zero PIR servers, zero key
  registries, and no additional consensus changes.
* A future discrete-logarithm adversary that knows the recipient's address MUST
  NOT decrypt a hybrid note without breaking ML-KEM-1024, BLAKE2b, or
  ChaCha20-Poly1305.
* Opaque payloads MUST NOT reveal which actions in a Variant 2 bundle carry
  hybrid payments.
* A recipient MUST detect an ECDH-only payment sent to any of its hybrid
  receivers and exclude it from spendable balance without retaining a stored
  list of previously issued receivers.
* A sender MUST recover its sent hybrid payments and change using `ovk_hybrid`
  alone, with no KEM secret, including when raw payload bytes are pruned down
  to their 32-byte `ZTxIdIrnPaylLeaf` digest.
* A light client MUST be able to detect hybrid notes and refused ECDH-only
  notes from compact 148-byte actions plus 1,600-byte opaque payloads streamed
  over `CompactTxStreamer` gRPC.
* All keys MUST derive deterministically from the wallet seed so seed
  restoration recovers all hybrid funds.


# Specification

## Applicability and payload layout

This ZIP applies to non-coinbase NU9 Ironwood Variant 2 bundles
[^opaque-payloads] (`bundleType = 4`, regtest placeholder `bundleVariant = 2`,
consensus branch ID placeholder `0x3d9f4c21`), in which every action carries a
fixed 1,600-byte entry `vOpaquePayloads[i]` with no bundle-level length prefix.
Empty (0-byte) Variant 2 bundles are disallowed.

Each 1,600-byte opaque payload has the following layout:

| Offset | Bytes | Field | Description |
|-------:|------:|-------|-------------|
| 0 | 1,568 | `kem_ct` | ML-KEM-1024 ciphertext (genuine payment or throwaway). |
| 1,568 | 32 | `aux` | Uniform auxiliary bytes (32 CSPRNG bytes by default, or an optional companion protocol field such as a 32-byte discovery tag [^payment-discovery]). |

Placing `kem_ct` at offset `0` allows wallets with no PIR support to read
`vOpaquePayloads[i][0..1568]` identically on both base payments and companion
Payment Discovery PIR payments. The full 1,600 bytes enter `ZTxIdIrnPaylLeaf`
so `aux` is always authenticated by the note key and outgoing cipher key.

Wallets implementing this ZIP scan Variant 0 bundles and any non-1,600-byte
entries with the same hybrid incoming viewing keys, where only classical trial
decryption can succeed.

## Constants and personalizations

| Constant | Value | Description |
| --- | --- | --- |
| `OPAQUE_PAYLOAD_LEN` | `1,600` | Fixed opaque payload length per Variant 2 action (bytes). |
| `MLKEM1024_K` | `4` | ML-KEM-1024 module rank. |
| `MLKEM1024_POLY_COEFFS` | `1,024` | Number of 12-bit polynomial coefficients in `ek` ($256k$). |
| `MLKEM1024_MODULUS_Q` | `3,329` | ML-KEM prime modulus $q$. |
| `MLKEM1024_EK_POLY_BYTES` | `1,536` | Serialized polynomial vector prefix of `ek` ($384k$). |
| `MLKEM1024_EK_LEN` | `1,568` | Total ML-KEM-1024 encapsulation key length ($1{,}536 + 32$). |
| `MLKEM1024_CT_LEN` | `1,568` | ML-KEM-1024 ciphertext length (bytes). |
| `MLKEM1024_SS_LEN` | `32` | ML-KEM-1024 shared secret length (bytes). |
| `MLKEM1024_SEED_LEN` | `64` | Deterministic key generation seed `d || z` (bytes). |
| `HYBRID_AUX_LEN` | `32` | Trailing auxiliary bytes (`1,600 - 1,568`). |
| `HYBRID_VIEWING_KEY_LEN` | `192` | Raw `HybridViewingKey` length (`96 + 64 + 32`). |
| `HybridContext` | `"ironwood-hybrid-mlkem1024-v1"` | 28-byte ASCII domain-separation context string. |
| `HybridKeyContext` | `"Zakura Ironwood hybrid ML-KEM-1024 note delivery"` | 48-byte ASCII ZIP 32 `RegKD` context string. |
| `HybridZipNumber` | `65535` | Placeholder ZIP number for `RegKD` derivation. |

All BLAKE2b personalization strings are exactly 16 ASCII bytes:

| Personalization | Output | Use |
| --- | ---: | --- |
| `"ZakuraIwHybKemSd"` | 64 B | ML-KEM-1024 seed `d || z` from `sk_hybrid`. |
| `"ZakuraIwHybOvk__"` | 32 B | `ovk_hybrid` from `sk_hybrid`. |
| `"ZTxIdIrnPaylLeaf"` | 32 B | Per-action opaque payload leaf hash (`entry_hash`) [^opaque-payloads]. |
| `"ZTxIdIrnPaylList"` | 32 B | Prefix-free bundle opaque payload list digest [^opaque-payloads]. |
| `"ZcashIwDlvHybCtx"` | 32 B | Hash of `HybridContext` (`context_hash`). |
| `"ZcashIwDlvHybKDF"` | 32 B | Hybrid note encryption key `K`. |
| `"ZcashIwDlvHybOck"` | 32 B | Hybrid outgoing cipher key `ock'`. |

## Keys

### Hybrid spending key

Given a wallet seed $S$ satisfying ZIP 32 requirements (32 to 252 bytes), a
coin type `coin_type` $< 2^{31}$, and an account index `account` $< 2^{31}$:

1. Let `(sk, c) = RegKD(HybridKeyContext, S, HybridZipNumber)`, the registered
   subtree root of ZIP 32 [^zip-0032].
2. Let `(sk, c) = CKDreg((sk, c), coin_type + 2^31, [])`.
3. Let `(sk, c) = CKDreg((sk, c), account + 2^31, [])`.
4. Set `sk_hybrid = sk` (32 bytes).

`sk_hybrid` is interpreted as an Orchard spending key (used by Ironwood
[^zip-0229]). If those 32 bytes are not a valid Orchard spending key under the
Zcash Protocol Specification [^protocol-orchard-keys], that account has no
hybrid keys and the wallet cannot issue hybrid receivers for it (negligible
probability).

The derivation mirrors the account's ordinary Orchard path
`m_Orchard / 32' / coin_type' / account'` inside a separate registered
subtree. Wallets MUST NOT derive ordinary (ECDH-only) addresses from
`sk_hybrid`.

### Hybrid full viewing key and addresses

The hybrid full viewing key `(ak, nk, rivk)`, its external and internal scopes,
their incoming viewing keys, and their diversified addresses are derived from
`sk_hybrid` using the Orchard key rules [^protocol-orchard-keys] [^zip-0032]
and MUST use `use_qsk = false`. Every address derived from the hybrid full
viewing key, on either scope, is an address of a hybrid receiver.

### ML-KEM-1024 key pair

* `d || z = BLAKE2b-512("ZakuraIwHybKemSd", sk_hybrid)`, where `d` and `z` are
  32 bytes each.
* `(ek, dk) = ML-KEM-1024.KeyGen_internal(d, z)` [^fips-203].

Each account has one ML-KEM-1024 key pair shared by its external and internal
scopes.

### Hybrid outgoing viewing key

* `ovk_hybrid = BLAKE2b-256("ZakuraIwHybOvk__", sk_hybrid)`.

Each account has one `ovk_hybrid`, used for every payment and change output of
every bundle it builds under this ZIP, replacing the scope outgoing viewing
keys of the hybrid full viewing key for both encryption and recovery.

### Hybrid viewing key

The raw encoding of a `HybridViewingKey` is:

```text
ak(32) || nk(32) || rivk(32) || d(32) || z(32) || ovk_hybrid(32)   (192 bytes)
```

where `ak || nk || rivk` is the standard 96-byte raw Orchard full viewing key.
This key is secret: it grants full read, detection, and outgoing-recovery
authority without spending authority. Its raw encoding contains no internal
binding between the full viewing key, KEM seed, and `ovk_hybrid`; checksummed
user-facing export is tracked in [Open Issues].

Wallets SHOULD zeroize `sk_hybrid`, `d || z`, `dk`, `ovk_hybrid`, KEM shared
secrets, and serialized `HybridViewingKey` buffers from memory once no longer
needed.

## Receivers and FIPS 203 validation

A hybrid receiver pairs a hybrid address with the account's ML-KEM-1024
encapsulation key $\underline{\mathsf{ek}}$. Its presence identifies the
scheme to senders. The raw binary receiver encodings are:

| Tag | Layout | Total bytes |
| --- | --- | ---: |
| `0x00` | `0x00 \|\| d(11) \|\| pk_d(32)` | `44` |
| `0x01` | `0x01 \|\| d(11) \|\| pk_d(32) \|\| ek(1,568)` | `1,612` |

Parsers MUST inspect the tag byte first and enforce the exact length for that
tag. A truncated `0x01` encoding MUST be rejected and MUST NOT be parsed as a
`0x00` ECDH-only receiver.

Before accepting or encapsulating to any hybrid receiver, senders MUST validate
`ek` under FIPS 203 § 7.2 [^fips-203]: interpret `ek[0..1536]` as 1,024
unsigned 12-bit little-endian integers and require every coefficient
$c < 3329$. Trailing bytes `ek[1536..1568]` ($\rho$) are unconstrained. If
validation fails, the sender MUST reject the receiver.

Wallets give payers external-scope hybrid receivers and send change to the
internal-scope hybrid receiver at diversifier index `0`.

Raw receiver encodings contain no checksum and are not intended for direct
human copy-paste. For user-facing transport sizing (see [^pq-onboarding] for
`req-pqek` URI rules and [Open Issues] for formal ZIP 316 typecode
assignment):

* A single-receiver Unified Address wrapping the 1,612-byte hybrid receiver
  occupies `1,634` raw bytes (`2,623` Bech32m characters; `12` Keystone UR
  frames at 140-byte fragments).
* A zero-balance ZIP 321 `req-pqek` payment request carries `ek` as `2,091`
  unpadded Base64url characters (`~2,220` URI bytes, `16` Keystone UR frames at
  140-byte fragments), failing closed in legacy wallets [^zip-0321].

## Note encryption and outgoing ciphertext

For an output of an action carrying fixed 1,600-byte opaque payload `payload`,
with ephemeral key `ephemeralKey` (32 bytes), note commitment `cmx` (32 bytes),
net value commitment `cv_net`, and (for a hybrid note) ML-KEM-1024 shared
secret `ss` (32 bytes):

$$
\begin{aligned}
\mathsf{native\_key}   &= \mathsf{KDF}^{\mathsf{Orchard}}(\mathsf{sharedSecret}, \mathsf{ephemeralKey}) \\
\mathsf{ock}           &= \mathsf{PRF}^{\mathsf{ockOrchard}}(\mathsf{ovk\_hybrid}, \mathsf{cv\_net}, \mathsf{cmx}, \mathsf{ephemeralKey}) \\
\mathsf{entry\_hash}   &= \mathsf{BLAKE2b\text{-}256}(\text{"ZTxIdIrnPaylLeaf"}, \mathsf{payload}[0..1600]) \\
\mathsf{context\_hash} &= \mathsf{BLAKE2b\text{-}256}(\text{"ZcashIwDlvHybCtx"}, \mathsf{HybridContext}) \\
\mathsf{K}             &= \mathsf{BLAKE2b\text{-}256}(\text{"ZcashIwDlvHybKDF"}, \mathsf{native\_key} \mathbin{\|} \mathsf{ephemeralKey} \mathbin{\|} \mathsf{ss} \mathbin{\|} \mathsf{cmx} \mathbin{\|} \mathsf{entry\_hash} \mathbin{\|} \mathsf{context\_hash}) \\
\mathsf{ock}'          &= \mathsf{BLAKE2b\text{-}256}(\text{"ZcashIwDlvHybOck"}, \mathsf{ock} \mathbin{\|} \mathsf{entry\_hash} \mathbin{\|} \mathsf{context\_hash})
\end{aligned}
$$

where `sharedSecret` is `KA^Orchard.Agree(esk, pk_d)` for the sender and
`KA^Orchard.Agree(ivk, epk)` for the recipient [^protocol-ibsd]. Note that
`entry_hash` is identical to the per-action leaf hash committed inside the
prefix-free bundle digest `ZTxIdIrnPaylList` [^opaque-payloads].

A hybrid note is encrypted using ChaCha20-Poly1305 with the fixed 12-byte
all-zero nonce and layout of ordinary Ironwood note encryption:

* `encCiphertext` (580 bytes) encrypts the 564-byte v3 note plaintext under
  `K`.
* If the sender supplies `ovk_hybrid`, `outCiphertext` (80 bytes) encrypts the
  64-byte plaintext `pk_d || K` under `ock'` (replacing `pk_d || esk` under
  `ock`). Otherwise `outCiphertext` is 80 random bytes.

Non-hybrid payment outputs in the same bundle use ordinary Ironwood note
encryption (with `ovk_hybrid` if available). Non-payment outputs (padding and
dummy spend-paired actions) have random `outCiphertext`.

## Sending and throwaway payloads

A sender paying any hybrid receiver MUST construct an Ironwood Variant 2 bundle
[^opaque-payloads] and populate every action's 1,600-byte payload as follows:

* **Hybrid output:** compute `(ss, kem_ct) = ML-KEM-1024.Encaps(ek)` using the
  validated recipient `ek`. Set `payload = kem_ct || aux`, where `aux` is 32
  CSPRNG bytes by default (or a 32-byte uniform field supplied by an opt-in
  companion protocol such as [^payment-discovery]). Encrypt the note under the
  hybrid note key `K`.
* **Every other output** (payments to ECDH-only receivers, padding outputs, and
  zero-valued outputs paired with spends): generate a throwaway payload using
  a fresh ephemeral ML-KEM-1024 key pair `(dk_t, ek_t)` and fresh encapsulation
  `(ss_t, kem_ct_t) = ML-KEM-1024.Encaps(ek_t)`, immediately discarding `dk_t`
  and `ss_t`. Set `payload = kem_ct_t || aux_t`, where `aux_t` is 32 CSPRNG
  bytes (or the companion protocol's uniform filler). Encrypt the note with
  ordinary note encryption (keeping random `encCiphertext` for zero-valued
  spend-paired outputs when `enableCrossAddress = 0` [^zip-2006]).

Builders expose this via a caller-supplied filler generator so shuffling and
padding preserve payload-to-action correspondence without baking KEM logic into
the consensus bundle builder.

Additional sender rules:

* A sender MUST NOT send an ECDH-only payment to a hybrid receiver, including
  paying the address of a hybrid receiver as ECDH-only in the same bundle that
  pays it as hybrid.
* A sender MUST validate `ek` under FIPS 203 § 7.2 before encapsulation.
* A sender MUST use a fresh encapsulation for every hybrid output and a fresh
  key pair plus encapsulation for every throwaway payload.
* A sender MUST draw all encapsulation, key-pair, and default `aux` randomness
  from a cryptographically secure random number generator.
* A sender MUST NOT write cleartext markers, type codes, or raw random bytes
  into `kem_ct` (`payload[0..1568]`).
* A sender SHOULD use its account's `ovk_hybrid` for every payment output of
  the bundle (including change and ECDH-only outputs) and SHOULD pay change to
  its internal hybrid receiver at diversifier index `0`.
* A sender MUST NOT encrypt the same note, entry, and context more than once
  with different shared secrets (see [Outgoing cipher key and the fixed nonce]).

Coinbase transactions cannot carry Variant 2 opaque payloads
[^opaque-payloads]. A miner paying a hybrid address from a coinbase transaction
creates an ECDH-only output and exposes that scope's incoming viewing key
[^zip-0213].

Under the flat ZIP 317 [^zip-0317] fee rule in [^opaque-payloads], each Variant 2 action
counts as `5` logical actions (`10` logical actions for a standard 2-action
transfer with change).

## Receiving (full and compact single-ECDH scanning)

Given an Ironwood action (either full 580-byte `encCiphertext` or compact
148-byte action with 52-byte `encCiphertext` prefix), an optional opaque
payload `payload`, and `is_coinbase`, a wallet holding `HybridViewingKey` scans
as follows:

1. If `payload` is present and `payload.len() == 1,600`, compute
   `ss = ML-KEM-1024.Decaps(dk, payload[0..1568])` **at most once** per
   account across both scopes. Otherwise there is no `ss`.
2. For `Scope::External`, then `Scope::Internal`, with that scope's prepared
   incoming viewing key `ivk`:
   1. Compute `native_key = KDF^Orchard(KA^Orchard.Agree(ivk, epk), epk)`
      **once** for this `(scope, action)`.
   2. If `ss` is present, derive `K` from `native_key`, `ephemeralKey`, `ss`,
      `cmx`, `entry_hash`, and `context_hash`, and attempt hybrid decryption:
      * *Full action:* open the 580-byte `encCiphertext` with
        ChaCha20-Poly1305 under `K` and zero nonce, parse the note plaintext,
        and verify that it is addressed to `ivk` and re-derives `cmx` and
        `ephemeralKey`.
      * *Compact action:* decrypt the 52-byte prefix with ChaCha20 under `K`
        and zero nonce starting at counter block `1` (byte offset `64`,
        skipping block `0` used for Poly1305 keying), parse the v3 note
        plaintext prefix without memo, and verify that it is addressed to `ivk`
        and re-derives `cmx` and `ephemeralKey`.
      If this succeeds, classify as `CreditedHybrid` (spendable) and stop.
   3. Otherwise, if no ordinary match has been recorded yet for this action,
      reuse `native_key` to attempt ordinary trial decryption (full or compact
      52-byte) with `ivk` and record the match if found.
3. If step 2 found only an ordinary match:
   * If `is_coinbase` is true and `payload` is absent, classify as
     `CreditedCoinbase` (spendable).
   * Otherwise, classify as `RefusedEcdhOnly` (not spendable).
4. Otherwise, classify as `NotForAccount`.

Because ML-KEM-1024 decapsulation uses implicit rejection, it always outputs a
32-byte value without signaling ciphertext failure; hybrid decryption then
fails cleanly for non-matching actions. Entries whose length is not 1,600 bytes
are never decapsulated. Compact matches MUST be confirmed via full-transaction
fetch (verifying the Poly1305 tag and memo) before display or spending.

Additional recipient rules:

* Wallets MUST NOT count `RefusedEcdhOnly` notes in spendable balance.
* Wallets SHOULD display `RefusedEcdhOnly` notes distinctly with a
  plain-language warning and allow the user to sweep them using `sk_hybrid`
  into a hybrid receiver.
* Wallets MUST NOT pass a `HybridViewingKey`, hybrid full viewing key, or
  hybrid incoming viewing key to any scanner that does not implement this
  section, because an ordinary scanner would credit refused notes.
* Wallets SHOULD use constant-time ML-KEM-1024 decapsulation and avoid varying
  observable network requests, timing, or responses based on whether hybrid
  decryption succeeded beyond baseline scanning behavior.

## Sender recovery (`ovk_hybrid`)

Given an action, either the full 1,600-byte `payload` or its 32-byte
`ZTxIdIrnPaylLeaf` digest `entry_hash`, and `ovk_hybrid`:

1. If `payload` (1,600 bytes) or `entry_hash` (32 bytes) is present: compute
   `ock` and `ock'`, decrypt `outCiphertext` under `ock'` to recover
   `pk_d || K`, decrypt `encCiphertext` under `K`, and verify that the
   plaintext carries transmission key `pk_d` and re-derives `cmx` and
   `ephemeralKey`. If valid, report a recovered hybrid output.
2. Otherwise, or if step 1 fails, attempt ordinary recovery with `ovk_hybrid`.
   If valid, report a recovered ordinary output.

No KEM secret or recipient encapsulation key is required. Hybrid recovery reads
`K` from `outCiphertext` and does NOT prove that the recipient can decapsulate
`kem_ct` or derive `K`. Wallets MUST NOT present hybrid recovery as proof of
delivery.

## Light-client synchronization (`CompactTxStreamer` gRPC)

To support compact light-client detection without PIR servers, this ZIP uses
three opt-in additions to `lightwallet-protocol`:

1. `PoolType.IRONWOOD_OPAQUE_PAYLOADS = 6`: requests
   `CompactTx.ironwoodOpaquePayloads` only.
2. `CompactTx.ironwoodOpaquePayloads = 12` (`repeated bytes`): aligned 1:1 with
   `CompactTx.ironwoodActions` for v7 Ironwood Variant 2 transactions. Each
   entry MUST be exactly 1,600 bytes. Empty (`len == 0`) for Variant 0 bundles
   or when omitted.
3. `LightdInfo.ironwoodOpaquePayloadSupport = 21` (`bool`): advertises server
   support.

Server and client rules:

* Clients MUST check `LightdInfo.ironwoodOpaquePayloadSupport` before treating
  an empty `ironwoodOpaquePayloads` list as absence of Variant 2 payloads.
* Clients request compact scanning via
  `GetBlockRange` with `poolTypes = [IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS]`,
  delivering `148 + 1,600 = 1,748` payload-plus-compact bytes per Variant 2
  action (uncompressed; ML-KEM-1024 ciphertexts are incompressible).
* Unary `GetBlock` does NOT populate `ironwoodOpaquePayloads` by default.
* Servers with `ironwoodOpaquePayloadSupport == false` MUST return
  `UNIMPLEMENTED` when `GetBlockRange` or `GetMempoolTx` requests
  `PoolType.IRONWOOD_OPAQUE_PAYLOADS`.
* `GetBlockRangeNullifiers` MUST ignore `PoolType.IRONWOOD_OPAQUE_PAYLOADS`,
  even when `ironwoodOpaquePayloadSupport` is false.
* Indexers store Variant 2 payloads uncompressed (for example in a dedicated
  table keyed by `(height, tx_index)`) and roll them back atomically on chain
  reorganizations.
* Because indexers serve `ironwoodOpaquePayloads` and full transactions after
  validation, `ovk_hybrid` recovery relies on the full 1,600-byte payload or
  the retained 32-byte `ZTxIdIrnPaylLeaf` digest without requiring consensus
  changes to `outCiphertext`.

## Changes to ZIP 32

When this ZIP is assigned a permanent number, that number replaces
`HybridZipNumber = 65535`, and the ZIP 32 [^zip-0032] registered subtrees table
adds a row with `ContextString = HybridKeyContext` and purpose "Hybrid
ML-KEM-1024 note delivery keys for the Ironwood pool".

## Limitations

* **Viewing-key export.** Existing unified viewing key formats do not carry
  the 192-byte `HybridViewingKey`.
* **Seed portability.** Only wallets implementing this derivation (`RegKD`,
  `HybridKeyContext`, `HybridZipNumber`, `use_qsk = false`) discover hybrid
  funds from seed.
* **Per-account linkability.** Diversified addresses within one hybrid account
  share `ek`; unlinkability requires separate account indices.
* **Orchard pool excluded.** Under ZIP 2006 [^zip-2006], no value enters the
  Orchard pool, so scanning covers Ironwood actions only.
* **Hybrid notes to ordinary addresses.** Pairing an ordinary account address
  with the hybrid `ek` produces a note that neither ordinary scanners nor
  hybrid scanners find.
* **PCZT and hardware signers.** Partially Created Zcash Transaction (PCZT)
  encoding for 1,600-byte opaque payloads and signer-side verification of
  encapsulations remain open work (see [Open Issues]).


# Rationale

## ML-KEM-1024 and fixed 1,600-byte container

Selecting ML-KEM-1024 (NIST Category 5) provides standardized post-quantum
security with formal IND-CCA implicit rejection and matches the fixed
1,600-byte consensus container [^opaque-payloads] with 32 uniform auxiliary
bytes left over. That headroom supports optional companion protocols such as
Payment Discovery PIR [^payment-discovery] without altering base payload
parsing, and eliminates bundle-level length prefixes and variable-size
fingerprinting across transactions.

## Isolated ZIP 32 spending key (`use_qsk = false`)

Deriving `sk_hybrid` in a separate registered ZIP 32 subtree ensures every
address of the hybrid full viewing key is a hybrid receiver by construction.
Wallets therefore recognize ECDH-only downgrade payments statelessly—including
after restoring from seed alone—without persisting a list of issued addresses.
Using a separate key tree also isolates classical exposure if an ordinary
address is disclosed. Setting `use_qsk = false` matches the current Ironwood
spending-key recovery statement under ZIP 2005 [^zip-2005] (see [Open Issues]
for the trade-off against `use_qsk = true`).

## Deriving `d || z` and `ovk_hybrid` from `sk_hybrid`

Ordinary full viewing keys (`ak, nk, rivk`) are routinely exported to
view-only wallets, auditors, and third-party services, and are bound by
commitments resting on discrete logarithms. Deriving both `d || z` and
`ovk_hybrid` from `sk_hybrid` keeps post-quantum receiving and outgoing-history
capabilities off the exported classical full viewing key and isolates them to
the 192-byte `HybridViewingKey`. One `ovk_hybrid` per account suffices because
it is never published and all outputs of a bundle originate from one spending
account.

## Placing `K` in `outCiphertext` with `ZTxIdIrnPaylLeaf`-bound `ock'`

For a hybrid note, storing `pk_d || esk` in `outCiphertext` no longer allows
sender recovery because `K` depends on `ss`. Storing `pk_d || K` instead keeps
`outCiphertext` at 80 bytes and enables KEM-free recovery using `ovk_hybrid`
alone. Binding `ock'` to `ZTxIdIrnPaylLeaf` reuses the consensus per-action
digest directly; senders recover outputs from either full payloads served by
`CompactTxStreamer` indexers or retained 32-byte `ZTxIdIrnPaylLeaf` digests
after pruning raw payload bytes.

## Genuine throwaway ML-KEM-1024 ciphertexts

Random bytes of length 1,568 are trivially distinguishable from real
ML-KEM-1024 ciphertexts because serialized 12-bit polynomial coefficients are
strictly less than `q = 3,329` rather than uniformly distributed in
`0..4,096`. Populating non-hybrid outputs (ECDH-only payments, padding, and
dummy spends) with fresh genuine encapsulations to discarded ephemeral key
pairs keeps all actions inside a Variant 2 bundle indistinguishable under the
key-privacy assumption.

## Single-ECDH compact scanning over `CompactTxStreamer` gRPC

Reusing `native_key` across both the hybrid attempt and the fallback classical
ECDH-only check cuts Pallas ECDH work in half per `(scope, action)` compared to
running two independent trial-decryption calls, while sharing a single
ML-KEM-1024 decapsulation across both external and internal scopes. Extending
`CompactTxStreamer` with an opt-in `PoolType.IRONWOOD_OPAQUE_PAYLOADS` flag
preserves backward compatibility for legacy light clients (which omit the
1,600-byte payloads entirely) and lets base zero-PIR wallets sync directly
from `ztreamerd` with no extra server classes.

## Refusal and sweep with coinbase exemption

Consensus cannot reject ECDH-only payments to hybrid addresses, and silently
dropping valid notes would hide user funds, whereas silently crediting them
would erase requested post-quantum confidentiality. Quarantining them as
`RefusedEcdhOnly` and exposing a sweep flow preserves access to funds while
surfacing the downgrade clearly. Shielded coinbase outputs are exempted solely
because coinbase transactions cannot carry Variant 2 opaque payloads.


# Security Considerations

## Outgoing cipher key and the fixed nonce

Because `ock'` omits `ss` so recovery stays KEM-free, encrypting the exact
same note, value commitment, payload, and context twice with different shared
secrets would reuse `ock'` under the fixed all-zero AEAD nonce. Sending forbids
this explicitly. In practice, for any fixed encapsulation key a ciphertext
uniquely determines its shared secret, and colliding ciphertexts across keys
occur with negligible probability, so a different shared secret yields a
different `entry_hash` and therefore a different `ock'`.

## Randomness

Both `ss` confidentiality and throwaway-payload indistinguishability depend on
fresh CSPRNG randomness for `ML-KEM-1024.Encaps`, throwaway key generation, and
default `aux` bytes. Predictable randomness allows an observer to distinguish
filler from payments or recover `ss`.

## Decapsulation cost and implicit rejection

Scanning invokes one ML-KEM-1024 decapsulation per Variant 2 action per
account. Attackers can therefore trigger that CPU cost on every scanning
wallet. Implementations SHOULD use constant-time decapsulation so timing does
not reveal `dk` or distinguish valid from invalid ciphertexts, and avoid
network side channels conditioned on hybrid decryption success.

## Key anonymity

Both recipient unlinkability and throwaway indistinguishability assume that
FIPS 203 ML-KEM-1024 ciphertexts do not reveal their target encapsulation key.
Anonymity analyses exist for Kyber [^gmp-2022] [^mx-2023], though FIPS 203
changed the Fujisaki-Okamoto step to derive `(K, r) = G(m || H(ek))` without
hashing the ciphertext into the shared key; this ZIP assumes those anonymity
properties carry over to FIPS 203 ML-KEM-1024.

## Recovery is not proof of delivery

Because `outCiphertext` stores `K` directly, a sender recovering a hybrid
output confirms what it encrypted, not that the recipient can decapsulate
`kem_ct` to derive the same `K`.

## Wrong or substituted encapsulation keys

Nothing in a hybrid receiver cryptographically binds `ek` to
$(\underline{\mathsf{d}}, \underline{\mathsf{pk_d}})$. Corrupted or
substituted `ek` bytes produce notes the recipient cannot open directly while
sender recovery still succeeds (and the holder of a substituted `dk` reads the
note after a discrete-logarithm break). Checksums detect corruption only, not
substitution.

## Recipient-side refusal and imported viewing keys

ECDH-only downgrade refusal is enforced exclusively by wallet software
implementing [Receiving (full and compact single-ECDH scanning)]. Passing
hybrid viewing keys to non-hybrid scanners credits refused notes. Because the
192-byte raw `HybridViewingKey` does not bind `d || z` or `ovk_hybrid` to
`(ak, nk, rivk)`, only the spending key or seed can verify internal
consistency of an imported viewing key.

## Compact 52-byte decryption checks

Compact scanning omits the 16-byte Poly1305 tag, matching classical ZIP 307 [^zip-0307]
behavior. Checking v3 plaintext parsing and exact re-derivation of `cmx` and
`ephemeralKey` prevents false positives from corrupt payloads, and full
transaction fetch verifies the Poly1305 tag before funds are displayed as
final or spent.

## Secrets in memory

`sk_hybrid`, `d || z`, `dk`, `ovk_hybrid`, shared secrets, and serialized
`HybridViewingKey` buffers are sensitive secrets and SHOULD be zeroized after
use.


# Reference Implementation

The zero-PIR Hybrid ML-KEM-1024 stack is implemented and verified end-to-end
against live regtest blocks:

* `zakura-core/common` Layer 1 (fixed `1,600 B`, prefix-free
  `ZTxIdIrnPaylList`, flat `5 LA/action`): PR `#1005` (`f0273c8763`)
* `common-hybrid-mlkem` Layer 2 (`crates/orchard/src/note_encryption/hybrid.rs`):
  branch `feat/ironwood-hybrid-mlkem1024` (`e085dca508`)
* `zakura-core/zakura` (NU9 consensus, relay, RPC): PR `#3098` (`bbd0ac8118`)
* `lightwallet-protocol`: branch `feat/ironwood-opaque-payloads` (`b3536328a0`)
* `ztreamer`: branch `feat/ironwood-opaque-payloads` (`3767c8535a`)
* `ironwood-hybrid-bench` (`crates/hybrid-direct`, zero PIR dependencies):
  branch `feat/zakura-opaque-ztreamer` (`87715c68ca`)
* Live 30 fps Vizor demo (`feat/ironwood-direct-zakura-demo`, `a5d1e46ea`):
  `https://pir.fastz.cash/direct/`


# Test Vectors

All values are hexadecimal in protocol/BLAKE2b output byte order. Full
multi-kilobyte hex blobs (`1,568 B` `ek`, `1,600 B` opaque payloads, `580 B`
`encCiphertext`, `80 B` `outCiphertext`) are published in
`docs/test-vectors/mlkem1024-vectors.json` of `ironwood-hybrid-bench`.

## Key-derivation and `ZTxIdIrnPaylLeaf` KDF vectors

Parameters: seed `[0x01; 32]`, `HybridContext = "ironwood-hybrid-mlkem1024-v1"`,
`HybridKeyContext = "Zakura Ironwood hybrid ML-KEM-1024 note delivery"`,
`HybridZipNumber = 65535`, `use_qsk = false`.

| Vector | Hex |
| --- | --- |
| `sk_hybrid` (coin type 1, account 0) | `91ff0db6950a5175709fcf80bccbc3facdb3a59b17eff658373b93c7976bc6c4` |
| `sk_hybrid` (coin type 133, account 2) | `d41708fddf7c448849789e59d204b19b83acf770e8a5354483100dc9c6c5421e` |
| `fvk` (1, 0) `ak \|\| nk \|\| rivk` (96 B) | `26590811dfcf1dc361b60a27de1c5aa7bea9a2f3d1272298360408a1f995b83674d2ede99b7264ad50da1ad035122fceb8d40e3c48aa729ef0b66515af2cb027d2b687c1c5d62aa462ad04125fb158334469880779b771cc4028e279614c2311` |
| External address idx 0 (1, 0) (43 B) | `bfcc9e2c0ce12fbf36baf55d6f195b1318c39c252bd21cb6b687d079cb448da60a009f127dcba90ce5f98b` |
| Internal address idx 0 (1, 0) (43 B) | `9eec2b5480024547c3771e66d38dc5a2944872a11d8fd2b6798f2fa77aa015d0336d5eee7b5351b10b2b3e` |
| `d \|\| z` (`sk_hybrid = [0x01; 32]`) | `cf83da5a0f7d74cb695b1049196dd7713cb9ad21cb39b0771527301033fadb9551f7865e294e0c757ab90130a1bd4a2cae530f5f1eddd40c1b907a3c00357c50` |
| `ovk_hybrid` (`sk_hybrid = [0x01; 32]`) | `15d9e029836bb52ccc8e801a1a4195f0385806d8cbf38b92e5a9867428a419bf` |
| `d \|\| z` (1, 0) | `485317f931dd2394960f666a715a602d806c75563d97d0f1ef20451afa8a86789194500530ebfd20dc29be9b0b391dcbbe6f7dfc09b73ddc870686afa9dec1e0` |
| `ovk_hybrid` (1, 0) | `539fd940cbc089275032dd7fa4b7712138a0af3f77359e079976b38b11a4aee6` |
| `context_hash` (`HybridContext`) | `3b181266a33d74540165485646d1aa7de51853ea4fd2c85675f470e4bae6384a` |
| Note KDF `entry_hash` (`050505`, `ZTxIdIrnPaylLeaf`) | `8441c36025a51e164bfed372d960a1907fa74df442be528e7389d6ab38a10bb6` |
| Note KDF `context_hash` (`0606`) | `18fc7ebf4068117970f42b8dc62d09697e30b4a1d9f1b591730f66117e760a77` |
| Note KDF `K` (`native_key=[01]`, `epk=[02]`, `ss=[03]`, `cmx=[04]`, `ock=[07]`) | `e94803f835003591f5087a2dd61c6e2abae806c6cb7450921ed81e6aa72b6b20` |
| Note KDF `ock'` (`ZTxIdIrnPaylLeaf`-bound) | `96a188b70e4283d82625d961211a85a60233a78a96368cb3fd0688846a5f908e` |

The note KDF `050505` and `0606` inputs exercise hash framing only; real
opaque payloads are always 1,600 bytes.

## Whole-action ML-KEM-1024 round-trip digests

Recipient (seed `[0x01; 32]`, coin type 1, account 0):

* `ek` (1,568 B) `BLAKE2b-256`: `1f877ecf24d9d9ffee232294a09bed6940dff448e6e9f2b67ba0fc3e5734be1e`
* Raw hybrid receiver (1,612 B) `BLAKE2b-256`: `0d2f0401babcc508452105455a8d08e055ad8fc3d4647c14e1ec11041c6e58bd`
* Sender (seed `[0x02; 32]`) `ovk_hybrid`: `bddcd33ca5ccf85119a32eba61565b657e2c85d43cf77fe42342c5db6fbdf375`

| Case | Payload B | Value (zat) | `ZTxIdIrnPaylLeaf` | `cmx` | `epk` | Compact / Full / Recovery |
| --- | ---: | ---: | --- | --- | --- | --- |
| Fixed 1,600 B (`aux = [0xab; 32]`) | 1,600 | 75,000 | `df9d30c6887322f7194412555c0fab912c9cfdce4b4fc13f4f58e7fde3240214` | `ecafd1b79f6f620f308571ffd7f96ea9537bd1be14768d6b28439bef02a3cf24` | `d558c1b9bea103ccd9bffcadcd3deb0cb712aed2bd00e30727b3f760b70e7f03` | `CreditedHybrid(External)` / `CreditedHybrid(External)` / `Hybrid` (full & leaf-hash) |
| Refused ECDH-only | 1,600 | 12,345 | — | `19f97a49dba7754d973ee90b823665443d0e42cf4286e33ddaf0c97bf0e4c421` | `cc48d730a9cadf359decfde7fe52b5039a7d93981a32b84280ee8bd12b26489d` | Variant 2: `RefusedEcdhOnly` (non-spendable); coinbase w/o payload: `CreditedCoinbase` (spendable) |

Flipping the final byte of the fixed 1,600-byte payload causes both scanning
(`NotForAccount`) and sender recovery (`NotRecovered`) to reject cleanly.

## Receiver size metrics

| Format | Raw B | Bech32m chars (`hrp="u"`) | Single-receiver UA B | UA Bech32m chars | Multipart UR (140 B parts) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ecdh_only_44b` | 44 | 79 | 62 | 108 | 1 |
| `compact_short_79b` | 79 | 135 | 97 | 164 | 1 |
| `hybrid_mlkem1024_1612b` | 1,612 | 2,588 | 1,634 | 2,623 | 12 |


# Open Issues

* **Final ZIP number and neutral personalizations.** Replace placeholder
  `HybridZipNumber = 65535` and finalize neutral domain strings across
  `HybridKeyContext`, `"ZakuraIwHybKemSd"`, `"ZakuraIwHybOvk__"`, and
  `HybridContext` before freezing test vectors.
* **Quantum spending key derivation (use_qsk = false vs. true).** Decide whether hybrid spending
  keys should keep `use_qsk = false` (making `sk_hybrid` a direct ZIP 2005
  recovery witness) or switch to `use_qsk = true` (which changes `rivk` and
  every hybrid address).
* **ZIP 316 Unified Address typecode and checksummed viewing key.** Assign a
  formal ZIP 316 [^zip-0316] UA receiver typecode for hybrid receivers (excluding any ECDH-only
  Ironwood receiver alongside it to prevent downgrade) and define a checksummed,
  internally bound encoding for `HybridViewingKey`.
* **PCZT and hardware-signer support.** Extend PCZT v2 to carry 1,600-byte
  opaque payloads, `HybridContribution`, `HybridContext`, and filler
  commitments across Creator, Constructor, IO Finalizer, Prover, Signer, and
  Extractor roles, and define what a signer can verify without encapsulation
  randomness.
* **Standalone export of ovk_hybrid.** Split external and internal outgoing
  viewing keys if wallets need to export outgoing history without revealing
  change.
* **Refused-note sweep UX.** Determine whether wallets should auto-sweep
  `RefusedEcdhOnly` notes or require explicit user confirmation.
* **Coexistence with future diversifiable KEMs.** Specify how a future
  diversifiable NIST Level-5 KEM can deploy inside the same 1,600-byte payload
  container and coexist with ML-KEM-1024 wallets.


# References

[^BCP14]: [Information on BCP 14 — "RFC 2119: Key words for use in RFCs to Indicate Requirement Levels" and "RFC 8174: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words"](https://www.rfc-editor.org/info/bcp14)

[^protocol-networks]: [Zcash Protocol Specification. Section 3.12: Mainnet and Testnet](protocol/protocol.pdf#networks)

[^protocol-orchard-addr]: [Zcash Protocol Specification. Section 5.6.4.2: Orchard Raw Payment Addresses](protocol/protocol.pdf#orchardpaymentaddrencoding)

[^protocol-orchard-keys]: [Zcash Protocol Specification. Section 4.2.3: Orchard Key Components](protocol/protocol.pdf#orchardkeycomponents)

[^protocol-ibsd]: [Zcash Protocol Specification. Section 4.19: In-Band Secret Distribution (Sapling and Orchard)](protocol/protocol.pdf#saplingandorchardinband)

[^fips-203]: [NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard. August 2024.](https://doi.org/10.6028/NIST.FIPS.203)

[^gmp-2022]: [Paul Grubbs, Varun Maram, and Kenneth G. Paterson. "Anonymous, Robust Post-Quantum Public Key Encryption." EUROCRYPT 2022.](https://doi.org/10.1007/978-3-031-07082-2_10)

[^mx-2023]: [Varun Maram and Keita Xagawa. "Post-Quantum Anonymity of Kyber." PKC 2023.](https://doi.org/10.1007/978-3-031-31371-4_1)

[^zip-0032]: [ZIP 32: Shielded Hierarchical Deterministic Wallets](zip-0032.rst)

[^zip-0200]: [ZIP 200: Network Upgrade Mechanism](zip-0200.rst)

[^zip-0213]: [ZIP 213: Shielded Coinbase](zip-0213.rst)

[^zip-0229]: [ZIP 229: Version 6 Transaction Format](zip-0229.md)

[^zip-0248]: [ZIP 248: Extensible Transaction Format](zip-0248.rst)

[^zip-0307]: [ZIP 307: Light Client Protocol for Payment Detection](zip-0307.rst)

[^zip-0316]: [ZIP 316: Unified Addresses and Unified Viewing Keys](zip-0316.rst)

[^zip-0317]: [ZIP 317: Proportional Transfer Fee Mechanism](zip-0317.rst)

[^zip-0321]: [ZIP 321: Payment Request URIs](zip-0321.rst)

[^zip-2005]: [ZIP 2005: Ironwood Quantum Recoverability](zip-2005.md)

[^zip-2006]: [ZIP 2006: Restricting Transfers into the Orchard Pool](zip-2006.md)

[^opaque-payloads]: [Draft ZIP: Opaque Action Payloads for Ironwood](https://github.com/zcash/zips/pull/1605)

[^payment-discovery]: [Draft ZIP: Private Payment Discovery PIR, Bucket-Row Segments, and Seed Recovery for Ironwood](draft-ford-ironwood-mlkem-payment-discovery-pir.md)

[^pki-pir]: [Draft ZIP: On-Chain ML-KEM-1024 Key Registry and PIR Lookup for Ironwood](draft-ford-ironwood-mlkem-pki-pir.md)

[^pq-onboarding]: [Draft ZIP: Zero-Balance Post-Quantum Onboarding and Self-Funded Key Registration](draft-ford-pq-onboarding.md)
