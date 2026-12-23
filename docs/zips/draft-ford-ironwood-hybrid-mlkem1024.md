    ZIP: Unassigned
    Title: Hybrid ML-KEM-1024 Note Encryption for Ironwood
    Owners: Ryan Quinn Ford <ryan@zcashlabs.com>
            Roman Akhtariev <roman@valargroup.dev>
    Status: Draft
    Category: Standards / Wallet
    Created: 2026-12-23
    License: MIT


# Terminology

The key words "MUST", "MUST NOT", "SHOULD", and "MAY" in this document are to
be interpreted as described in BCP 14 [^BCP14] when, and only when, they appear
in all capitals.

This ZIP uses the terminology of the Zcash Protocol Specification
[^protocol-networks], the v7 transaction format of ZIP 248 [^zip-0248], and
Opaque Action Payloads for Ironwood [^opaque-payloads], which this ZIP depends
on. In particular, the terms "opaque payload", "opaque payload bytes",
"Ironwood opaque-payload bundle", and "wallet standard" are to be interpreted
as defined there. This ZIP is a wallet standard in that sense. The term
"Ironwood pool" is to be interpreted as described in ZIP 229 [^zip-0229]. The
terms "seed", "coin type", and "account" are to be interpreted as in ZIP 32
[^zip-0032].

The terms below are to be interpreted as follows:

ML-KEM-1024

: The module-lattice-based key encapsulation mechanism (KEM) of FIPS 203
  [^fips-203] at its 1024 parameter set. An encapsulation key `ek` is 1,568
  bytes, a ciphertext is 1,568 bytes, and a shared secret is 32 bytes.
  `ML-KEM.KeyGen_internal(d, z)`, `ML-KEM.Encaps(ek)`, and
  `ML-KEM.Decaps(dk, c)` denote the FIPS 203 algorithms at the 1024 parameter
  set.

Hybrid spending key

: `sk_hybrid`, a 32-byte spending key of an account that is used only for the
  hybrid receivers of this ZIP, derived as in [Hybrid spending key]. It is not
  the account's ordinary spending key.

Hybrid full viewing key

: The full viewing key `(ak, nk, rivk)` of the hybrid spending key, with its
  external and internal scopes.

KEM seed

: The 64 bytes `d || z` from which the account's ML-KEM-1024 key pair is
  generated (see [KEM key pair]).

Hybrid outgoing viewing key

: `ovk_hybrid`, a 32-byte outgoing viewing key of an account, derived from the
  hybrid spending key (see [Hybrid outgoing viewing key]).

Hybrid viewing key

: The hybrid full viewing key, the KEM seed, and the hybrid outgoing viewing
  key of an account, 192 bytes in all (see [Hybrid viewing key]).

Hybrid receiver

: An Ironwood address of the hybrid full viewing key together with the
  account's ML-KEM-1024 encapsulation key (see [Receivers]).

ECDH-only receiver

: An Ironwood address without an encapsulation key. A payment to it is an
  ECDH-only payment.

Hybrid note

: A note whose note ciphertext is encrypted under the hybrid note key `K` of
  [Note encryption], which depends on an ML-KEM-1024 shared secret as well as
  on the ECDH shared secret.

Refused note

: A note found under the hybrid full viewing key that only ordinary trial
  decryption opens, that is, an ECDH-only payment to an address of the hybrid
  full viewing key outside the coinbase exemption of [Receiving]. A wallet does
  not credit it to the spendable balance.

Throwaway payload

: A 1,600-byte opaque payload whose first 1,568 bytes are a genuine
  ML-KEM-1024 ciphertext encapsulated to a freshly generated key pair whose
  decapsulation key and shared secret are discarded at once, followed by 32
  uniform auxiliary bytes.

Compact trial decryption

: Trial decryption over a compact Ironwood action (`nullifier`, `cmx`,
  `ephemeralKey`, and the first 52 bytes of `encCiphertext`) together with the
  action's 1,600-byte opaque payload, checking note plaintext parsing and
  re-derivation of `cmx` and `ephemeralKey` without downloading the full
  transaction.

The following notation is used. `||` denotes byte concatenation.
`BLAKE2b-256(p, x)` and `BLAKE2b-512(p, x)` denote the 32-byte and 64-byte
BLAKE2b hashes of `x` with the 16-byte personalization `p`. `[a]xN` denotes
`N` bytes of value `a`. `KA^Orchard`, `KDF^Orchard`, and `PRF^ockOrchard` are
as in in-band secret distribution for Orchard [^protocol-ibsd], which Ironwood
note encryption uses.


# Abstract

This ZIP specifies a hybrid note encryption scheme for the Ironwood pool,
carried in the fixed 1,600-byte per-action opaque payloads of Opaque Action
Payloads for Ironwood [^opaque-payloads]. Each payload holds a 1,568-byte
ML-KEM-1024 ciphertext followed by 32 auxiliary bytes that are random by
default and may carry a uniform 32-byte field defined by a companion protocol.
The note encryption key of a hybrid note depends on both the existing Pallas
ECDH shared secret and an ML-KEM-1024 shared secret, so that an adversary who
later breaks elliptic-curve key agreement cannot read the note without also
breaking ML-KEM-1024. Every action of a bundle built under this ZIP carries
one 1,600-byte payload: a real encapsulation for each hybrid output, and a
throwaway payload for every other action.

An account derives its hybrid keys from the wallet seed in a separate ZIP 32
registered key tree: a hybrid spending key, its full viewing key and addresses,
an ML-KEM-1024 key pair, and an outgoing viewing key, the last two from the
spending key rather than from the full viewing key. Because no ordinary address
comes from that tree, a recipient recognizes an ECDH-only payment to a hybrid
receiver without a stored list of the receivers it issued, and refuses it: it
shows the note and can sweep it, but does not count it as spendable. A sender
recovers what it sent with the hybrid outgoing viewing key alone, from either
the full payload or its 32-byte `ZTxIdIrnPaylLeaf` digest. Light clients can
perform compact 52-byte trial decryption over the opt-in extensions defined in
the companion light-client ZIP [^lwp-opaque-payloads].

The ZIP states what stays confidential and against whom, and what does not:
the standard fields of every action, ECDH-only payments, and everything public
today. It also states the scheme's limits. A full or incoming viewing key alone
cannot find or read hybrid notes, hybrid receivers of one account are linkable
to each other, and only wallets that implement this ZIP find hybrid funds.


# Motivation

An Ironwood note is encrypted to its recipient under a key derived from an ECDH
key agreement on the Pallas curve [^protocol-ibsd]. An adversary who records
the chain today and later becomes able to compute discrete logarithms, for
example with a quantum computer, can then recover the incoming viewing key of
any address it knows and read every note sent to it, including its value and
its memo. This is a harvest-now-decrypt-later attack. Spend authorization and
the integrity of value balances also rest on discrete logarithms; ZIP 2005
[^zip-2005] addresses recoverability of funds. Unlike those, the
confidentiality of a note already on chain cannot be restored after the fact.

Opaque Action Payloads for Ironwood [^opaque-payloads] gives each action of a
bundle a fixed 1,600-byte opaque entry that consensus commits to but does not
interpret, so that wallets can add a post-quantum KEM to note encryption
without a network upgrade for each scheme. It deliberately leaves the scheme to
wallet standards. This ZIP is such a standard. It fixes one KEM, one payload
layout, one key derivation, and the rules a sender and a recipient follow, so
that wallets that implement it can pay each other with hybrid notes and agree
on what is credited.

ML-KEM-1024 is standardized in FIPS 203 [^fips-203] and has no diversification:
one encapsulation key serves all of an account's hybrid receivers. The full
post-quantum privacy draft [^full-pq-privacy] and diversifiable constructions
such as Xiphos [^xiphos] aim at more, including unlinkable addresses, but
depend on cryptography whose security has not been established. This ZIP is
meant to be usable before they are, at the cost stated in [Threat Model].


# Threat Model

This section states what this scheme keeps confidential, against whom, and on
what basis, and what it leaves exposed. The adversaries are a future
discrete-logarithm adversary, a chain observer, a sender, and a light-client
server, together with the holder of a viewing key considered in
[Capabilities of each key].

## What stays confidential

For a hybrid note, whether a payment or the sender's own change, the following
holds against a future discrete-logarithm adversary that knows the recipient's
address.

The note plaintext stays confidential: value, memo, diversifier, and note
randomness. The note key `K` is a hash of the ECDH-derived key together with
the ML-KEM-1024 shared secret `ss` (see [Note encryption]). Recovering `ss` from
the payload needs the recipient's decapsulation key, or a break of ML-KEM-1024.
The decapsulation key is generated from the KEM seed, a hash of the hybrid
spending key, which an address does not reveal. Without `ss`, `K` is
unpredictable if BLAKE2b behaves as a pseudorandom function of its secret input.

The adversary cannot tell which actions pay an address it knows from the
standard fields of the action. `cv_net`, `cmx`, and `ephemeralKey` offer no
test without the note plaintext, and the 52-byte prefix of `encCiphertext` that
compact trial decryption reads is encrypted under `K` like the rest.

The adversary cannot tell which actions pay an address it knows from the opaque
payload, provided that an ML-KEM-1024 ciphertext does not reveal the
encapsulation key it was made for (anonymity, also called key privacy).
Anonymity results exist for Kyber, from which ML-KEM was derived [^gmp-2022]
[^mx-2023]. That they carry over to ML-KEM-1024 exactly as FIPS 203 specifies
is an assumption of this ZIP, not something it shows.

The outgoing path reveals what the account sent only to holders of its hybrid
outgoing viewing key: `outCiphertext` is encrypted under a key derived from
`ovk_hybrid` (see [Note encryption]), a hash of the hybrid spending key, which
an address does not reveal. This closes the outgoing path for every payment and
change output of a bundle the account builds under this ZIP. The contents of
its outputs to ECDH-only receivers stay exposed through the recipient's key
(see [What stays exposed]).

These claims rest on the hybrid spending key, which enters no Ironwood spend
proof. Under the Recovery Protocol of ZIP 2005 [^zip-2005], keys from the
derivation this ZIP uses are proven to derive from the spending key, and the
spending key determines the KEM seed and `ovk_hybrid` of the whole account.
Once any note of the account is recovered that way, all of the account's hybrid
notes and sent outputs also rest on that protocol's zero knowledge.

Against a chain observer today, every action of the bundle carries one genuine
1,568-byte ML-KEM-1024 ciphertext followed by 32 uniform auxiliary bytes,
whatever the action is (see [Sending]). Payloads do not distinguish hybrid
payments from ECDH-only payments, change, or non-payment outputs, and cannot
be linked to the encapsulation key of the receiver they pay, under the
anonymity assumption above.

## What stays exposed

The scheme changes note encryption only. The following stay exposed.

ECDH-only payments to a hybrid receiver stay exposed, whether made by a careless
or hostile sender, or from a coinbase transaction, which MUST NOT use hybrid
ML-KEM note encryption (shielded coinbase outputs remain publicly recoverable
under ZIP 213). A future discrete-logarithm adversary that knows the address
computes its incoming viewing key and reads them. Refusing such a note (see
[Receiving]) does not hide it. A coinbase output also publishes the address it
pays, because anyone can decrypt a shielded coinbase output with the all-zero
outgoing viewing key [^zip-0213]; mining to a hybrid receiver therefore gives
such an adversary that scope's incoming viewing key without any other
disclosure, and every refused note of that scope becomes readable. Hybrid notes
stay protected. Because hybrid receivers come from a separate key tree, knowing
a hybrid address does not expose ECDH-only payments to the account's ordinary
addresses, and the reverse also holds.

What the account sends to ECDH-only receivers stays exposed. The note is
encrypted to the recipient with ECDH alone, so a future discrete-logarithm
adversary that knows the recipient's address reads it.

Hybrid receivers of one account are linkable to each other. Every hybrid
receiver of an account carries the same encapsulation key, so anyone who sees
two of them, today, can tell that they belong to one account. Classical
diversification of the addresses does not help (see [One KEM key per account]).

The fact that a transaction uses opaque payloads is public. An Ironwood
opaque-payload bundle carrying 1,600-byte payloads separates its transactions
from legacy Ironwood bundles that carry no opaque payloads.

Everything public today stays public: transparent inputs and outputs, value
balances, fees, the number of actions, timing, and the nullifiers and
randomized verification keys of spends. Spend authorization, nullifier
derivation, value commitments, and the proof system remain classical and are
outside the scope of this ZIP.

## Capabilities of each key

| Holder of | Finds and reads hybrid notes | Finds ECDH-only notes to hybrid receivers | Recovers what the account sent under this ZIP | Spends |
| --- | --- | --- | --- | --- |
| Seed, or `sk_hybrid` | Yes | Yes | Yes | Yes |
| Hybrid viewing key (192 B) | Yes | Yes | Yes | No |
| Hybrid full viewing key alone | No | Yes | No | No |
| Hybrid incoming viewing key alone | No | Yes, of its scope | No | No |
| `ovk_hybrid` alone | No | No | Yes, payments and change | No |
| Ordinary keys of the account | No | No | No | No (of hybrid notes) |

A holder of only the hybrid full viewing key can derive the account's hybrid
addresses but not its hybrid receivers, because it cannot derive the
encapsulation key. It cannot read hybrid notes, because it lacks the KEM seed,
and it cannot recover outputs the account sent under this ZIP, because they are
encrypted under `ovk_hybrid`, not under the outgoing viewing keys of the full
viewing key. A payment processor that holds an incoming viewing key cannot
detect hybrid payments at all. This matters because a future discrete-logarithm
adversary can compute the incoming viewing key from any address it knows: the
capabilities of that key are the ones such an adversary gains.

The hybrid outgoing viewing key covers both payments and change, whereas
Orchard keeps change under a separate internal outgoing viewing key. Nothing is
lost while the key is exported only inside the hybrid viewing key, whose
internal incoming viewing key already reveals change. A standalone export of
the hybrid outgoing viewing key would need a separate key for change (see
[Open Issues]).


# Privacy Implications

Beyond the threat model above, this ZIP has the following effects on privacy.

* A transaction built under this ZIP carries 1,600-byte opaque payloads, which
  distinguishes it from Ironwood transactions that carry no opaque payloads,
  whether or not it pays a hybrid receiver.
* Within such a bundle, payloads do not distinguish hybrid payments, ECDH-only
  payments, change, and non-payment outputs, under the anonymity assumption of
  [What stays confidential] and provided the 32 auxiliary bytes are uniform.
* Hybrid receivers of one account are linkable to each other by their common
  encapsulation key. A user who wants payers not to be linked needs separate
  accounts.
* A refused note reveals nothing new on chain, but a wallet that sweeps it
  links the refused note's spend to the sweeping transaction, as any spend
  does.
* A light client that fetches opaque payloads for a height range hides which
  actions within that range interest it, while revealing the range itself. A
  subsequent full-transaction fetch reveals interest in the matched transaction
  unless it is deferred, batched, or retrieved privately.


# Requirements

* A sender and a recipient that both implement this ZIP can make and find a
  hybrid payment in the Ironwood pool, using only Opaque Action Payloads for
  Ironwood [^opaque-payloads] and no other consensus change.
* A future discrete-logarithm adversary that knows the recipient's address
  cannot read a hybrid note without breaking ML-KEM-1024, BLAKE2b, or
  ChaCha20-Poly1305.
* Opaque payloads do not show which actions are hybrid payments.
* A recipient detects an ECDH-only payment to one of its hybrid receivers, and
  does not count it as spendable, without keeping a list of the receivers it
  issued.
* A sender recovers what it sent with its hybrid outgoing viewing key, which
  the seed determines, and without any KEM secret, given either the full
  1,600-byte payload or its 32-byte `ZTxIdIrnPaylLeaf` digest.
* A light client can detect hybrid notes and refused ECDH-only notes from
  compact actions together with 1,600-byte opaque payloads.
* Every key of the scheme is derived from the wallet seed, so a restore from
  the seed recovers hybrid funds in a wallet that implements this ZIP.


# Specification

## Applicability

This ZIP applies to Ironwood opaque-payload bundles as defined in Opaque Action
Payloads for Ironwood [^opaque-payloads], in which every action carries a fixed
1,600-byte opaque payload `vOpaquePayloads[i]`. A wallet that implements this
ZIP builds such bundles as [Sending] specifies and scans them as [Receiving]
specifies. It scans actions of other Ironwood bundles, and of any bundle whose
entries are not 1,600 bytes long, with the same keys, but only ordinary trial
decryption can succeed for them.

Each 1,600-byte payload has the layout `kem_ct || aux`, where `kem_ct` is the
first 1,568 bytes (an ML-KEM-1024 ciphertext) and `aux` is the trailing 32
bytes. By default `aux` is 32 cryptographically random bytes. A companion
protocol MAY occupy `aux` with a fixed 32-byte field, provided that the full
1,600 bytes still enter `ZTxIdIrnPaylLeaf` as specified in [Note encryption].
Placing `kem_ct` at offset 0 allows wallets implementing only this ZIP to
decrypt hybrid notes without interpreting `aux`.

## Constants

* `OPAQUE_PAYLOAD_LEN = 1,600`, the fixed length of each opaque payload.
* `MLKEM1024_K = 4`, the ML-KEM-1024 module rank.
* `MLKEM1024_EK_LEN = 1,568`, the length of an ML-KEM-1024 encapsulation key
  (`1,536` polynomial bytes for `1,024` 12-bit coefficients modulo `3,329`,
  plus a 32-byte seed).
* `MLKEM1024_CT_LEN = 1,568`, the length of an ML-KEM-1024 ciphertext.
* `MLKEM1024_SS_LEN = 32`, the length of an ML-KEM-1024 shared secret.
* `MLKEM1024_SEED_LEN = 64`, the length of the deterministic key generation
  seed `d || z`.
* `HYBRID_AUX_LEN = 32`, the number of trailing auxiliary bytes
  (`OPAQUE_PAYLOAD_LEN - MLKEM1024_CT_LEN`).
* `HybridContext = "ironwood-hybrid-mlkem1024-v1"`, 28 ASCII bytes.
* `HybridKeyContext = "Zakura Ironwood hybrid ML-KEM-1024 note delivery"`, 48
  ASCII bytes, the ZIP 32 context string of hybrid spending keys.
* `HybridZipNumber = 65535`, a placeholder for the number of this ZIP.

The 16-byte BLAKE2b personalizations used are:

| Personalization | Output | Use |
| --- | ---: | --- |
| `"ZakuraIwHybKemSd"` | 64 B | KEM seed `d || z` |
| `"ZakuraIwHybOvk__"` | 32 B | Hybrid outgoing viewing key `ovk_hybrid` |
| `"ZTxIdIrnPaylLeaf"` | 32 B | Entry hash, as in the per-payload digest of [^opaque-payloads] |
| `"ZcashIwDlvHybCtx"` | 32 B | Context hash |
| `"ZcashIwDlvHybKDF"` | 32 B | Hybrid note key `K` |
| `"ZcashIwDlvHybOck"` | 32 B | Hybrid outgoing cipher key `ock'` |

## Keys

### Hybrid spending key

Given a seed `S` that meets the requirements of ZIP 32 for wallet seeds (32 to
252 bytes), a coin type `coin_type` below `2^31`, and an account index
`account` below `2^31`:

* Let `(sk, c) = RegKD(HybridKeyContext, S, HybridZipNumber)`, the registered
  subtree root of ZIP 32 [^zip-0032].
* Let `(sk, c) = CKDreg((sk, c), coin_type + 2^31, [])`.
* Let `(sk, c) = CKDreg((sk, c), account + 2^31, [])`.
* `sk_hybrid = sk`, 32 bytes.

`sk_hybrid` is used as an Orchard spending key, which Ironwood uses
[^zip-0229]. If it is not a valid spending key under the rules for Orchard key
components [^protocol-orchard-keys], the account has no hybrid keys and the
wallet cannot offer hybrid receivers for it. This happens with negligible
probability.

The derivation uses the same seed, coin type, and account as the account's
ordinary Orchard key at `m_Orchard / 32' / coin_type' / account'`, but in a
separate registered tree. A wallet MUST NOT derive addresses for ordinary
(ECDH-only) use from `sk_hybrid`.

### Hybrid full viewing key and addresses

The hybrid full viewing key `(ak, nk, rivk)`, its external and internal scopes,
their incoming viewing keys, and their diversified addresses are derived from
`sk_hybrid` as for any Orchard spending key [^protocol-orchard-keys]
[^zip-0032], and MUST be derived with `use_qsk = false`: `ak`, `nk`, and `rivk`
all come directly from `sk_hybrid`, as in versions of the protocol
specification before 2026.8.0. With `use_qsk = true`, `rivk`, and with it
every address, would differ (see [Test Vectors]). Every address of the hybrid
full viewing key, of either scope, is an address of a hybrid receiver.

### KEM key pair

* `d || z = BLAKE2b-512("ZakuraIwHybKemSd", sk_hybrid)`, where `d` and `z` are
  32 bytes each.
* `(ek, dk) = ML-KEM.KeyGen_internal(d, z)` [^fips-203].

An account has one KEM key pair, used for both the external and the internal
scope.

### Hybrid outgoing viewing key

* `ovk_hybrid = BLAKE2b-256("ZakuraIwHybOvk__", sk_hybrid)`.

An account has one hybrid outgoing viewing key, used for every output of every
bundle it builds under this ZIP, payment and change alike. It replaces the
outgoing viewing keys of the external and internal scopes of the hybrid full
viewing key for those outputs, and for recovering them.

### Hybrid viewing key

The hybrid viewing key is `(ak, nk, rivk, d || z, ovk_hybrid)`. Its raw
encoding is

```text
ak || nk || rivk || d || z || ovk_hybrid
```

of `96 + 64 + 32 = 192` bytes, where `ak || nk || rivk` is the 96-byte raw
encoding of an Orchard full viewing key. It holds every capability a wallet
needs to find, read, and recover hybrid notes without spending them. It is
secret.

The parts of the raw encoding are not bound to one another: a KEM seed or
`ovk_hybrid` that does not belong to the full viewing key is not detected when
the key is imported. The user-facing encoding is listed in [Open Issues].

A wallet SHOULD clear `sk_hybrid`, the KEM seed, `dk`, `ovk_hybrid`, KEM shared
secrets, and the encoding of the hybrid viewing key from memory when it no
longer needs them.

## Receivers

A hybrid receiver is an address of the hybrid full viewing key together with
the account's encapsulation key `ek`. The address identifies the scheme: a
sender that has a hybrid receiver knows that the recipient expects a hybrid
note.

The raw encodings of receivers are

```text
ECDH-only receiver = 0x00 || address        (44 bytes)
hybrid receiver    = 0x01 || address || ek  (1,612 bytes)
```

where `address` is the 43-byte raw Ironwood address [^protocol-orchard-addr]
and `ek` is the 1,568-byte ML-KEM-1024 encapsulation key. A parser reads the
first byte, then requires the exact length of that kind of receiver. A hybrid
encoding that is cut short is invalid; it is never read as an ECDH-only
receiver.

Before accepting or encapsulating to a hybrid receiver, a sender MUST check
`ek` as FIPS 203 § 7.2 requires [^fips-203]: interpret the leading 1,536 bytes
as 1,024 unsigned 12-bit little-endian integers and require every coefficient
to be strictly less than `3,329`. The trailing 32-byte seed is unconstrained.
If the check fails, the sender MUST refuse the receiver.

The raw encodings have no checksum and are not meant to be shown to people (see
[Open Issues]). A wallet gives payers hybrid receivers of the external scope.
It pays its own change to the hybrid receiver of the internal scope at
diversifier index 0.

## Note encryption

For an output of an action whose opaque payload is `payload` (1,600 bytes),
with ephemeral key `ephemeralKey`, note commitment `cmx`, net value commitment
`cv_net`, and, for a hybrid note, ML-KEM-1024 shared secret `ss`:

$$
\begin{aligned}
\mathsf{native\_key}   &= \mathsf{KDF}^{\mathsf{Orchard}}(\mathsf{sharedSecret}, \mathsf{ephemeralKey}) \\
\mathsf{ock}           &= \mathsf{PRF}^{\mathsf{ockOrchard}}(\mathsf{ovk\_hybrid}, \mathsf{cv\_net}, \mathsf{cmx}, \mathsf{ephemeralKey}) \\
\mathsf{entry\_hash}   &= \mathsf{BLAKE2b\text{-}256}(\text{"ZTxIdIrnPaylLeaf"}, \mathsf{payload}) \\
\mathsf{context\_hash} &= \mathsf{BLAKE2b\text{-}256}(\text{"ZcashIwDlvHybCtx"}, \mathsf{HybridContext}) \\
\mathsf{K}             &= \mathsf{BLAKE2b\text{-}256}(\text{"ZcashIwDlvHybKDF"}, \mathsf{native\_key} \mathbin{\|} \mathsf{ephemeralKey} \mathbin{\|} \mathsf{ss} \mathbin{\|} \mathsf{cmx} \mathbin{\|} \mathsf{entry\_hash} \mathbin{\|} \mathsf{context\_hash}) \\
\mathsf{ock}'          &= \mathsf{BLAKE2b\text{-}256}(\text{"ZcashIwDlvHybOck"}, \mathsf{ock} \mathbin{\|} \mathsf{entry\_hash} \mathbin{\|} \mathsf{context\_hash})
\end{aligned}
$$

where `sharedSecret` is `KA^Orchard.Agree(esk, pk_d)` for the sender and
`KA^Orchard.Agree(ivk, epk)` for the recipient, as in ordinary note encryption
[^protocol-ibsd]. `ephemeralKey` and `cmx` are their 32-byte encodings as they
appear in the action, `ss` is 32 bytes, and `payload` is the full 1,600 bytes
including `aux`.

A hybrid note is encrypted as follows. `encCiphertext` is the ordinary note
plaintext encrypted under `K`, with the authenticated encryption, fixed
all-zero 12-byte nonce, and layout of ordinary note encryption. If the sender
has `ovk_hybrid`, `outCiphertext` is the 64-byte plaintext `pk_d || K`
encrypted under `ock'`, in place of the ordinary `pk_d || esk` under `ock`,
again with the authenticated encryption and nonce of ordinary note encryption.
Otherwise `outCiphertext` is 80 random bytes, as ordinary note encryption makes
it without an outgoing viewing key.

Every other output of the bundle is encrypted as ordinary Ironwood note
encryption encrypts it. A payment output to an ECDH-only receiver uses
`ovk_hybrid` as its outgoing viewing key if the sender has one. A non-payment
output has no outgoing viewing key, so its `outCiphertext` is random, as
ordinary note encryption makes it.

## Sending

A sender that pays a hybrid receiver MUST do so in an Ironwood opaque-payload
bundle [^opaque-payloads], and MUST give every action of that bundle a
1,600-byte payload as follows.

For an output that pays a hybrid receiver, the sender computes
`(ss, kem_ct) = ML-KEM.Encaps(ek)` with the receiver's validated `ek`, sets
`payload = kem_ct || aux` where `aux` is 32 cryptographically random bytes by
default (or the uniform 32-byte field of a companion protocol), and encrypts
the note as a hybrid note under `ss` (see [Note encryption]).

For every other output, including payments to ECDH-only receivers, padding
outputs, and the zero-valued outputs that the builder pairs with spends, the
sender supplies a throwaway payload: a genuine ML-KEM-1024 ciphertext
encapsulated to a freshly generated key pair whose decapsulation key and shared
secret are discarded at once, followed by 32 cryptographically random bytes (or
the companion protocol's uniform filler). The note is encrypted as an ordinary
note. The zero-valued output paired with a spend in a bundle whose
`enableCrossAddress` flag is 0 keeps the random note ciphertext of ZIP 2006
[^zip-2006].

The following rules apply to a sender.

* A sender MUST NOT send an ECDH-only payment to a hybrid receiver. In
  particular, it MUST NOT pay the address of a hybrid receiver as an ECDH-only
  receiver in the same bundle in which it pays that receiver with a hybrid
  note.
* A sender MUST check the encapsulation key of a hybrid receiver as FIPS 203
  § 7.2 requires before encapsulating to it, and MUST refuse the receiver if
  the check fails.
* A sender MUST perform a fresh encapsulation for every hybrid output, and MUST
  generate a fresh key pair and encapsulation for every throwaway payload.
* A sender MUST draw the randomness of every encapsulation, every throwaway key
  pair, and every default `aux` field from a cryptographically secure random
  number generator.
* A sender MUST NOT put anything in `payload[0..1568]` other than a genuine
  ML-KEM-1024 ciphertext: not random bytes, and no type code, cleartext
  marker, or other data.
* A sender SHOULD use `ovk_hybrid` of the account it spends from as the
  outgoing viewing key of every payment output of the bundle, change included,
  so that it can recover them (see [Sender recovery]). Non-payment outputs have
  no outgoing viewing key.
* A sender SHOULD pay its change as a hybrid note to its own internal hybrid
  receiver, so that the change is protected like the payments it receives.
* A sender MUST NOT encrypt the same note, with the same payload and context,
  more than once with different shared secrets (see
  [Outgoing cipher key and the fixed nonce]).
* Bundle builders SHOULD bind each hybrid output's opaque payload directly to
  its ML-KEM shared secret and `HybridContext` inside the builder output
  object (preventing positional payload mismatches across action shuffling),
  enforce a fresh throwaway ML-KEM-1024 generator for every non-hybrid and
  filler action, and derive change outputs exclusively under internal scope
  diversifier index `0` so wallet recovery from seed alone restores all
  hybrid change notes.

A coinbase transaction MUST NOT use hybrid ML-KEM note encryption: shielded
coinbase outputs remain ordinary ECDH outputs recoverable with the all-zero
outgoing viewing key under ZIP 213 [^zip-0213], and wallets and transaction
builders MUST reject hybrid outputs on coinbase builders. A miner that pays a
hybrid receiver's address from a coinbase transaction makes an ECDH-only
payment, which publishes the address and, to a later discrete-logarithm
adversary, the incoming viewing key of that scope (see [What stays exposed]).
If consensus permits an ordinary Variant 2 coinbase transaction carrying
opaque payloads, its ordinary ECDH outputs remain exempt from ECDH-only
refusal once coinbase status is verified from the full transaction.

Under the conventional fee of Opaque Action Payloads for Ironwood
[^opaque-payloads] and ZIP 317 [^zip-0317], each action of a 1,600-byte
opaque-payload bundle counts as 5 logical actions.

## Receiving

A wallet that holds the hybrid viewing key of an account scans each Ironwood
action as follows, given either the full action or a compact action (with the
52-byte prefix of `encCiphertext`), its opaque payload `payload` if the bundle
is an opaque-payload bundle, and whether the transaction is a coinbase
transaction.

1. If `payload` is present and is 1,600 bytes long, compute
   `ss = ML-KEM.Decaps(dk, payload[0..1568])` once for this account across both
   scopes. Otherwise there is no `ss`.
2. For the external scope, then the internal scope, with the prepared incoming
   viewing key `ivk` of that scope:
   1. Compute `native_key = KDF^Orchard(KA^Orchard.Agree(ivk, epk), epk)` once
      for this `(scope, action)`.
   2. If there is an `ss`, attempt hybrid decryption: derive `K` as in
      [Note encryption] from `native_key`, decrypt `encCiphertext` (for a full
      action, using ChaCha20-Poly1305 with the all-zero 12-byte nonce; for a
      compact action, decrypting the 52-byte prefix with ChaCha20 starting at
      counter block 1, byte offset 64, skipping block 0 used for Poly1305
      keying), and apply the checks of ordinary trial decryption: the note is
      addressed to an address of `ivk`, and it re-derives the action's `cmx`
      and `ephemeralKey`. If this succeeds, the note is a hybrid note: report
      it and credit it to the spendable balance, and stop.
   3. If no note has been found by ordinary trial decryption yet, reuse
      `native_key` to attempt ordinary trial decryption (full or compact
      52-byte) with `ivk`, and keep the note it finds, if any.
3. If ordinary trial decryption found a note:
   * if the transaction is confirmed as a coinbase transaction from the full
     transaction, the note is credited (whether the bundle is Variant 0 or a
     consensus-valid ordinary Variant 2 coinbase);
   * otherwise it is a refused note.
4. Otherwise the action holds nothing for this account.

ML-KEM decapsulation does not fail: for a ciphertext not made for `dk` it
returns an unrelated value (implicit rejection), and hybrid decryption then
fails. A distinction MUST be preserved between an absent payload (a Variant 0
bundle) and a malformed payload (a Variant 2 payload whose length is not
1,600 bytes): during full verification, a malformed payload MUST be rejected
as malformed and MUST NOT be treated as an absent Variant 0 payload.

Compact 52-byte trial decryption produces unauthenticated candidates only and
MUST NOT credit spendable balance or grant a coinbase exemption solely from
`CompactTx.index == 0`. Every compact candidate MUST be confirmed by fetching
the full transaction, verifying its coinbase status and canonical mined
height, and verifying the full ChaCha20-Poly1305 authentication tag and memo.
If a compact 52-byte candidate fails full ChaCha20-Poly1305 authentication,
the wallet MUST treat that as a terminal authentication failure and reject the
candidate (neither crediting it nor displaying it as a refused ECDH-only note).

Because every address of the hybrid full viewing key is a hybrid receiver, a
note that only ordinary trial decryption opens is an ECDH-only payment to a
hybrid receiver. A wallet recognizes it without a list of the receivers it
issued, including after a restore from the seed alone.

The following rules apply to a recipient.

* A wallet MUST NOT count a refused note as spendable balance.
* A wallet SHOULD show a refused note to the user, distinctly from credited
  notes, and SHOULD let the user sweep it, that is, spend it with the hybrid
  spending key, for example to a hybrid receiver of the same account. The note
  is valid and the hybrid spending key can spend it.
* A wallet MUST NOT give the hybrid viewing key, or the hybrid full or incoming
  viewing key it contains, to a scanner that does not implement this section,
  because such a scanner would credit refused notes.
* A wallet SHOULD implement ML-KEM decapsulation so that its timing does not
  depend on the decapsulation key or the ciphertext. Anything observable
  outside the device, such as network requests, their timing and size, and any
  response to the sender, SHOULD NOT depend on whether hybrid decryption of a
  payload succeeded, beyond what scanning reveals today. Local scan time may
  differ: the steps above stop at the first hybrid match, as ordinary trial
  decryption stops at the first match.

## Sender recovery

The holder of `ovk_hybrid` recovers an output of a bundle it built as follows,
given the action and either the full 1,600-byte payload `payload` or its
32-byte `ZTxIdIrnPaylLeaf` digest `entry_hash`, if any.

1. If `payload` (1,600 bytes) or `entry_hash` (32 bytes) is present: compute
   `entry_hash` (when given `payload`), derive `ock` and `ock'` as in
   [Note encryption], decrypt `outCiphertext` under `ock'` to obtain
   `pk_d || K`, decrypt `encCiphertext` under `K`, and check that the note has
   transmission key `pk_d` and re-derives the action's `cmx` and
   `ephemeralKey`. If this succeeds, the output is a hybrid note.
2. Otherwise, or if step 1 fails, attempt ordinary recovery with `ovk_hybrid`.
   If it succeeds, the output is an ordinary note.

No KEM secret and nothing about the recipient's encapsulation key is needed.
Recovery of a hybrid note reads `K` from `outCiphertext` and does not show that
the recipient can derive the same `K`. A wallet MUST NOT present the recovery
of a hybrid note as proof that the recipient can decrypt it.

## Changes to ZIP 32

When this ZIP is assigned a number, that number replaces `HybridZipNumber`, and
the table of registered subtrees in ZIP 32 [^zip-0032] gains a row for it, with
`ContextString = HybridKeyContext` and the use "Hybrid ML-KEM-1024 note
delivery keys for the Ironwood pool".

## Limitations

Light clients need the 1,600-byte opaque payloads in addition to compact
Ironwood actions to perform compact trial decryption; the opt-in protocol
extensions for serving them are defined in the companion light-client ZIP
[^lwp-opaque-payloads]. Compact matches still require a full-transaction fetch
to check the Poly1305 tag and recover memos.

An incoming viewing key alone cannot detect hybrid payments, and a full viewing
key alone cannot read hybrid notes or recover what the account sent under this
ZIP (see [Capabilities of each key]).

Hybrid funds belong to the hybrid spending key, which only a wallet that
implements this derivation, with the same ZIP number and context string,
derives. Restoring the seed in any other wallet shows none of them, and no
existing account export, such as a unified full viewing key, includes them.

The scan of [Receiving] covers only Ironwood actions. Since ZIP 2006
[^zip-2006], no value enters the Orchard pool and every Orchard-pool action
sends its output to the expanded receiver of the note it spends, so a third
party cannot pay the address of a hybrid receiver there.

A hybrid note sent to an ordinary address of the account, for example by a
sender that pairs that address with the account's encapsulation key, is lost in
practice: the scan of [Receiving] tries only the hybrid full viewing key, and
an ordinary scanner has no KEM secret.

No support for partially created transactions (PCZTs), hardware wallets, or
multi-party signing is specified. A signer that did not build the bundle cannot
check the payloads without encapsulation randomness, and a throwaway payload
cannot be checked at all.


# Rationale

## KEM seed from the spending key

The full viewing key is what wallets export and share: with viewing-only
wallets, auditors, and services. Its parts `ak`, `nk`, and `rivk` are bound
together by commitments whose binding rests on discrete logarithms, and they
are witnesses of every Ironwood spend proof. Deriving the post-quantum secrets
from the spending key keeps them independent of both.

The part of this argument about proof witnesses adds little. As its
documentation claims [^halo2-book], the proof system's zero knowledge is
perfect for an honest verifier and does not rest on discrete logarithms; to that
extent, proofs do not expose `ak`, `nk`, or `rivk` to a later
discrete-logarithm adversary. This ZIP does not analyze the non-interactive
form of the proofs. What remains is independence from a key that is exported
and shared, and from commitments whose binding rests on discrete logarithms.

The spending key never enters an Ironwood spend proof. Under ZIP 2005's
Recovery Protocol [^zip-2005] it is a witness for keys from the derivation this
ZIP uses, so once any note of the account is recovered that way, all of the
account's hybrid notes and sent outputs also rest on that protocol's zero
knowledge. Recovering the spending key from the KEM seed would need a preimage
of BLAKE2b.

The cost is certain: the full viewing key alone neither finds nor reads hybrid
notes, and a viewing-only wallet needs the 192-byte hybrid viewing key, which
no existing export carries. The main alternative is to derive from the full
viewing key, as the full post-quantum privacy draft does for its KEM key
[^full-pq-privacy], which keeps viewing keys as they are. The choice should be
settled before the derivation is fixed (see [Open Issues]).

## Outgoing viewing key from the spending key

The ordinary outgoing viewing key is derived from `rivk`, `ak`, and `nk`, and
`ock'` needs only the outgoing viewing key and public data. If `ovk_hybrid`
were the ordinary outgoing viewing key, what an account sends would be
readable by anyone holding the full viewing key it exports and shares, and
would depend on commitments whose binding rests on discrete logarithms, even
though what it receives would not. Deriving `ovk_hybrid` from the spending key
puts both on the same footing, for the reasons, and with the limits, in
[KEM seed from the spending key]. Using it for every payment output of the
bundle, including ECDH-only outputs and change, means that the holder of the
full viewing key cannot recover any of them either.

The cost is the same as for the KEM seed: a full viewing key alone can neither
read nor recover hybrid notes. One key per account, rather than one per scope,
suffices because `ovk_hybrid` is never published and the outputs of a bundle
are all sent by one account.

## Separate spending key

Hybrid receivers come from their own spending key, in a ZIP 32 registered
tree, rather than from the account's ordinary key. This has three consequences.
Every address of the hybrid key is a hybrid receiver, so an ECDH-only note that
the hybrid incoming viewing key opens is, by construction, an ECDH-only payment
to a hybrid receiver; the recipient detects it without a stored list of issued
receivers, which a restore from seed would lose. A future discrete-logarithm
adversary that learns a hybrid address can compute only the hybrid incoming
viewing key, which does not expose ECDH-only payments to the account's ordinary
addresses, and the reverse also holds. Finally, wallets that do not implement
this ZIP do not find hybrid funds (see [Limitations]).

It also has two costs. An account has two Ironwood balances, ordinary and
hybrid, and moving value between them is an on-chain payment. A hardware wallet
or other separate signer must also implement the registered derivation and hold
a second spend authority.

## Fixed 1,600-byte payload and trailing auxiliary bytes

Opaque Action Payloads for Ironwood [^opaque-payloads] fixes every payload of
an opaque-payload bundle at 1,600 bytes. An ML-KEM-1024 ciphertext occupies
1,568 bytes, leaving 32 trailing bytes. Leaving those bytes unauthenticated
would allow malleability outside consensus, while reserving them as an
explicit uniform `aux` field and hashing all 1,600 bytes into
`ZTxIdIrnPaylLeaf` keeps every payload authenticated and leaves room for
companion protocols without changing base parsing or wallet decryption.

## Fixed context label

`HybridContext` names the scheme and its version, and is the same for every
output and every recipient. It separates the keys of this scheme from those of
any other scheme that uses the same hybrid derivation with a different context.
The same context enters both `K` and `ock'`. `ock'` must be computable from
`ovk_hybrid` and public data, because the sender recovers its outputs with
nothing else, and that is why the context is fixed rather than tied to the
recipient. `K` does not need to bind the recipient's encapsulation key through
the context, because the shared secret already depends on a hash of it (see
[Binding of ephemeralKey, cmx and the entry hash]).

## Note key in the outgoing ciphertext

For a hybrid note, `pk_d || esk` no longer lets the sender decrypt, because `K`
also depends on `ss`. Placing `K` in `outCiphertext`, in place of `esk`, lets
the sender recover the note with `ovk_hybrid` alone, without any KEM secret,
and keeps `outCiphertext` the same length. The alternative, encrypting `ss` or
`K` into the payload, would lengthen every payload, filler included. Reusing
`ZTxIdIrnPaylLeaf` inside `ock'` also lets a sender recover outputs from a
retained 32-byte digest even if raw payload bytes are pruned, with no change to
`outCiphertext`. The consequence is that recovery does not prove delivery (see
[Sender recovery]).

## Genuine throwaway ciphertexts

Every action carries a genuine ciphertext so that payloads do not tell hybrid
payments from other actions. Random bytes of the same length are not used,
because they can be told apart from a real ML-KEM-1024 ciphertext from a single
payload. Under FIPS 203 [^fips-203], an ML-KEM-1024 ciphertext encodes
`ByteEncode_11(Compress_11(u)) || ByteEncode_5(Compress_5(v))` (`1,408 + 160 =
1,568` bytes). Because `2,048` does not divide `q = 3,329`, among the `1,024`
11-bit coefficients of `u`, `1,281` of the `2,048` possible values have two
preimages modulo `3,329` and the remaining `767` have one. A real ciphertext
places each coefficient in the two-preimage set with probability about
`2,562 / 3,329` (77.0%), compared with `1,281 / 2,048` (about 62.5%) for
uniform random bytes. A single-payload count test distinguishes random bytes
from a genuine ML-KEM-1024 ciphertext with accuracy exceeding `99.9999%` (error
rate about $2 \times 10^{-7}$). A genuine ciphertext to a throwaway key is distinguishable
from a payment only if ciphertexts reveal their key, which the anonymity
assumption excludes.

## One KEM key per account

With one key pair per account, a recipient decapsulates each scanned action
once per account. The alternatives are one key pair per address index, which
costs one decapsulation per issued receiver for every scanned action and does
not survive a restore from seed without a bound on the number of receivers, or
a diversifiable KEM, which ML-KEM is not. The cost of one key per account is
that the hybrid receivers of an account are linkable (see [What stays exposed]).

## Single-ECDH and compact 52-byte scanning

Reusing `native_key` across both the hybrid attempt and the fallback ordinary
trial decryption halves Pallas ECDH work per `(scope, action)` compared with
calling two independent trial-decryption functions, while decapsulating
`payload[0..1568]` once across both scopes. Compact 52-byte trial decryption
mirrors ZIP 307 [^zip-0307] by skipping ChaCha20 block 0 (the Poly1305 key)
and decrypting from block 1, allowing light clients to identify candidate notes
before fetching full transactions.

## Binding of ephemeralKey, cmx and the entry hash

`K` binds the action's `ephemeralKey` and `cmx` and the hash of its full
1,600-byte payload. A payload copied to another action, or attached to the
wrong action, makes decryption fail rather than attributing a note to the wrong
action. The encapsulation key is not hashed separately: ML-KEM derives `ss`
from a hash of it [^fips-203], so `ss` already depends on it. The entry hash
is the per-payload hash `ZTxIdIrnPaylLeaf` of Opaque Action Payloads for
Ironwood [^opaque-payloads], so a wallet computes it once for both purposes.

## Refusal rather than silence

A recipient cannot prevent an ECDH-only payment to a hybrid receiver, and the
note is valid. Ignoring it would hide funds from the user. Crediting it would
let a careless sender remove the protection the recipient asked for without the
recipient noticing. Refusing it, showing it, and allowing a sweep keeps the
funds reachable and makes the exposure visible. The coinbase exemption exists
because shielded coinbase outputs MUST remain ordinary publicly recoverable
ECDH outputs under ZIP 213 [^zip-0213] and cannot use hybrid ML-KEM note
encryption. The exemption requires verifying genuine coinbase status on the
full transaction (never from compact `tx.index == 0` alone), and applies
equally to Variant 0 and any consensus-valid ordinary Variant 2 coinbase so
that non-coinbase ECDH-only outputs remain refused while wallet builders forbid
hybrid outputs on coinbase transactions.


# Security Considerations

## Outgoing cipher key and the fixed nonce

`ock'` does not depend on `ss`, because the sender recovers the note without
it. If the same note, value commitment, payload, and context were encrypted
twice with different shared secrets, `ock'` would encrypt two different
plaintexts under the fixed all-zero nonce of note encryption. [Sending]
therefore forbids re-encrypting a note under this scheme with a different `ss`.
A fresh encapsulation for each output ties `ss` to its payload, and drawing a
fresh note for each build keeps `native_key` and `ock` unique per output. For
this scheme the case cannot arise: for a given encapsulation key, a ciphertext
determines its shared secret, and a ciphertext made for one encapsulation key
equals one made for another only with negligible probability. A different
shared secret therefore comes with a different ciphertext, and so with a
different entry hash and a different `ock'`.

Each key is used once: `native_key` and `ock` are unique to the output because
its ephemeral secret key is fresh, so `K` and `ock'` are too, even if two
outputs had the same payload and shared secret. `K` and `ock'` are hashes of
different secrets under different personalizations, so they do not coincide.

## Randomness

The secrecy of `ss` rests on the randomness of `ML-KEM.Encaps`, and the
indistinguishability of throwaway payloads rests on the randomness of their key
pairs, encapsulations, and default `aux` bytes. Predictable randomness in any
of them lets an observer recompute payloads and tell filler from payments, or
recover `ss`. [Sending] requires a cryptographically secure generator for all
three.

## Decapsulation cost and chosen ciphertexts

A recipient decapsulates every 1,600-byte payload it scans, once per account.
A sender can therefore make every recipient that scans its transactions do one
decapsulation per action. ML-KEM-1024 is IND-CCA secure, and decapsulation uses
implicit rejection: it returns a value for any ciphertext, so its result does
not reveal whether the ciphertext was made for the key. A decapsulation whose
timing depends on the key or the ciphertext, or a wallet whose fetches and their
timing depend on whether hybrid decryption succeeded, would give the sender the
oracle that implicit rejection avoids; [Receiving] addresses both.

## Key anonymity

That payloads do not link to their recipients, and that throwaway payloads look
like payments, both rest on ML-KEM-1024 ciphertexts not revealing the
encapsulation key they were made for. This ZIP cites anonymity results for Kyber
[^gmp-2022] [^mx-2023] and assumes, without showing it, that they hold for
ML-KEM-1024 as specified in FIPS 203. FIPS 203 changed the Fujisaki-Okamoto
step relative to Kyber: the shared key and the encryption randomness are
derived as `(K, r) = G(m || H(ek))`, and the ciphertext is no longer hashed
into the shared key. These changes to the Fujisaki-Okamoto step are where the
cited proofs may not carry over.

## Recovery is not proof of delivery

Sender recovery reads `K` from `outCiphertext` and cannot check that the
recipient derives the same `K`. A sender, or anyone holding `ovk_hybrid`, that
recovers a hybrid note has not shown that the recipient can open it. Ordinary
recovery does show this, through `esk`. [Sender recovery] forbids presenting
hybrid recovery as proof of delivery.

## Wrong or substituted encapsulation keys

Nothing in a hybrid receiver binds `ek` to the address. If `ek` is wrong,
through corruption or through substitution by whoever relays the receiver, the
sender builds a note that the recipient cannot open, and the sender's recovery
still succeeds. The recipient can then spend the funds only if the sender hands
over the recovered note. After a discrete-logarithm break, whoever holds the
substituted key's decapsulation key reads the note. A checksum in a user-facing
encoding would catch corruption, not substitution.

## Refusal depends on the recipient's wallet

Consensus does not interpret note encryption, so it accepts ECDH-only payments
to hybrid receivers. Refusal happens only in wallets that implement
[Receiving]. An ordinary scanner given the hybrid incoming viewing key would
decrypt and credit such a note.

## Imported hybrid viewing keys

Nothing in the raw encoding ties the KEM seed or `ovk_hybrid` to the full
viewing key. A viewing-only wallet that imports a hybrid viewing key with a
wrong KEM seed would hand out receivers with an encapsulation key whose
payments it cannot find, and with a wrong `ovk_hybrid` would fail to recover
outputs. Only the holder of the hybrid spending key or the seed can check the
parts against each other.

## Compact trial decryption without Poly1305 verification

Compact 52-byte scanning omits the 16-byte Poly1305 authentication tag, just as
compact scanning under ZIP 307 [^zip-0307] does. Checking plaintext parsing and
exact re-derivation of `cmx` and `ephemeralKey` rejects malformed payloads in
practice, and [Receiving] requires full-transaction verification of the
Poly1305 tag and memo before a note is treated as final or spent.

## Secrets in memory

`sk_hybrid`, the KEM seed, `dk`, `ovk_hybrid`, shared secrets, and the hybrid
viewing key encoding are secret. A copy left in memory is exposed to anything
that can read the wallet's memory later; [Keys] asks wallets to clear them.


# Test Vectors

All values are hexadecimal, in the byte order BLAKE2b outputs them, or in the
raw encodings of the protocol specification.

## Hybrid spending key vectors

With the seed `[0x01]x32`, `HybridKeyContext`, and `HybridZipNumber = 65535`:

* coin type 1, account 0: `sk_hybrid = 91ff0db6950a5175709fcf80bccbc3facdb3a59b17eff658373b93c7976bc6c4`
* coin type 133, account 2: `sk_hybrid = d41708fddf7c448849789e59d204b19b83acf770e8a5354483100dc9c6c5421e`

## Hybrid full viewing key and address vectors

For the `sk_hybrid` of seed `[0x01]x32`, coin type 1, account 0, given above,
with `use_qsk = false`:

* hybrid full viewing key `ak || nk || rivk` (96 B):
  `26590811dfcf1dc361b60a27de1c5aa7bea9a2f3d1272298360408a1f995b83674d2ede99b7264ad50da1ad035122fceb8d40e3c48aa729ef0b66515af2cb027d2b687c1c5d62aa462ad04125fb158334469880779b771cc4028e279614c2311`
* raw external-scope address at diversifier index 0 (43 B):
  `bfcc9e2c0ce12fbf36baf55d6f195b1318c39c252bd21cb6b687d079cb448da60a009f127dcba90ce5f98b`
* raw internal-scope address at diversifier index 0 (43 B):
  `9eec2b5480024547c3771e66d38dc5a2944872a11d8fd2b6798f2fa77aa015d0336d5eee7b5351b10b2b3e`

## KEM seed and outgoing viewing key vectors

* `sk_hybrid = [0x01]x32`:
  * `d || z = cf83da5a0f7d74cb695b1049196dd7713cb9ad21cb39b0771527301033fadb9551f7865e294e0c757ab90130a1bd4a2cae530f5f1eddd40c1b907a3c00357c50`
  * `ovk_hybrid = 15d9e029836bb52ccc8e801a1a4195f0385806d8cbf38b92e5a9867428a419bf`
* `sk_hybrid` of seed `[0x01]x32`, coin type 1, account 0, given above:
  * `d || z = 485317f931dd2394960f666a715a602d806c75563d97d0f1ef20451afa8a86789194500530ebfd20dc29be9b0b391dcbbe6f7dfc09b73ddc870686afa9dec1e0`
  * `ovk_hybrid = 539fd940cbc089275032dd7fa4b7712138a0af3f77359e079976b38b11a4aee6`

## Context hash vector

* `context_hash` of `HybridContext`:
  `3b181266a33d74540165485646d1aa7de51853ea4fd2c85675f470e4bae6384a`

## Note key derivation vectors

With `native_key = [0x01]x32`, `ephemeralKey = [0x02]x32`, `ss = [0x03]x32`,
`cmx = [0x04]x32`, `payload = 050505`, the context `0606` in place of
`HybridContext`, and `ock = [0x07]x32`:

* `entry_hash` (`ZTxIdIrnPaylLeaf`):
  `8441c36025a51e164bfed372d960a1907fa74df442be528e7389d6ab38a10bb6`
* `context_hash`:
  `18fc7ebf4068117970f42b8dc62d09697e30b4a1d9f1b591730f66117e760a77`
* `K`:
  `e94803f835003591f5087a2dd61c6e2abae806c6cb7450921ed81e6aa72b6b20`
* `ock'`:
  `96a188b70e4283d82625d961211a85a60233a78a96368cb3fd0688846a5f908e`

These inputs exercise the hash structure only; a real payload is 1,600 bytes
long.

## Whole-action ML-KEM-1024 round-trip digests

For the recipient derived from seed `[0x01]x32`, coin type 1, account 0, and
a sender derived from seed `[0x02]x32`:

* `ek` (1,568 B) `BLAKE2b-256`:
  `1f877ecf24d9d9ffee232294a09bed6940dff448e6e9f2b67ba0fc3e5734be1e`
* raw hybrid receiver (1,612 B) `BLAKE2b-256`:
  `0d2f0401babcc508452105455a8d08e055ad8fc3d4647c14e1ec11041c6e58bd`
* sender `ovk_hybrid`:
  `bddcd33ca5ccf85119a32eba61565b657e2c85d43cf77fe42342c5db6fbdf375`

| Case | Value (zat) | `ZTxIdIrnPaylLeaf` | `cmx` | `epk` | Compact / Full / Recovery |
| --- | ---: | --- | --- | --- | --- |
| Fixed 1,600 B (`aux = [0xab]x32`) | 75,000 | `df9d30c6887322f7194412555c0fab912c9cfdce4b4fc13f4f58e7fde3240214` | `ecafd1b79f6f620f308571ffd7f96ea9537bd1be14768d6b28439bef02a3cf24` | `d558c1b9bea103ccd9bffcadcd3deb0cb712aed2bd00e30727b3f760b70e7f03` | `CreditedHybrid` (External) / `CreditedHybrid` (External) / Hybrid (full and leaf hash) |
| Refused ECDH-only (1,600 B payload) | 12,345 | — | `19f97a49dba7754d973ee90b823665443d0e42cf4286e33ddaf0c97bf0e4c421` | `cc48d730a9cadf359decfde7fe52b5039a7d93981a32b84280ee8bd12b26489d` | `CandidateRefusedEcdhOnly` (unauthenticated) / `RefusedEcdhOnly` (non-spendable); confirmed coinbase: `CreditedCoinbase` (spendable) |

Flipping the final byte of the fixed 1,600-byte payload causes both scanning
and sender recovery to reject the action.


# Open Issues

* The ZIP number, which is the placeholder 65535 in the derivation of hybrid
  spending keys, and the context string `HybridKeyContext`. Changing either
  changes every hybrid key and receiver.
* The personalization strings and `HybridContext` are placeholders until this
  ZIP is accepted. `HybridKeyContext` and the personalizations
  `"ZakuraIwHybKemSd"` and `"ZakuraIwHybOvk__"` name a project while the other
  three begin with "Zcash"; all of them should become neutral names when the
  final values are fixed, which changes every test vector.
* Whether hybrid keys should use the `use_qsk = true` derivation of Orchard key
  components instead. With `use_qsk = false`, as this ZIP requires, `sk_hybrid`
  is a witness of a ZIP 2005 recovery proof (see [What stays confidential]);
  with `use_qsk = true`, the recovery statement is about the quantum spending
  key `qsk` instead [^zip-2005], so `sk_hybrid` would not be one. The `false`
  setting also excludes the branch that ZIP 2005 describes for FROST keys and
  for lighter recovery with hardware wallets. The `true` setting changes `rivk`
  and so every hybrid address, so the choice must be settled before any
  receiver is issued.
* A user-facing encoding of hybrid receivers, with a checksum, for example as a
  receiver type of a unified address [^zip-0316] with its own typecode, and a
  user-facing encoding of the hybrid viewing key. The raw encodings of this ZIP
  have no checksum, and the hybrid viewing key encoding has nothing that binds
  its parts to one another (see [Imported hybrid viewing keys]). Such an
  encoding should carry no ECDH-only receiver for the same pool beside a hybrid
  receiver, because a sender that falls back to it defeats the scheme.
* Linkability under one KEM key per account, and a migration path to a
  diversifiable KEM such as Xiphos [^xiphos] once its security is established.
* Whether to derive the KEM seed and the outgoing viewing key from the full
  viewing key instead, as the full post-quantum privacy draft does for its KEM
  key [^full-pq-privacy]. The cost of the current choice is certain: a full
  viewing key alone neither finds nor reads hybrid notes, and a 192-byte key is
  needed that no existing export carries. Its benefit is independence from a
  key that is exported and shared, and from commitments whose binding rests on
  discrete logarithms; as the proof system's documentation claims, its zero
  knowledge does not rest on discrete logarithms, so proof witnesses add little
  to that benefit (see [KEM seed from the spending key]). This should be
  settled before the derivation is fixed. A further alternative is to derive
  the KEM seed and `ovk_hybrid` from one intermediate 32-byte secret, which
  would shorten the hybrid viewing key to 128 bytes and bind those two parts to
  each other.
* A standalone export of the hybrid outgoing viewing key, which would need a
  separate key for change, as Orchard has an internal outgoing viewing key (see
  [Capabilities of each key]).
* Light clients: how they obtain the opaque payloads they need without
  revealing which actions interest them or downloading every 1,600-byte
  payload.
* Hardware wallets and multi-party signing, which need PCZT support for opaque
  payloads and a way for a signer that did not build the bundle to check them.
* Whether a wallet should sweep refused notes automatically, and to which
  receiver.
* Whether to bind `encCiphertext`, or its authentication tag, into `ock'`. That
  would make `ock'` unique per note key and remove the rule that the same note,
  payload, and context must not be encrypted twice with different shared
  secrets, which nobody can check. Under this ZIP the case cannot arise, so
  the question matters for other schemes that use the same key derivation.
* The relation of this ZIP to the full post-quantum privacy draft
  [^full-pq-privacy], and the migration path for hybrid funds if that draft or
  a successor is adopted.


# References

[^BCP14]: [Information on BCP 14 — "RFC 2119: Key words for use in RFCs to Indicate Requirement Levels" and "RFC 8174: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words"](https://www.rfc-editor.org/info/bcp14)

[^protocol-networks]: [Zcash Protocol Specification, Version 2026.8.0 [NU6.3] or later](protocol/protocol.pdf#networks)

[^protocol-orchard-addr]: [Zcash Protocol Specification. Section 5.6.4.2: Orchard Raw Payment Addresses](protocol/protocol.pdf#orchardpaymentaddrencoding)

[^protocol-orchard-keys]: [Zcash Protocol Specification. Section 4.2.3: Orchard Key Components](protocol/protocol.pdf#orchardkeycomponents)

[^protocol-ibsd]: [Zcash Protocol Specification. Section 4.19: In-Band Secret Distribution (Sapling and Orchard)](protocol/protocol.pdf#saplingandorchardinband)

[^fips-203]: [NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard. August 2024.](https://doi.org/10.6028/NIST.FIPS.203)

[^halo2-book]: [The halo2 Book: Protocol Description. Section 'Zero-knowledge and Completeness'.](https://zcash.github.io/halo2/protocol/description.html)

[^gmp-2022]: [Paul Grubbs, Varun Maram, and Kenneth G. Paterson. "Anonymous, Robust Post-Quantum Public Key Encryption." EUROCRYPT 2022.](https://doi.org/10.1007/978-3-031-07082-2_10)

[^mx-2023]: [Varun Maram and Keita Xagawa. "Post-Quantum Anonymity of Kyber." PKC 2023.](https://doi.org/10.1007/978-3-031-31371-4_1)

[^zip-0032]: [ZIP 32: Shielded Hierarchical Deterministic Wallets](zip-0032.rst)

[^zip-0213]: [ZIP 213: Shielded Coinbase](zip-0213.rst)

[^zip-0229]: [ZIP 229: Version 6 Transaction Format](zip-0229.md)

[^zip-0248]: [ZIP 248: Extensible Transaction Format](zip-0248.rst)

[^zip-0307]: [ZIP 307: Light Client Protocol for Payment Detection](zip-0307.rst)

[^zip-0316]: [ZIP 316: Unified Addresses and Unified Viewing Keys](zip-0316.rst)

[^zip-0317]: [ZIP 317: Proportional Transfer Fee Mechanism](zip-0317.rst)

[^zip-2005]: [ZIP 2005: Ironwood Quantum Recoverability](zip-2005.md)

[^zip-2006]: [ZIP 2006: Restricting Transfers into the Orchard Pool](zip-2006.md)

[^opaque-payloads]: [Draft ZIP: Opaque Action Payloads for Ironwood](https://github.com/zcash/zips/pull/1605)

[^lwp-opaque-payloads]: [Draft ZIP: Light Client Protocol Extensions for Ironwood Opaque Action Payloads](draft-ford-lightwallet-ironwood-opaque-payloads.md)

[^full-pq-privacy]: [Draft ZIP: Full Post-Quantum Privacy. Jack Grigg. Branch draft-str4d-full-pq-privacy of zcash/zips.](https://github.com/zcash/zips/tree/draft-str4d-full-pq-privacy)

[^xiphos]: [Draft ZIP: Xiphos: Diversifiable Kopis. Jack Grigg. Branch draft-str4d-full-pq-privacy of zcash/zips.](https://github.com/zcash/zips/tree/draft-str4d-full-pq-privacy)
