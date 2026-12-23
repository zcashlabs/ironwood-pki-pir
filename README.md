# Ironwood ML-KEM-1024 PKI PIR & Payment Discovery

Reference implementation of four companion draft ZIPs aligned with NU9 *Opaque Action
Payloads for Ironwood* (fixed `1,600 B` `vOpaquePayloads`, no per-bundle length prefix, flat
`5 LA/action` ZIP 317 fee) and engineered in TigerStyle:

## Specifications

- [Draft ZIP — Hybrid ML-KEM-1024 Note Encryption for Ironwood](docs/zips/draft-ford-ironwood-hybrid-mlkem1024.md) ([PDF](docs/zips/draft-ford-ironwood-hybrid-mlkem1024.pdf)) — zero-PIR base protocol
- [Draft ZIP — On-Chain ML-KEM-1024 Key Registry and PIR Lookup for Ironwood](docs/zips/draft-ford-ironwood-mlkem-pki-pir.md) ([PDF](docs/zips/draft-ford-ironwood-mlkem-pki-pir.pdf))
- [Draft ZIP — Private Payment Discovery PIR, Bucket-Row Segments, and Seed Recovery for Ironwood](docs/zips/draft-ford-ironwood-mlkem-payment-discovery-pir.md) ([PDF](docs/zips/draft-ford-ironwood-mlkem-payment-discovery-pir.pdf))
- [Draft ZIP — Zero-Balance Post-Quantum Onboarding and Self-Funded Key Registration](docs/zips/draft-ford-pq-onboarding.md) ([PDF](docs/zips/draft-ford-pq-onboarding.pdf))
- [Hinoki (`IronwoodJoinSplit`) Compatibility & Migration Guide](docs/hinoki-joinsplit-compatibility.md)

## Workspace Layout

- `crates/protocol` (`ironwood-pki-protocol`): Protocol constants, compile-time bounds,
  ML-KEM-1024 FIPS 203 §7.2 validation (`1,024` coefficients `< 3,329`), NU9 per-action `ZKR1`
  registration codec (`"ZKR1"(4) || ek(1,568) || 0x00^28` = `1,600 B`), prefix-free payment
  discovery codec (`1,600 B` `kem_ct(1,568) || tag(32)` payload / `1,768 B` `DiscoveryEntry` /
  `4` slots per `8,192 B` row + `1,120 B` zero pad), `ShortReceiver` (`79 B`), direct-addressed
  PKI `DataEntry` (`1,604 B`, `5` slots per `8,192 B` row + `172 B` zero pad = `20,480`
  keys/table), canonical `MapDocument`, and `running_hash` / content-addressed `session_id`
  derivation.
- `crates/state` (`ironwood-pki-state`): Single-owner deterministic PKI registry state machine,
  `1,001`-slot finality ring buffer, startup-keyed bounded open-addressing dedup table,
  truncate-and-replay reorg recovery, and unconditional 4-block tick publication.
- `crates/pir` (`ironwood-pki-pir`): Native P8 `reinspiring` (`4,096 × 8,192 B`) table preparation
  and query evaluation, bounded HTTP query host (`/registry/v1`), and `O(1)` wallet client.
- `crates/relay` (`ironwood-pki-relay`): ZIP 321 `req-pqek` URI codec (`2,091` Base64url chars)
  and bounded non-custodial registration planning for `1..=8` sorted `ZKR1` NU9 Ironwood actions.
- `crates/discovery` (`ironwood-pki-discovery`): Outset direct ML-KEM-1024 trial decryption
  (fixed `1,600 B` payload), optional adaptive count-or-day span Payment Discovery PIR state
  machine (`2,048` actions or `3,456` blocks = 1 day, `lambda = 0.50`, `HARD_MAX = 2,377`,
  `4k8` bucket-row segments), deterministic ML-KEM-1024 seed derivation, trusted map freshness,
  query host, wallet client, regtest adapter, and E2E POC.
- `crates/vopr` (`ironwood-pki-vopr`): Single-threaded, 64-bit-seed deterministic PIR-VOPR
  simulator and genesis-replay reference oracles for PKI and Discovery PIR.

## Build and Test

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Run the full ML-KEM-1024 PKI PIR + Payment Discovery PIR Regtest POC over live HTTP
cargo run -p ironwood-pki-discovery --example regtest_poc

# Run seeded deterministic PIR-VOPR fault injection (PKI + Discovery + real native P8)
cargo run --profile release-fast -p ironwood-pki-vopr -- --seed 0x1337 --blocks 64 --native-p8
```
