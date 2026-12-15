# Ironwood ML-KEM PKI PIR & Payment Discovery

Reference implementation of **[ZIP-XXXX](docs/zips/zip-xxxx-ironwood-mlkem-pki-pir.md)**
(*On-Chain ML-KEM PKI PIR Registry for Ironwood*),
**[ZIP-XXXY](docs/zips/zip-xxxy-pq-onboarding-and-benefactor-relays.md)**
(*Zero-ZEC PQ Onboarding and Benefactor Registration Relays*), and **NU9 Payment
Discovery PIR** (`ZKD1`), aligned with per-Ironwood-action `opaque_bytes` and engineered in
TigerStyle.

## Specifications

- [ZIP-XXXX — On-Chain ML-KEM PKI PIR Registry for Ironwood](docs/zips/zip-xxxx-ironwood-mlkem-pki-pir.md)
- [ZIP-XXXY — Zero-ZEC PQ Onboarding and Benefactor Registration Relays](docs/zips/zip-xxxy-pq-onboarding-and-benefactor-relays.md)

## Workspace Layout

- `crates/protocol` (`ironwood-pki-protocol`): Protocol constants, compile-time bounds,
  ML-KEM-768 FIPS 203 §7.2 validation, NU9 per-action `ZKR1` registration codec (`1,188 B`),
  `ZKD1` payment discovery codec (`1,120 B` action / `1,128 B` entry / `8,192 B` row),
  `ShortReceiver` (`79 B`), direct-addressed PKI `DataEntry` (`1,220 B`) and `8,192 B` PIR row
  codec, canonical `MapDocument`, and `running_hash` / content-addressed `session_id` derivation.
- `crates/state` (`ironwood-pki-state`): Single-owner deterministic PKI registry state machine,
  `1,001`-slot finality ring buffer, startup-keyed bounded open-addressing dedup table,
  truncate-and-replay reorg recovery, and unconditional 4-block tick publication.
- `crates/pir` (`ironwood-pki-pir`): Native P8 `reinspiring` (`4,096 × 8,192 B`) table preparation
  and query evaluation, bounded HTTP query host (`/registry/v1`), and `O(1)` wallet client.
- `crates/relay` (`ironwood-pki-relay`): ZIP 321 `req-pqek` URI codec and bounded non-custodial
  benefactor registration relay planning `1..=8` sorted `ZKR1` NU9 Ironwood actions.
- `crates/discovery` (`ironwood-pki-discovery`): Epoch-indexed `ZKD1` Payment Discovery PIR
  state machine, query host, wallet client, regtest ingestion adapter, and end-to-end ML-KEM-768
  wallet POC.
- `crates/vopr` (`ironwood-pki-vopr`): Single-threaded, 64-bit-seed deterministic PIR-VOPR
  simulator and genesis-replay reference oracles for PKI and Discovery PIR.

## Build and Test

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Run the full ML-KEM-768 PKI PIR + Payment Discovery PIR Regtest POC over live HTTP
cargo run -p ironwood-pki-discovery --example regtest_poc

# Run seeded deterministic PIR-VOPR fault injection (PKI + Discovery + real native P8)
cargo run --profile release-fast -p ironwood-pki-vopr -- --seed 0x1337 --blocks 64 --native-p8
```
