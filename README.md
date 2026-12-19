# Ironwood ML-KEM PKI PIR & Payment Discovery

Reference implementation of three companion draft ZIPs aligned with NU9 *Opaque Action
Payloads for Ironwood* (`vOpaquePayloads`, `opaquePayloadLen`, `500 B` ZIP 317 fee quantum) and
engineered in TigerStyle:

## Specifications

- [Draft ZIP — On-Chain ML-KEM-768 Key Registry and PIR Lookup for Ironwood](docs/zips/draft-ford-ironwood-mlkem-pki-pir.md) ([PDF](docs/zips/draft-ford-ironwood-mlkem-pki-pir.pdf))
- [Draft ZIP — Private Payment Discovery PIR, Lossless Overflow, and Seed Recovery for Ironwood](docs/zips/draft-ford-ironwood-mlkem-payment-discovery-pir.md) ([PDF](docs/zips/draft-ford-ironwood-mlkem-payment-discovery-pir.pdf))
- [Draft ZIP — Zero-Balance Post-Quantum Onboarding and Non-Custodial Registration Relays](docs/zips/draft-ford-pq-onboarding-and-benefactor-relays.md) ([PDF](docs/zips/draft-ford-pq-onboarding-and-benefactor-relays.pdf))
- [Hinoki (`IronwoodJoinSplit`) Compatibility & Migration Guide](docs/hinoki-joinsplit-compatibility.md)

## Workspace Layout

- `crates/protocol` (`ironwood-pki-protocol`): Protocol constants, compile-time bounds,
  ML-KEM-768 FIPS 203 §7.2 validation, NU9 per-action `ZKR1` registration codec (`1,188 B`),
  prefix-free payment discovery codec (`1,120 B` `kem_ct || tag || hint` payload / `1,132 B`
  entry / `8,192 B` row), `ShortReceiver` (`79 B`), direct-addressed PKI `DataEntry` (`1,220 B`)
  and `8,192 B` PIR row codec, canonical `MapDocument`, and `running_hash` / content-addressed
  `session_id` derivation.
- `crates/state` (`ironwood-pki-state`): Single-owner deterministic PKI registry state machine,
  `1,001`-slot finality ring buffer, startup-keyed bounded open-addressing dedup table,
  truncate-and-replay reorg recovery, and unconditional 4-block tick publication.
- `crates/pir` (`ironwood-pki-pir`): Native P8 `reinspiring` (`4,096 × 8,192 B`) table preparation
  and query evaluation, bounded HTTP query host (`/registry/v1`), and `O(1)` wallet client.
- `crates/relay` (`ironwood-pki-relay`): ZIP 321 `req-pqek` URI codec and bounded non-custodial
  benefactor registration relay planning `1..=8` sorted `ZKR1` NU9 Ironwood actions.
- `crates/discovery` (`ironwood-pki-discovery`): Outset direct ML-KEM-768 trial decryption
  (`opaquePayloadLen = 1,088` and `1,120`), optional adaptive count-or-day span Payment Discovery
  PIR state machine (`10,000` actions or `3,456` blocks = 1 day, prefix-free
  `opaquePayloadLen = 1,120` with `kem_ct || tag || hint`), lossless per-span overflow
  (`/discovery/v1/overflow/{session_id}`), deterministic ML-KEM-768 seed derivation, trusted map
  freshness, query host, wallet client, regtest adapter, and E2E POC.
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
