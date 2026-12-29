# Hybrid ML-KEM-768 Test Vectors (Ironwood Opaque Payloads)

Machine-readable vectors: [`mlkem768-vectors.json`](./mlkem768-vectors.json)

Reference stack:
- `common-hybrid-mlkem` (`feat/ironwood-hybrid-mlkem768` @ `ce744571d1`)
- `zakura-nu9-opaque` (`27181c097c`, standard relay policy allows `0 B` or `1,120 B`; `500 B` ZIP 317 fee chunks)
- `lwp-ironwood-opaque` (`500449b048`)
- `ztreamer-ironwood-opaque` (`76a5699398`)

Generated and verified deterministically by `hybrid_direct::vectors::generate_verified_vector_suite()` and `crates/hybrid-direct/tests/spec_and_vectors.rs`.

## 1. Key-Derivation & `ZTxIdIrnPaylLeaf` KDF Vectors

Parameters:
- Payload leaf personalization: **`ZTxIdIrnPaylLeaf`** (computed via `orchard::bundle::commitments::opaque_payload_leaf_hash`)
- `HybridContext = "ironwood-hybrid-mlkem768-v1"` (27 bytes)
- `HybridKeyContext = "Zakura Ironwood hybrid ML-KEM-768 note delivery"` (47 bytes)
- `HybridZipNumber = 65535`
- `use_qsk = false`
- Wallet seed: `[0x01; 32]`

| Vector | Verified Hex |
| --- | --- |
| `sk_hybrid` (coin type 1, account 0) | `501e91d17db00d17b140177d70873f60e83b46d72480fc53d22ed3514bd8ae4f` |
| `sk_hybrid` (coin type 133, account 2) | `1b3366901025c55c97af2d3b2b5b0d5be538ef1341c09c66364477a6a24f70e1` |
| `fvk` (1, 0) `ak \|\| nk \|\| rivk` (96 B) | `f58f1b0e3011f93d66e5876cc4b4d17dad8fb84513e67b9d278878dc83a19735a9f5042bcb8f4050e14f9d2323e47025a8d8cd39de60bbc86a827d7e2a44082c94650c2b52918a847286d22ac3852a4bcc1dd804f3c177b394aaa7671af8590b` |
| External addr idx 0 (1, 0) (43 B) | `906537a46daa8de3266bb3e214d5b22d72b438d2be8c535f0a0fbce53b7b7fdc466ba624773012e2cb741d` |
| Internal addr idx 0 (1, 0) (43 B) | `99d56c3bd6eeae08c350bca3807692f273597b9b66d114f6379d2691f73a22ec31d39e42444741bf611ca2` |
| `d \|\| z` (`sk_hybrid = [01]x32`) | `cf83da5a0f7d74cb695b1049196dd7713cb9ad21cb39b0771527301033fadb9551f7865e294e0c757ab90130a1bd4a2cae530f5f1eddd40c1b907a3c00357c50` |
| `ovk_hybrid` (`sk_hybrid = [01]x32`) | `15d9e029836bb52ccc8e801a1a4195f0385806d8cbf38b92e5a9867428a419bf` |
| `d \|\| z` (1, 0) | `6b7662a4106674e915f088ca8b6f4f0527b253f7cad07763750ead667cb3021eadbafc1646fc48ac913ebf85a0f0fe2931f1f548091c5b59cbb800aaef27a538` |
| `ovk_hybrid` (1, 0) | `e329553ad30210330661f01c0fa117bab1659db05d727b203eb7d73037e7004f` |
| `context_hash` (`HybridContext`) | `8d4558b61b4931bf854d687bb130f9c78d26b09b0db2060187be02f5764995f4` |
| Note KDF `payload_leaf_hash` (`050505`, `ZTxIdIrnPaylLeaf`) | `8441c36025a51e164bfed372d960a1907fa74df442be528e7389d6ab38a10bb6` |
| Note KDF `context_hash` (`0606`) | `18fc7ebf4068117970f42b8dc62d09697e30b4a1d9f1b591730f66117e760a77` |
| Note KDF `K` | `e94803f835003591f5087a2dd61c6e2abae806c6cb7450921ed81e6aa72b6b20` |
| Note KDF `ock'` (`ZTxIdIrnPaylLeaf`-bound) | `96a188b70e4283d82625d961211a85a60233a78a96368cb3fd0688846a5f908e` |

`ock'` derives from `ovk_hybrid`, `ZTxIdIrnPaylLeaf`, and `context_hash`. Senders recover sent outputs from `outCiphertext` using either the full payload (`try_hybrid_output_recovery`) or the 32-byte payload leaf hash (`try_hybrid_output_recovery_with_leaf_hash`).

## 2. Deterministic ML-KEM-768 Whole-Action Vectors

Full hex payloads (including the 1,184 B `ek`, full `1,120 B` / `1,088 B` opaque payloads, 580 B `encCiphertext`, and 80 B `outCiphertext`) are stored in [`mlkem768-vectors.json`](./mlkem768-vectors.json).

### Recipient Key Material (seed `[0x01; 32]`, coin type 1, account 0)

- `ek` length: `1,184` bytes
- `BLAKE2b-256(ek)`: `4292406d4245bea36ab7b723651170cd88fef2413938bb527f6ce9237b5a54b1`
- Raw hybrid receiver (`0x01 || addr || ek`): `1,228` bytes
- `BLAKE2b-256(raw_hybrid_receiver)`: `5cd55fc0442be62e4651b8d4014e9e225137bdd672ad9b0acb1d1e2aa2a6936b`
- Sender seed: `[0x02; 32]`, `ovk_hybrid`: `f3b13af2a8a37172032ede11a62d4b8f2870a2fefad2b51b16c34e9c2b51cb3d`

### Whole-Action Round-Trip Digests

| Case | Payload Len | Relay Policy | Value (zat) | `ZTxIdIrnPaylLeaf` | `cmx` | `epk` | Compact / Full / Recovery |
| --- | ---: | --- | ---: | --- | --- | --- | --- |
| **Standard `1,120 B` (primary)** (`aux = [0xab; 32]`) | 1,120 | Standard relay allowed | 75,000 | `67e8de47588b97387e72f972f66dfc9022e57129883e2c06edd4ca96a481fb00` | `878c2bef7d5654837316d30b9e92758a4fe1bbb472e62094955cab187ccfe617` | `c068d0e72338cb892a38113c63b70f4a7956fa54feecfe6ab8e050e5c630411e` | `CreditedHybrid(External)` / `CreditedHybrid(External)` / `Hybrid` (full & leaf-hash) |
| Mined-only `1,088 B` | 1,088 | Mined-only (`zakura#3029`) | 50,000 | `d14e40e8fddf968baff6f1e4cdf12e77f32034773c7fbdbb6d7e873ef8358ddb` | `d19cd00472c05fae38e960e1b9a893c5206aa9ee0dc5a72e4cdd3da3000fdb2e` | `70b0fb1be83c195c165189d91d650efcbe167b74fa78d8335be9fd230b39f01b` | `CreditedHybrid(External)` / `CreditedHybrid(External)` / `Hybrid` (full & leaf-hash) |
| Refused ECDH-only | 1,120 | Standard relay allowed | 12,345 | — | `99d6506d8903232b4f60e615ae1deac85eb3236fe490fcdd6d0225db74d38636` | `96d37602a7fa97260d8ed9131bf0f123d402c66ddb592d81f1ba8d7648478db1` | Variant-2: `RefusedEcdhOnly` (non-spendable, compact & full); Coinbase w/o payload: `CreditedCoinbase` (spendable) |

## 3. Receiver UX Size Metrics

| Format | Raw B | Bech32m Chars (`hrp="u"`) | Single-Receiver UA Raw B | UA Bech32m Chars | Static QR v40-L Alphanum (4,296) | Multipart UR (140 B parts) |
| --- | --- | --- | --- | --- | --- | --- |
| `ecdh_only_44b` | 44 | 79 | 62 | 108 | yes | 1 |
| `compact_short_79b` | 79 | 135 | 97 | 164 | yes | 1 |
| `hybrid_mlkem768_1228b` | 1,228 | 1,973 | 1,250 | 2,008 | yes | 9 |
