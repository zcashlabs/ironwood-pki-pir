# Ironwood Hybrid ML-KEM-768 (`ztreamerd` Compact `1,268 B`) vs. Discovery PIR

> **Modes:** **Mode 0** = Classical Ironwood (`148 B/act`, `GetBlockRange([IRONWOOD])`); **Mode 1 (primary zero-PIR baseline)** = Compact + `1,120 B` payload (`1,268 B/act`, `GetBlockRange([IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS])`); **Mode 2** = Full + `1,120 B` payload reference row (`1,940 B/act`); **Mode 3** = Opt-in Discovery PIR (`1,120 B`, Native P8 + `GetTransaction` on matches).

> **Strict separation:** Sections 1–8 report **`"kind": "measured"`** values collected directly on the benchmark host (`cargo run --release -p bench-compare`). Sections 9–11 report **`"kind": "modeled"`** projections derived strictly from measured inputs and explicit formulas in `results.json`.

## Host & Harness
- CPU: `AMD Ryzen 9 9950X3D 16-Core Processor` (32 logical CPUs, Rayon default threads: 32)
- RAM: `60.4 GiB` | OS/Arch: `linux/x86_64`
- Toolchain: `rustc 1.98.1 (48a229cea 2026-09-01)` | Profile: `release`
- Seed: `ironwood-hybrid-bench-seed-v1-00` (`69726f6e776f6f642d6879627269642d62656e63682d736565642d76312d3030`)
- Stack: `common-hybrid-mlkem` (`ce744571d1`) + `zakura-nu9-opaque` (`27181c097c`) + `lwp-ironwood-opaque` (`500449b048`) + `ztreamer-ironwood-opaque` (`76a5699398`)

## 1. Live `ztreamerd` gRPC `CompactTxStreamer` & LMDB (`measured`)
- Mined variant-2 workload: `16` blocks, `32` real `1,120 B` actions (`35840` raw payload bytes)
| RPC / Metric | Median | p95 | Wire B (total / per act) |
| --- | ---: | ---: | ---: |
| Mode 0 `GetBlockRange([IRONWOOD])` | 0.05 ms | 0.15 ms | 7063 / 220.7 B |
| Mode 1 `GetBlockRange([IRONWOOD, IRONWOOD_OPAQUE_PAYLOADS])` | 0.22 ms | 0.30 ms | 42999 / 1343.7 B |
| Mode 1 `GetBlockRange` + compact 52 B scan | 12.46 ms | 12.84 ms | 42999 / 1343.7 B |
| `GetTransaction` (PIR hit enhancement) | 0.15 ms | 0.35 ms | 11605 B raw tx |
- **LMDB `ironwood_payloads` (uncompressed):** before `151680` B -> after `209024` B (delta **`57344` B**, `1.60x` raw payload bytes; `sealed_ranges`/`mutable_blocks` unchanged)
- **Isolated `ztreamerd` OS subprocess RSS:** `VmRSS = 30.14 MiB`, peak `VmHWM = 30.14 MiB`

## 2. Wire Bytes & zstd Compression (`measured`)
| Payload | Actions | Raw B | Raw B/act | zstd L1 B (ratio) | zstd L3 B (ratio) | zstd L9 B (ratio) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `per_action_mode0_compact_148B` | 1 | 148 | 148.0 | 157 (1.0608x) | 157 (1.0608x) | 157 (1.0608x) |
| `per_action_enc_ciphertext_580B` | 1 | 580 | 580.0 | 590 (1.0172x) | 590 (1.0172x) | 590 (1.0172x) |
| `per_action_full_excl_payload_820B` | 1 | 820 | 820.0 | 830 (1.0122x) | 830 (1.0122x) | 830 (1.0122x) |
| `per_action_mlkem768_ct_1088B` | 1 | 1088 | 1088.0 | 1098 (1.0092x) | 1098 (1.0092x) | 1098 (1.0092x) |
| `per_action_payload_1120B` | 1 | 1120 | 1120.0 | 1130 (1.0089x) | 1130 (1.0089x) | 1130 (1.0089x) |
| `per_action_mode1_compact_1268B` | 1 | 1268 | 1268.0 | 1278 (1.0079x) | 1278 (1.0079x) | 1278 (1.0079x) |
| `per_action_mode2_full_1940B` | 1 | 1940 | 1940.0 | 1950 (1.0052x) | 1950 (1.0052x) | 1950 (1.0052x) |
| `block_10act_mode0_compact_148B` | 10 | 1480 | 148.0 | 1490 (1.0068x) | 1490 (1.0068x) | 1490 (1.0068x) |
| `block_10act_payload_only_1120B` | 10 | 11200 | 1120.0 | 11210 (1.0009x) | 11210 (1.0009x) | 11210 (1.0009x) |
| `block_10act_mode1_compact_1268B` | 10 | 12680 | 1268.0 | 12690 (1.0008x) | 12690 (1.0008x) | 12690 (1.0008x) |
| `block_10act_mode2_full_1940B` | 10 | 19400 | 1940.0 | 19410 (1.0005x) | 19410 (1.0005x) | 19410 (1.0005x) |
| `block_50act_mode0_compact_148B` | 50 | 7400 | 148.0 | 7410 (1.0014x) | 7410 (1.0014x) | 7410 (1.0014x) |
| `block_50act_payload_only_1120B` | 50 | 56000 | 1120.0 | 56010 (1.0002x) | 56010 (1.0002x) | 56010 (1.0002x) |
| `block_50act_mode1_compact_1268B` | 50 | 63400 | 1268.0 | 63410 (1.0002x) | 63410 (1.0002x) | 63410 (1.0002x) |
| `block_50act_mode2_full_1940B` | 50 | 97000 | 1940.0 | 97012 (1.0001x) | 97012 (1.0001x) | 97012 (1.0001x) |
| `block_100act_mode0_compact_148B` | 100 | 14800 | 148.0 | 14810 (1.0007x) | 14810 (1.0007x) | 14810 (1.0007x) |
| `block_100act_payload_only_1120B` | 100 | 112000 | 1120.0 | 112012 (1.0001x) | 112012 (1.0001x) | 112012 (1.0001x) |
| `block_100act_mode1_compact_1268B` | 100 | 126800 | 1268.0 | 126812 (1.0001x) | 126812 (1.0001x) | 126812 (1.0001x) |
| `block_100act_mode2_full_1940B` | 100 | 194000 | 1940.0 | 194015 (1.0001x) | 194015 (1.0001x) | 194015 (1.0001x) |
| `block_330act_mode0_compact_148B` | 330 | 48840 | 148.0 | 48850 (1.0002x) | 48850 (1.0002x) | 48850 (1.0002x) |
| `block_330act_payload_only_1120B` | 330 | 369600 | 1120.0 | 369618 (1.0000x) | 369618 (1.0000x) | 369618 (1.0000x) |
| `block_330act_mode1_compact_1268B` | 330 | 418440 | 1268.0 | 418461 (1.0001x) | 418461 (1.0001x) | 418461 (1.0001x) |
| `block_330act_mode2_full_1940B` | 330 | 640200 | 1940.0 | 640225 (1.0000x) | 640224 (1.0000x) | 640224 (1.0000x) |
| `batch_10000act_payload_only_1120B` | 10000 | 11200000 | 1120.0 | 11200268 (1.0000x) | 11200268 (1.0000x) | 11200268 (1.0000x) |
| `batch_10000act_mode1_compact_1268B` | 10000 | 12680000 | 1268.0 | 12680301 (1.0000x) | 12680301 (1.0000x) | 12680301 (1.0000x) |
| `pir_p8_public_setup_45056B` | 0 | 45056 | 45056.0 | 45066 (1.0002x) | 45066 (1.0002x) | 45066 (1.0002x) |
| `pir_p8_query_frame_28212B` | 0 | 28212 | 28212.0 | 28222 (1.0004x) | 28222 (1.0004x) | 28222 (1.0004x) |
| `pir_p8_reply_frame_10292B` | 0 | 10292 | 10292.0 | 10302 (1.0010x) | 10302 (1.0010x) | 10302 (1.0010x) |

## 3. Client CPU Microbenchmarks (`measured`)
| Operation | Median (us) | p95 (us) | Mean (us) |
| --- | ---: | ---: | ---: |
| ML-KEM-768 Decaps (1 account) | 5.36 | 5.43 | 5.39 |
| Pallas ECDH (`ivk * epk`) | 40.64 | 41.83 | 41.30 |
| Hybrid KDF (`ZTxIdIrnPaylLeaf` + ctx + KDF) | 1.42 | 1.43 | 1.42 |
| ChaCha20-Poly1305 AEAD decrypt (580 B) | 1.24 | 1.25 | 1.25 |
| Payload proof verify (`ZTxIdIrnPaylLeaf` + `List`) | 1.18 | 1.18 | 1.18 |

### Trial-Decryption Latency (miss action, pre-decapsulated)
| Scan Path | Median (us/act) |
| --- | ---: |
| Compact 52 B (`try_compact_hybrid_or_ecdh_note_decryption`) | 86.57 |
| Full 580 B (`try_hybrid_or_ecdh_note_decryption`) | 89.66 |

### Multi-Account Trial-Decrypt Throughput (`actions/sec`, incl. ML-KEM Decaps)
| Mode | Threads | Accounts (A) | Median (ms / batch) | p95 (ms / batch) | us / action | Actions/sec (median) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `mode0_compact_148B` | 1T | 1 | 41.17 | 42.20 | 82.34 | 12144 |
| `mode1_compact_1268B` | 1T | 1 | 46.43 | 46.90 | 92.85 | 10770 |
| `mode2_full_1940B` | 1T | 1 | 46.84 | 46.89 | 93.69 | 10674 |
| `mode0_compact_148B` | 1T | 2 | 82.92 | 83.37 | 165.83 | 6030 |
| `mode1_compact_1268B` | 1T | 2 | 93.51 | 94.45 | 187.02 | 5347 |
| `mode2_full_1940B` | 1T | 2 | 94.47 | 94.54 | 188.95 | 5292 |
| `mode0_compact_148B` | 1T | 5 | 208.57 | 210.85 | 417.14 | 2397 |
| `mode1_compact_1268B` | 1T | 5 | 232.45 | 236.04 | 464.90 | 2151 |
| `mode2_full_1940B` | 1T | 5 | 236.93 | 238.36 | 473.86 | 2110 |
| `mode0_compact_148B` | 1T | 10 | 413.95 | 415.73 | 827.89 | 1208 |
| `mode1_compact_1268B` | 1T | 10 | 467.81 | 467.85 | 935.61 | 1069 |
| `mode2_full_1940B` | 1T | 10 | 470.80 | 471.42 | 941.61 | 1062 |
| `mode0_compact_148B` | 4T | 1 | 10.86 | 14.74 | 21.72 | 46031 |
| `mode1_compact_1268B` | 4T | 1 | 11.85 | 12.28 | 23.70 | 42186 |
| `mode2_full_1940B` | 4T | 1 | 12.09 | 12.12 | 24.18 | 41354 |
| `mode0_compact_148B` | 4T | 2 | 21.26 | 21.57 | 42.51 | 23521 |
| `mode1_compact_1268B` | 4T | 2 | 24.71 | 25.67 | 49.42 | 20235 |
| `mode2_full_1940B` | 4T | 2 | 24.72 | 25.29 | 49.43 | 20230 |
| `mode0_compact_148B` | 4T | 5 | 54.60 | 58.17 | 109.19 | 9158 |
| `mode1_compact_1268B` | 4T | 5 | 59.33 | 59.43 | 118.65 | 8428 |
| `mode2_full_1940B` | 4T | 5 | 60.59 | 61.17 | 121.17 | 8253 |
| `mode0_compact_148B` | 4T | 10 | 104.86 | 105.46 | 209.72 | 4768 |
| `mode1_compact_1268B` | 4T | 10 | 119.37 | 120.56 | 238.73 | 4189 |
| `mode2_full_1940B` | 4T | 10 | 119.90 | 120.02 | 239.80 | 4170 |

## 4. Opt-In Discovery PIR — Native P8 (`measured`)
- Geometry: `4096 x 8192 B` = `33554432 B` (32 MiB), target `10000 entries/span`, `7` slots/row
- 10,000-entry span overflow: **9986 accepted / 14 overflow (0.140% vs theoretical Poisson entry overflow 0.203%)**
- Wire sizes: setup `45056 B`, query `28212 B`, reply `10292 B`
- Timings (med / p95 ms): prep `893.61 / 917.39`, query build `5.22 / 5.28`, server answer `2.14 / 2.87`, reply decode `4.10 / 4.70`

| Batch actions | Hits | Overflow entries (B) | Cold 1st query med/p95 (ms) | Warm cached med/p95 (ms) | Cold wire B | Warm wire B |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 3 | 0 (0 B) | 12.44 / 12.91 | 12.07 / 12.45 | 84486 | 39430 |
| 1000 | 4 | 0 (0 B) | 13.50 / 14.08 | 13.47 / 14.75 | 84490 | 39434 |
| 10000 | 8 | 14 (15848 B) | 15.88 / 16.08 | 15.70 / 15.99 | 100344 | 39440 |

## 5. Loopback TCP Streaming — Modes 0/1/2 (`measured`)
| Mode | Batch | Raw wire B | zstd L3 B (ratio) | Fetch-only raw med/p95 (ms) | Fetch+Scan 1T med/p95 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `mode0` | 100 | 14800 | 14810 (1.0007x) | 0.02 / 0.06 | 8.33 / 9.31 |
| `mode0` | 1000 | 148000 | 148015 (1.0001x) | 0.05 / 0.10 | 82.43 / 83.40 |
| `mode0` | 10000 | 1480000 | 1480045 (1.0000x) | 0.28 / 0.52 | 823.14 / 824.23 |
| `mode1` | 100 | 126800 | 126812 (1.0001x) | 0.02 / 0.04 | 9.19 / 9.23 |
| `mode1` | 1000 | 1268000 | 1268039 (1.0000x) | 0.12 / 0.23 | 93.64 / 94.31 |
| `mode1` | 10000 | 12680000 | 12680301 (1.0000x) | 2.81 / 3.53 | 930.38 / 932.52 |
| `mode2` | 100 | 194000 | 194015 (1.0001x) | 0.03 / 0.04 | 9.48 / 9.68 |
| `mode2` | 1000 | 1940000 | 1940054 (1.0000x) | 0.29 / 0.37 | 94.40 / 95.04 |
| `mode2` | 10000 | 19400000 | 19400457 (1.0000x) | 4.39 / 4.72 | 944.06 / 948.71 |

## 6. Sender Cost & Uniform ML-KEM-768 Retry Overhead (`measured`)
| Operation | Median (us) | p95 (us) | Mean (us) |
| --- | ---: | ---: | ---: |
| ML-KEM-768 KeyGen | 6.65 | 6.87 | 6.69 |
| ML-KEM-768 Encaps | 2.74 | 2.86 | 2.76 |
| Throwaway filler `1,120 B` (`FillerPayload::Generator`) | 9.77 | 9.99 | 9.80 |
| Throwaway filler `1,088 B` (mined-only) | 9.76 | 9.95 | 9.79 |
| `B2-1088` Encaps + rejection retry | 2.96 | 6.01 | 3.57 |

## 7. Isolated OS Subprocess Peak RSS (`VmHWM` / `VmRSS`, `measured`)
| Role | Peak `VmHWM` (MiB) | Current `VmRSS` (MiB) |
| --- | ---: | ---: |
| `ztreamerd_remote_ironwood_payloads` | 30.14 | 30.14 |
| `baseline` | 5.21 | 5.21 |
| `nonpir_client_stream_10k` | 5.30 | 5.30 |
| `nonpir_server_10k_mem` | 25.08 | 25.08 |
| `pir_state_10k_only` | 27.55 | 27.52 |
| `pir_server_1span_32mib` | 763.80 | 517.92 |
| `pir_server_2slot_ring_32mib` | 1007.41 | 694.69 |
| `pir_client_cached_setup` | 9.44 | 9.44 |

## 8. ZIP 317 `500 B` Fee Table (`zakura#3029` / `#944`) & Address UX (`measured`)
| Actions | Payload B | Chunk B | Billing | Extra LA | Total LA | Fee @ 5,000 zat/LA | Fee @ 1,000 zat/LA | Est TX B | Relay Policy |
| ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |
| 2 | 0 | 0 | `none` | 0 | 2 | 10000 | 2000 | 9189 | standard relay allowed (0 B) |
| 2 | 1120 | 500 | `per_action` | 6 | 8 | 40000 | 8000 | 11431 | standard relay allowed (1,120 B primary) |
| 2 | 1120 | 500 | `per_bundle` | 5 | 7 | 35000 | 7000 | 11431 | standard relay allowed (1,120 B primary) |
| 2 | 1120 | 512 | `per_action` | 6 | 8 | 40000 | 8000 | 11431 | standard relay allowed (1,120 B primary) |
| 2 | 1120 | 512 | `per_bundle` | 5 | 7 | 35000 | 7000 | 11431 | standard relay allowed (1,120 B primary) |
| 2 | 1088 | 500 | `per_action` | 6 | 8 | 40000 | 8000 | 11367 | mined-only under zakura#3029 relay policy |
| 2 | 1088 | 500 | `per_bundle` | 5 | 7 | 35000 | 7000 | 11367 | mined-only under zakura#3029 relay policy |
| 2 | 1088 | 512 | `per_action` | 6 | 8 | 40000 | 8000 | 11367 | mined-only under zakura#3029 relay policy |
| 2 | 1088 | 512 | `per_bundle` | 5 | 7 | 35000 | 7000 | 11367 | mined-only under zakura#3029 relay policy |

## 9. Exact Crossover Thresholds — Mode 1 Compact `1,268 B` vs. Discovery PIR (`modeled`)
- **Server daily-sync egress crossover (1 account, cold setup):** Mode 1 (`1,268 B`) equals Discovery PIR at **`79.1 actions/day`**.

| Offline window | Network tier | A | Wire crossover M1 vs PIR (act/day) | Sync 4T M1 vs PIR (act/day) | Sync 1T M1 vs PIR (act/day) |
| --- | --- | ---: | ---: | ---: | ---: |
| 1h | `fiber_100mbps_10ms` | 1 | 1899.2 | 6582.1 | 4437.2 |
| 1h | `fiber_100mbps_10ms` | 5 | 4814.4 | 9370.7 | 3819.3 |
| 1h | `mobile_lte_10mbps_60ms` | 1 | 1899.2 | 4421.5 | 4183.8 |
| 1h | `mobile_lte_10mbps_60ms` | 5 | 4814.4 | 7469.8 | 5911.8 |
| 1h | `constrained_2mbps_150ms` | 1 | 1899.2 | 3132.8 | 3097.0 |
| 1h | `constrained_2mbps_150ms` | 5 | 4814.4 | 6096.7 | 5768.9 |
| 1d | `fiber_100mbps_10ms` | 1 | 79.1 | 274.3 | 184.9 |
| 1d | `fiber_100mbps_10ms` | 5 | 200.6 | 390.4 | 159.1 |
| 1d | `mobile_lte_10mbps_60ms` | 1 | 79.1 | 184.2 | 174.3 |
| 1d | `mobile_lte_10mbps_60ms` | 5 | 200.6 | 311.2 | 246.3 |
| 1d | `constrained_2mbps_150ms` | 1 | 79.1 | 130.5 | 129.0 |
| 1d | `constrained_2mbps_150ms` | 5 | 200.6 | 254.1 | 240.4 |
| 7d | `fiber_100mbps_10ms` | 1 | 78.5 | 181.1 | 122.0 |
| 7d | `fiber_100mbps_10ms` | 5 | 200.0 | 327.6 | 133.5 |
| 7d | `mobile_lte_10mbps_60ms` | 1 | 78.5 | 119.9 | 113.4 |
| 7d | `mobile_lte_10mbps_60ms` | 5 | 200.0 | 250.3 | 198.1 |
| 7d | `constrained_2mbps_150ms` | 1 | 78.5 | 97.7 | 96.5 |
| 7d | `constrained_2mbps_150ms` | 5 | 200.0 | 221.4 | 209.5 |
| 30d | `fiber_100mbps_10ms` | 1 | 78.4 | 142.4 | 96.0 |
| 30d | `fiber_100mbps_10ms` | 5 | 199.9 | 303.5 | 123.7 |
| 30d | `mobile_lte_10mbps_60ms` | 1 | 78.4 | 92.8 | 87.8 |
| 30d | `mobile_lte_10mbps_60ms` | 5 | 199.9 | 225.0 | 178.1 |
| 30d | `constrained_2mbps_150ms` | 1 | 78.4 | 83.9 | 82.9 |
| 30d | `constrained_2mbps_150ms` | 5 | 199.9 | 207.8 | 196.6 |
| 1yr | `fiber_100mbps_10ms` | 1 | 78.4 | 131.5 | 88.6 |
| 1yr | `fiber_100mbps_10ms` | 5 | 199.9 | 296.7 | 120.9 |
| 1yr | `mobile_lte_10mbps_60ms` | 1 | 78.4 | 85.2 | 80.6 |
| 1yr | `mobile_lte_10mbps_60ms` | 5 | 199.9 | 218.0 | 172.5 |
| 1yr | `constrained_2mbps_150ms` | 1 | 78.4 | 80.0 | 79.1 |
| 1yr | `constrained_2mbps_150ms` | 5 | 199.9 | 203.9 | 193.0 |

## 10. Server Economics per 1,000 Active Wallets (`modeled`)
| Daily actions | Spans/day | Mode 0 GB/mo | Mode 1 (`1,268 B`) GB/mo | Mode 2 (`1,940 B`) GB/mo | PIR Warm GB/mo | PIR Cold GB/mo | M1 / PIR-Cold | PIR CPU avg | PIR RAM (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 1 | 0.44 | 3.80 | 5.82 | 1.66 | 3.01 | 1.26x | 0.0000 | 689.5 |
| 1000 | 1 | 4.44 | 38.04 | 58.20 | 1.66 | 3.01 | 12.64x | 0.0000 | 689.5 |
| 10000 | 1 | 44.40 | 380.40 | 582.00 | 1.66 | 3.01 | 126.37x | 0.0000 | 689.5 |
| 50000 | 5 | 222.00 | 1902.00 | 2910.00 | 8.18 | 14.94 | 127.32x | 0.0001 | 689.5 |
| 100000 | 10 | 444.00 | 3804.00 | 5820.00 | 16.33 | 29.85 | 127.44x | 0.0002 | 689.5 |
| 330000 | 33 | 1465.20 | 12553.20 | 19206.00 | 53.84 | 98.44 | 127.52x | 0.0008 | 689.5 |
| 1140480 | 115 | 5063.73 | 43383.86 | 66375.94 | 187.54 | 342.99 | 126.49x | 0.0029 | 689.5 |

## 11. Selected Sync Projections — Mobile LTE, `A=1` (`modeled`)
| Daily actions | Window | Actions | Spans | Mode 0 (s) | Mode 1 `1,268 B` (s) | Mode 2 `1,940 B` (s) | PIR Cold (s) | PIR Warm (s) | Winner (M1 vs PIR) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 100 | 1d | 100 | 1 | 0.136 | 0.242 | 0.305 | 0.344 | 0.242 | `mode1_compact_1268B` (0.70x) |
| 100 | 30d | 3000 | 30 | 0.603 | 3.771 | 5.670 | 3.508 | 2.176 | `mode3_discovery_pir` (1.08x) |
| 100 | 1yr | 36500 | 365 | 5.997 | 44.545 | 67.647 | 37.972 | 22.434 | `mode3_discovery_pir` (1.17x) |
| 1000 | 1d | 1000 | 1 | 0.281 | 1.337 | 1.970 | 0.344 | 0.242 | `mode3_discovery_pir` (3.88x) |
| 1000 | 30d | 30000 | 30 | 4.951 | 36.633 | 55.622 | 3.508 | 2.176 | `mode3_discovery_pir` (10.44x) |
| 1000 | 1yr | 365000 | 365 | 58.892 | 444.367 | 675.393 | 37.972 | 22.434 | `mode3_discovery_pir` (11.70x) |
| 10000 | 1d | 10000 | 1 | 1.730 | 12.291 | 18.621 | 0.344 | 0.242 | `mode3_discovery_pir` (35.71x) |
| 10000 | 30d | 300000 | 30 | 48.426 | 365.255 | 555.139 | 3.508 | 2.176 | `mode3_discovery_pir` (104.13x) |
| 10000 | 1yr | 3650000 | 365 | 587.839 | 4442.594 | 6752.853 | 37.972 | 22.434 | `mode3_discovery_pir` (117.00x) |
| 50000 | 1d | 50000 | 5 | 8.171 | 60.976 | 92.623 | 0.936 | 0.664 | `mode3_discovery_pir` (65.16x) |
| 50000 | 30d | 1500000 | 150 | 241.648 | 1825.794 | 2775.216 | 15.853 | 9.432 | `mode3_discovery_pir` (115.17x) |
| 50000 | 1yr | 18250000 | 1825 | 2938.713 | 22212.492 | 33763.784 | 188.175 | 110.725 | `mode3_discovery_pir` (118.04x) |
| 100000 | 1d | 100000 | 10 | 16.222 | 121.832 | 185.126 | 1.450 | 0.966 | `mode3_discovery_pir` (84.01x) |
| 100000 | 30d | 3000000 | 300 | 483.176 | 3651.469 | 5550.311 | 31.285 | 18.503 | `mode3_discovery_pir` (116.72x) |
| 100000 | 1yr | 36500000 | 3650 | 5877.307 | 44424.864 | 67527.448 | 375.929 | 221.088 | `mode3_discovery_pir` (118.17x) |
| 330000 | 1d | 330000 | 33 | 53.256 | 401.768 | 610.641 | 3.816 | 2.357 | `mode3_discovery_pir` (105.28x) |
| 330000 | 30d | 9900000 | 990 | 1594.206 | 12049.571 | 18315.751 | 102.271 | 60.230 | `mode3_discovery_pir` (117.82x) |
| 330000 | 1yr | 120450000 | 12045 | 19394.837 | 146601.777 | 222840.302 | 1239.596 | 728.760 | `mode3_discovery_pir` (118.27x) |
| 1140480 | 1d | 1140480 | 115 | 183.759 | 1388.217 | 2110.081 | 12.252 | 7.316 | `mode3_discovery_pir` (113.30x) |
| 1140480 | 30d | 34214400 | 3422 | 5509.282 | 41643.023 | 63298.942 | 352.472 | 207.300 | `mode3_discovery_pir` (118.15x) |
| 1140480 | 1yr | 416275200 | 41628 | 67028.261 | 506655.446 | 770135.790 | 4283.057 | 2517.734 | `mode3_discovery_pir` (118.29x) |
