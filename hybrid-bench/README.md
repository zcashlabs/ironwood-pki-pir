# Hybrid ML-KEM-768 Zero-PIR (`ztreamerd` gRPC) vs. Discovery PIR (`hybrid-bench`)

Standalone workspace comparing a zero-PIR Hybrid ML-KEM-768 wallet built on `common-hybrid-mlkem` (`ce744571d1`) and `ztreamerd` (`76a5699398`, `lwp-ironwood-opaque` @ `500449b048`) against Classical Ironwood and opt-in Discovery PIR (Native P8) on live `zakurad` PR #3029 (`27181c097c`) regtest blocks.

This directory is excluded from the root `ironwood-pki-pir` workspace so `hybrid-direct` stays isolated with zero PIR, relay, `ipir-sp`, `reinspiring`, or `simplepir` dependencies.

## Crates

- `crates/hybrid-direct` — Zero-PIR Hybrid ML-KEM-768 wallet crate (`FillerPayload::Generator`, `try_compact_hybrid_or_ecdh_note_decryption`, `try_hybrid_or_ecdh_note_decryption`, `try_hybrid_output_recovery`, `try_hybrid_output_recovery_with_leaf_hash`, `ZTxIdIrnPaylLeaf`, real `tonic` gRPC `CompactTxStreamer` client).
- `crates/zakura-pir-adapter` — Live `zakurad` PR #3029 (`27181c097c`) + `ztreamerd` (`76a5699398`) regtest harness (`--remote-rpc ... --ironwood-payload-support`), `opaquePayload` hex parser, raw `GetTransaction` decoder, and 5-flow E2E suite.
- `crates/bench-compare` — Release-mode benchmark harness comparing **Classical Ironwood** (`148 B`), **Zero-PIR Compact** (`1,268 B` compact + `1,120 B` payload), and **Opt-in Discovery PIR** (Native P8 + `GetTransaction`), strictly separating `"kind": "measured"` vs `"kind": "modeled"`.

## Artifacts

- Results: `results/results.json`, `results/summary.md`
- Test vectors (`ZTxIdIrnPaylLeaf`, `1,120 B` primary, `1,088 B` mined-only): `docs/test-vectors/mlkem768-vectors.{json,md}`
- Charts: `docs/show-me-non-pir-vs-discovery-pir.html`

## Reproduce

```bash
export PATH="$HOME/.cargo/bin:$PATH"
ZAKURAD_BIN=/path/to/zakurad ZTREAMERD_BIN=/path/to/ztreamerd cargo test --workspace
ZAKURAD_BIN=/path/to/zakurad ZTREAMERD_BIN=/path/to/ztreamerd cargo run --release -p bench-compare
```
