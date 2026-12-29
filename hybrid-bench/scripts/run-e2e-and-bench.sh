#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export PATH="$HOME/.cargo/bin:$PATH"
ZAKURAD_BIN="${ZAKURAD_BIN:-zakurad}"
ZTREAMERD_BIN="${ZTREAMERD_BIN:-ztreamerd}"
export ZAKURAD_BIN ZTREAMERD_BIN

echo "==> [1/5] Zero-PIR dependency check on hybrid-direct"
TREE_HITS="$(cargo tree -p hybrid-direct | tail -n +2 | grep -iE 'pir|relay|ipir|reinspiring|simplepir' || true)"
if [[ -n "$TREE_HITS" ]]; then
  echo "ERROR: Forbidden PIR/relay dependencies found in hybrid-direct:" >&2
  echo "$TREE_HITS" >&2
  exit 1
fi
echo "OK: hybrid-direct has zero PIR/relay dependencies."

echo "==> [2/5] Unit tests for hybrid-direct"
cargo test -p hybrid-direct

echo "==> [3/5] Unit tests for zakura-pir-adapter"
cargo test -p zakura-pir-adapter --lib

echo "==> [4/5] Live zakurad PR #3029 + ztreamerd E2E integration tests"
if [[ ! -x "$ZAKURAD_BIN" ]] && ! command -v "$ZAKURAD_BIN" >/dev/null 2>&1; then
  echo "ERROR: zakurad binary not found or not executable at: $ZAKURAD_BIN" >&2
  echo "Build it from zakura-core/zakura PR #3029 or set ZAKURAD_BIN=/path/to/zakurad" >&2
  exit 1
fi
if [[ ! -x "$ZTREAMERD_BIN" ]] && ! command -v "$ZTREAMERD_BIN" >/dev/null 2>&1; then
  echo "ERROR: ztreamerd binary not found or not executable at: $ZTREAMERD_BIN" >&2
  echo "Build it from zcashlabs/ztreamer feat/ironwood-opaque-payloads or set ZTREAMERD_BIN=/path/to/ztreamerd" >&2
  exit 1
fi
cargo test -p zakura-pir-adapter --test zakura_e2e -- --nocapture --test-threads=1

# Safety check: verify zero lingering zakurad or ztreamerd processes spawned from our temp dirs
LINGERING="$(pgrep -af 'zakura[d].*zakurad_e2e_|ztreamer[d].*zakurad_e2e_' || true)"
if [[ -n "$LINGERING" ]]; then
  echo "ERROR: Lingering zakurad/ztreamerd e2e processes detected:" >&2
  echo "$LINGERING" >&2
  exit 1
fi

echo "==> [5/5] Release benchmark comparison (bench-compare)"
cargo run --release -p bench-compare

echo "==> DONE: All checks, live zakurad + ztreamerd E2E tests, and release benchmarks succeeded."
