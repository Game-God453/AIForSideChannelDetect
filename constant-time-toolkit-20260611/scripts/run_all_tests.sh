#!/usr/bin/env bash
# 平台推荐入口：编译（若需要）+ 6 项检测 + JSON 报告
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TIMEOUT_SEC="${CT_TIMEOUT_SEC:-300}"
MAX_ROUNDS="${DUDECT_MAX_ROUNDS:-0}"
JSON_OUT="${CT_JSON_OUT:-$ROOT/results/constant_time_report.json}"
BIN_DIR="${CT_BIN_DIR:-$ROOT}"

if [[ ! -x "$BIN_DIR/test_aes_openssl" ]]; then
  echo "[constant-time] building..."
  make
fi

mkdir -p "$(dirname "$JSON_OUT")"

python3 "$ROOT/scripts/run_constant_time_tests.py" \
  --bin-dir "$BIN_DIR" \
  --max-rounds "$MAX_ROUNDS" \
  --timeout "$TIMEOUT_SEC" \
  --json-out "$JSON_OUT"

echo "[constant-time] report: $JSON_OUT"
