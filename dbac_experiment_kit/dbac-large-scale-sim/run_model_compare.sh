#!/usr/bin/env bash
set -euo pipefail

PY=${PYTHON:-python3}
SCRIPT="$(cd "$(dirname "$0")" && pwd)/compare_models_scale_trend.py"
OUT_DIR="${1:-./scale_compare_out}"

mkdir -p "$OUT_DIR"

$PY "$SCRIPT" \
  --out-dir "$OUT_DIR" \
  --report-prefix baseline_models_large_scale_trend

printf '\n[OK] Trend-aligned large-scale comparison finished. Outputs are in: %s\n' "$OUT_DIR"
