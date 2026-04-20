#!/usr/bin/env bash
set -euo pipefail

PY=${PYTHON:-python3}
SCRIPT="$(cd "$(dirname "$0")" && pwd)/dbac_large_scale_sim.py"
OUT_DIR="${1:-./dbac_sim_out}"

mkdir -p "$OUT_DIR"

$PY "$SCRIPT" \
  --duration-sec 120 \
  --terminals 5000 \
  --control-workers 16 \
  --proxies 32 \
  --global-rps 3000 \
  --bundle-candidates-per-action 256 \
  --report-prefix scale_5k_32p_256b \
  --out-dir "$OUT_DIR"

$PY "$SCRIPT" \
  --duration-sec 180 \
  --terminals 10000 \
  --control-workers 32 \
  --proxies 64 \
  --global-rps 8000 \
  --bundle-candidates-per-action 512 \
  --report-prefix scale_10k_64p_512b \
  --out-dir "$OUT_DIR"

$PY "$SCRIPT" \
  --duration-sec 120 \
  --terminals 8000 \
  --control-workers 24 \
  --proxies 32 \
  --global-rps 5000 \
  --bundle-candidates-per-action 1024 \
  --report-prefix algo_stress_1024b \
  --out-dir "$OUT_DIR"

printf '\n[OK] Experiment suite finished. Outputs are in: %s\n' "$OUT_DIR"
