#!/usr/bin/env bash
set -euo pipefail
MODEL="${1:-dbac}"
SCENARIO="${2:-normal}"
ACTION="${3:-ReadTelemetry}"
SUBJECT="${4:-engineer}"
REQS="${5:-100}"
CONC="${6:-10}"
cd "$(dirname "$0")/.."
./scripts/up.sh "$MODEL"
python -m terminal.loadgen --model "$MODEL" --scenario "$SCENARIO" --action "$ACTION" --subject "$SUBJECT" --requests "$REQS" --concurrency "$CONC" --out "results/${MODEL}_${SCENARIO}_${ACTION}_${SUBJECT}.jsonl"
python experiments/analyze.py --jsonl /var/lib/docker/volumes/$(basename "$PWD")_proxy_logs/_data/dbac_proxy.jsonl --out-dir results/analysis || true
