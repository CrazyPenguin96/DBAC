#!/usr/bin/env bash
set -euo pipefail
MODEL="${1:-dbac}"
export AUTHZ_MODE="$MODEL"
export OPA_ENABLED=0
export XACML_REMOTE_ENABLED=0
if [[ "$MODEL" == "opa" ]]; then
  export OPA_ENABLED=1
fi
if [[ "$MODEL" == "xacml" ]]; then
  export XACML_REMOTE_ENABLED=1
fi
cd "$(dirname "$0")/.."
docker compose -f deploy/docker-compose.yml up -d
