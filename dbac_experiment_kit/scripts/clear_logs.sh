#!/usr/bin/env bash
set -euo pipefail
VOLUME_NAME=$(docker volume ls --format '{{.Name}}' | grep '_proxy_logs$' | head -n1 || true)
if [[ -n "$VOLUME_NAME" ]]; then
  docker run --rm -v "$VOLUME_NAME":/logs alpine sh -c 'rm -f /logs/dbac_proxy.jsonl && touch /logs/dbac_proxy.jsonl'
  echo "proxy 日志已清空"
else
  echo "未发现 proxy_logs volume"
fi
