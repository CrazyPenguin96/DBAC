from __future__ import annotations

import argparse
import asyncio
import json
from typing import Tuple

import httpx

from terminal.scenarios import build_request

PROXY_URL = "http://127.0.0.1:18050"


def route_for_action(action: str) -> str:
    return {
        "ReadTelemetry": "/api/read_telemetry",
        "ExportWindow": "/api/export_window",
        "WriteSamplingProfile": "/api/write_sampling_profile",
    }[action]


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy-url", default=PROXY_URL)
    ap.add_argument("--model", default="dbac")
    ap.add_argument("--scenario", default="normal")
    ap.add_argument("--subject", default="engineer")
    ap.add_argument("--action", default="ReadTelemetry")
    ap.add_argument("--token", default="")
    args = ap.parse_args()

    body = build_request(args.model, args.action, args.scenario, args.subject, 0)
    headers = {}
    if args.token:
        headers["Authorization"] = f"Bearer {args.token}"
    async with httpx.AsyncClient(timeout=10.0) as client:
        r = await client.post(args.proxy_url + route_for_action(args.action), json=body, headers=headers)
    print(json.dumps({"status": r.status_code, "body": r.json()}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
