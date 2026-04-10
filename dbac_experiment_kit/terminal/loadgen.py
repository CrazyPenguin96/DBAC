from __future__ import annotations

import argparse
import asyncio
import json
import time
from pathlib import Path

import httpx

from terminal.scenarios import build_request


def route_for_action(action: str) -> str:
    return {
        "ReadTelemetry": "/api/read_telemetry",
        "ExportWindow": "/api/export_window",
        "WriteSamplingProfile": "/api/write_sampling_profile",
    }[action]


async def one_call(client: httpx.AsyncClient, base_url: str, model: str, scenario: str, subject: str, action: str, idx: int, results: list):
    body = build_request(model, action, scenario, subject, idx)
    t0 = time.perf_counter()
    try:
        r = await client.post(base_url + route_for_action(action), json=body)
        dt = (time.perf_counter() - t0) * 1000.0
        payload = r.json()
        results.append({
            "request_id": body["request_id"],
            "status_code": r.status_code,
            "decision": payload.get("decision"),
            "reason": payload.get("reason"),
            "latency_ms": dt,
            "action": action,
            "subject": subject,
            "scenario": scenario,
            "model": model,
        })
    except Exception as e:
        dt = (time.perf_counter() - t0) * 1000.0
        results.append({
            "request_id": body["request_id"],
            "status_code": 599,
            "decision": "ERROR",
            "reason": str(e),
            "latency_ms": dt,
            "action": action,
            "subject": subject,
            "scenario": scenario,
            "model": model,
        })


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy-url", default="http://127.0.0.1:18050")
    ap.add_argument("--model", default="dbac")
    ap.add_argument("--scenario", default="normal")
    ap.add_argument("--subject", default="engineer")
    ap.add_argument("--action", default="ReadTelemetry")
    ap.add_argument("--concurrency", type=int, default=10)
    ap.add_argument("--requests", type=int, default=100)
    ap.add_argument("--out", default="./loadgen_results.jsonl")
    args = ap.parse_args()

    results = []
    limits = httpx.Limits(max_connections=args.concurrency * 2, max_keepalive_connections=args.concurrency)
    async with httpx.AsyncClient(timeout=10.0, limits=limits) as client:
        for start in range(0, args.requests, args.concurrency):
            tasks = [
                one_call(client, args.proxy_url, args.model, args.scenario, args.subject, args.action, i, results)
                for i in range(start, min(args.requests, start + args.concurrency))
            ]
            await asyncio.gather(*tasks)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as f:
        for row in results:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(json.dumps({"ok": True, "count": len(results), "out": str(out)}, ensure_ascii=False))


if __name__ == "__main__":
    asyncio.run(main())
