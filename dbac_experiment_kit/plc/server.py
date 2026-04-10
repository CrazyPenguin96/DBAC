from __future__ import annotations

import time
from statistics import mean
from typing import List

from fastapi import FastAPI, Request
from common.metrics import LATENCY_HIST, REQUEST_COUNTER, metrics_response

app = FastAPI(title="PLC Simulator")
TELEMETRY: List[float] = [20.1, 20.2, 20.5, 20.6, 20.8, 21.0, 21.1]
CURRENT_PROFILE = {"sample_period_ms": 1000, "window": 60}


@app.get("/health")
def health():
    return {"ok": True, "profile": CURRENT_PROFILE}


@app.get("/metrics")
def metrics():
    return metrics_response()


@app.post("/telemetry")
async def telemetry(req: Request):
    t0 = time.perf_counter()
    _ = await req.json()
    out = {"ok": True, "telemetry": TELEMETRY[-1], "mean": round(mean(TELEMETRY), 3), "ts": time.time()}
    elapsed = time.perf_counter() - t0
    REQUEST_COUNTER.labels("plc", "plc", "ReadTelemetry", "ALLOW", "na").inc()
    LATENCY_HIST.labels("plc", "plc", "ReadTelemetry", "service").observe(elapsed)
    return out


@app.post("/export")
async def export(req: Request):
    t0 = time.perf_counter()
    body = await req.json()
    minutes = int(body.get("params", {}).get("minutes", 5))
    mode = body.get("degrade_mode")
    if mode == "features_only":
        out = {"ok": True, "mode": "features_only", "features": {"mean": round(mean(TELEMETRY), 3), "max": max(TELEMETRY), "min": min(TELEMETRY)}, "minutes": minutes}
    else:
        out = {"ok": True, "mode": "full", "window": TELEMETRY * max(1, minutes), "minutes": minutes}
    elapsed = time.perf_counter() - t0
    REQUEST_COUNTER.labels("plc", "plc", "ExportWindow", "ALLOW", "na").inc()
    LATENCY_HIST.labels("plc", "plc", "ExportWindow", "service").observe(elapsed)
    return out


@app.post("/write_sampling")
async def write_sampling(req: Request):
    t0 = time.perf_counter()
    body = await req.json()
    params = body.get("params", {})
    CURRENT_PROFILE["sample_period_ms"] = int(params.get("sample_period_ms", 1000))
    CURRENT_PROFILE["window"] = int(params.get("window", 60))
    elapsed = time.perf_counter() - t0
    REQUEST_COUNTER.labels("plc", "plc", "WriteSamplingProfile", "ALLOW", "na").inc()
    LATENCY_HIST.labels("plc", "plc", "WriteSamplingProfile", "service").observe(elapsed)
    return {"ok": True, "profile": CURRENT_PROFILE}
