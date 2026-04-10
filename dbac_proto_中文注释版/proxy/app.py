# -*- coding: utf-8 -*-
# Proxy（PEP）：数据面强制执行。验 token/撤销，限速/预算/降质，转发 PLC，并落盘 JSONL 日志。

from __future__ import annotations

import time
import json
import httpx
from fastapi import FastAPI, Request, Header
from fastapi.responses import JSONResponse

from common.crypto import sha256_hex
from .limiter import RateLimiter, BudgetWindow
from .logger import JsonlLogger

HOST_URL = "http://host:18000"
PLC_URL = "http://plc:18080"

app = FastAPI(title="DBAC Proxy (PEP)")
rate_limiter = RateLimiter()
budget_window = BudgetWindow()
logger = JsonlLogger(path="/var/log/dbac_proxy.jsonl")


async def fetch_revocations(client: httpx.AsyncClient):
    r = await client.get(f"{HOST_URL}/revocations", timeout=2.0)
    r.raise_for_status()
    return set(r.json().get("revoked", []))


@app.post("/api/read_telemetry")
async def read_telemetry(req: Request, authorization: str = Header(default="")):
    return await _handle("ReadTelemetry", "telemetry_api", req, authorization, "/telemetry")


@app.post("/api/export_window")
async def export_window(req: Request, authorization: str = Header(default="")):
    return await _handle("ExportWindow", "telemetry_export", req, authorization, "/export")


@app.post("/api/write_sampling_profile")
async def write_sampling_profile(req: Request, authorization: str = Header(default="")):
    return await _handle("WriteSamplingProfile", "sampling_profile", req, authorization, "/write_sampling")


async def _handle(action: str, obj: str, req: Request, authorization: str, plc_path: str):
    t0 = time.time()
    body = await req.json()
    subject = body.get("u", {}).get("subject_id", "unknown")

    token = None
    if authorization.startswith("Bearer "):
        token = authorization[len("Bearer "):].strip()

    async with httpx.AsyncClient() as client:
        decision = "DENY"
        reason = "NoToken"

        if not token:
            decide_payload = {
                "request": body,
                "hint_budget_remaining": budget_window.peek_remaining(subject)
            }
            dr = await client.post(f"{HOST_URL}/decide", json=decide_payload, timeout=5.0)
            d = dr.json()
            decision = d.get("decision", "DENY")
            reason = d.get("reason", "Unknown")
            token = d.get("token")
        else:
            decision = "ALLOW"
            reason = "TokenPresented"

        if not token or decision != "ALLOW":
            latency_ms = int((time.time() - t0) * 1000)
            logger.write({
                "action": action, "object": obj, "subject": subject,
                "decision": decision, "reason": reason,
                "latency_ms": latency_ms
            })
            return JSONResponse({"ok": False, "reason": reason}, status_code=403)

        token_hash = sha256_hex(token.encode("utf-8"))

        revoked = await fetch_revocations(client)
        if token_hash in revoked:
            latency_ms = int((time.time() - t0) * 1000)
            logger.write({
                "action": action, "object": obj, "subject": subject,
                "decision": "DENY", "reason": "TokenRevoked",
                "token_hash": token_hash,
                "latency_ms": latency_ms
            })
            return JSONResponse({"ok": False, "reason": "TokenRevoked"}, status_code=403)

        try:
            token_obj = json.loads(token)
        except Exception:
            return JSONResponse({"ok": False, "reason": "TokenParseError"}, status_code=403)

        exp = int(token_obj.get("exp", 0))
        if int(time.time()) > exp:
            return JSONResponse({"ok": False, "reason": "TokenExpired"}, status_code=403)

        # 机制执行（demo 版本）
        qps = 10 if action == "ReadTelemetry" else 2
        if not rate_limiter.allow(subject, action, qps=qps):
            return JSONResponse({"ok": False, "reason": "RateLimited"}, status_code=429)

        if action in ("ReadTelemetry", "ExportWindow"):
            cost = 5.0 if action == "ReadTelemetry" else 20.0
            if not budget_window.consume(subject, cost, limit=200.0):
                return JSONResponse({"ok": False, "reason": "BudgetExceeded"}, status_code=403)

        pr = await client.post(f"{PLC_URL}{plc_path}", json=body, timeout=5.0)
        resp = pr.json()

        # ExportWindow：数据降质（仅保留特征）
        if action == "ExportWindow":
            resp = {"features": resp.get("features", []), "degraded": True}

        latency_ms = int((time.time() - t0) * 1000)
        logger.write({
            "action": action, "object": obj, "subject": subject,
            "decision": "ALLOW", "reason": reason,
            "token_hash": token_hash,
            "latency_ms": latency_ms,
            "budget_remaining": budget_window.peek_remaining(subject),
        })
        return resp
