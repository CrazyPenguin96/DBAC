from __future__ import annotations

import os
import time
import httpx
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from common.metrics import CACHE_COUNTER, LATENCY_HIST, REQUEST_COUNTER, TRIGGER_COUNTER, metrics_response
from common.security import token_hash, verify_payload
from proxy.limiter import RateLimiter, BudgetWindow
from proxy.logger import JsonlLogger

HOST_URL = os.getenv("HOST_URL", "http://host:18000")
PLC_URL = os.getenv("PLC_URL", "http://plc:18080")
TOKEN_SECRET = os.getenv("TOKEN_SECRET", "demo-secret-change-me")
RE_EVAL_MODE = os.getenv("RE_EVAL_MODE", "hybrid")  # off | periodic | event | hybrid
RE_EVAL_SEC = int(os.getenv("RE_EVAL_SEC", "30"))
REVOCATION_REFRESH_SEC = float(os.getenv("REVOCATION_REFRESH_SEC", "0"))
PROXY_ENABLE_RATE_LIMIT = os.getenv("PROXY_ENABLE_RATE_LIMIT", "1") == "1"
PROXY_ENABLE_BUDGET = os.getenv("PROXY_ENABLE_BUDGET", "1") == "1"
ENFORCE_NATIVE_OBLIGATIONS = os.getenv("ENFORCE_NATIVE_OBLIGATIONS", "1") == "1"
BUDGET_RECHARGE_PER_SEC = float(os.getenv("BUDGET_RECHARGE_PER_SEC", "0.5"))
BUDGET_COSTS = {"ReadTelemetry": 0.5, "ExportWindow": 2.0, "WriteSamplingProfile": 3.0}

app = FastAPI(title="Unified Proxy/PEP")
rate_limiter = RateLimiter(per_sec=int(os.getenv("RATE_LIMIT_QPS", "40")))
budget_window = BudgetWindow(
    capacity=float(os.getenv("BUDGET_CAPACITY", "100")),
    recharge_per_sec=BUDGET_RECHARGE_PER_SEC,
)
logger = JsonlLogger(os.getenv("PROXY_LOG_PATH", "/var/log/dbac_proxy.jsonl"))
revocation_cache = {"ts": 0.0, "values": set()}


def _needs_reeval(body: dict, token_payload: dict) -> bool:
    if RE_EVAL_MODE == "off":
        return False
    if RE_EVAL_MODE in {"periodic", "hybrid"}:
        age = time.time() - float(token_payload.get("issued_at", 0))
        if age >= RE_EVAL_SEC:
            TRIGGER_COUNTER.labels("proxy", body.get("model", "unknown"), "periodic").inc()
            return True
    if RE_EVAL_MODE in {"event", "hybrid"}:
        env = body.get("x", {})
        if env.get("anomaly") or env.get("revoked") or env.get("risk_score", 0) >= 0.7:
            TRIGGER_COUNTER.labels("proxy", body.get("model", "unknown"), "event").inc()
            return True
    return False


async def _fetch_revocations(client: httpx.AsyncClient):
    r = await client.get(f"{HOST_URL}/revocations", timeout=3.0)
    r.raise_for_status()
    return set(r.json().get("revoked", []))


async def _get_revocations(client: httpx.AsyncClient, force: bool = False):
    now = time.time()
    cache_stale = REVOCATION_REFRESH_SEC <= 0 or (now - revocation_cache["ts"]) >= REVOCATION_REFRESH_SEC
    if force or cache_stale:
        revocation_cache["values"] = await _fetch_revocations(client)
        revocation_cache["ts"] = now
    return revocation_cache["values"]


async def _decide(client: httpx.AsyncClient, body: dict, subject: str):
    payload = {"request": body, "hint_budget_remaining": budget_window.peek_remaining(subject)}
    r = await client.post(f"{HOST_URL}/decide", json=payload, timeout=5.0)
    r.raise_for_status()
    return r.json()


async def _forward(client: httpx.AsyncClient, plc_path: str, forward_body: dict):
    return await client.post(f"{PLC_URL}{plc_path}", json=forward_body, timeout=5.0)


def _apply_online_control(obligations: list[str], control_name: str, enabled: bool) -> bool:
    if not enabled:
        return False
    if not ENFORCE_NATIVE_OBLIGATIONS:
        return True
    return control_name in set(obligations or [])


async def _handle(action: str, obj: str, req: Request, authorization: str, plc_path: str):
    t0 = time.perf_counter()
    body = await req.json()
    subject = body.get("u", {}).get("subject_id", "unknown")
    scenario = body.get("scenario", body.get("x", {}).get("scenario", "normal"))
    decision = "DENY"
    reason = "NoToken"
    degrade_mode = None
    token = None
    token_status = "missing"
    actual_token_hash = None
    status_code = 403
    expected = None
    reeval = False
    obligations: list[str] = []
    decision_source = "none"
    apply_rate_limit = False
    apply_budget_window = False
    resolved = False

    async with httpx.AsyncClient() as client:
        if authorization.startswith("Bearer "):
            token = authorization[7:].strip()
        if token:
            ok, payload, token_reason = verify_payload(token, TOKEN_SECRET)
            actual_token_hash = token_hash(token)
            if not ok:
                decision = "DENY"
                reason = token_reason
                token_status = token_reason
                resolved = True
            else:
                revocations = await _get_revocations(client)
                if actual_token_hash in revocations:
                    decision = "DENY"
                    reason = "TokenRevoked"
                    token_status = "revoked"
                    resolved = True
                else:
                    token_status = "valid"
                    obligations = list((payload or {}).get("obligations", []))
                    decision_source = "token"
                    if _needs_reeval(body, payload or {}):
                        reeval = True
                        d = await _decide(client, body, subject)
                        decision = d["decision"]
                        reason = d["reason"]
                        expected = d.get("extra", {}).get("expected_decision")
                        obligations = list(d.get("obligations", []))
                        degrade_mode = d.get("degrade_mode")
                        token = d.get("token")
                        actual_token_hash = d.get("token_hash", actual_token_hash)
                        decision_source = "pdp_reeval"
                        resolved = True
                    else:
                        decision = payload.get("decision", "ALLOW")
                        reason = payload.get("extra", {}).get("reason", "TokenPermit")
                        degrade_mode = payload.get("degrade_mode")
                        expected = payload.get("extra", {}).get("expected_decision")
                        CACHE_COUNTER.labels("proxy", body.get("model", "unknown"), "token", "hit").inc()
                        resolved = True
        if not resolved:
            CACHE_COUNTER.labels("proxy", body.get("model", "unknown"), "token", "miss").inc()
            d = await _decide(client, body, subject)
            decision = d["decision"]
            reason = d["reason"]
            expected = d.get("extra", {}).get("expected_decision")
            obligations = list(d.get("obligations", []))
            degrade_mode = d.get("degrade_mode")
            token = d.get("token")
            actual_token_hash = d.get("token_hash")
            token_status = "fresh"
            decision_source = "pdp_fresh"
            resolved = True

        if decision in {"ALLOW", "DEGRADE"}:
            apply_rate_limit = _apply_online_control(obligations, "rate_limit", PROXY_ENABLE_RATE_LIMIT)
            apply_budget_window = _apply_online_control(obligations, "budget_window", PROXY_ENABLE_BUDGET)
            if apply_rate_limit and not rate_limiter.allow(subject):
                decision = "DENY"
                reason = "RateLimited"
                status_code = 429
                token = None
                out = {"ok": False, "reason": reason}
            elif apply_budget_window and not budget_window.consume(subject, BUDGET_COSTS[action]):
                decision = "DENY"
                reason = "BudgetExceeded"
                status_code = 429
                token = None
                out = {"ok": False, "reason": reason}
            else:
                forward_body = dict(body)
                forward_body["pep_decision"] = decision
                forward_body["degrade_mode"] = degrade_mode
                pr = await _forward(client, plc_path, forward_body)
                out = pr.json()
                status_code = 200
        else:
            out = {"ok": False, "reason": reason}

    elapsed = time.perf_counter() - t0
    model = body.get("model", "unknown")
    REQUEST_COUNTER.labels("proxy", model, action, decision, scenario).inc()
    LATENCY_HIST.labels("proxy", model, action, "e2e").observe(elapsed)

    log_record = {
        "ts": time.time(),
        "request_id": body.get("request_id"),
        "scenario": scenario,
        "model": model,
        "subject_id": subject,
        "action": action,
        "resource": obj,
        "decision": decision,
        "reason": reason,
        "expected_decision": expected,
        "degrade_mode": degrade_mode,
        "obligations": obligations,
        "decision_source": decision_source,
        "authorization_present": bool(authorization),
        "token_hash": actual_token_hash,
        "token_status": token_status,
        "reeval": reeval,
        "rate_limit_applied": apply_rate_limit,
        "budget_window_applied": apply_budget_window,
        "revocation_refresh_sec": REVOCATION_REFRESH_SEC,
        "risk_score": body.get("x", {}).get("risk_score"),
        "anomaly": body.get("x", {}).get("anomaly"),
        "outage": body.get("x", {}).get("outage"),
        "latency_ms": round(elapsed * 1000.0, 3),
        "budget_remaining_after": round(budget_window.peek_remaining(subject), 3),
        "status_code": status_code,
    }
    logger.write(log_record)
    response = {**out, "decision": decision, "reason": reason, "token": token, "token_hash": actual_token_hash, "degrade_mode": degrade_mode}
    return JSONResponse(response, status_code=status_code)


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/metrics")
def metrics():
    return metrics_response()


@app.post("/v1/admin/reset")
async def admin_reset(clear_log: bool = False):
    rate_limiter.reset()
    budget_window.reset()
    revocation_cache["ts"] = 0.0
    revocation_cache["values"] = set()
    if clear_log:
        logger.clear()
    return {"ok": True, "clear_log": clear_log}


@app.post("/api/read_telemetry")
async def read_telemetry(req: Request, authorization: str = Header(default="")):
    return await _handle("ReadTelemetry", "telemetry_api", req, authorization, "/telemetry")


@app.post("/api/export_window")
async def export_window(req: Request, authorization: str = Header(default="")):
    return await _handle("ExportWindow", "telemetry_export", req, authorization, "/export")


@app.post("/api/write_sampling_profile")
async def write_sampling_profile(req: Request, authorization: str = Header(default="")):
    return await _handle("WriteSamplingProfile", "sampling_profile", req, authorization, "/write_sampling")
