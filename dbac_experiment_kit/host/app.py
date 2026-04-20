from __future__ import annotations

import os
import time
from fastapi import FastAPI
from pydantic import BaseModel

from common.metrics import LATENCY_HIST, REQUEST_COUNTER, metrics_response
from common.models import AccessRequest, Decision
from host.decision_engines import decide_abac, decide_dbac, decide_opa, decide_rbac, decide_tbac, decide_ucon, decide_xacml
from host.ground_truth import expected_decision

AUTHZ_MODE = os.getenv("AUTHZ_MODE", "dbac")
app = FastAPI(title="Unified Host/PDP")
REVOKED = set()


class DecideReq(BaseModel):
    request: AccessRequest
    hint_budget_remaining: float = 100.0


@app.get("/health")
def health():
    return {"ok": True, "mode": AUTHZ_MODE}


@app.get("/metrics")
def metrics():
    return metrics_response()


@app.get("/revocations")
def revocations():
    return {"revoked": list(REVOKED)}


@app.post("/revoke")
def revoke(token_hash: str):
    REVOKED.add(token_hash)
    return {"ok": True, "revoked": token_hash}


@app.post("/clear_revocations")
def clear_revocations():
    REVOKED.clear()
    return {"ok": True}


@app.post("/v1/admin/reset")
def admin_reset():
    REVOKED.clear()
    return {"ok": True, "revocations": 0}


@app.post("/decide", response_model=Decision)
async def decide(body: DecideReq):
    req = body.request
    req.model = AUTHZ_MODE
    t0 = time.perf_counter()
    if AUTHZ_MODE == "dbac":
        d = decide_dbac(req, body.hint_budget_remaining)
    elif AUTHZ_MODE == "rbac":
        d = decide_rbac(req, body.hint_budget_remaining)
    elif AUTHZ_MODE == "abac":
        d = decide_abac(req, body.hint_budget_remaining)
    elif AUTHZ_MODE == "ucon":
        d = decide_ucon(req, body.hint_budget_remaining)
    elif AUTHZ_MODE == "tbac":
        d = decide_tbac(req, body.hint_budget_remaining)
    elif AUTHZ_MODE == "opa":
        d = await decide_opa(req, body.hint_budget_remaining)
    elif AUTHZ_MODE == "xacml":
        d = await decide_xacml(req, body.hint_budget_remaining)
    else:
        d = decide_dbac(req, body.hint_budget_remaining)
    elapsed = time.perf_counter() - t0
    d.extra["expected_decision"] = expected_decision(req)
    REQUEST_COUNTER.labels("host", AUTHZ_MODE, req.a, d.decision, req.scenario).inc()
    LATENCY_HIST.labels("host", AUTHZ_MODE, req.a, "pdp_eval").observe(elapsed)
    return d
