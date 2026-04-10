# -*- coding: utf-8 -*-
# Host（PAP/PDP/AA）：策略上界 B + 机制组合 M + 证据π + 决策/签发 token

from __future__ import annotations

import json
import os
from fastapi import FastAPI
from pydantic import BaseModel

from common.models import AccessRequest, Decision, MechanismSpec
from common.loss import worst_case_net_loss_upper
from common.crypto import canon_json, sha256_hex
from .policy_store import select_policy
from .evidence import build_evidence, verify_pi

# Keys are loaded from environment or demo keys file.
HOST_SIGN_SK_B64 = os.getenv("HOST_SIGN_SK_B64", "")
HOST_VERIFY_VK_B64 = os.getenv("HOST_VERIFY_VK_B64", "")

REVOKED_TOKEN_HASH = set()

app = FastAPI(title="DBAC Host (PAP/PDP/AA)")


class DecideReq(BaseModel):
    request: AccessRequest
    hint_budget_remaining: float = 100.0


@app.get("/revocations")
def get_revocations():
    return {"revoked": list(REVOKED_TOKEN_HASH)}


@app.post("/revoke")
def revoke(token_hash: str):
    REVOKED_TOKEN_HASH.add(token_hash)
    return {"ok": True}


@app.post("/decide", response_model=Decision)
def decide(body: DecideReq):
    if not HOST_SIGN_SK_B64 or not HOST_VERIFY_VK_B64:
        return Decision(decision="DENY", reason="HostKeysNotConfigured")

    r = body.request
    policy_id, B = select_policy(r)

    mechs = choose_mechanisms(r, body.hint_budget_remaining)

    pi = build_evidence(r, policy_id, B, mechs, HOST_SIGN_SK_B64, ttl_sec=600)
    if not verify_pi(pi, HOST_VERIFY_VK_B64):
        return Decision(decision="DENY", reason="EvidenceVerifyFailed")

    U = worst_case_net_loss_upper(r, mechs)
    if U > B:
        return Decision(decision="DENY", reason=f"UpperBoundTooHigh(U={U:.2f} > B={B:.2f})", worst_upper=U)

    # demo 版本 token 为 JSON 字符串；工程/论文强化版建议改为签名 JWT（EdDSA）或 HMAC，以支持 Proxy 离线验真。
    token_obj = {
        "pi_hash": sha256_hex(canon_json(pi.model_dump())),
        "policy_id": policy_id,
        "exp": pi.time_window["exp"],
        "scope": pi.scope,
        "sub": r.u.subject_id
    }
    token = json.dumps(token_obj, ensure_ascii=False, separators=(",", ":"))

    return Decision(decision="ALLOW", reason="OK", pi=pi, token=token, worst_upper=U)


def choose_mechanisms(r: AccessRequest, budget_remaining: float):
    mechs = []
    if r.a == "ReadTelemetry":
        mechs += [
            MechanismSpec(name="rate", params={"qps": 10, "conf_factor": 0.8}),
            MechanismSpec(name="budget", params={"remaining_budget": budget_remaining}),
            MechanismSpec(name="account", params={"conf_factor": 0.85, "comp_factor": 0.9}),
        ]
    elif r.a == "ExportWindow":
        mechs += [
            MechanismSpec(name="degrade", params={"conf_factor": 0.25}),
            MechanismSpec(name="rate", params={"qps": 1, "conf_factor": 0.6}),
            MechanismSpec(name="budget", params={"remaining_budget": budget_remaining}),
            MechanismSpec(name="account", params={"conf_factor": 0.8, "comp_factor": 0.85}),
        ]
    elif r.a == "WriteSamplingProfile":
        mechs += [
            MechanismSpec(name="rollback", params={"timeout_sec": 30, "factor_avail": 0.2, "factor_integ": 0.2}),
            MechanismSpec(name="account", params={"conf_factor": 0.9, "comp_factor": 0.9}),
            MechanismSpec(name="collateral", params={"cover": 10.0}),
        ]
    return mechs
