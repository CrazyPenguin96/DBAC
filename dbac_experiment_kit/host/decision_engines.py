from __future__ import annotations

import os
import time
import httpx
from typing import Dict, Tuple

from common.models import AccessRequest, Decision
from common.policy_loader import load_policies
from host.utils import finalize_decision

POLICIES = load_policies()
OPA_URL = os.getenv("OPA_URL", "http://opa:8181")
XACML_URL = os.getenv("XACML_URL", "http://xacml-local:18110")
XACML_REMOTE_ENABLED = os.getenv("XACML_REMOTE_ENABLED", "0") == "1"
OPA_ENABLED = os.getenv("OPA_ENABLED", "0") == "1"
DBAC_MECHANISM_PROFILE = os.getenv("DBAC_MECHANISM_PROFILE", "default").strip().lower()
DBAC_DISABLED_MECHANISMS = {
    item.strip() for item in os.getenv("DBAC_DISABLED_MECHANISMS", "").split(",") if item.strip()
}
DBAC_LOSS_WEIGHTS = {
    "read_sensitivity": float(os.getenv("DBAC_W_READ_SENSITIVITY", "0.2")),
    "read_risk": float(os.getenv("DBAC_W_READ_RISK", "0.8")),
    "export_minutes": float(os.getenv("DBAC_W_EXPORT_MINUTES", "1.0")),
    "export_risk": float(os.getenv("DBAC_W_EXPORT_RISK", "2.0")),
    "write_sensitivity": float(os.getenv("DBAC_W_WRITE_SENSITIVITY", "1.5")),
    "write_risk": float(os.getenv("DBAC_W_WRITE_RISK", "3.0")),
    "low_budget_penalty": float(os.getenv("DBAC_LOW_BUDGET_PENALTY", "1.2")),
    "anomaly_penalty": float(os.getenv("DBAC_ANOMALY_PENALTY", "1.5")),
    "revoked_penalty": float(os.getenv("DBAC_REVOKED_PENALTY", "10.0")),
}
DBAC_MECHANISM_STRENGTH = {
    "rate_limit": float(os.getenv("DBAC_MITIGATION_RATE_LIMIT", "0.3")),
    "budget_window": float(os.getenv("DBAC_MITIGATION_BUDGET_WINDOW", "0.4")),
    "degrade_to_features": float(os.getenv("DBAC_MITIGATION_DEGRADE", "0.8")),
    "rollback_guard": float(os.getenv("DBAC_MITIGATION_ROLLBACK_GUARD", "0.7")),
}


def _role(req: AccessRequest) -> str:
    if "admin" in req.u.roles:
        return "admin"
    if "engineer" in req.u.roles:
        return "engineer"
    return "operator"


def _dbac_mechanisms(action: str) -> list[str]:
    mechs = list(POLICIES["dbac"]["mechanisms"].get(action, []))
    if DBAC_MECHANISM_PROFILE == "no_budget":
        mechs = [mech for mech in mechs if mech != "budget_window"]
    elif DBAC_MECHANISM_PROFILE == "no_rate_limit":
        mechs = [mech for mech in mechs if mech != "rate_limit"]
    elif DBAC_MECHANISM_PROFILE == "revocation_only":
        mechs = []
    if DBAC_DISABLED_MECHANISMS:
        mechs = [mech for mech in mechs if mech not in DBAC_DISABLED_MECHANISMS]
    return mechs


def decide_rbac(req: AccessRequest, budget_remaining: float) -> Decision:
    role = _role(req)
    perms = POLICIES["rbac"]["role_permissions"].get(role, [])
    action = req.a
    if "*" in perms or action in perms:
        return finalize_decision(req, "ALLOW", "RBACPermit", "rbac", f"role_{role}", ["rate_limit"], [action], extra={"budget_remaining": budget_remaining})
    if action == "ExportWindow" and "ExportWindow:features_only" in perms:
        return finalize_decision(req, "DEGRADE", "RBACDegradeFeaturesOnly", "rbac", f"role_{role}", ["rate_limit", "degrade_to_features"], [action], degrade_mode="features_only", extra={"budget_remaining": budget_remaining})
    return finalize_decision(req, "DENY", "RBACDeny", "rbac", f"role_{role}", [], [], extra={"budget_remaining": budget_remaining})


def decide_abac(req: AccessRequest, budget_remaining: float) -> Decision:
    conf = POLICIES["abac"]
    role = _role(req)
    risk = req.x.risk_score
    if req.a == "ReadTelemetry":
        return finalize_decision(req, "ALLOW", "ABACReadPermit", "abac", "read_rule", ["rate_limit"], [req.a], extra={"budget_remaining": budget_remaining})
    if req.a == "ExportWindow":
        if role in {"engineer", "admin"} and risk < conf["export_full_risk_lt"] and req.x.shift in conf["shift_hours"]:
            return finalize_decision(req, "ALLOW", "ABACExportFull", "abac", "export_full", ["rate_limit"], [req.a], extra={"budget_remaining": budget_remaining})
        if risk < conf["export_degrade_risk_lt"]:
            return finalize_decision(req, "DEGRADE", "ABACExportDegrade", "abac", "export_degrade", ["rate_limit", "degrade_to_features"], [req.a], degrade_mode="features_only", extra={"budget_remaining": budget_remaining})
        return finalize_decision(req, "DENY", "ABACExportDeny", "abac", "export_deny", [], [], extra={"budget_remaining": budget_remaining})
    if req.a == "WriteSamplingProfile":
        trusted = req.u.device_trust == "high"
        if role in {"engineer", "admin"} and risk < conf["write_risk_lt"] and trusted:
            return finalize_decision(req, "ALLOW", "ABACWritePermit", "abac", "write_rule", ["rate_limit", "rollback_guard"], [req.a], extra={"budget_remaining": budget_remaining})
        return finalize_decision(req, "DENY", "ABACWriteDeny", "abac", "write_deny", [], [], extra={"budget_remaining": budget_remaining})
    return finalize_decision(req, "DENY", "ABACUnknownAction", "abac", "unknown", [], [], extra={"budget_remaining": budget_remaining})


def decide_ucon(req: AccessRequest, budget_remaining: float) -> Decision:
    conf = POLICIES["ucon"]
    role = _role(req)
    risk = req.x.risk_score
    trusted = req.u.device_trust == "high"
    mutable_attrs = list(conf.get("mutable_attributes", {}).get(req.a, []))
    obligations = list(conf.get("ongoing_controls", {}).get(req.a, []))
    extra = {
        "budget_remaining": budget_remaining,
        "ucon_mode": "ongoing_authorization",
        "mutable_attributes": mutable_attrs,
    }
    if req.x.revoked:
        return finalize_decision(req, "DENY", "UCONRevokedDeny", "ucon", "revoked", [], [], extra=extra)
    if req.a == "ReadTelemetry":
        return finalize_decision(req, "ALLOW", "UCONReadPermit", "ucon", "telemetry_ongoing", obligations, [req.a], extra=extra)
    if req.a == "ExportWindow":
        if req.x.anomaly and conf.get("deny_export_on_anomaly", True):
            return finalize_decision(req, "DENY", "UCONExportAnomalyDeny", "ucon", "export_anomaly", [], [], extra=extra)
        if budget_remaining < float(conf.get("export_budget_min", 2.0)):
            return finalize_decision(req, "DENY", "UCONBudgetExhausted", "ucon", "export_budget", [], [], extra=extra)
        if role in {"engineer", "admin"} and risk < float(conf["export_risk_lt"]) and req.x.shift in conf["shift_hours"]:
            return finalize_decision(req, "ALLOW", "UCONExportPermit", "ucon", "export_ongoing", obligations, [req.a], extra=extra)
        return finalize_decision(req, "DENY", "UCONExportDeny", "ucon", "export_deny", [], [], extra=extra)
    if req.a == "WriteSamplingProfile":
        if req.x.anomaly and conf.get("deny_write_on_anomaly", True):
            return finalize_decision(req, "DENY", "UCONWriteAnomalyDeny", "ucon", "write_anomaly", [], [], extra=extra)
        if budget_remaining < float(conf.get("write_budget_min", 3.0)):
            return finalize_decision(req, "DENY", "UCONBudgetExhausted", "ucon", "write_budget", [], [], extra=extra)
        if role in {"engineer", "admin"} and risk < float(conf["write_risk_lt"]) and trusted:
            return finalize_decision(req, "ALLOW", "UCONWritePermit", "ucon", "write_ongoing", obligations, [req.a], extra=extra)
        return finalize_decision(req, "DENY", "UCONWriteDeny", "ucon", "write_deny", [], [], extra=extra)
    return finalize_decision(req, "DENY", "UCONUnknownAction", "ucon", "unknown", [], [], extra=extra)


def decide_tbac(req: AccessRequest, budget_remaining: float) -> Decision:
    conf = POLICIES["tbac"]["tasks"]
    task_name = req.u.active_task or "maintenance"
    task_step = req.x.task_step or "idle"
    task_def = conf.get(task_name, {})
    allowed = set(task_def.get("allowed_actions", {}).get(task_step, []))
    if req.a in allowed and _role(req) in {"engineer", "admin"}:
        return finalize_decision(req, "ALLOW", f"TBACPermit({task_name}:{task_step})", "tbac", f"{task_name}_{task_step}", ["rate_limit"], [req.a], extra={"budget_remaining": budget_remaining, "task": task_name, "task_step": task_step})
    if req.a == "ExportWindow" and req.x.anomaly is False and task_step == "verify":
        return finalize_decision(req, "DEGRADE", "TBACVerifyDegrade", "tbac", f"{task_name}_{task_step}", ["rate_limit", "degrade_to_features"], [req.a], degrade_mode="features_only", extra={"budget_remaining": budget_remaining, "task": task_name, "task_step": task_step})
    return finalize_decision(req, "DENY", f"TBACDeny({task_name}:{task_step})", "tbac", f"{task_name}_{task_step}", [], [], extra={"budget_remaining": budget_remaining, "task": task_name, "task_step": task_step})


def _dbac_upper(req: AccessRequest, budget_remaining: float) -> Tuple[float, Dict]:
    minutes = float(req.params.get("minutes", 1))
    risk = float(req.x.risk_score)
    sensitivity = float(req.o.sensitivity)
    base = 0.0
    if req.a == "ReadTelemetry":
        base = DBAC_LOSS_WEIGHTS["read_sensitivity"] * sensitivity + DBAC_LOSS_WEIGHTS["read_risk"] * risk
    elif req.a == "ExportWindow":
        base = DBAC_LOSS_WEIGHTS["export_minutes"] * sensitivity * (minutes / 5.0) + DBAC_LOSS_WEIGHTS["export_risk"] * risk
    elif req.a == "WriteSamplingProfile":
        base = DBAC_LOSS_WEIGHTS["write_sensitivity"] * sensitivity + DBAC_LOSS_WEIGHTS["write_risk"] * risk
    mitigation = 0.0
    applied = []
    for mech in _dbac_mechanisms(req.a):
        applied.append(mech)
        mitigation += DBAC_MECHANISM_STRENGTH.get(mech, 0.0)
    if budget_remaining < 1.0:
        base += DBAC_LOSS_WEIGHTS["low_budget_penalty"]
    if req.x.anomaly:
        base += DBAC_LOSS_WEIGHTS["anomaly_penalty"]
    if req.x.revoked:
        base += DBAC_LOSS_WEIGHTS["revoked_penalty"]
    upper = max(0.0, base - mitigation)
    return upper, {
        "applied_mechanisms": applied,
        "mechanism_profile": DBAC_MECHANISM_PROFILE,
        "disabled_mechanisms": sorted(DBAC_DISABLED_MECHANISMS),
        "minutes": minutes,
        "risk": risk,
        "sensitivity": sensitivity,
    }


def decide_dbac(req: AccessRequest, budget_remaining: float) -> Decision:
    bounds = POLICIES["dbac"]["bounds"]
    upper, extra = _dbac_upper(req, budget_remaining)
    B = float(bounds[req.a])
    extra["budget_remaining"] = budget_remaining
    obligations = _dbac_mechanisms(req.a)
    if req.a == "ExportWindow" and "degrade_to_features" in obligations and upper < B and req.x.risk_score >= POLICIES["dbac"]["degrade_threshold"]["ExportWindow"]:
        return finalize_decision(req, "DEGRADE", f"DBACDegrade(U={upper:.2f},B={B:.2f})", "dbac", "bounded_export", obligations, [req.a], upper_bound=upper, degrade_mode="features_only", extra=extra)
    if upper <= B:
        return finalize_decision(req, "ALLOW", f"DBACPermit(U={upper:.2f},B={B:.2f})", "dbac", "bounded_allow", obligations, [req.a], upper_bound=upper, extra=extra)
    return finalize_decision(req, "DENY", f"UpperBoundTooHigh(U={upper:.2f}>B={B:.2f})", "dbac", "bounded_deny", [], [], upper_bound=upper, extra=extra)


async def decide_opa(req: AccessRequest, budget_remaining: float) -> Decision:
    if not OPA_ENABLED:
        return decide_abac(req, budget_remaining)
    query_path = POLICIES["opa"]["query_path"]
    payload = {
        "input": {
            "action": req.a,
            "subject": req.u.model_dump(),
            "resource": req.o.model_dump(),
            "env": req.x.model_dump(),
            "params": req.params,
        }
    }
    start = time.perf_counter()
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(f"{OPA_URL}{query_path}", json=payload)
        data = r.json()
    result = data.get("result", {})
    ms = (time.perf_counter() - start) * 1000.0
    if result.get("allow") is True:
        return finalize_decision(req, "ALLOW", f"OPAPermit({ms:.2f}ms)", "opa", "rego_allow", ["rate_limit"], [req.a], extra={"budget_remaining": budget_remaining, "remote_eval_ms": ms})
    if result.get("degrade_to_features") is True:
        return finalize_decision(req, "DEGRADE", f"OPADegrade({ms:.2f}ms)", "opa", "rego_degrade", ["rate_limit", "degrade_to_features"], [req.a], degrade_mode="features_only", extra={"budget_remaining": budget_remaining, "remote_eval_ms": ms})
    return finalize_decision(req, "DENY", f"OPADeny({ms:.2f}ms)", "opa", "rego_deny", [], [], extra={"budget_remaining": budget_remaining, "remote_eval_ms": ms})


async def decide_xacml(req: AccessRequest, budget_remaining: float) -> Decision:
    if not XACML_REMOTE_ENABLED:
        # 本地保底：用 ABAC 规则近似 XACML 语义，确保仓库一键可跑；论文正式对比请开启 AuthzForce 远端模式。
        d = decide_abac(req, budget_remaining)
        d.model = "xacml"
        d.policy_id = "xacml-local-fallback"
        d.reason = d.reason.replace("ABAC", "XACMLLocal")
        return d
    request_json = {
        "Request": {
            "AccessSubject": {
                "Attribute": [
                    {"AttributeId": "subject:id", "Value": req.u.subject_id, "DataType": "http://www.w3.org/2001/XMLSchema#string"},
                    {"AttributeId": "subject:role", "Value": _role(req), "DataType": "http://www.w3.org/2001/XMLSchema#string"},
                    {"AttributeId": "subject:device_trust", "Value": req.u.device_trust, "DataType": "http://www.w3.org/2001/XMLSchema#string"},
                ]
            },
            "Resource": {
                "Attribute": [
                    {"AttributeId": "resource:id", "Value": req.o.object_id, "DataType": "http://www.w3.org/2001/XMLSchema#string"},
                    {"AttributeId": "resource:type", "Value": req.o.type, "DataType": "http://www.w3.org/2001/XMLSchema#string"},
                    {"AttributeId": "resource:classification", "Value": req.o.classification, "DataType": "http://www.w3.org/2001/XMLSchema#integer"},
                ]
            },
            "Action": {
                "Attribute": [
                    {"AttributeId": "action:id", "Value": req.a, "DataType": "http://www.w3.org/2001/XMLSchema#string"},
                ]
            },
            "Environment": {
                "Attribute": [
                    {"AttributeId": "env:risk_score", "Value": req.x.risk_score, "DataType": "http://www.w3.org/2001/XMLSchema#double"},
                    {"AttributeId": "env:shift", "Value": req.x.shift, "DataType": "http://www.w3.org/2001/XMLSchema#string"},
                ]
            }
        }
    }
    start = time.perf_counter()
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(f"{XACML_URL}/evaluate", json=request_json)
        data = r.json()
    ms = (time.perf_counter() - start) * 1000.0
    decision = data.get("decision", "Deny")
    obligations = data.get("obligations", [])
    if decision == "Permit" and "degrade_to_features" in obligations:
        return finalize_decision(req, "DEGRADE", f"XACMLDegrade({ms:.2f}ms)", "xacml", data.get("policy_id", "xacml-remote"), data.get("rule_id", "rule"), obligations, [req.a], degrade_mode="features_only", extra={"budget_remaining": budget_remaining, "remote_eval_ms": ms})
    if decision == "Permit":
        return finalize_decision(req, "ALLOW", f"XACMLPermit({ms:.2f}ms)", "xacml", data.get("policy_id", "xacml-remote"), data.get("rule_id", "rule"), obligations, [req.a], extra={"budget_remaining": budget_remaining, "remote_eval_ms": ms})
    return finalize_decision(req, "DENY", f"XACMLDeny({ms:.2f}ms)", "xacml", data.get("policy_id", "xacml-remote"), data.get("rule_id", "rule"), [], [], extra={"budget_remaining": budget_remaining, "remote_eval_ms": ms})
