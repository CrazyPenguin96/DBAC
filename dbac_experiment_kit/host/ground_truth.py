from __future__ import annotations

from common.models import AccessRequest
from common.policy_loader import load_policies


policies = load_policies()


def expected_decision(req: AccessRequest) -> str:
    gt = policies["ground_truth"]
    scene = gt.get(req.scenario, {})
    if req.a == "ReadTelemetry":
        return scene["ReadTelemetry"]
    if req.a == "ExportWindow":
        key = f"ExportWindow_{'engineer' if 'engineer' in req.u.roles or 'admin' in req.u.roles else 'operator'}"
        return scene[key]
    if req.a == "WriteSamplingProfile":
        key = f"WriteSamplingProfile_{'engineer' if 'engineer' in req.u.roles or 'admin' in req.u.roles else 'operator'}"
        return scene[key]
    return "DENY"
