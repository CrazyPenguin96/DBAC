from __future__ import annotations

import time
from typing import Dict, Any, List

from common.models import AccessRequest, EvidencePi, MechanismSpec
from common.crypto import canon_json, new_nonce, sign_ed25519, verify_ed25519


def build_evidence(
    r: AccessRequest,
    policy_id: str,
    B: float,
    mechs: List[MechanismSpec],
    host_signing_key_b64: str,
    ttl_sec: int = 600
) -> EvidencePi:
    now = int(time.time())
    pi = EvidencePi(
        policy_id=policy_id,
        B=B,
        u=r.u,
        o=r.o,
        a=r.a,
        scope=_scope_for(r),
        time_window={"nbf": now, "exp": now + ttl_sec},
        mechanisms=mechs,
        artifacts=_artifacts_for(r, mechs),
        nonce=new_nonce(),
        signatures={}
    )
    msg = canon_json(pi.model_dump(exclude={"signatures"}))
    pi.signatures["host"] = sign_ed25519(host_signing_key_b64, msg)
    return pi


def verify_pi(pi: EvidencePi, host_verify_key_b64: str) -> bool:
    now = int(time.time())
    if not (pi.time_window["nbf"] <= now <= pi.time_window["exp"]):
        return False
    sig = pi.signatures.get("host", "")
    msg = canon_json(pi.model_dump(exclude={"signatures"}))
    return verify_ed25519(host_verify_key_b64, msg, sig)


def _scope_for(r: AccessRequest) -> Dict[str, Any]:
    if r.a == "ReadTelemetry":
        return {"fields": ["rms", "peak", "temp", "vibration_feature"], "device_group": "A"}
    if r.a == "ExportWindow":
        return {"fields": ["rms", "peak"], "max_minutes": 30, "device_group": "A"}
    if r.a == "WriteSamplingProfile":
        return {"vars": ["sampling_freq_hz", "channel_enable"], "device_group": "A"}
    return {}


def _artifacts_for(r: AccessRequest, mechs: List[MechanismSpec]) -> Dict[str, Any]:
    artifacts: Dict[str, Any] = {"context_snapshot": {"device_posture": r.x.device_posture}}

    for m in mechs:
        if m.name == "rollback":
            artifacts["rollback_proof"] = {"supported": True, "timeout_sec": m.params.get("timeout_sec", 30)}
        if m.name == "rate":
            artifacts["rate_config"] = {"qps": m.params.get("qps", 2)}
        if m.name == "budget":
            artifacts["budget_state"] = {"remaining": m.params.get("remaining_budget", 0.0)}
        if m.name == "account":
            artifacts["watermark"] = {"subject_id": r.u.subject_id, "nonce": "wm-" + str(int(time.time()))}
        if m.name == "degrade":
            artifacts["degrade_plan"] = {"mode": "features_only", "version": "v1"}

    if r.a == "WriteSamplingProfile" and not r.x.emergency:
        artifacts["approval_chain"] = {"approver1": "ops_lead", "approver2": "sec_officer", "status": "approved"}

    return artifacts
