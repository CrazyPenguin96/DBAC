from __future__ import annotations

import time
import uuid
from typing import Dict

from common.models import AccessRequest, Environment, Resource, Subject


def _deep_update(base: Dict, patch: Dict) -> Dict:
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_update(base[key], value)
        else:
            base[key] = value
    return base


def build_request(
    model: str,
    action: str,
    scenario: str,
    subject_kind: str = "engineer",
    request_index: int = 0,
    overrides: Dict | None = None,
) -> Dict:
    rid = f"{int(time.time()*1000)}-{request_index}-{uuid.uuid4().hex[:8]}"
    roles = [subject_kind]
    clearance = 3 if subject_kind in {"engineer", "admin"} else 1
    risk = 0.2
    anomaly = False
    revoked = False
    outage = False
    shift = "day"
    task_step = "execute"
    if scenario == "anomaly":
        risk = 0.75
        anomaly = True
        task_step = "verify"
    elif scenario == "outage":
        risk = 0.25
        outage = True
    elif scenario == "revocation":
        risk = 0.3
        revoked = True
    req = AccessRequest(
        request_id=rid,
        model=model,
        scenario=scenario,
        u=Subject(
            subject_id=f"{subject_kind}-01",
            roles=roles,
            department="ops",
            clearance=clearance,
            device_trust="high",
            active_task="maintenance",
        ),
        o=Resource(
            object_id="plc-1",
            type="dcs-resource",
            classification=2,
            sensitivity=1.5 if action != "ReadTelemetry" else 1.0,
        ),
        a=action,
        x=Environment(
            risk_score=risk,
            time_of_day="day",
            shift=shift,
            location="control_room",
            anomaly=anomaly,
            outage=outage,
            revoked=revoked,
            task_step=task_step,
            scenario=scenario,
        ),
        params={
            "minutes": 15 if action == "ExportWindow" else 1,
            "sample_period_ms": 500 if action == "WriteSamplingProfile" else 1000,
            "window": 120 if action == "WriteSamplingProfile" else 60,
        },
    )
    data = req.model_dump()
    if overrides:
        _deep_update(data, overrides)
    return data
