from __future__ import annotations

from typing import Tuple
from common.models import AccessRequest

POLICIES = {
    "P_READ_V1":  {"a": "ReadTelemetry",        "B": 60.0},
    "P_EXP_V1":   {"a": "ExportWindow",         "B": 120.0},
    "P_WRITE_V1": {"a": "WriteSamplingProfile", "B": 55.0},
}


def select_policy(r: AccessRequest) -> Tuple[str, float]:
    for pid, p in POLICIES.items():
        if p["a"] == r.a:
            return pid, float(p["B"])
    return "P_DEFAULT", 10.0
