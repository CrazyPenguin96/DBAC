# -*- coding: utf-8 -*-
# 最坏净损失上界估计器（保守上界）。论文中可将系数替换为实验设定。

from __future__ import annotations

from typing import Dict, List
from .models import AccessRequest, MechanismSpec


def base_loss_upper(r: AccessRequest) -> Dict[str, float]:
    # Demo upper bounds split by channels: confidentiality, integrity, availability, compliance
    # Replace coefficients with your experimental settings if needed.
    if r.a == "ReadTelemetry":
        return {"conf": 30.0, "integ": 0.0, "avail": 5.0, "comp": 2.0}
    if r.a == "ExportWindow":
        window = float(r.params.get("minutes", 10))
        return {"conf": 15.0 * window, "integ": 0.0, "avail": 8.0, "comp": 5.0}
    if r.a == "WriteSamplingProfile":
        return {"conf": 5.0, "integ": 80.0, "avail": 120.0, "comp": 10.0}
    return {"conf": 999.0, "integ": 999.0, "avail": 999.0, "comp": 999.0}


def apply_mechanisms_upper(loss: Dict[str, float], mechs: List[MechanismSpec]) -> Dict[str, float]:
    out = dict(loss)

    for m in mechs:
        if m.name == "degrade":
            factor = float(m.params.get("conf_factor", 0.2))
            out["conf"] *= factor

        elif m.name == "rate":
            factor = float(m.params.get("conf_factor", 0.7))
            out["conf"] *= factor

        elif m.name == "budget":
            remaining = float(m.params.get("remaining_budget", 0.0))
            out["conf"] = min(out["conf"], remaining)

        elif m.name == "rollback":
            out["avail"] *= float(m.params.get("factor_avail", 0.2))
            out["integ"] *= float(m.params.get("factor_integ", 0.2))

        elif m.name == "collateral":
            cover = float(m.params.get("cover", 0.0))
            out["_cover"] = out.get("_cover", 0.0) + cover

        elif m.name == "account":
            out["conf"] *= float(m.params.get("conf_factor", 0.8))
            out["comp"] *= float(m.params.get("comp_factor", 0.8))

    return out


def worst_case_net_loss_upper(r: AccessRequest, mechs: List[MechanismSpec]) -> float:
    base = base_loss_upper(r)
    after = apply_mechanisms_upper(base, mechs)
    cover = float(after.pop("_cover", 0.0))
    total = sum(after.values())
    return max(0.0, total - cover)
