# -*- coding: utf-8 -*-
# PLC 仿真服务：提供 telemetry / export / write_sampling 三个接口，用于实验。

from __future__ import annotations

import time
import random
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="PLC Sim")

STATE = {
    "sampling_freq_hz": 100,
    "channel_enable": True,
    "last_change_ms": 0,
}


class Req(BaseModel):
    u: dict
    o: str
    a: str
    x: dict
    params: dict = {}


@app.post("/telemetry")
def telemetry(req: Req):
    return {
        "rms": random.random() * 3,
        "peak": random.random() * 10,
        "temp": 25 + random.random() * 5,
        "vibration_feature": [random.random() for _ in range(8)],
        "sampling_freq_hz": STATE["sampling_freq_hz"],
    }


@app.post("/export")
def export(req: Req):
    minutes = int(req.params.get("minutes", 10))
    minutes = min(max(minutes, 1), 30)
    feats = [{"rms": random.random() * 3, "peak": random.random() * 10} for _ in range(minutes)]
    return {"features": feats, "minutes": minutes}


@app.post("/write_sampling")
def write_sampling(req: Req):
    freq = int(req.params.get("sampling_freq_hz", 200))
    enable = bool(req.params.get("channel_enable", True))
    STATE["sampling_freq_hz"] = max(1, min(freq, 1000))
    STATE["channel_enable"] = enable
    STATE["last_change_ms"] = int(time.time() * 1000)
    return {"ok": True, "state": STATE}
