# -*- coding: utf-8 -*-
# 数据模型：访问请求 r=(u,o,a,x)；机制描述；证据π；决策响应。

from __future__ import annotations

from typing import Any, Dict, List, Optional, Literal
from pydantic import BaseModel, Field

Action = Literal["ReadTelemetry", "ExportWindow", "WriteSamplingProfile"]
ObjectId = Literal["telemetry_api", "telemetry_export", "sampling_profile"]


class Subject(BaseModel):
    subject_id: str
    org: str = "vendorA"
    role: str = "maintainer"


class Context(BaseModel):
    ts_ms: int
    ip: str
    device_posture: str = "ok"     # ok / outdated / jailbroken
    session_risk: float = 0.1     # 0..1 (demo)
    emergency: bool = False


class AccessRequest(BaseModel):
    u: Subject
    o: ObjectId
    a: Action
    x: Context
    params: Dict[str, Any] = Field(default_factory=dict)


class MechanismSpec(BaseModel):
    name: str
    params: Dict[str, Any] = Field(default_factory=dict)


class EvidencePi(BaseModel):
    policy_id: str
    B: float
    u: Subject
    o: ObjectId
    a: Action
    scope: Dict[str, Any]
    time_window: Dict[str, Any]       # {"nbf": int, "exp": int}
    mechanisms: List[MechanismSpec]
    artifacts: Dict[str, Any]
    nonce: str
    signatures: Dict[str, str]        # {"host": "<base64sig>"}


class Decision(BaseModel):
    decision: Literal["ALLOW", "DENY"]
    reason: str
    pi: Optional[EvidencePi] = None
    token: Optional[str] = None
    worst_upper: Optional[float] = None
