from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field

DecisionKind = Literal["ALLOW", "DENY", "DEGRADE"]
ActionName = Literal["ReadTelemetry", "ExportWindow", "WriteSamplingProfile"]
ScenarioName = Literal["normal", "anomaly", "outage", "revocation"]


class CompatBaseModel(BaseModel):
    def model_dump(self, *args, **kwargs):
        dump = getattr(super(), "model_dump", None)
        if dump is not None:
            return dump(*args, **kwargs)
        return self.dict(*args, **kwargs)


class Subject(CompatBaseModel):
    subject_id: str
    roles: List[str] = Field(default_factory=list)
    department: str = "ops"
    clearance: int = 1
    device_trust: str = "high"
    active_task: str = ""


class Resource(CompatBaseModel):
    object_id: str
    type: str
    classification: int = 1
    sensitivity: float = 1.0


class Environment(CompatBaseModel):
    risk_score: float = 0.2
    time_of_day: str = "day"
    shift: str = "day"
    location: str = "control_room"
    anomaly: bool = False
    outage: bool = False
    revoked: bool = False
    task_step: str = "idle"
    scenario: str = "normal"


class AccessRequest(CompatBaseModel):
    request_id: str
    model: str = "dbac"
    scenario: str = "normal"
    u: Subject
    o: Resource
    a: ActionName
    x: Environment
    params: Dict[str, Any] = Field(default_factory=dict)


class Evidence(CompatBaseModel):
    policy_id: str
    policy_version: str
    rule_id: str
    obligations: List[str] = Field(default_factory=list)
    scope: List[str] = Field(default_factory=list)
    upper_bound: float = 0.0
    budget_remaining: float = 0.0
    ttl_sec: int = 60
    issued_at: float
    exp: float
    extra: Dict[str, Any] = Field(default_factory=dict)


class MechanismSpec(CompatBaseModel):
    name: str
    params: Dict[str, Any] = Field(default_factory=dict)


class Decision(CompatBaseModel):
    decision: DecisionKind
    reason: str
    model: str
    policy_id: str
    policy_version: str = "v1"
    rule_id: str = "default"
    token: Optional[str] = None
    token_hash: Optional[str] = None
    obligations: List[str] = Field(default_factory=list)
    evidence: Optional[Evidence] = None
    worst_upper: Optional[float] = None
    degrade_mode: Optional[str] = None
    extra: Dict[str, Any] = Field(default_factory=dict)


class TokenState(CompatBaseModel):
    request_id: str
    model: str
    subject_id: str
    policy_id: str
    policy_version: str
    scope: List[str] = Field(default_factory=list)
    obligations: List[str] = Field(default_factory=list)
    decision: DecisionKind = "ALLOW"
    degrade_mode: Optional[str] = None
    exp: float
    issued_at: float
    extra: Dict[str, Any] = Field(default_factory=dict)
