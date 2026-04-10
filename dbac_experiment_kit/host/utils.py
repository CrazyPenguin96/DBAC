from __future__ import annotations

import os
import time
from typing import Dict, List

from common.models import AccessRequest, Decision, Evidence, TokenState
from common.security import build_token, token_hash

TOKEN_SECRET = os.getenv("TOKEN_SECRET", "demo-secret-change-me")
TOKEN_TTL_SEC = int(os.getenv("TOKEN_TTL_SEC", "60"))


def make_evidence(model: str, policy_id: str, rule_id: str, obligations: List[str], scope: List[str], upper_bound: float, budget_remaining: float, extra: Dict) -> Evidence:
    now = time.time()
    return Evidence(
        policy_id=policy_id,
        policy_version="v1",
        rule_id=rule_id,
        obligations=obligations,
        scope=scope,
        upper_bound=upper_bound,
        budget_remaining=budget_remaining,
        ttl_sec=TOKEN_TTL_SEC,
        issued_at=now,
        exp=now + TOKEN_TTL_SEC,
        extra=extra,
    )


def finalize_decision(req: AccessRequest, decision: str, reason: str, policy_id: str, rule_id: str, obligations: List[str], scope: List[str], upper_bound: float | None = None, degrade_mode: str | None = None, extra: Dict | None = None) -> Decision:
    extra = extra or {}
    ev = make_evidence(req.model, policy_id, rule_id, obligations, scope, upper_bound or 0.0, float(extra.get("budget_remaining", 0.0)), extra)
    token = None
    thash = None
    if decision in {"ALLOW", "DEGRADE"}:
        state = TokenState(
            request_id=req.request_id,
            model=req.model,
            subject_id=req.u.subject_id,
            policy_id=policy_id,
            policy_version="v1",
            scope=scope,
            obligations=obligations,
            decision=decision,
            degrade_mode=degrade_mode,
            exp=ev.exp,
            issued_at=ev.issued_at,
            extra={"reason": reason, "upper_bound": upper_bound, **extra},
        )
        token = build_token(state, TOKEN_SECRET)
        thash = token_hash(token)
    return Decision(
        decision=decision,
        reason=reason,
        model=req.model,
        policy_id=policy_id,
        policy_version="v1",
        rule_id=rule_id,
        token=token,
        token_hash=thash,
        obligations=obligations,
        evidence=ev,
        worst_upper=upper_bound,
        degrade_mode=degrade_mode,
        extra=extra,
    )
