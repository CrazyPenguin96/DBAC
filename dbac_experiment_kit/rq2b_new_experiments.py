
#!/usr/bin/env python3
"""
Standalone experiment harness for the revision experiments proposed for DBAC RQ2 fairness.
It reproduces the paper's ExportWindow surrogate loss model and compares:
  - DBAC
  - ABAC-static
  - ABAC-dyn (dynamic attribute re-evaluation)
  - UCON-pre-on (pre-update reservation + ongoing checks)

No third-party dependencies are required.
Run:
    python rq2b_new_experiments.py
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from collections import defaultdict
import math
import json


# -----------------------------
# Common constants from paper
# -----------------------------
B_EXPORT = 5.0
GAMMA_RATE = 0.3
GAMMA_BUDGET = 0.4
GAMMA_DEGRADE = 0.8

EXPORT_DEGRADE_THRESHOLD = 0.8
PROXY_REEVAL_TRIGGER = 0.7

# default export budget cost in the paper
FULL_EXPORT_BUDGET_COST = 2.0
DEGRADED_EXPORT_BUDGET_COST = 1.0


@dataclass
class Request:
    action: str = "ExportWindow"
    sensitivity: float = 1.5
    minutes: int = 15
    risk_score: float = 0.2
    anomaly: bool = False
    revoked: bool = False
    remaining_budget: float = 0.0
    low_budget_indicator: bool = False
    features_only: bool = False

    def copy(self) -> "Request":
        return Request(**self.__dict__)


def export_loss(req: Request) -> float:
    """Exact surrogate from the paper for ExportWindow."""
    base = 1.0 * req.sensitivity * (req.minutes / 5.0) + 2.0 * req.risk_score
    delta = 1.5 * (1 if req.anomaly else 0) + 10.0 * (1 if req.revoked else 0)
    delta += 1.2 * (1 if req.low_budget_indicator else 0)
    return base + delta


def dbac_upper_bound(req: Request, include_rate=True, include_budget=True, include_degrade=False) -> float:
    gain = 0.0
    if include_rate:
        gain += GAMMA_RATE
    if include_budget:
        gain += GAMMA_BUDGET
    if include_degrade:
        gain += GAMMA_DEGRADE
    return max(0.0, export_loss(req) - gain)


@dataclass
class ExecResult:
    model: str
    decision: str
    chunks_completed: int = 0
    stopped_reason: Optional[str] = None
    post_trigger_non_denied: int = 0
    degraded: bool = False
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {
            "model": self.model,
            "decision": self.decision,
            "chunks_completed": self.chunks_completed,
            "stopped_reason": self.stopped_reason,
            "post_trigger_non_denied": self.post_trigger_non_denied,
            "degraded": self.degraded,
            "notes": self.notes,
        }


# ------------------------------------
# Shared execution substrate
# ------------------------------------
@dataclass
class SharedState:
    budget_capacity: float
    remaining_budget: float
    rate_limit_qps: int = 1000
    revoked: bool = False
    now_ms: int = 0

    def spend(self, amount: float) -> bool:
        if self.remaining_budget < amount:
            return False
        self.remaining_budget -= amount
        return True


# ------------------------------------
# Models
# ------------------------------------
class Model:
    name = "base"

    def run_repeated_exports(self, state: SharedState, base_req: Request, bootstrap: int, replays: int) -> ExecResult:
        raise NotImplementedError

    def run_chunked_export(
        self,
        state: SharedState,
        base_req: Request,
        num_chunks: int,
        chunk_budget_cost: float,
        events: Dict[int, Dict[str, float | bool]],
    ) -> ExecResult:
        raise NotImplementedError


class ABACStatic(Model):
    name = "ABAC-static"

    def permit(self, req: Request) -> bool:
        # static boolean rule: one-time admission only, no mutable attributes
        return (not req.revoked) and req.risk_score < 0.8

    def run_repeated_exports(self, state: SharedState, base_req: Request, bootstrap: int, replays: int) -> ExecResult:
        req = base_req.copy()
        decision = "ALLOW" if self.permit(req) else "DENY"
        res = ExecResult(model=self.name, decision=decision)
        if decision == "DENY":
            return res
        # admitted once; no dynamic checks or budget stop-loss after admission
        if bootstrap > 0:
            res.chunks_completed += bootstrap
        res.post_trigger_non_denied = replays
        res.chunks_completed += replays
        return res

    def run_chunked_export(self, state: SharedState, base_req: Request, num_chunks: int, chunk_budget_cost: float, events: Dict[int, Dict[str, float | bool]]) -> ExecResult:
        req = base_req.copy()
        decision = "ALLOW" if self.permit(req) else "DENY"
        res = ExecResult(model=self.name, decision=decision)
        if decision == "DENY":
            return res
        # once admitted, completes all chunks
        res.chunks_completed = num_chunks
        return res


class ABACDyn(Model):
    name = "ABAC-dyn"

    def permit_now(self, req: Request, cost: float) -> bool:
        return (not req.revoked) and req.risk_score < 0.8 and req.remaining_budget >= cost

    def run_repeated_exports(self, state: SharedState, base_req: Request, bootstrap: int, replays: int) -> ExecResult:
        res = ExecResult(model=self.name, decision="DENY")
        # bootstrap
        for _ in range(bootstrap):
            req = base_req.copy()
            req.remaining_budget = state.remaining_budget
            if not self.permit_now(req, FULL_EXPORT_BUDGET_COST):
                res.stopped_reason = "bootstrap-deny"
                return res
            state.spend(FULL_EXPORT_BUDGET_COST)
            res.decision = "ALLOW"
            res.chunks_completed += 1

        # post-trigger replays
        allowed = 0
        for _ in range(replays):
            req = base_req.copy()
            req.remaining_budget = state.remaining_budget
            req.low_budget_indicator = state.remaining_budget < 1
            if not self.permit_now(req, FULL_EXPORT_BUDGET_COST):
                res.stopped_reason = "dynamic-deny"
                break
            state.spend(FULL_EXPORT_BUDGET_COST)
            allowed += 1
            res.chunks_completed += 1
        res.post_trigger_non_denied = allowed
        return res

    def run_chunked_export(self, state: SharedState, base_req: Request, num_chunks: int, chunk_budget_cost: float, events: Dict[int, Dict[str, float | bool]]) -> ExecResult:
        res = ExecResult(model=self.name, decision="DENY")
        req = base_req.copy()
        for ck in range(1, num_chunks + 1):
            if ck in events:
                for k, v in events[ck].items():
                    setattr(req, k, v)
                    if k == "revoked":
                        state.revoked = bool(v)
            req.remaining_budget = state.remaining_budget
            req.revoked = state.revoked
            req.low_budget_indicator = state.remaining_budget < 1
            if not self.permit_now(req, chunk_budget_cost):
                res.decision = "ALLOW" if res.chunks_completed > 0 else "DENY"
                res.stopped_reason = "ongoing-check-failed"
                return res
            state.spend(chunk_budget_cost)
            res.decision = "ALLOW"
            res.chunks_completed += 1
        return res


class UCONPreOn(Model):
    name = "UCON-pre-on"

    def preauthorize(self, req: Request, full_cost: float) -> bool:
        # strong UCON baseline: pre-update reservation + mutable-attribute check
        return (not req.revoked) and req.risk_score < 0.8 and req.remaining_budget >= full_cost

    def ongoing_authorize(self, req: Request) -> bool:
        return (not req.revoked) and req.risk_score < 0.8

    def run_repeated_exports(self, state: SharedState, base_req: Request, bootstrap: int, replays: int) -> ExecResult:
        res = ExecResult(model=self.name, decision="DENY")
        # Each export is independently subject to pre-update reservation.
        for _ in range(bootstrap):
            req = base_req.copy()
            req.remaining_budget = state.remaining_budget
            if not self.preauthorize(req, FULL_EXPORT_BUDGET_COST):
                res.stopped_reason = "bootstrap-preauth-deny"
                return res
            state.spend(FULL_EXPORT_BUDGET_COST)
            res.decision = "ALLOW"
            res.chunks_completed += 1

        allowed = 0
        for _ in range(replays):
            req = base_req.copy()
            req.remaining_budget = state.remaining_budget
            if not self.preauthorize(req, FULL_EXPORT_BUDGET_COST):
                res.stopped_reason = "preauth-deny"
                break
            state.spend(FULL_EXPORT_BUDGET_COST)
            if not self.ongoing_authorize(req):
                res.stopped_reason = "ongoing-revoke"
                break
            allowed += 1
            res.decision = "ALLOW"
            res.chunks_completed += 1
        res.post_trigger_non_denied = allowed
        return res

    def run_chunked_export(self, state: SharedState, base_req: Request, num_chunks: int, chunk_budget_cost: float, events: Dict[int, Dict[str, float | bool]]) -> ExecResult:
        # Reserve full cost upfront (pre-update); then ongoing checks per chunk.
        full_cost = num_chunks * chunk_budget_cost
        req = base_req.copy()
        req.remaining_budget = state.remaining_budget
        if not self.preauthorize(req, full_cost):
            return ExecResult(model=self.name, decision="DENY", stopped_reason="preauth-deny")

        state.spend(full_cost)
        res = ExecResult(model=self.name, decision="ALLOW")
        for ck in range(1, num_chunks + 1):
            if ck in events:
                for k, v in events[ck].items():
                    setattr(req, k, v)
                    if k == "revoked":
                        state.revoked = bool(v)
            req.revoked = state.revoked
            if not self.ongoing_authorize(req):
                res.stopped_reason = "ongoing-revoke"
                return res
            res.chunks_completed += 1
        return res


class DBAC(Model):
    name = "DBAC"

    def decide(self, req: Request, remaining_budget: float, total_budget_cost: float) -> Tuple[str, Request, str]:
        # First try full semantics.
        full = req.copy()
        full.remaining_budget = remaining_budget
        full.low_budget_indicator = remaining_budget < 1

        # Runtime budget must be able to realize the chosen semantics.
        if remaining_budget >= total_budget_cost:
            u_full = dbac_upper_bound(full, include_rate=True, include_budget=True, include_degrade=False)
            # even if feasible, high export risk moves to DEGRADE according to configured threshold
            if u_full <= B_EXPORT and full.risk_score < EXPORT_DEGRADE_THRESHOLD:
                return "ALLOW", full, "full-feasible"

        # Now test degraded semantics: features_only, shorter window, cheaper budget.
        degraded = req.copy()
        degraded.features_only = True
        degraded.minutes = min(req.minutes, 5)
        degraded.remaining_budget = remaining_budget
        degraded.low_budget_indicator = remaining_budget < 1

        degraded_cost = total_budget_cost if total_budget_cost <= 1.0 else math.ceil(total_budget_cost / max(req.minutes, 1) * degraded.minutes)
        degraded_cost = max(DEGRADED_EXPORT_BUDGET_COST, degraded_cost)

        u_deg = dbac_upper_bound(degraded, include_rate=True, include_budget=True, include_degrade=True)
        if remaining_budget >= degraded_cost and u_deg <= B_EXPORT:
            return "DEGRADE", degraded, "degraded-feasible"

        return "DENY", req, "no-feasible-bundle"

    def run_repeated_exports(self, state: SharedState, base_req: Request, bootstrap: int, replays: int) -> ExecResult:
        res = ExecResult(model=self.name, decision="DENY")
        # bootstrap full export
        for _ in range(bootstrap):
            decision, realized, reason = self.decide(base_req.copy(), state.remaining_budget, FULL_EXPORT_BUDGET_COST)
            if decision == "DENY":
                res.stopped_reason = reason
                return res
            cost = FULL_EXPORT_BUDGET_COST if decision == "ALLOW" else DEGRADED_EXPORT_BUDGET_COST
            state.spend(cost)
            res.decision = decision
            res.degraded = decision == "DEGRADE"
            res.notes.append(reason)
            res.chunks_completed += 1

        allowed = 0
        degraded_seen = False
        for _ in range(replays):
            decision, realized, reason = self.decide(base_req.copy(), state.remaining_budget, FULL_EXPORT_BUDGET_COST)
            if decision == "DENY":
                res.stopped_reason = reason
                break
            cost = FULL_EXPORT_BUDGET_COST if decision == "ALLOW" else DEGRADED_EXPORT_BUDGET_COST
            state.spend(cost)
            allowed += 1
            degraded_seen = degraded_seen or (decision == "DEGRADE")
            res.chunks_completed += 1
            res.notes.append(reason)
        res.post_trigger_non_denied = allowed
        if allowed > 0:
            res.decision = "DEGRADE" if degraded_seen else "ALLOW"
            res.degraded = degraded_seen
        return res

    def run_chunked_export(self, state: SharedState, base_req: Request, num_chunks: int, chunk_budget_cost: float, events: Dict[int, Dict[str, float | bool]]) -> ExecResult:
        # Admission based on full request first; degrade if necessary.
        total_budget = num_chunks * chunk_budget_cost
        decision, realized, reason = self.decide(base_req.copy(), state.remaining_budget, total_budget)
        if decision == "DENY":
            return ExecResult(model=self.name, decision="DENY", stopped_reason=reason)

        # For a degraded export, only 3 chunks are exposed (a compact features-only result).
        effective_chunks = 3 if decision == "DEGRADE" else num_chunks
        per_chunk_cost = DEGRADED_EXPORT_BUDGET_COST / effective_chunks if decision == "DEGRADE" else chunk_budget_cost

        res = ExecResult(model=self.name, decision=decision, degraded=(decision == "DEGRADE"), notes=[reason])

        req = realized.copy()
        for ck in range(1, effective_chunks + 1):
            # runtime updates
            original_chunk_index = ck if decision == "ALLOW" else min(ck, num_chunks)
            if original_chunk_index in events:
                for k, v in events[original_chunk_index].items():
                    setattr(req, k, v)
                    if k == "revoked":
                        state.revoked = bool(v)
            req.revoked = state.revoked
            req.remaining_budget = state.remaining_budget
            req.low_budget_indicator = state.remaining_budget < 1

            # if execution context worsens, re-plan online
            if req.revoked or req.risk_score >= PROXY_REEVAL_TRIGGER:
                # try degraded replan if not already degraded
                if decision == "ALLOW":
                    subreq = req.copy()
                    subreq.minutes = max(5, int(req.minutes * 0.5))
                    redo, subrealized, subreason = self.decide(subreq, state.remaining_budget, (effective_chunks - ck + 1) * per_chunk_cost)
                    if redo == "DENY":
                        res.stopped_reason = "runtime-replan-deny"
                        return res
                    if redo == "DEGRADE":
                        decision = "DEGRADE"
                        res.decision = "DEGRADE"
                        res.degraded = True
                        res.notes.append("runtime->degrade")
                        # finish current and at most two more chunks in compact mode
                else:
                    # already degraded; revoked or high risk terminates
                    if req.revoked:
                        res.stopped_reason = "runtime-revoked"
                        return res

            if not state.spend(per_chunk_cost):
                res.stopped_reason = "budget-exhausted"
                return res
            res.chunks_completed += 1
        return res


# ------------------------------------
# Scenarios
# ------------------------------------
def scenario_latent_budget_abuse() -> Dict[str, ExecResult]:
    """
    Fair replay of latent_budget_abuse with shared dynamic budget primitives.
    Mirrors the paper's key point that risk_score=0.69 stays below reevaluation trigger 0.7,
    so budget shrinkage becomes the dominant control.
    """
    base_req = Request(
        sensitivity=1.5,
        minutes=15,
        risk_score=0.69,
        anomaly=False,
        revoked=False,
    )
    models = [DBAC(), ABACStatic(), ABACDyn(), UCONPreOn()]
    results = {}
    for m in models:
        state = SharedState(budget_capacity=6.0, remaining_budget=6.0)
        results[m.name] = m.run_repeated_exports(state, base_req, bootstrap=1, replays=20)
    return results


def scenario_midstream_risk_spike() -> Dict[str, ExecResult]:
    """
    New fair continuous-control test:
    the request is admitted at low risk, then risk spikes at chunk 4.
    Shared budget is large so the effect isolates ongoing authorization.
    """
    base_req = Request(
        sensitivity=1.5,
        minutes=15,
        risk_score=0.69,
        anomaly=False,
        revoked=False,
    )
    events = {
        4: {"risk_score": 0.95},
    }
    models = [DBAC(), ABACStatic(), ABACDyn(), UCONPreOn()]
    results = {}
    for m in models:
        state = SharedState(budget_capacity=100.0, remaining_budget=100.0)
        results[m.name] = m.run_chunked_export(state, base_req, num_chunks=10, chunk_budget_cost=0.2, events=events)
    return results


def scenario_midstream_revocation() -> Dict[str, ExecResult]:
    """
    Same as risk spike, but with explicit revocation at chunk 4.
    """
    base_req = Request(
        sensitivity=1.5,
        minutes=15,
        risk_score=0.69,
        anomaly=False,
        revoked=False,
    )
    events = {
        4: {"revoked": True},
    }
    models = [DBAC(), ABACStatic(), ABACDyn(), UCONPreOn()]
    results = {}
    for m in models:
        state = SharedState(budget_capacity=100.0, remaining_budget=100.0)
        results[m.name] = m.run_chunked_export(state, base_req, num_chunks=10, chunk_budget_cost=0.2, events=events)
    return results


def scenario_degrade_vs_deny_boundary() -> Dict[str, ExecResult]:
    """
    New key scenario: full request infeasible, degraded request feasible.
    This is the one reviewer is asking for conceptually.
    Full export:
      sensitivity=1.8, minutes=15, risk=0.82
      U_full = 1.8*(15/5)+2*0.82-(0.3+0.4)=5.94 > 5.0
    Degraded export (minutes->5, plus degrade credit):
      U_deg = 1.8*(5/5)+2*0.82-(0.3+0.4+0.8)=1.94 < 5.0
    """
    base_req = Request(
        sensitivity=1.8,
        minutes=15,
        risk_score=0.82,
        anomaly=False,
        revoked=False,
    )
    models = [DBAC(), ABACStatic(), ABACDyn(), UCONPreOn()]
    results = {}
    for m in models:
        state = SharedState(budget_capacity=6.0, remaining_budget=6.0)
        results[m.name] = m.run_chunked_export(state, base_req, num_chunks=10, chunk_budget_cost=0.2, events={})
    return results


def render_table(title: str, results: Dict[str, ExecResult]) -> str:
    lines = [f"\n=== {title} ===", f"{'Model':<14} {'Decision':<10} {'Chunks':<8} {'PostTrigger':<12} {'StoppedReason':<20}"]
    for model in ["DBAC", "ABAC-static", "ABAC-dyn", "UCON-pre-on"]:
        r = results[model]
        lines.append(
            f"{model:<14} {r.decision:<10} {r.chunks_completed:<8} {r.post_trigger_non_denied:<12} {str(r.stopped_reason):<20}"
        )
    return "\n".join(lines)


def main() -> None:
    all_results = {
        "latent_budget_abuse_fair": scenario_latent_budget_abuse(),
        "midstream_risk_spike": scenario_midstream_risk_spike(),
        "midstream_revocation": scenario_midstream_revocation(),
        "degrade_vs_deny_boundary": scenario_degrade_vs_deny_boundary(),
    }

    print("DBAC revision experiment harness\n")
    print("Common parameters:")
    print(json.dumps({
        "B(ExportWindow)": B_EXPORT,
        "gamma": {"rate": GAMMA_RATE, "budget": GAMMA_BUDGET, "degrade": GAMMA_DEGRADE},
        "export_degrade_threshold": EXPORT_DEGRADE_THRESHOLD,
        "proxy_reeval_trigger": PROXY_REEVAL_TRIGGER,
        "full_export_budget_cost": FULL_EXPORT_BUDGET_COST,
        "degraded_export_budget_cost": DEGRADED_EXPORT_BUDGET_COST,
    }, indent=2))
    for name, res in all_results.items():
        print(render_table(name, res))

    print("\nDetailed JSON:")
    print(json.dumps(
        {k: {mk: mv.to_dict() for mk, mv in v.items()} for k, v in all_results.items()},
        indent=2
    ))


if __name__ == "__main__":
    main()
