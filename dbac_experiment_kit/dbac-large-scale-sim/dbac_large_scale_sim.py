#!/usr/bin/env python3
"""
Large-scale DBAC simulator aligned with the paper's prototype semantics.

Highlights
- Control plane implements Algorithm 1 semantics:
  enumerate candidate bundles in ascending cost order; pick the first bundle
  whose estimated upper bound U_hat(r, M) <= B(r).
- Data plane simulates token validation and online stop-loss mechanisms:
  rate limit, budget window, degrade, write protection, and revocation checks.
- Virtual-time discrete-event style queueing model for large-scale experiments
  without requiring physical deployment.
- Designed to run directly on a Linux server with Python 3.10+ and no external
  dependencies.

Example
  python dbac_large_scale_sim.py \
    --duration-sec 120 \
    --terminals 5000 \
    --control-workers 16 \
    --proxies 32 \
    --global-rps 3000 \
    --bundle-candidates-per-action 256 \
    --report-prefix run1
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import random
import statistics
import time
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from typing import Deque, Dict, Iterable, List, Optional, Sequence, Tuple

ACTIONS = ("ReadTelemetry", "ExportWindow", "WriteSamplingProfile")
SOURCES = ("cloud", "enterprise", "edge", "third_party")
B_ACTION = {
    "ReadTelemetry": 1.0,
    "ExportWindow": 5.0,
    "WriteSamplingProfile": 3.0,
}

# Conservative additive credits, aligned with the paper's prototype.
BASE_CREDITS = {
    "rate_limit": 0.30,
    "budget_window": 0.40,
    "degrade": 0.80,
    "rollback": 0.70,
    "write_protect": 0.75,
    "short_ttl": 0.20,
    "revocation_refresh": 0.25,
    "scope_narrow": 0.35,
}


@dataclass(frozen=True)
class Request:
    request_id: int
    arrival_ts: float
    subject_id: str
    object_id: str
    action: str
    source: str
    sensitivity: float
    risk_score: float
    minutes: int
    anomaly: bool
    revoked: bool
    remaining_budget_hint: float


@dataclass(frozen=True)
class MechanismBundle:
    bundle_id: str
    action: str
    obligations: Tuple[str, ...]
    params: Tuple[Tuple[str, float], ...]
    sem_reduce: bool
    util_penalty: float
    latency_penalty_ms: float
    ops_penalty: float
    credit: float
    total_cost: float

    def params_dict(self) -> Dict[str, float]:
        return dict(self.params)


@dataclass
class Evidence:
    token_id: str
    request_id: int
    policy_id: str
    decision: str
    action: str
    subject_id: str
    object_id: str
    upper_bound: float
    bound: float
    bundle_id: str
    obligations: Tuple[str, ...]
    params: Dict[str, float]
    degrade_mode: Optional[str]
    issued_at: float
    exp: float


@dataclass
class DecisionResult:
    decision: str
    evidence: Optional[Evidence]
    selected_bundle: Optional[MechanismBundle]
    evaluated_bundles: int
    control_service_ms: float
    control_queue_wait_ms: float


@dataclass
class ProxyResult:
    final_status: str
    final_decision: str
    proxy_service_ms: float
    proxy_queue_wait_ms: float
    reeval_count: int
    token_valid: bool


@dataclass
class CompletedRequest:
    request: Request
    decision_result: DecisionResult
    proxy_result: ProxyResult
    control_worker: int
    proxy_id: int
    control_start_ts: float
    control_end_ts: float
    proxy_start_ts: float
    proxy_end_ts: float
    e2e_ms: float


@dataclass
class BundleSearchSummary:
    bundles_total: int
    min_cost: float
    max_cost: float
    by_action: Dict[str, int]


@dataclass
class SimulationConfig:
    duration_sec: int = 120
    terminals: int = 5000
    control_workers: int = 16
    proxies: int = 32
    global_rps: float = 3000.0
    bundle_candidates_per_action: int = 256
    seed: int = 7
    report_prefix: str = "dbac_sim"
    out_dir: str = "./dbac_sim_out"
    token_ttl_sec: int = 30
    proxy_reeval_risk_threshold: float = 0.70
    proxy_reeval_age_sec: int = 30
    rate_window_sec: int = 1
    default_export_minutes: int = 15
    qps_min: int = 1
    qps_max: int = 16
    budget_cap_min: int = 2
    budget_cap_max: int = 24
    worker_base_service_ms: float = 0.12
    per_bundle_eval_ms: float = 0.018
    token_sign_ms: float = 0.08
    proxy_base_service_ms: float = 0.15
    proxy_validation_ms: float = 0.05
    proxy_per_obligation_ms: float = 0.03
    proxy_reeval_ms: float = 0.10
    source_mix: Tuple[float, float, float, float] = (0.20, 0.20, 0.45, 0.15)
    action_mix: Tuple[float, float, float] = (0.80, 0.15, 0.05)
    csv_details: bool = False


class Percentiles:
    @staticmethod
    def calc(values: Sequence[float], pct: float) -> float:
        if not values:
            return 0.0
        if len(values) == 1:
            return float(values[0])
        xs = sorted(values)
        k = (len(xs) - 1) * pct / 100.0
        f = math.floor(k)
        c = math.ceil(k)
        if f == c:
            return float(xs[int(k)])
        d0 = xs[f] * (c - k)
        d1 = xs[c] * (k - f)
        return float(d0 + d1)


class BundleFactory:
    """Generate a finite candidate-bundle list per action, as assumed by the paper."""

    def __init__(self, cfg: SimulationConfig):
        self.cfg = cfg
        self.rng = random.Random(cfg.seed)

    def build(self) -> Tuple[Dict[str, List[MechanismBundle]], BundleSearchSummary]:
        per_action: Dict[str, List[MechanismBundle]] = {}
        by_action = {}
        all_costs: List[float] = []
        for action in ACTIONS:
            bundles = self._build_for_action(action, self.cfg.bundle_candidates_per_action)
            bundles.sort(key=lambda b: (b.total_cost, b.bundle_id))
            per_action[action] = bundles
            by_action[action] = len(bundles)
            all_costs.extend([b.total_cost for b in bundles])
        return per_action, BundleSearchSummary(
            bundles_total=sum(by_action.values()),
            min_cost=min(all_costs) if all_costs else 0.0,
            max_cost=max(all_costs) if all_costs else 0.0,
            by_action=by_action,
        )

    def _build_for_action(self, action: str, n: int) -> List[MechanismBundle]:
        bundles: Dict[str, MechanismBundle] = {}
        while len(bundles) < n:
            obligations: List[str] = []
            params: Dict[str, float] = {}
            sem_reduce = False

            # Candidate mechanisms aligned with the paper.
            if self.rng.random() < 0.75:
                obligations.append("rate_limit")
                qps = self.rng.randint(self.cfg.qps_min, self.cfg.qps_max)
                params["qps"] = float(qps)
            if self.rng.random() < 0.70:
                obligations.append("budget_window")
                params["budget_cap"] = float(self.rng.randint(self.cfg.budget_cap_min, self.cfg.budget_cap_max))
            if action == "ExportWindow" and self.rng.random() < 0.65:
                obligations.append("degrade")
                sem_reduce = True
                params["degrade_ratio"] = round(self.rng.uniform(0.15, 0.80), 2)
            if action == "WriteSamplingProfile" and self.rng.random() < 0.70:
                obligations.append("write_protect")
                params["write_guard"] = round(self.rng.uniform(0.60, 0.98), 2)
            if self.rng.random() < 0.35:
                obligations.append("rollback")
                params["rollback_budget"] = float(self.rng.randint(1, 6))
            if self.rng.random() < 0.50:
                obligations.append("short_ttl")
                params["ttl_sec"] = float(self.rng.choice([5, 10, 15, 20, 30]))
            if self.rng.random() < 0.40:
                obligations.append("revocation_refresh")
                params["refresh_sec"] = float(self.rng.choice([0, 1, 2, 3, 5]))
            if self.rng.random() < 0.45:
                obligations.append("scope_narrow")
                params["scope_ratio"] = round(self.rng.uniform(0.4, 0.95), 2)

            # Ensure non-empty and action-sensible bundles.
            if not obligations:
                obligations.append("rate_limit")
                params["qps"] = float(self.rng.randint(self.cfg.qps_min, self.cfg.qps_max))
            if action == "ExportWindow" and "budget_window" not in obligations and self.rng.random() < 0.65:
                obligations.append("budget_window")
                params["budget_cap"] = float(self.rng.randint(self.cfg.budget_cap_min, self.cfg.budget_cap_max))
            if action == "WriteSamplingProfile" and "write_protect" not in obligations and self.rng.random() < 0.60:
                obligations.append("write_protect")
                params["write_guard"] = round(self.rng.uniform(0.60, 0.98), 2)

            obligations = sorted(set(obligations))
            credit = self._credit_for_bundle(action, obligations, params)
            util_penalty, latency_penalty_ms, ops_penalty = self._cost_components(action, obligations, params)
            total_cost = 0.45 * latency_penalty_ms + 0.35 * util_penalty + 0.20 * ops_penalty

            raw = json.dumps({"a": action, "o": obligations, "p": params}, sort_keys=True).encode()
            bundle_id = hashlib.sha1(raw).hexdigest()[:16]
            bundle = MechanismBundle(
                bundle_id=bundle_id,
                action=action,
                obligations=tuple(obligations),
                params=tuple(sorted((k, float(v)) for k, v in params.items())),
                sem_reduce=sem_reduce,
                util_penalty=util_penalty,
                latency_penalty_ms=latency_penalty_ms,
                ops_penalty=ops_penalty,
                credit=credit,
                total_cost=total_cost,
            )
            bundles[bundle.bundle_id] = bundle
        return list(bundles.values())

    def _credit_for_bundle(self, action: str, obligations: Sequence[str], params: Dict[str, float]) -> float:
        c = 0.0
        for name in obligations:
            base = BASE_CREDITS.get(name, 0.0)
            if name == "rate_limit":
                qps = params.get("qps", self.cfg.qps_max)
                strictness = max(0.0, (self.cfg.qps_max - qps) / max(1.0, self.cfg.qps_max - self.cfg.qps_min))
                c += base + 0.25 * strictness
            elif name == "budget_window":
                cap = params.get("budget_cap", self.cfg.budget_cap_max)
                strictness = max(0.0, (self.cfg.budget_cap_max - cap) / max(1.0, self.cfg.budget_cap_max - self.cfg.budget_cap_min))
                c += base + 0.35 * strictness
            elif name == "degrade":
                ratio = params.get("degrade_ratio", 0.5)
                strictness = max(0.0, 1.0 - ratio)
                c += base + 0.40 * strictness
            elif name == "write_protect":
                guard = params.get("write_guard", 0.8)
                c += base + 0.25 * guard
            elif name == "short_ttl":
                ttl = params.get("ttl_sec", self.cfg.token_ttl_sec)
                strictness = max(0.0, (self.cfg.token_ttl_sec - ttl) / max(1.0, self.cfg.token_ttl_sec - 5))
                c += base + 0.10 * strictness
            elif name == "revocation_refresh":
                refresh = params.get("refresh_sec", 5.0)
                strictness = max(0.0, (5.0 - refresh) / 5.0)
                c += base + 0.12 * strictness
            elif name == "scope_narrow":
                scope_ratio = params.get("scope_ratio", 1.0)
                c += base + 0.20 * max(0.0, 1.0 - scope_ratio)
            else:
                c += base

        # Mild synergy reward for action-appropriate bundles.
        if action == "ExportWindow" and "budget_window" in obligations and "degrade" in obligations:
            c += 0.15
        if action == "WriteSamplingProfile" and "write_protect" in obligations and "rollback" in obligations:
            c += 0.18
        return round(c, 4)

    def _cost_components(self, action: str, obligations: Sequence[str], params: Dict[str, float]) -> Tuple[float, float, float]:
        util = 0.0
        lat = 0.0
        ops = 0.0
        for name in obligations:
            if name == "rate_limit":
                qps = params.get("qps", self.cfg.qps_max)
                util += max(0.0, 1.3 - qps / max(1.0, self.cfg.qps_max))
                lat += 0.22
                ops += 0.18
            elif name == "budget_window":
                cap = params.get("budget_cap", self.cfg.budget_cap_max)
                util += max(0.0, 1.4 - cap / max(1.0, self.cfg.budget_cap_max))
                lat += 0.16
                ops += 0.16
            elif name == "degrade":
                ratio = params.get("degrade_ratio", 0.5)
                util += max(0.0, 1.6 - ratio)
                lat += 0.10
                ops += 0.09
            elif name == "rollback":
                util += 0.35
                lat += 0.30
                ops += 0.25
            elif name == "write_protect":
                util += 0.50
                lat += 0.18
                ops += 0.28
            elif name == "short_ttl":
                ttl = params.get("ttl_sec", self.cfg.token_ttl_sec)
                util += max(0.0, 0.8 - ttl / max(5.0, self.cfg.token_ttl_sec))
                lat += 0.08
                ops += 0.12
            elif name == "revocation_refresh":
                refresh = params.get("refresh_sec", 5.0)
                util += max(0.0, 0.5 - refresh / 5.0)
                lat += 0.11
                ops += 0.20
            elif name == "scope_narrow":
                scope_ratio = params.get("scope_ratio", 1.0)
                util += max(0.0, 1.0 - scope_ratio)
                lat += 0.08
                ops += 0.11

        # Action-specific base cost.
        if action == "ExportWindow":
            lat += 0.25
            util += 0.35
        elif action == "WriteSamplingProfile":
            lat += 0.20
            util += 0.25
            ops += 0.15
        else:
            lat += 0.10
        return round(util, 4), round(lat, 4), round(ops, 4)


class PolicyModel:
    def __init__(self, bundles_by_action: Dict[str, List[MechanismBundle]]):
        self.bundles_by_action = bundles_by_action

    def bound(self, request: Request) -> float:
        return B_ACTION[request.action]

    def bundles(self, request: Request) -> List[MechanismBundle]:
        return self.bundles_by_action[request.action]


class ControlPlane:
    def __init__(self, cfg: SimulationConfig, policy: PolicyModel):
        self.cfg = cfg
        self.policy = policy
        self.worker_free_ts = [0.0 for _ in range(cfg.control_workers)]

    @staticmethod
    def estimate_upper_bound(request: Request, bundle: MechanismBundle) -> float:
        # Prototype instantiation aligned with the paper's deterministic surrogate.
        if request.action == "ReadTelemetry":
            raw = 0.2 * request.sensitivity + 0.8 * request.risk_score
        elif request.action == "ExportWindow":
            raw = 1.0 * request.sensitivity * (request.minutes / 5.0) + 2.0 * request.risk_score
        else:
            raw = 1.5 * request.sensitivity + 3.0 * request.risk_score
        delta = 1.2 * (1 if request.remaining_budget_hint < 1 else 0)
        delta += 1.5 * (1 if request.anomaly else 0)
        delta += 10.0 * (1 if request.revoked else 0)
        return round(max(0.0, raw + delta - bundle.credit), 4)

    def authorize(self, request: Request) -> Tuple[DecisionResult, int, float, float]:
        worker = request.request_id % self.cfg.control_workers
        start_ts = max(request.arrival_ts, self.worker_free_ts[worker])
        queue_wait_ms = (start_ts - request.arrival_ts) * 1000.0

        bound = self.policy.bound(request)
        candidates = self.policy.bundles(request)
        evaluated = 0
        selected: Optional[MechanismBundle] = None
        decision = "DENY"
        evidence: Optional[Evidence] = None

        # Algorithm 1: ascending total cost, first feasible bundle wins.
        for bundle in candidates:
            evaluated += 1
            u_hat = self.estimate_upper_bound(request, bundle)
            if u_hat <= bound:
                selected = bundle
                decision = "DEGRADE" if bundle.sem_reduce else "ALLOW"
                ttl_sec = int(bundle.params_dict().get("ttl_sec", self.cfg.token_ttl_sec))
                issued_at = start_ts
                evidence = Evidence(
                    token_id=f"tk_{request.request_id}_{bundle.bundle_id}",
                    request_id=request.request_id,
                    policy_id=f"pol_{request.action}",
                    decision=decision,
                    action=request.action,
                    subject_id=request.subject_id,
                    object_id=request.object_id,
                    upper_bound=u_hat,
                    bound=bound,
                    bundle_id=bundle.bundle_id,
                    obligations=bundle.obligations,
                    params=bundle.params_dict(),
                    degrade_mode="truncate" if bundle.sem_reduce else None,
                    issued_at=issued_at,
                    exp=issued_at + ttl_sec,
                )
                break

        service_ms = (
            self.cfg.worker_base_service_ms
            + self.cfg.per_bundle_eval_ms * max(1, evaluated)
            + self.cfg.token_sign_ms * (1 if evidence is not None else 0)
            + (selected.latency_penalty_ms * 0.05 if selected else 0.0)
        )
        end_ts = start_ts + service_ms / 1000.0
        self.worker_free_ts[worker] = end_ts

        return (
            DecisionResult(
                decision=decision,
                evidence=evidence,
                selected_bundle=selected,
                evaluated_bundles=evaluated,
                control_service_ms=service_ms,
                control_queue_wait_ms=queue_wait_ms,
            ),
            worker,
            start_ts,
            end_ts,
        )


class ProxyPlane:
    def __init__(self, cfg: SimulationConfig):
        self.cfg = cfg
        self.proxy_free_ts = [0.0 for _ in range(cfg.proxies)]
        self.rate_windows: Dict[Tuple[int, str, str], Deque[float]] = defaultdict(deque)
        self.budget_usage: Dict[Tuple[str, str, str], float] = defaultdict(float)
        self.revoked_subjects: set[str] = set()

    def _proxy_id(self, request: Request) -> int:
        digest = int(hashlib.md5(f"{request.subject_id}:{request.object_id}".encode()).hexdigest(), 16)
        return digest % self.cfg.proxies

    def process(self, request: Request, decision_result: DecisionResult, control_end_ts: float) -> Tuple[ProxyResult, int, float, float]:
        proxy_id = self._proxy_id(request)
        start_ts = max(control_end_ts, self.proxy_free_ts[proxy_id])
        queue_wait_ms = (start_ts - control_end_ts) * 1000.0

        evidence = decision_result.evidence
        if evidence is None:
            service_ms = self.cfg.proxy_base_service_ms
            end_ts = start_ts + service_ms / 1000.0
            self.proxy_free_ts[proxy_id] = end_ts
            return (
                ProxyResult(
                    final_status="control_deny",
                    final_decision="DENY",
                    proxy_service_ms=service_ms,
                    proxy_queue_wait_ms=queue_wait_ms,
                    reeval_count=0,
                    token_valid=False,
                ),
                proxy_id,
                start_ts,
                end_ts,
            )

        reeval_count = 0
        token_valid = True
        final_status = "allow"
        final_decision = evidence.decision
        service_ms = self.cfg.proxy_base_service_ms + self.cfg.proxy_validation_ms

        # Validate token expiry/revocation.
        if start_ts > evidence.exp:
            token_valid = False
            final_status = "expired"
            final_decision = "DENY"
        if request.revoked:
            self.revoked_subjects.add(request.subject_id)
        if request.subject_id in self.revoked_subjects:
            token_valid = False
            final_status = "revoked"
            final_decision = "DENY"

        # Optional re-evaluation when token is stale or risk grows.
        if token_valid:
            token_age = start_ts - evidence.issued_at
            if token_age >= self.cfg.proxy_reeval_age_sec or request.risk_score >= self.cfg.proxy_reeval_risk_threshold or request.anomaly:
                reeval_count += 1
                service_ms += self.cfg.proxy_reeval_ms
                if request.risk_score >= 0.92 or (request.action == "WriteSamplingProfile" and request.anomaly and request.risk_score >= 0.80):
                    final_status = "reeval_deny"
                    final_decision = "DENY"
                    token_valid = False

        params = evidence.params
        if token_valid:
            obligations = evidence.obligations
            service_ms += self.cfg.proxy_per_obligation_ms * len(obligations)

            # Rate limit, keyed by proxy/subject/action.
            if "rate_limit" in obligations:
                qps = int(params.get("qps", self.cfg.qps_max))
                key = (proxy_id, request.subject_id, request.action)
                dq = self.rate_windows[key]
                floor = start_ts - self.cfg.rate_window_sec
                while dq and dq[0] < floor:
                    dq.popleft()
                if len(dq) >= qps * self.cfg.rate_window_sec:
                    final_status = "rate_limited"
                    final_decision = "DENY"
                    token_valid = False
                else:
                    dq.append(start_ts)

            # Budget window for export-heavy actions.
            if token_valid and "budget_window" in obligations:
                budget_cap = float(params.get("budget_cap", self.cfg.budget_cap_max))
                budget_key = (request.subject_id, request.object_id, request.action)
                consume = 2.0 if request.action == "ExportWindow" else 1.0
                current = self.budget_usage[budget_key]
                if current + consume > budget_cap:
                    final_status = "budget_exceeded"
                    final_decision = "DENY"
                    token_valid = False
                else:
                    self.budget_usage[budget_key] = current + consume

            # Output degradation.
            if token_valid and "degrade" in obligations and final_decision != "DENY":
                final_status = "degraded"
                final_decision = "DEGRADE"

            # Write protection.
            if token_valid and request.action == "WriteSamplingProfile" and "write_protect" in obligations:
                guard = float(params.get("write_guard", 0.8))
                unsafe_write = request.risk_score * request.sensitivity >= guard * 2.4
                if unsafe_write:
                    if "rollback" in obligations:
                        final_status = "rollback_redirect"
                        final_decision = "DEGRADE"
                    else:
                        final_status = "write_blocked"
                        final_decision = "DENY"
                        token_valid = False

        end_ts = start_ts + service_ms / 1000.0
        self.proxy_free_ts[proxy_id] = end_ts
        return (
            ProxyResult(
                final_status=final_status,
                final_decision=final_decision,
                proxy_service_ms=service_ms,
                proxy_queue_wait_ms=queue_wait_ms,
                reeval_count=reeval_count,
                token_valid=token_valid,
            ),
            proxy_id,
            start_ts,
            end_ts,
        )


class WorkloadGenerator:
    def __init__(self, cfg: SimulationConfig):
        self.cfg = cfg
        self.rng = random.Random(cfg.seed)
        self.source_population = self._build_population(SOURCES, cfg.source_mix)
        self.action_population = self._build_population(ACTIONS, cfg.action_mix)

    @staticmethod
    def _build_population(items: Sequence[str], probs: Sequence[float]) -> List[Tuple[float, str]]:
        total = 0.0
        out = []
        for p, item in zip(probs, items):
            total += p
            out.append((total, item))
        if abs(total - 1.0) > 1e-6:
            out = []
            step = 1.0 / len(items)
            total = 0.0
            for item in items:
                total += step
                out.append((total, item))
        return out

    def _pick(self, population: List[Tuple[float, str]]) -> str:
        x = self.rng.random()
        for cutoff, item in population:
            if x <= cutoff:
                return item
        return population[-1][1]

    def generate(self) -> List[Request]:
        total_requests = max(1, int(self.cfg.duration_sec * self.cfg.global_rps))
        terminals = [f"term_{i:05d}" for i in range(self.cfg.terminals)]
        objects = [f"plc_{i:04d}" for i in range(max(64, self.cfg.proxies * 8))]

        requests: List[Request] = []
        t = 0.0
        for i in range(total_requests):
            # Poisson arrivals with bounded inter-arrival.
            interval = self.rng.expovariate(self.cfg.global_rps)
            t += interval
            if t > self.cfg.duration_sec:
                break

            source = self._pick(self.source_population)
            action = self._pick(self.action_population)
            subject_id = terminals[self.rng.randrange(len(terminals))]
            object_id = objects[self.rng.randrange(len(objects))]

            sensitivity = self._sample_sensitivity(action, source)
            risk_score = self._sample_risk(action, source)
            minutes = self._sample_minutes(action)
            anomaly = self.rng.random() < self._anomaly_rate(source)
            revoked = self.rng.random() < 0.0025
            remaining_budget_hint = self._remaining_budget_hint(action, risk_score)

            requests.append(
                Request(
                    request_id=i,
                    arrival_ts=t,
                    subject_id=subject_id,
                    object_id=object_id,
                    action=action,
                    source=source,
                    sensitivity=sensitivity,
                    risk_score=risk_score,
                    minutes=minutes,
                    anomaly=anomaly,
                    revoked=revoked,
                    remaining_budget_hint=remaining_budget_hint,
                )
            )
        return requests

    def _sample_sensitivity(self, action: str, source: str) -> float:
        base = {
            "ReadTelemetry": 0.25,
            "ExportWindow": 1.20,
            "WriteSamplingProfile": 1.10,
        }[action]
        source_boost = {
            "edge": 0.10,
            "enterprise": 0.20,
            "cloud": 0.30,
            "third_party": 0.45,
        }[source]
        x = base + source_boost + self.rng.uniform(-0.10, 0.35)
        return round(max(0.05, x), 2)

    def _sample_risk(self, action: str, source: str) -> float:
        base = {
            "ReadTelemetry": 0.10,
            "ExportWindow": 0.40,
            "WriteSamplingProfile": 0.35,
        }[action]
        source_boost = {
            "edge": 0.02,
            "enterprise": 0.10,
            "cloud": 0.16,
            "third_party": 0.22,
        }[source]
        x = base + source_boost + self.rng.uniform(-0.05, 0.35)
        return round(min(0.99, max(0.01, x)), 2)

    def _sample_minutes(self, action: str) -> int:
        if action == "ExportWindow":
            return self.rng.choice([5, 10, 12, 15, 20, 30, 45, 60])
        return self.cfg.default_export_minutes

    def _anomaly_rate(self, source: str) -> float:
        return {
            "edge": 0.010,
            "enterprise": 0.018,
            "cloud": 0.022,
            "third_party": 0.030,
        }[source]

    def _remaining_budget_hint(self, action: str, risk_score: float) -> float:
        if action != "ExportWindow":
            return 2.0 + self.rng.random() * 4.0
        if risk_score >= 0.68:
            return self.rng.choice([0.0, 0.5, 1.0, 1.5, 2.0])
        return 3.0 + self.rng.random() * 6.0


class Simulator:
    def __init__(self, cfg: SimulationConfig):
        self.cfg = cfg
        self.bundle_factory = BundleFactory(cfg)
        bundles_by_action, self.bundle_summary = self.bundle_factory.build()
        self.policy = PolicyModel(bundles_by_action)
        self.control = ControlPlane(cfg, self.policy)
        self.proxy = ProxyPlane(cfg)
        self.workload = WorkloadGenerator(cfg)

    def run(self) -> Dict[str, object]:
        t0 = time.time()
        requests = self.workload.generate()
        completed: List[CompletedRequest] = []

        for req in requests:
            decision_result, worker, c_start, c_end = self.control.authorize(req)
            proxy_result, proxy_id, p_start, p_end = self.proxy.process(req, decision_result, c_end)
            completed.append(
                CompletedRequest(
                    request=req,
                    decision_result=decision_result,
                    proxy_result=proxy_result,
                    control_worker=worker,
                    proxy_id=proxy_id,
                    control_start_ts=c_start,
                    control_end_ts=c_end,
                    proxy_start_ts=p_start,
                    proxy_end_ts=p_end,
                    e2e_ms=(p_end - req.arrival_ts) * 1000.0,
                )
            )

        wall_clock_sec = time.time() - t0
        report = self._build_report(completed, wall_clock_sec)
        self._write_outputs(completed, report)
        return report

    def _build_report(self, completed: Sequence[CompletedRequest], wall_clock_sec: float) -> Dict[str, object]:
        e2e = [x.e2e_ms for x in completed]
        control_service = [x.decision_result.control_service_ms for x in completed]
        control_queue = [x.decision_result.control_queue_wait_ms for x in completed]
        proxy_service = [x.proxy_result.proxy_service_ms for x in completed]
        proxy_queue = [x.proxy_result.proxy_queue_wait_ms for x in completed]
        evaluated = [x.decision_result.evaluated_bundles for x in completed]
        reevals = sum(x.proxy_result.reeval_count for x in completed)

        decision_counter = Counter(x.decision_result.decision for x in completed)
        final_counter = Counter(x.proxy_result.final_decision for x in completed)
        status_counter = Counter(x.proxy_result.final_status for x in completed)
        action_counter = Counter(x.request.action for x in completed)
        source_counter = Counter(x.request.source for x in completed)
        bundle_counter = Counter(
            x.decision_result.selected_bundle.bundle_id
            for x in completed
            if x.decision_result.selected_bundle is not None
        )

        sim_finish_ts = max((x.proxy_end_ts for x in completed), default=0.0)
        throughput_rps = len(completed) / sim_finish_ts if sim_finish_ts > 0 else 0.0

        report: Dict[str, object] = {
            "config": asdict(self.cfg),
            "bundle_summary": asdict(self.bundle_summary),
            "requests_total": len(completed),
            "wall_clock_sec": round(wall_clock_sec, 4),
            "simulated_finish_ts_sec": round(sim_finish_ts, 4),
            "throughput_rps_effective": round(throughput_rps, 2),
            "latency_ms": {
                "e2e_p50": round(Percentiles.calc(e2e, 50), 3),
                "e2e_p95": round(Percentiles.calc(e2e, 95), 3),
                "e2e_p99": round(Percentiles.calc(e2e, 99), 3),
                "e2e_max": round(max(e2e) if e2e else 0.0, 3),
                "control_service_mean": round(statistics.mean(control_service) if control_service else 0.0, 3),
                "control_queue_mean": round(statistics.mean(control_queue) if control_queue else 0.0, 3),
                "proxy_service_mean": round(statistics.mean(proxy_service) if proxy_service else 0.0, 3),
                "proxy_queue_mean": round(statistics.mean(proxy_queue) if proxy_queue else 0.0, 3),
            },
            "algorithm1_scalability": {
                "evaluated_bundles_mean": round(statistics.mean(evaluated) if evaluated else 0.0, 3),
                "evaluated_bundles_p95": round(Percentiles.calc(evaluated, 95), 3),
                "evaluated_bundles_p99": round(Percentiles.calc(evaluated, 99), 3),
                "reeval_count_total": int(reevals),
            },
            "decisions_control_plane": dict(decision_counter),
            "decisions_final_data_plane": dict(final_counter),
            "final_status": dict(status_counter),
            "action_mix_observed": dict(action_counter),
            "source_mix_observed": dict(source_counter),
            "top_bundles": bundle_counter.most_common(10),
        }
        return report

    def _write_outputs(self, completed: Sequence[CompletedRequest], report: Dict[str, object]) -> None:
        os.makedirs(self.cfg.out_dir, exist_ok=True)
        prefix = os.path.join(self.cfg.out_dir, self.cfg.report_prefix)
        with open(prefix + "_summary.json", "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

        if self.cfg.csv_details:
            with open(prefix + "_details.csv", "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow([
                    "request_id", "arrival_ts", "source", "action", "subject_id", "object_id",
                    "risk_score", "sensitivity", "minutes", "anomaly", "revoked",
                    "control_decision", "final_decision", "final_status", "selected_bundle_id",
                    "evaluated_bundles", "control_queue_wait_ms", "control_service_ms",
                    "proxy_queue_wait_ms", "proxy_service_ms", "e2e_ms", "control_worker", "proxy_id",
                ])
                for x in completed:
                    writer.writerow([
                        x.request.request_id,
                        round(x.request.arrival_ts, 6),
                        x.request.source,
                        x.request.action,
                        x.request.subject_id,
                        x.request.object_id,
                        x.request.risk_score,
                        x.request.sensitivity,
                        x.request.minutes,
                        int(x.request.anomaly),
                        int(x.request.revoked),
                        x.decision_result.decision,
                        x.proxy_result.final_decision,
                        x.proxy_result.final_status,
                        x.decision_result.selected_bundle.bundle_id if x.decision_result.selected_bundle else "",
                        x.decision_result.evaluated_bundles,
                        round(x.decision_result.control_queue_wait_ms, 6),
                        round(x.decision_result.control_service_ms, 6),
                        round(x.proxy_result.proxy_queue_wait_ms, 6),
                        round(x.proxy_result.proxy_service_ms, 6),
                        round(x.e2e_ms, 6),
                        x.control_worker,
                        x.proxy_id,
                    ])


def parse_args() -> SimulationConfig:
    p = argparse.ArgumentParser(description="Large-scale DBAC simulator")
    p.add_argument("--duration-sec", type=int, default=120)
    p.add_argument("--terminals", type=int, default=5000)
    p.add_argument("--control-workers", type=int, default=16)
    p.add_argument("--proxies", type=int, default=32)
    p.add_argument("--global-rps", type=float, default=3000.0)
    p.add_argument("--bundle-candidates-per-action", type=int, default=256)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--report-prefix", type=str, default="dbac_sim")
    p.add_argument("--out-dir", type=str, default="./dbac_sim_out")
    p.add_argument("--token-ttl-sec", type=int, default=30)
    p.add_argument("--proxy-reeval-risk-threshold", type=float, default=0.70)
    p.add_argument("--proxy-reeval-age-sec", type=int, default=30)
    p.add_argument("--rate-window-sec", type=int, default=1)
    p.add_argument("--csv-details", action="store_true")
    args = p.parse_args()
    return SimulationConfig(
        duration_sec=args.duration_sec,
        terminals=args.terminals,
        control_workers=args.control_workers,
        proxies=args.proxies,
        global_rps=args.global_rps,
        bundle_candidates_per_action=args.bundle_candidates_per_action,
        seed=args.seed,
        report_prefix=args.report_prefix,
        out_dir=args.out_dir,
        token_ttl_sec=args.token_ttl_sec,
        proxy_reeval_risk_threshold=args.proxy_reeval_risk_threshold,
        proxy_reeval_age_sec=args.proxy_reeval_age_sec,
        rate_window_sec=args.rate_window_sec,
        csv_details=args.csv_details,
    )


def print_human_summary(report: Dict[str, object]) -> None:
    lat = report["latency_ms"]
    algo = report["algorithm1_scalability"]
    print(json.dumps({
        "requests_total": report["requests_total"],
        "throughput_rps_effective": report["throughput_rps_effective"],
        "latency_ms": lat,
        "algorithm1_scalability": algo,
        "decisions_final_data_plane": report["decisions_final_data_plane"],
        "final_status": report["final_status"],
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    cfg = parse_args()
    sim = Simulator(cfg)
    report = sim.run()
    print_human_summary(report)
