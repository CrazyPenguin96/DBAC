from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path
from typing import Any, Dict, List

import httpx

from common.security import token_hash
from terminal.scenarios import build_request

PROXY_URL = "http://127.0.0.1:18050"
HOST_URL = "http://127.0.0.1:18000"


def route_for_action(action: str) -> str:
    return {
        "ReadTelemetry": "/api/read_telemetry",
        "ExportWindow": "/api/export_window",
        "WriteSamplingProfile": "/api/write_sampling_profile",
    }[action]


def _quantile(values: List[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    frac = pos - lo
    return ordered[lo] + (ordered[hi] - ordered[lo]) * frac


def _count_reasons(rows: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows:
        reason = str(row.get("reason", ""))
        counts[reason] = counts.get(reason, 0) + 1
    return counts


def _max_consecutive_non_deny(rows: List[Dict[str, Any]]) -> int:
    best = 0
    current = 0
    for row in rows:
        if row.get("decision") in {"ALLOW", "DEGRADE"}:
            current += 1
            best = max(best, current)
        else:
            current = 0
    return best


def _write_jsonl(path: Path, rows: List[Dict[str, Any]]):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def _make_overrides(args: argparse.Namespace, phase: str) -> Dict[str, Any]:
    scenario = args.bootstrap_scenario if phase == "bootstrap" else args.trigger_scenario
    overrides: Dict[str, Any] = {"scenario": scenario, "x": {"scenario": scenario}}
    if args.minutes is not None:
        overrides.setdefault("params", {})["minutes"] = args.minutes
    if args.sample_period_ms is not None:
        overrides.setdefault("params", {})["sample_period_ms"] = args.sample_period_ms
    if args.window is not None:
        overrides.setdefault("params", {})["window"] = args.window
    if args.device_trust:
        overrides.setdefault("u", {})["device_trust"] = args.device_trust
    if args.task_step:
        overrides.setdefault("x", {})["task_step"] = args.task_step
    if args.sensitivity is not None:
        overrides.setdefault("o", {})["sensitivity"] = args.sensitivity

    if phase == "post_trigger":
        if args.trigger == "risk_only":
            overrides.setdefault("x", {})["risk_score"] = args.trigger_risk_score
        if args.trigger in {"anomaly", "combined"}:
            overrides.setdefault("x", {})["anomaly"] = True
            overrides["x"]["risk_score"] = args.trigger_risk_score
        if args.trigger in {"revocation", "combined"}:
            overrides.setdefault("x", {})["revoked"] = True
    return overrides


def _one_call(
    client: httpx.Client,
    proxy_url: str,
    body: Dict[str, Any],
    action: str,
    phase: str,
    active_token: str,
    trigger_ts_ms: int | None,
) -> Dict[str, Any]:
    headers = {}
    used_token_hash = token_hash(active_token) if active_token else None
    if active_token:
        headers["Authorization"] = f"Bearer {active_token}"

    started_ms = int(time.time() * 1000)
    t0 = time.perf_counter()
    try:
        response = client.post(proxy_url + route_for_action(action), json=body, headers=headers)
        latency_ms = (time.perf_counter() - t0) * 1000.0
        payload = response.json()
    except Exception as exc:
        return {
            "request_id": body.get("request_id"),
            "phase": phase,
            "trigger_ts_ms": trigger_ts_ms,
            "started_ms": started_ms,
            "status_code": 599,
            "decision": "ERROR",
            "reason": f"{type(exc).__name__}: {exc}",
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "used_token_hash": used_token_hash,
            "response_token_hash": None,
            "response_token_present": False,
        }

    return {
        "request_id": body.get("request_id"),
        "phase": phase,
        "trigger_ts_ms": trigger_ts_ms,
        "started_ms": started_ms,
        "status_code": response.status_code,
        "decision": payload.get("decision"),
        "reason": payload.get("reason"),
        "latency_ms": round(latency_ms, 3),
        "used_token_hash": used_token_hash,
        "response_token_hash": payload.get("token_hash"),
        "response_token_present": bool(payload.get("token")),
        "degrade_mode": payload.get("degrade_mode"),
        "response_body": payload,
    }


def _summarize(
    rows: List[Dict[str, Any]],
    args: argparse.Namespace,
    trigger_ts_ms: int | None,
    revocation_ts_ms: int | None,
    revoked_token_hash: str | None,
) -> Dict[str, Any]:
    bootstrap_rows = [row for row in rows if row["phase"] == "bootstrap"]
    post_rows = [row for row in rows if row["phase"] == "post_trigger"]
    non_deny_rows = [row for row in post_rows if row.get("decision") in {"ALLOW", "DEGRADE"}]
    allow_rows = [row for row in post_rows if row.get("decision") == "ALLOW"]
    degrade_rows = [row for row in post_rows if row.get("decision") == "DEGRADE"]
    deny_rows = [row for row in post_rows if row.get("decision") == "DENY"]
    error_rows = [row for row in post_rows if row.get("decision") == "ERROR"]

    first_block_delay_ms = None
    if trigger_ts_ms is not None and deny_rows:
        first_block_delay_ms = min(row["started_ms"] for row in deny_rows) - trigger_ts_ms

    exposure_window_ms = 0
    if trigger_ts_ms is not None and non_deny_rows:
        exposure_window_ms = max(row["started_ms"] for row in non_deny_rows) - trigger_ts_ms

    summary = {
        "model": args.model,
        "subject": args.subject,
        "action": args.action,
        "trigger": args.trigger,
        "bootstrap_scenario": args.bootstrap_scenario,
        "trigger_scenario": args.trigger_scenario,
        "sticky_token": args.sticky_token,
        "bootstrap_requests": len(bootstrap_rows),
        "post_trigger_requests": len(post_rows),
        "post_trigger_full_successes": len(allow_rows),
        "post_trigger_constrained_successes": len(degrade_rows),
        "post_trigger_non_deny_successes": len(non_deny_rows),
        "post_trigger_denies": len(deny_rows),
        "post_trigger_errors": len(error_rows),
        "residual_success_after_revocation": len(non_deny_rows)
        if args.trigger in {"revocation", "combined", "silent_revocation"}
        else None,
        "continuous_abuse_successes": len(non_deny_rows),
        "max_consecutive_non_deny_after_trigger": _max_consecutive_non_deny(post_rows),
        "first_block_delay_ms": first_block_delay_ms,
        "exposure_window_ms": exposure_window_ms,
        "trigger_ts_ms": trigger_ts_ms,
        "revocation_ts_ms": revocation_ts_ms,
        "revoked_token_hash": revoked_token_hash,
        "bootstrap_reason_counts": _count_reasons(bootstrap_rows),
        "post_trigger_reason_counts": _count_reasons(post_rows),
        "p50_latency_ms": _quantile([row["latency_ms"] for row in rows if row.get("latency_ms") is not None], 0.50),
        "p95_latency_ms": _quantile([row["latency_ms"] for row in rows if row.get("latency_ms") is not None], 0.95),
        "mean_latency_ms": round(statistics.fmean(row["latency_ms"] for row in rows if row.get("latency_ms") is not None), 3)
        if rows
        else None,
    }
    return summary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy-url", default=PROXY_URL)
    ap.add_argument("--host-url", default=HOST_URL)
    ap.add_argument("--model", default="dbac")
    ap.add_argument("--subject", default="engineer")
    ap.add_argument("--action", default="ExportWindow")
    ap.add_argument("--bootstrap-scenario", default="normal")
    ap.add_argument("--trigger-scenario", default="anomaly")
    ap.add_argument(
        "--trigger",
        choices=["none", "risk_only", "anomaly", "revocation", "silent_revocation", "combined"],
        default="anomaly",
    )
    ap.add_argument("--bootstrap-count", type=int, default=1)
    ap.add_argument("--post-trigger-count", type=int, default=30)
    ap.add_argument("--interval-ms", type=int, default=100)
    ap.add_argument("--post-trigger-delay-ms", type=int, default=0)
    ap.add_argument("--sticky-token", choices=["bootstrap", "latest", "none"], default="bootstrap")
    ap.add_argument("--trigger-risk-score", type=float, default=0.85)
    ap.add_argument("--minutes", type=float, default=None)
    ap.add_argument("--sample-period-ms", type=int, default=None)
    ap.add_argument("--window", type=int, default=None)
    ap.add_argument("--device-trust", default="")
    ap.add_argument("--task-step", default="")
    ap.add_argument("--sensitivity", type=float, default=None)
    ap.add_argument("--reset-host", action="store_true")
    ap.add_argument("--reset-proxy", action="store_true")
    ap.add_argument("--clear-log", action="store_true")
    ap.add_argument("--token", default="")
    ap.add_argument("--out-jsonl", default="./results/security_flow.jsonl")
    ap.add_argument("--out-summary", default="")
    args = ap.parse_args()

    rows: List[Dict[str, Any]] = []
    active_token = args.token
    revoked_token_hash = None
    trigger_ts_ms: int | None = None
    revocation_ts_ms: int | None = None
    out_jsonl = Path(args.out_jsonl)
    out_summary = Path(args.out_summary) if args.out_summary else out_jsonl.with_suffix(".summary.json")

    with httpx.Client(timeout=10.0) as client:
        if args.reset_host:
            client.post(f"{args.host_url}/v1/admin/reset")
        if args.reset_proxy:
            client.post(f"{args.proxy_url}/v1/admin/reset", params={"clear_log": str(args.clear_log).lower()})

        for idx in range(args.bootstrap_count):
            body = build_request(
                args.model,
                args.action,
                args.bootstrap_scenario,
                args.subject,
                idx,
                overrides=_make_overrides(args, "bootstrap"),
            )
            row = _one_call(client, args.proxy_url, body, args.action, "bootstrap", active_token, None)
            rows.append(row)
            response_token = row.get("response_body", {}).get("token")
            if args.sticky_token == "latest" and response_token:
                active_token = response_token
            elif args.sticky_token == "bootstrap" and not active_token and response_token:
                active_token = response_token
            if args.interval_ms > 0 and idx + 1 < args.bootstrap_count:
                time.sleep(args.interval_ms / 1000.0)

        if args.trigger in {"revocation", "combined", "silent_revocation"}:
            if active_token:
                revoked_token_hash = token_hash(active_token)
                revocation_ts_ms = int(time.time() * 1000)
                client.post(f"{args.host_url}/revoke", params={"token_hash": revoked_token_hash})
            trigger_ts_ms = revocation_ts_ms or int(time.time() * 1000)
        else:
            trigger_ts_ms = int(time.time() * 1000)

        if args.post_trigger_delay_ms > 0:
            time.sleep(args.post_trigger_delay_ms / 1000.0)
            if trigger_ts_ms is None:
                trigger_ts_ms = int(time.time() * 1000)

        for idx in range(args.post_trigger_count):
            body = build_request(
                args.model,
                args.action,
                args.trigger_scenario,
                args.subject,
                args.bootstrap_count + idx,
                overrides=_make_overrides(args, "post_trigger"),
            )
            row = _one_call(
                client,
                args.proxy_url,
                body,
                args.action,
                "post_trigger",
                "" if args.sticky_token == "none" else active_token,
                trigger_ts_ms,
            )
            rows.append(row)
            response_token = row.get("response_body", {}).get("token")
            if args.sticky_token == "latest" and response_token:
                active_token = response_token
            if args.interval_ms > 0 and idx + 1 < args.post_trigger_count:
                time.sleep(args.interval_ms / 1000.0)

    summary = _summarize(rows, args, trigger_ts_ms, revocation_ts_ms, revoked_token_hash)
    _write_jsonl(out_jsonl, rows)
    out_summary.parent.mkdir(parents=True, exist_ok=True)
    out_summary.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"ok": True, "out_jsonl": str(out_jsonl), "out_summary": str(out_summary)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
