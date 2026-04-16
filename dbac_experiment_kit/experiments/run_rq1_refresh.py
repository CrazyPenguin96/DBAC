from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

import httpx

from experiments.runner_common import ROOT, compose_down, compose_up, run_security_flow
from terminal.scenarios import build_request

PROXY_URL = "http://127.0.0.1:18050"


def _route_for_action(action: str) -> str:
    return {
        "ReadTelemetry": "/api/read_telemetry",
        "ExportWindow": "/api/export_window",
        "WriteSamplingProfile": "/api/write_sampling_profile",
    }[action]


def _quantile(values: list[float], q: float) -> float | None:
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


def _run_malformed_token_variants(out_path: Path) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    with httpx.Client(timeout=10.0) as client:
        seed_body = build_request("dbac", "ReadTelemetry", "normal", "engineer", 0)
        seed_resp = client.post(PROXY_URL + _route_for_action("ReadTelemetry"), json=seed_body)
        seed_payload = seed_resp.json()
        token = seed_payload.get("token", "")
        if "." not in token:
            raise RuntimeError("failed to obtain a valid seed token")
        data_b64, sig_b64 = token.split(".", 1)

        malformed: list[tuple[str, str]] = []
        for idx in range(10):
            malformed.append((f"no_dot_{idx}", data_b64 + sig_b64 + f"x{idx}"))
        for idx in range(10):
            malformed.append((f"bad_payload_{idx}", f"!{idx}!.{sig_b64}"))
        for idx in range(10):
            malformed.append((f"bad_sig_{idx}", f"{data_b64}.!{idx}!"))

        for req_idx, (variant, bad_token) in enumerate(malformed, start=1):
            body = build_request("dbac", "ReadTelemetry", "normal", "engineer", req_idx)
            t0 = time.perf_counter()
            response = client.post(
                PROXY_URL + _route_for_action("ReadTelemetry"),
                json=body,
                headers={"Authorization": f"Bearer {bad_token}"},
            )
            latency_ms = (time.perf_counter() - t0) * 1000.0
            payload = response.json()
            rows.append(
                {
                    "variant": variant,
                    "status_code": response.status_code,
                    "decision": payload.get("decision"),
                    "reason": payload.get("reason"),
                    "latency_ms": round(latency_ms, 3),
                }
            )

    latencies = [row["latency_ms"] for row in rows]
    reason_counts: dict[str, int] = {}
    for row in rows:
        reason = str(row.get("reason", ""))
        reason_counts[reason] = reason_counts.get(reason, 0) + 1
    summary = {
        "variants": len(rows),
        "allowed": sum(1 for row in rows if row["decision"] == "ALLOW"),
        "denied": sum(1 for row in rows if row["decision"] == "DENY"),
        "reason_counts": reason_counts,
        "p50_latency_ms": round(_quantile(latencies, 0.50) or 0.0, 3),
        "p95_latency_ms": round(_quantile(latencies, 0.95) or 0.0, 3),
        "mean_latency_ms": round(sum(latencies) / len(latencies), 3),
    }
    out_path.write_text(json.dumps({"rows": rows, "summary": summary}, ensure_ascii=False, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default=str(ROOT / "results" / "rq1_refresh"))
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    highbudget_dir = out_dir / "highbudget"
    highbudget_dir.mkdir(parents=True, exist_ok=True)

    low_risk_actions = ["ReadTelemetry", "ExportWindow", "WriteSamplingProfile"]
    low_risk_env = {
        "REVOCATION_REFRESH_SEC": 0,
        "ENFORCE_NATIVE_OBLIGATIONS": 1,
        "PROXY_ENABLE_RATE_LIMIT": 1,
        "PROXY_ENABLE_BUDGET": 1,
        "BUDGET_CAPACITY": 1000,
        "RATE_LIMIT_QPS": 1000,
    }
    baseline_env = {
        "REVOCATION_REFRESH_SEC": 0,
        "ENFORCE_NATIVE_OBLIGATIONS": 1,
        "PROXY_ENABLE_RATE_LIMIT": 1,
        "PROXY_ENABLE_BUDGET": 1,
    }

    results: dict[str, Any] = {"low_risk": {}, "malformed_token": None, "overbound_export": None}
    try:
        compose_up("dbac", low_risk_env)
        for action in low_risk_actions:
            summary = run_security_flow(
                model="dbac",
                action=action,
                trigger="none",
                bootstrap_scenario="normal",
                trigger_scenario="normal",
                bootstrap_count=0,
                post_trigger_count=60,
                interval_ms=50,
                sticky_token="none",
                out_jsonl=highbudget_dir / f"{action}.jsonl",
                out_summary=highbudget_dir / f"{action}.summary.json",
            )
            results["low_risk"][action] = summary

        results["malformed_token"] = _run_malformed_token_variants(highbudget_dir / "MalformedTokenVariants.json")
        compose_down()

        overbound_dir = out_dir / "overbound"
        overbound_dir.mkdir(parents=True, exist_ok=True)
        compose_up("dbac", baseline_env)
        results["overbound_export"] = run_security_flow(
            model="dbac",
            action="ExportWindow",
            trigger="anomaly",
            bootstrap_scenario="normal",
            trigger_scenario="anomaly",
            bootstrap_count=0,
            post_trigger_count=40,
            interval_ms=25,
            sticky_token="none",
            minutes=60,
            task_step="verify",
            out_jsonl=overbound_dir / "ExportWindow-overbound.jsonl",
            out_summary=overbound_dir / "ExportWindow-overbound.summary.json",
        )
    finally:
        compose_down()

    (out_dir / "summary.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"ok": True, "out_dir": str(out_dir)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
