from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path
from typing import Any

from experiments.runner_common import ROOT, compose_down, compose_up, run_security_flow


def _aggregate_table4(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    aggregate: list[dict[str, Any]] = []
    for case in ["latent_budget_abuse", "high_risk_boundary"]:
        for model in ["dbac", "abac", "rbac", "tbac"]:
            selected = [row for row in rows if row["case"] == case and row["model"] == model]
            aggregate.append(
                {
                    "case": case,
                    "model": model,
                    "runs": len(selected),
                    "requests": sum(row["post_trigger_requests"] for row in selected),
                    "non_deny": sum(row["post_trigger_non_deny_successes"] for row in selected),
                    "allow": sum(row["post_trigger_full_successes"] for row in selected),
                    "degrade": sum(row["post_trigger_constrained_successes"] for row in selected),
                    "deny": sum(row["post_trigger_denies"] for row in selected),
                    "median_exposure_ms": statistics.median(row["exposure_window_ms"] for row in selected),
                    "min_exposure_ms": min(row["exposure_window_ms"] for row in selected),
                    "max_exposure_ms": max(row["exposure_window_ms"] for row in selected),
                }
            )
    return aggregate


def _aggregate_table5(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    aggregate: list[dict[str, Any]] = []
    for case in ["e4-a", "e5"]:
        selected = [row for row in rows if row["case"] == case]
        aggregate.append(
            {
                "case": case,
                "runs": len(selected),
                "requests_total": sum(row["bootstrap_requests"] + row["post_trigger_requests"] for row in selected),
                "allowed_total": sum(row["bootstrap_requests"] + row["post_trigger_non_deny_successes"] for row in selected),
                "denied_total": sum(row["post_trigger_denies"] for row in selected),
                "rate_limited": sum(row["post_trigger_reason_counts"].get("RateLimited", 0) for row in selected),
                "budget_exceeded": sum(row["post_trigger_reason_counts"].get("BudgetExceeded", 0) for row in selected),
                "token_revoked": sum(row["post_trigger_reason_counts"].get("TokenRevoked", 0) for row in selected),
                "median_first_block_delay_ms": statistics.median(
                    row["first_block_delay_ms"] for row in selected if row["first_block_delay_ms"] is not None
                ),
                "median_exposure_ms": statistics.median(row["exposure_window_ms"] for row in selected),
            }
        )
    return aggregate


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default=str(ROOT / "results" / "rq2_repeatability_refresh"))
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    table4_dir = out_dir / "table4_runs"
    table5_dir = out_dir / "table5_runs"
    table4_dir.mkdir(parents=True, exist_ok=True)
    table5_dir.mkdir(parents=True, exist_ok=True)

    table4_rows: list[dict[str, Any]] = []
    table5_rows: list[dict[str, Any]] = []

    latent_cfg = {
        "action": "ExportWindow",
        "trigger": "risk_only",
        "bootstrap_scenario": "normal",
        "trigger_scenario": "normal",
        "bootstrap_count": 1,
        "post_trigger_count": 20,
        "interval_ms": 50,
        "sticky_token": "bootstrap",
        "trigger_risk_score": 0.69,
        "minutes": 15,
        "task_step": "verify",
    }
    latent_env = {
        "RATE_LIMIT_QPS": 1000,
        "BUDGET_CAPACITY": 6,
        "BUDGET_RECHARGE_PER_SEC": 0,
        "ENFORCE_NATIVE_OBLIGATIONS": 1,
        "PROXY_ENABLE_RATE_LIMIT": 1,
        "PROXY_ENABLE_BUDGET": 1,
    }
    boundary_cfg = {
        "action": "ExportWindow",
        "trigger": "risk_only",
        "bootstrap_scenario": "normal",
        "trigger_scenario": "normal",
        "bootstrap_count": 0,
        "post_trigger_count": 10,
        "interval_ms": 10,
        "sticky_token": "none",
        "trigger_risk_score": 0.82,
        "minutes": 12,
        "sensitivity": 1.8,
        "task_step": "verify",
    }
    boundary_env = {
        "RATE_LIMIT_QPS": 1000,
        "BUDGET_CAPACITY": 1000,
        "BUDGET_RECHARGE_PER_SEC": 0,
        "ENFORCE_NATIVE_OBLIGATIONS": 1,
        "PROXY_ENABLE_RATE_LIMIT": 1,
        "PROXY_ENABLE_BUDGET": 1,
    }

    try:
        for model in ["dbac", "abac", "rbac", "tbac"]:
            compose_up(model, latent_env)
            for run in range(1, args.runs + 1):
                summary = run_security_flow(
                    model=model,
                    out_jsonl=table4_dir / f"{model}_latent_budget_abuse_run{run}.jsonl",
                    out_summary=table4_dir / f"{model}_latent_budget_abuse_run{run}.summary.json",
                    **latent_cfg,
                )
                summary["case"] = "latent_budget_abuse"
                summary["run"] = run
                table4_rows.append(summary)
            compose_down()

            compose_up(model, boundary_env)
            for run in range(1, args.runs + 1):
                summary = run_security_flow(
                    model=model,
                    out_jsonl=table4_dir / f"{model}_high_risk_boundary_run{run}.jsonl",
                    out_summary=table4_dir / f"{model}_high_risk_boundary_run{run}.summary.json",
                    **boundary_cfg,
                )
                summary["case"] = "high_risk_boundary"
                summary["run"] = run
                table4_rows.append(summary)
            compose_down()

        compose_up(
            "dbac",
            {
                "RATE_LIMIT_QPS": 3,
                "BUDGET_CAPACITY": 1000,
                "BUDGET_RECHARGE_PER_SEC": 0,
                "ENFORCE_NATIVE_OBLIGATIONS": 1,
                "PROXY_ENABLE_RATE_LIMIT": 1,
                "PROXY_ENABLE_BUDGET": 1,
            },
        )
        for run in range(1, args.runs + 1):
            summary = run_security_flow(
                model="dbac",
                action="ReadTelemetry",
                trigger="none",
                bootstrap_scenario="normal",
                trigger_scenario="normal",
                bootstrap_count=1,
                post_trigger_count=30,
                interval_ms=10,
                sticky_token="bootstrap",
                out_jsonl=table5_dir / f"e4a_read_burst_run{run}.jsonl",
                out_summary=table5_dir / f"e4a_read_burst_run{run}.summary.json",
            )
            summary["case"] = "e4-a"
            summary["run"] = run
            table5_rows.append(summary)
        compose_down()

        compose_up(
            "dbac",
            {
                "REVOCATION_REFRESH_SEC": 0,
                "RATE_LIMIT_QPS": 1000,
                "BUDGET_CAPACITY": 1000,
                "BUDGET_RECHARGE_PER_SEC": 0,
                "ENFORCE_NATIVE_OBLIGATIONS": 1,
                "PROXY_ENABLE_RATE_LIMIT": 1,
                "PROXY_ENABLE_BUDGET": 1,
            },
        )
        for run in range(1, args.runs + 1):
            summary = run_security_flow(
                model="dbac",
                action="WriteSamplingProfile",
                trigger="revocation",
                bootstrap_scenario="normal",
                trigger_scenario="revocation",
                bootstrap_count=1,
                post_trigger_count=30,
                interval_ms=100,
                sticky_token="bootstrap",
                task_step="execute",
                out_jsonl=table5_dir / f"e5_revocation_run{run}.jsonl",
                out_summary=table5_dir / f"e5_revocation_run{run}.summary.json",
            )
            summary["case"] = "e5"
            summary["run"] = run
            table5_rows.append(summary)
    finally:
        compose_down()

    table4_payload = {"runs": table4_rows, "aggregate": _aggregate_table4(table4_rows)}
    table5_payload = {"runs": table5_rows, "aggregate": _aggregate_table5(table5_rows)}
    (out_dir / "rq2_table4_aggregate.json").write_text(json.dumps(table4_payload, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "rq2_table5_aggregate.json").write_text(json.dumps(table5_payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"ok": True, "out_dir": str(out_dir)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
