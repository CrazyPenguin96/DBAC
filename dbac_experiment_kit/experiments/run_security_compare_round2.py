from __future__ import annotations

import argparse
import json
from pathlib import Path

from experiments.runner_common import ROOT, compose_down, compose_up, run_security_flow, write_csv


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=str(ROOT / "results" / "security_compare_round2"))
    ap.add_argument("--models", default="dbac,ucon,rbac,abac,tbac")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    models = [item.strip() for item in args.models.split(",") if item.strip()]

    try:
        for model in models:
            compose_down()
            compose_up(
                model,
                {
                    "RATE_LIMIT_QPS": 1000,
                    "BUDGET_CAPACITY": 6,
                    "BUDGET_RECHARGE_PER_SEC": 0,
                    "ENFORCE_NATIVE_OBLIGATIONS": 1,
                    "PROXY_ENABLE_RATE_LIMIT": 1,
                    "PROXY_ENABLE_BUDGET": 1,
                },
            )
            budget_summary = run_security_flow(
                model=model,
                action="ExportWindow",
                trigger="risk_only",
                bootstrap_scenario="normal",
                trigger_scenario="normal",
                bootstrap_count=1,
                post_trigger_count=20,
                interval_ms=50,
                sticky_token="bootstrap",
                trigger_risk_score=0.69,
                minutes=15,
                task_step="verify",
                out_jsonl=out_dir / f"{model}_latent_budget_abuse.jsonl",
                out_summary=out_dir / f"{model}_latent_budget_abuse.summary.json",
            )
            budget_summary["comparison_case"] = "latent_budget_abuse"
            rows.append(budget_summary)

            compose_down()
            compose_up(
                model,
                {
                    "RATE_LIMIT_QPS": 1000,
                    "BUDGET_CAPACITY": 1000,
                    "BUDGET_RECHARGE_PER_SEC": 0,
                    "ENFORCE_NATIVE_OBLIGATIONS": 1,
                    "PROXY_ENABLE_RATE_LIMIT": 1,
                    "PROXY_ENABLE_BUDGET": 1,
                },
            )
            boundary_summary = run_security_flow(
                model=model,
                action="ExportWindow",
                trigger="risk_only",
                bootstrap_scenario="normal",
                trigger_scenario="normal",
                bootstrap_count=0,
                post_trigger_count=10,
                interval_ms=10,
                sticky_token="none",
                trigger_risk_score=0.82,
                minutes=12,
                sensitivity=1.8,
                task_step="verify",
                out_jsonl=out_dir / f"{model}_high_risk_boundary.jsonl",
                out_summary=out_dir / f"{model}_high_risk_boundary.summary.json",
            )
            boundary_summary["comparison_case"] = "high_risk_boundary"
            rows.append(boundary_summary)
    finally:
        compose_down()

    write_csv(out_dir / "summary.csv", rows)
    (out_dir / "summary.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"ok": True, "out_dir": str(out_dir), "runs": len(rows)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
