from __future__ import annotations

import argparse
import json
from pathlib import Path

from experiments.runner_common import ROOT, compose_down, compose_up, run_security_flow, write_csv


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=str(ROOT / "results" / "security_compare"))
    ap.add_argument("--models", default="dbac,ucon,rbac,abac,tbac")
    ap.add_argument("--revocation-refresh-sec", type=float, default=0.0)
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
                    "REVOCATION_REFRESH_SEC": args.revocation_refresh_sec,
                    "ENFORCE_NATIVE_OBLIGATIONS": 1,
                    "PROXY_ENABLE_RATE_LIMIT": 1,
                    "PROXY_ENABLE_BUDGET": 1,
                },
            )

            anomaly_summary = run_security_flow(
                model=model,
                action="ExportWindow",
                trigger="anomaly",
                bootstrap_scenario="normal",
                trigger_scenario="anomaly",
                bootstrap_count=1,
                post_trigger_count=40,
                interval_ms=25,
                sticky_token="bootstrap",
                minutes=60,
                task_step="verify",
                out_jsonl=out_dir / f"{model}_anomaly_export.jsonl",
                out_summary=out_dir / f"{model}_anomaly_export.summary.json",
            )
            anomaly_summary["comparison_case"] = "anomaly_export"
            rows.append(anomaly_summary)

            revoke_summary = run_security_flow(
                model=model,
                action="WriteSamplingProfile",
                trigger="revocation",
                bootstrap_scenario="normal",
                trigger_scenario="revocation",
                bootstrap_count=1,
                post_trigger_count=30,
                interval_ms=100,
                sticky_token="bootstrap",
                task_step="execute",
                out_jsonl=out_dir / f"{model}_revocation_write.jsonl",
                out_summary=out_dir / f"{model}_revocation_write.summary.json",
            )
            revoke_summary["comparison_case"] = "revocation_write"
            rows.append(revoke_summary)
    finally:
        compose_down()

    write_csv(out_dir / "summary.csv", rows)
    (out_dir / "summary.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"ok": True, "out_dir": str(out_dir), "runs": len(rows)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
