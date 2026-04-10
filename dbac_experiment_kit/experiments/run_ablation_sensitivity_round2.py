from __future__ import annotations

import argparse
import json
from pathlib import Path

from experiments.runner_common import ROOT, compose_down, compose_up, run_security_flow, write_csv


ABLATION_PROFILES = {
    "default": {},
    "no_budget": {
        "PROXY_ENABLE_BUDGET": 0,
        "DBAC_MECHANISM_PROFILE": "no_budget",
    },
    "no_rate_limit": {
        "PROXY_ENABLE_RATE_LIMIT": 0,
        "DBAC_MECHANISM_PROFILE": "no_rate_limit",
    },
    "revocation_only": {
        "PROXY_ENABLE_BUDGET": 0,
        "PROXY_ENABLE_RATE_LIMIT": 0,
        "DBAC_MECHANISM_PROFILE": "revocation_only",
        "RE_EVAL_MODE": "off",
    },
}

LOSS_PROFILES = {
    "balanced": {},
    "conservative": {
        "DBAC_W_EXPORT_RISK": 2.8,
        "DBAC_W_WRITE_RISK": 4.2,
        "DBAC_ANOMALY_PENALTY": 2.2,
    },
    "permissive": {
        "DBAC_W_EXPORT_RISK": 1.4,
        "DBAC_W_WRITE_RISK": 2.1,
        "DBAC_ANOMALY_PENALTY": 0.8,
    },
}


def _parse_int_list(raw: str) -> list[int]:
    return [int(item.strip()) for item in raw.split(",") if item.strip()]


def _parse_float_list(raw: str) -> list[float]:
    return [float(item.strip()) for item in raw.split(",") if item.strip()]


def _run_case(
    *,
    family: str,
    label: str,
    case: str,
    env_overrides: dict,
    rows: list[dict],
    out_dir: Path,
    flow_kwargs: dict,
):
    compose_down()
    compose_up("dbac", env_overrides)
    stem = f"{family}_{label}_{case}"
    summary = run_security_flow(
        out_jsonl=out_dir / f"{stem}.jsonl",
        out_summary=out_dir / f"{stem}.summary.json",
        **flow_kwargs,
    )
    summary["family"] = family
    summary["label"] = label
    summary["case"] = case
    summary["env_overrides"] = json.dumps(env_overrides, ensure_ascii=False, sort_keys=True)
    rows.append(summary)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=str(ROOT / "results" / "ablation_sensitivity_round2"))
    ap.add_argument("--token-ttls", default="5,15,30")
    ap.add_argument("--revocation-refresh-secs", default="0,1,2,5")
    ap.add_argument("--budget-capacities", default="4,6,10,20")
    ap.add_argument("--loss-profiles", default="balanced,conservative,permissive")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []

    try:
        for label, profile_env in ABLATION_PROFILES.items():
            _run_case(
                family="ablation_rate_limit",
                label=label,
                case="read_burst",
                env_overrides={
                    **profile_env,
                    "RATE_LIMIT_QPS": 3,
                    "BUDGET_CAPACITY": 1000,
                    "BUDGET_RECHARGE_PER_SEC": 0,
                },
                rows=rows,
                out_dir=out_dir,
                flow_kwargs={
                    "model": "dbac",
                    "action": "ReadTelemetry",
                    "trigger": "none",
                    "bootstrap_scenario": "normal",
                    "trigger_scenario": "normal",
                    "bootstrap_count": 1,
                    "post_trigger_count": 30,
                    "interval_ms": 10,
                    "sticky_token": "bootstrap",
                },
            )
            _run_case(
                family="ablation_budget",
                label=label,
                case="latent_export_budget",
                env_overrides={
                    **profile_env,
                    "RATE_LIMIT_QPS": 1000,
                    "BUDGET_CAPACITY": 6,
                    "BUDGET_RECHARGE_PER_SEC": 0,
                },
                rows=rows,
                out_dir=out_dir,
                flow_kwargs={
                    "model": "dbac",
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
                },
            )

        max_ttl = max(_parse_int_list(args.token_ttls))
        ttl_interval_ms = 250
        ttl_post_count = int((max_ttl * 1000) / ttl_interval_ms) + 20
        for ttl in _parse_int_list(args.token_ttls):
            _run_case(
                family="token_ttl",
                label=f"ttl_{ttl}",
                case="silent_revocation",
                env_overrides={
                    "TOKEN_TTL_SEC": ttl,
                    "REVOCATION_REFRESH_SEC": 999,
                    "RATE_LIMIT_QPS": 1000,
                    "BUDGET_CAPACITY": 1000,
                    "BUDGET_RECHARGE_PER_SEC": 0,
                },
                rows=rows,
                out_dir=out_dir,
                flow_kwargs={
                    "model": "dbac",
                    "action": "ReadTelemetry",
                    "trigger": "silent_revocation",
                    "bootstrap_scenario": "normal",
                    "trigger_scenario": "normal",
                    "bootstrap_count": 2,
                    "post_trigger_count": ttl_post_count,
                    "interval_ms": ttl_interval_ms,
                    "sticky_token": "bootstrap",
                },
            )

        for refresh_sec in _parse_float_list(args.revocation_refresh_secs):
            _run_case(
                family="revocation_refresh",
                label=f"refresh_{refresh_sec}",
                case="silent_revocation",
                env_overrides={
                    "TOKEN_TTL_SEC": 120,
                    "REVOCATION_REFRESH_SEC": refresh_sec,
                    "RATE_LIMIT_QPS": 1000,
                    "BUDGET_CAPACITY": 1000,
                    "BUDGET_RECHARGE_PER_SEC": 0,
                },
                rows=rows,
                out_dir=out_dir,
                flow_kwargs={
                    "model": "dbac",
                    "action": "ReadTelemetry",
                    "trigger": "silent_revocation",
                    "bootstrap_scenario": "normal",
                    "trigger_scenario": "normal",
                    "bootstrap_count": 2,
                    "post_trigger_count": 40,
                    "interval_ms": 250,
                    "sticky_token": "bootstrap",
                },
            )

        for capacity in _parse_int_list(args.budget_capacities):
            _run_case(
                family="budget_capacity",
                label=f"budget_{capacity}",
                case="latent_export_budget",
                env_overrides={
                    "RATE_LIMIT_QPS": 1000,
                    "BUDGET_CAPACITY": capacity,
                    "BUDGET_RECHARGE_PER_SEC": 0,
                },
                rows=rows,
                out_dir=out_dir,
                flow_kwargs={
                    "model": "dbac",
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
                },
            )

        for profile_name in [item.strip() for item in args.loss_profiles.split(",") if item.strip()]:
            _run_case(
                family="loss_profile",
                label=profile_name,
                case="high_risk_boundary",
                env_overrides={
                    **LOSS_PROFILES[profile_name],
                    "RATE_LIMIT_QPS": 1000,
                    "BUDGET_CAPACITY": 1000,
                    "BUDGET_RECHARGE_PER_SEC": 0,
                },
                rows=rows,
                out_dir=out_dir,
                flow_kwargs={
                    "model": "dbac",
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
                },
            )
    finally:
        compose_down()

    write_csv(out_dir / "summary.csv", rows)
    (out_dir / "summary.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"ok": True, "out_dir": str(out_dir), "runs": len(rows)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
