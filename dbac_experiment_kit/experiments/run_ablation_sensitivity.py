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


def _run_family(
    family: str,
    label: str,
    env_overrides: dict,
    out_dir: Path,
    rows: list[dict],
    *,
    action: str,
    trigger: str,
    trigger_scenario: str,
    post_trigger_count: int,
    interval_ms: int,
):
    compose_down()
    compose_up("dbac", env_overrides)
    stem = f"{family}_{label}_{trigger}_{action}"
    summary = run_security_flow(
        model="dbac",
        action=action,
        trigger=trigger,
        bootstrap_scenario="normal",
        trigger_scenario=trigger_scenario,
        bootstrap_count=1,
        post_trigger_count=post_trigger_count,
        interval_ms=interval_ms,
        sticky_token="bootstrap",
        minutes=60 if action == "ExportWindow" else None,
        task_step="verify" if action == "ExportWindow" else "execute",
        out_jsonl=out_dir / f"{stem}.jsonl",
        out_summary=out_dir / f"{stem}.summary.json",
    )
    summary["family"] = family
    summary["label"] = label
    summary["env_overrides"] = json.dumps(env_overrides, ensure_ascii=False, sort_keys=True)
    rows.append(summary)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=str(ROOT / "results" / "ablation_sensitivity"))
    ap.add_argument("--token-ttls", default="5,15,30,60,120")
    ap.add_argument("--revocation-refresh-secs", default="0,1,2,5")
    ap.add_argument("--budget-capacities", default="20,50,100,200")
    ap.add_argument("--loss-profiles", default="balanced,conservative,permissive")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []

    try:
        for label, env_overrides in ABLATION_PROFILES.items():
            _run_family(
                "ablation",
                label,
                env_overrides,
                out_dir,
                rows,
                action="ExportWindow",
                trigger="anomaly",
                trigger_scenario="anomaly",
                post_trigger_count=40,
                interval_ms=25,
            )
            _run_family(
                "ablation",
                f"{label}_revocation",
                env_overrides,
                out_dir,
                rows,
                action="WriteSamplingProfile",
                trigger="revocation",
                trigger_scenario="revocation",
                post_trigger_count=30,
                interval_ms=100,
            )

        for ttl in _parse_int_list(args.token_ttls):
            _run_family(
                "token_ttl",
                f"ttl_{ttl}",
                {"TOKEN_TTL_SEC": ttl},
                out_dir,
                rows,
                action="WriteSamplingProfile",
                trigger="revocation",
                trigger_scenario="revocation",
                post_trigger_count=30,
                interval_ms=100,
            )

        for refresh_sec in _parse_float_list(args.revocation_refresh_secs):
            _run_family(
                "revocation_refresh",
                f"refresh_{refresh_sec}",
                {"REVOCATION_REFRESH_SEC": refresh_sec},
                out_dir,
                rows,
                action="WriteSamplingProfile",
                trigger="revocation",
                trigger_scenario="revocation",
                post_trigger_count=30,
                interval_ms=100,
            )

        for capacity in _parse_int_list(args.budget_capacities):
            _run_family(
                "budget_capacity",
                f"budget_{capacity}",
                {"BUDGET_CAPACITY": capacity},
                out_dir,
                rows,
                action="ExportWindow",
                trigger="anomaly",
                trigger_scenario="anomaly",
                post_trigger_count=50,
                interval_ms=25,
            )

        for profile_name in [item.strip() for item in args.loss_profiles.split(",") if item.strip()]:
            env_overrides = LOSS_PROFILES[profile_name]
            _run_family(
                "loss_profile",
                profile_name,
                env_overrides,
                out_dir,
                rows,
                action="ExportWindow",
                trigger="anomaly",
                trigger_scenario="anomaly",
                post_trigger_count=40,
                interval_ms=25,
            )
    finally:
        compose_down()

    write_csv(out_dir / "summary.csv", rows)
    (out_dir / "summary.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"ok": True, "out_dir": str(out_dir), "runs": len(rows)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
