from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

from experiments.runner_common import ROOT, compose_down, compose_up, write_csv


WORKLOADS = [
    {"requests": 1000, "concurrency": 50},
    {"requests": 3000, "concurrency": 100},
    {"requests": 5000, "concurrency": 150},
]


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


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _summarize(rows: List[Dict[str, Any]], *, model: str, requests: int, concurrency: int, wall_ms: float) -> Dict[str, Any]:
    latencies = [float(row["latency_ms"]) for row in rows if row.get("latency_ms") is not None]
    success_rows = [row for row in rows if row.get("status_code") == 200]
    decision_counts: Dict[str, int] = {}
    reason_counts: Dict[str, int] = {}
    for row in rows:
        decision = str(row.get("decision", "UNKNOWN"))
        reason = str(row.get("reason", ""))
        decision_counts[decision] = decision_counts.get(decision, 0) + 1
        reason_counts[reason] = reason_counts.get(reason, 0) + 1
    return {
        "model": model,
        "scenario": "normal",
        "action": "ExportWindow",
        "subject": "engineer",
        "requests": requests,
        "concurrency": concurrency,
        "wall_time_ms": round(wall_ms, 3),
        "throughput_rps": round((len(rows) / wall_ms) * 1000.0, 3) if wall_ms > 0 else None,
        "success_count": len(success_rows),
        "error_count": sum(1 for row in rows if row.get("status_code") == 599),
        "decision_counts": decision_counts,
        "reason_counts": reason_counts,
        "p50_latency_ms": _quantile(latencies, 0.50),
        "p95_latency_ms": _quantile(latencies, 0.95),
        "p99_latency_ms": _quantile(latencies, 0.99),
        "mean_latency_ms": round(statistics.fmean(latencies), 3) if latencies else None,
        "max_latency_ms": max(latencies) if latencies else None,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=str(ROOT / "results" / "scalability_ucon_round2"))
    ap.add_argument("--models", default="dbac,ucon")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rows: List[Dict[str, Any]] = []
    models = [item.strip() for item in args.models.split(",") if item.strip()]

    try:
        for model in models:
            for workload in WORKLOADS:
                compose_down()
                compose_up(
                    model,
                    {
                        "RATE_LIMIT_QPS": 100000,
                        "BUDGET_CAPACITY": 100000,
                        "BUDGET_RECHARGE_PER_SEC": 0,
                        "ENFORCE_NATIVE_OBLIGATIONS": 1,
                        "PROXY_ENABLE_RATE_LIMIT": 1,
                        "PROXY_ENABLE_BUDGET": 1,
                    },
                )
                out_jsonl = out_dir / f"{model}_export_normal_r{workload['requests']}_c{workload['concurrency']}.jsonl"
                cmd = [
                    sys.executable,
                    "-m",
                    "terminal.loadgen",
                    "--model",
                    model,
                    "--scenario",
                    "normal",
                    "--action",
                    "ExportWindow",
                    "--subject",
                    "engineer",
                    "--requests",
                    str(workload["requests"]),
                    "--concurrency",
                    str(workload["concurrency"]),
                    "--out",
                    str(out_jsonl),
                ]
                t0 = time.perf_counter()
                subprocess.run(cmd, cwd=ROOT, check=True)
                wall_ms = (time.perf_counter() - t0) * 1000.0
                summary = _summarize(
                    _load_jsonl(out_jsonl),
                    model=model,
                    requests=workload["requests"],
                    concurrency=workload["concurrency"],
                    wall_ms=wall_ms,
                )
                rows.append(summary)
                (out_dir / f"{model}_export_normal_r{workload['requests']}_c{workload['concurrency']}.summary.json").write_text(
                    json.dumps(summary, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
    finally:
        compose_down()

    write_csv(out_dir / "summary.csv", rows)
    (out_dir / "summary.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"ok": True, "out_dir": str(out_dir), "runs": len(rows)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
