#!/usr/bin/env python3
"""Parameter sweep runner for the DBAC large-scale simulator."""

from __future__ import annotations

import argparse
import csv
import os
from itertools import product

from dbac_large_scale_sim import SimulationConfig, Simulator


def parse_int_list(text: str):
    return [int(x.strip()) for x in text.split(",") if x.strip()]


def parse_float_list(text: str):
    return [float(x.strip()) for x in text.split(",") if x.strip()]


def main() -> None:
    p = argparse.ArgumentParser(description="Sweep DBAC simulation settings")
    p.add_argument("--duration-sec", type=int, default=120)
    p.add_argument("--terminals", type=str, default="2000,5000,10000")
    p.add_argument("--proxies", type=str, default="8,16,32,64")
    p.add_argument("--control-workers", type=str, default="8,16,32")
    p.add_argument("--global-rps", type=str, default="1000,3000,5000")
    p.add_argument("--bundle-candidates-per-action", type=str, default="64,128,256,512")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--out-dir", type=str, default="./dbac_sweep_out")
    args = p.parse_args()

    terminals_list = parse_int_list(args.terminals)
    proxies_list = parse_int_list(args.proxies)
    workers_list = parse_int_list(args.control_workers)
    rps_list = parse_float_list(args.global_rps)
    bundles_list = parse_int_list(args.bundle_candidates_per_action)

    os.makedirs(args.out_dir, exist_ok=True)
    agg_csv = os.path.join(args.out_dir, "aggregate_summary.csv")

    rows = []
    idx = 0
    for terminals, proxies, workers, rps, bundles in product(
        terminals_list, proxies_list, workers_list, rps_list, bundles_list
    ):
        prefix = f"run_{idx:04d}_t{terminals}_p{proxies}_w{workers}_r{int(rps)}_b{bundles}"
        cfg = SimulationConfig(
            duration_sec=args.duration_sec,
            terminals=terminals,
            control_workers=workers,
            proxies=proxies,
            global_rps=rps,
            bundle_candidates_per_action=bundles,
            seed=args.seed,
            out_dir=args.out_dir,
            report_prefix=prefix,
        )
        sim = Simulator(cfg)
        report = sim.run()
        lat = report["latency_ms"]
        algo = report["algorithm1_scalability"]
        rows.append({
            "prefix": prefix,
            "terminals": terminals,
            "proxies": proxies,
            "control_workers": workers,
            "global_rps": rps,
            "bundle_candidates_per_action": bundles,
            "requests_total": report["requests_total"],
            "throughput_rps_effective": report["throughput_rps_effective"],
            "e2e_p50_ms": lat["e2e_p50"],
            "e2e_p95_ms": lat["e2e_p95"],
            "e2e_p99_ms": lat["e2e_p99"],
            "e2e_max_ms": lat["e2e_max"],
            "control_queue_mean_ms": lat["control_queue_mean"],
            "proxy_queue_mean_ms": lat["proxy_queue_mean"],
            "evaluated_bundles_mean": algo["evaluated_bundles_mean"],
            "evaluated_bundles_p95": algo["evaluated_bundles_p95"],
            "evaluated_bundles_p99": algo["evaluated_bundles_p99"],
            "reeval_count_total": algo["reeval_count_total"],
        })
        idx += 1

    with open(agg_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["prefix"])
        writer.writeheader()
        for row in rows:
            writer.writerow(row)

    print(f"[OK] sweep finished: {len(rows)} runs")
    print(f"[OK] aggregate summary: {agg_csv}")


if __name__ == "__main__":
    main()
