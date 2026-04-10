# -*- coding: utf-8 -*-
# 实验分析脚本：读取 Proxy JSONL 日志，统计延迟分位数、拒绝原因、按动作分桶。

from __future__ import annotations

import json
import statistics
import sys
from collections import Counter, defaultdict


def main(path: str):
    lat = []
    reasons = Counter()
    decisions = Counter()
    per_action = defaultdict(list)

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            decisions[e.get("decision", "?")] += 1
            reasons[e.get("reason", "?")] += 1
            if "latency_ms" in e:
                lat.append(e["latency_ms"])
                per_action[e.get("action", "?")].append(e["latency_ms"])

    if lat:
        xs = sorted(lat)
        p50 = xs[int(0.50 * len(xs))]
        p95 = xs[max(0, int(0.95 * len(xs)) - 1)]
        p99 = xs[max(0, int(0.99 * len(xs)) - 1)]
        print(f"Latency(ms): n={len(xs)} p50={p50} p95={p95} p99={p99} avg={statistics.mean(xs):.1f}")

    print("Decisions:", dict(decisions))
    print("Top reasons:", reasons.most_common(10))
    for a, xs in per_action.items():
        xs = sorted(xs)
        if xs:
            p50 = xs[int(0.50 * len(xs))]
            p95 = xs[max(0, int(0.95 * len(xs)) - 1)]
            print(f"Action {a}: n={len(xs)} p50={p50} p95={p95}")


if __name__ == "__main__":
    main(sys.argv[1])
