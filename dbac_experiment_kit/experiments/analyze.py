from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


def quantile(series: pd.Series, q: float) -> float:
    if series.empty:
        return float("nan")
    return float(series.quantile(q))


def plot_bar(df: pd.DataFrame, x: str, y: str, out: Path, title: str):
    plt.figure(figsize=(8, 4))
    plt.bar(df[x].astype(str), df[y])
    plt.title(title)
    plt.xlabel(x)
    plt.ylabel(y)
    plt.tight_layout()
    plt.savefig(out, dpi=180)
    plt.close()


def plot_line(df: pd.DataFrame, x: str, y: str, hue: str, out: Path, title: str):
    plt.figure(figsize=(8, 4))
    for name, g in df.groupby(hue):
        g = g.sort_values(x)
        plt.plot(g[x], g[y], marker="o", label=str(name))
    plt.title(title)
    plt.xlabel(x)
    plt.ylabel(y)
    plt.legend()
    plt.tight_layout()
    plt.savefig(out, dpi=180)
    plt.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jsonl", required=True, help="Proxy JSONL log path")
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    rows = []
    with open(args.jsonl, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rows.append(json.loads(line))
    df = pd.DataFrame(rows)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if df.empty:
        raise SystemExit("日志为空，无法分析")

    summary = []
    group_cols = ["model", "scenario", "action"]
    for keys, g in df.groupby(group_cols):
        summary.append({
            "model": keys[0],
            "scenario": keys[1],
            "action": keys[2],
            "count": int(len(g)),
            "allow_rate": float((g["decision"] == "ALLOW").mean()),
            "degrade_rate": float((g["decision"] == "DEGRADE").mean()),
            "deny_rate": float((g["decision"] == "DENY").mean()),
            "p50_ms": quantile(g["latency_ms"], 0.50),
            "p95_ms": quantile(g["latency_ms"], 0.95),
            "p99_ms": quantile(g["latency_ms"], 0.99),
            "cache_valid_share": float((g["token_status"] == "valid").mean()) if "token_status" in g else 0.0,
        })
    summary_df = pd.DataFrame(summary)
    summary_df.to_csv(out_dir / "summary.csv", index=False)

    if "expected_decision" in df.columns:
        valid = df[df["expected_decision"].notna()].copy()
        valid["correct"] = valid["decision"] == valid["expected_decision"]
        correctness = valid.groupby(["model", "scenario"], as_index=False)["correct"].mean()
        correctness.to_csv(out_dir / "correctness.csv", index=False)
        plot_bar(correctness, "model", "correct", out_dir / "correctness.png", "Correctness by Model")

    p95_df = summary_df.groupby(["model", "action"], as_index=False)["p95_ms"].mean()
    plot_bar(p95_df, "model", "p95_ms", out_dir / "latency_p95.png", "p95 Latency by Model")

    allow_df = summary_df.groupby(["model", "scenario"], as_index=False)["allow_rate"].mean()
    plot_line(allow_df, "scenario", "allow_rate", "model", out_dir / "allow_rate.png", "Allow Rate by Scenario")

    deny_reason = df.groupby(["model", "reason"], as_index=False).size().rename(columns={"size": "count"})
    deny_reason.to_csv(out_dir / "deny_reasons.csv", index=False)
    top_reason = deny_reason.sort_values("count", ascending=False).head(15)
    plot_bar(top_reason, "reason", "count", out_dir / "deny_reasons.png", "Top Deny Reasons")

    if "reeval" in df.columns:
        reeval_df = df.groupby(["model"], as_index=False)["reeval"].mean()
        reeval_df.rename(columns={"reeval": "reeval_share"}, inplace=True)
        reeval_df.to_csv(out_dir / "reeval.csv", index=False)
        plot_bar(reeval_df, "model", "reeval_share", out_dir / "reeval_share.png", "Re-evaluation Share")

    if "token_status" in df.columns:
        token_df = df.groupby(["model", "token_status"], as_index=False).size().rename(columns={"size": "count"})
        token_df.to_csv(out_dir / "token_status.csv", index=False)

    print(f"分析完成，输出目录：{out_dir}")


if __name__ == "__main__":
    main()
