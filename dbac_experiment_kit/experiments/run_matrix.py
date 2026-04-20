from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
from pathlib import Path

MATRIX = {
    "models": ["dbac", "ucon", "rbac", "abac", "tbac", "opa", "xacml"],
    "scenarios": ["normal", "anomaly", "outage", "revocation"],
    "actions": ["ReadTelemetry", "ExportWindow", "WriteSamplingProfile"],
    "subjects": ["operator", "engineer"],
}


def compose_up(model: str):
    env = os.environ.copy()
    env["AUTHZ_MODE"] = model
    env["OPA_ENABLED"] = "1" if model == "opa" else "0"
    env["XACML_REMOTE_ENABLED"] = "1" if model == "xacml" else "0"
    subprocess.run(["docker", "compose", "-f", "deploy/docker-compose.yml", "up", "-d"], check=True, env=env)
    time.sleep(8)


def compose_down():
    subprocess.run(["docker", "compose", "-f", "deploy/docker-compose.yml", "down"], check=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--requests", type=int, default=100)
    ap.add_argument("--concurrency", type=int, default=10)
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--out-dir", default="./matrix_results")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    runs = []
    for model in MATRIX["models"]:
        compose_down()
        compose_up(model)
        for repeat in range(args.repeats):
            for scenario in MATRIX["scenarios"]:
                for action in MATRIX["actions"]:
                    for subject in MATRIX["subjects"]:
                        out = out_dir / f"{model}_r{repeat}_{scenario}_{action}_{subject}.jsonl"
                        cmd = [
                            "python", "-m", "terminal.loadgen",
                            "--model", model,
                            "--scenario", scenario,
                            "--action", action,
                            "--subject", subject,
                            "--requests", str(args.requests),
                            "--concurrency", str(args.concurrency),
                            "--out", str(out),
                        ]
                        subprocess.run(cmd, check=True)
                        runs.append({"model": model, "repeat": repeat, "scenario": scenario, "action": action, "subject": subject, "out": str(out)})
    compose_down()
    with (out_dir / "runs.json").open("w", encoding="utf-8") as f:
        json.dump(runs, f, ensure_ascii=False, indent=2)
    print(f"矩阵执行完成，结果目录：{out_dir}")


if __name__ == "__main__":
    main()
