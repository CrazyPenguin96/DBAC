from __future__ import annotations

import csv
import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, List

ROOT = Path(__file__).resolve().parents[1]
RUNNER_DIR = ROOT / ".runner"
PID_DIR = RUNNER_DIR / "pids"
LOG_DIR = RUNNER_DIR / "logs"


def compose_env(model: str, extra_env: Dict[str, Any] | None = None) -> Dict[str, str]:
    env = os.environ.copy()
    env["AUTHZ_MODE"] = model
    env["OPA_ENABLED"] = "1" if model == "opa" else "0"
    env["XACML_REMOTE_ENABLED"] = "1" if model == "xacml" else "0"
    env.setdefault("ENFORCE_NATIVE_OBLIGATIONS", "1")
    if extra_env:
        for key, value in extra_env.items():
            env[key] = str(value)
    return env


def runner_backend() -> str:
    return os.getenv("DBAC_RUNNER_BACKEND", "docker").strip().lower()


def wait_http_ok(url: str, timeout_sec: int = 90):
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                if 200 <= resp.status < 300:
                    return
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(1.0)
    raise RuntimeError(f"service not ready within {timeout_sec}s: {url}")


def _pid_file(service: str) -> Path:
    return PID_DIR / f"{service}.pid"


def _log_file(service: str) -> Path:
    return LOG_DIR / f"{service}.log"


def _service_env(model: str, extra_env: Dict[str, Any] | None = None) -> Dict[str, str]:
    env = compose_env(model, extra_env)
    pythonpath = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(ROOT) if not pythonpath else f"{ROOT}{os.pathsep}{pythonpath}"
    env.setdefault("HOST_URL", "http://127.0.0.1:18000")
    env.setdefault("PLC_URL", "http://127.0.0.1:18080")
    env.setdefault("OPA_URL", "http://127.0.0.1:8181")
    env.setdefault("XACML_URL", "http://127.0.0.1:18110")
    env.setdefault("PROXY_LOG_PATH", str(RUNNER_DIR / "dbac_proxy.jsonl"))
    return env


def _start_service(service: str, app_ref: str, port: int, env: Dict[str, str]):
    PID_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_path = _log_file(service)
    with log_path.open("a", encoding="utf-8") as log:
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "--app-dir",
                str(ROOT),
                app_ref,
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
            ],
            cwd=ROOT,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    _pid_file(service).write_text(str(proc.pid), encoding="utf-8")


def _stop_service(service: str):
    pid_path = _pid_file(service)
    if not pid_path.exists():
        return
    try:
        pid = int(pid_path.read_text(encoding="utf-8").strip())
    except ValueError:
        pid_path.unlink(missing_ok=True)
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pid_path.unlink(missing_ok=True)
        return
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            pid_path.unlink(missing_ok=True)
            return
        time.sleep(0.2)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    pid_path.unlink(missing_ok=True)


def local_up(model: str, extra_env: Dict[str, Any] | None = None) -> Dict[str, str]:
    if model in {"opa", "xacml"}:
        raise RuntimeError("local runner backend does not support opa/xacml")
    env = _service_env(model, extra_env)
    compose_down()
    _start_service("plc", "plc.server:app", 18080, env)
    _start_service("host", "host.app:app", 18000, env)
    _start_service("proxy", "proxy.app:app", 18050, env)
    wait_http_ok("http://127.0.0.1:18000/health")
    wait_http_ok("http://127.0.0.1:18050/health")
    wait_http_ok("http://127.0.0.1:18080/health")
    return env


def compose_up(model: str, extra_env: Dict[str, Any] | None = None) -> Dict[str, str]:
    if runner_backend() == "local":
        return local_up(model, extra_env)
    env = compose_env(model, extra_env)
    subprocess.run(
        ["docker", "compose", "-f", "deploy/docker-compose.yml", "up", "-d"],
        cwd=ROOT,
        check=True,
        env=env,
    )
    wait_http_ok("http://127.0.0.1:18000/health")
    wait_http_ok("http://127.0.0.1:18050/health")
    wait_http_ok("http://127.0.0.1:18080/health")
    return env


def compose_down():
    if runner_backend() == "local":
        _stop_service("proxy")
        _stop_service("host")
        _stop_service("plc")
        return
    subprocess.run(
        ["docker", "compose", "-f", "deploy/docker-compose.yml", "down"],
        cwd=ROOT,
        check=False,
    )


def run_security_flow(
    *,
    model: str,
    action: str,
    trigger: str,
    out_jsonl: Path,
    out_summary: Path,
    subject: str = "engineer",
    bootstrap_scenario: str = "normal",
    trigger_scenario: str = "anomaly",
    bootstrap_count: int = 1,
    post_trigger_count: int = 30,
    interval_ms: int = 100,
    sticky_token: str = "bootstrap",
    trigger_risk_score: float = 0.85,
    minutes: float | None = None,
    device_trust: str | None = None,
    task_step: str | None = None,
    sensitivity: float | None = None,
    reset_host: bool = True,
    reset_proxy: bool = True,
    clear_log: bool = True,
) -> Dict[str, Any]:
    cmd = [
        sys.executable,
        "-m",
        "terminal.security_flow",
        "--model",
        model,
        "--action",
        action,
        "--subject",
        subject,
        "--trigger",
        trigger,
        "--bootstrap-scenario",
        bootstrap_scenario,
        "--trigger-scenario",
        trigger_scenario,
        "--bootstrap-count",
        str(bootstrap_count),
        "--post-trigger-count",
        str(post_trigger_count),
        "--interval-ms",
        str(interval_ms),
        "--sticky-token",
        sticky_token,
        "--trigger-risk-score",
        str(trigger_risk_score),
        "--out-jsonl",
        str(out_jsonl),
        "--out-summary",
        str(out_summary),
    ]
    if reset_host:
        cmd.append("--reset-host")
    if reset_proxy:
        cmd.append("--reset-proxy")
    if clear_log:
        cmd.append("--clear-log")
    if minutes is not None:
        cmd.extend(["--minutes", str(minutes)])
    if device_trust:
        cmd.extend(["--device-trust", device_trust])
    if task_step:
        cmd.extend(["--task-step", task_step])
    if sensitivity is not None:
        cmd.extend(["--sensitivity", str(sensitivity)])
    subprocess.run(cmd, cwd=ROOT, check=True)
    with out_summary.open("r", encoding="utf-8") as f:
        return json.load(f)


def write_csv(path: Path, rows: Iterable[Dict[str, Any]]):
    rows = list(rows)
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fieldnames: List[str] = []
    for row in rows:
        for key in row.keys():
            if key not in fieldnames:
                fieldnames.append(key)
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
