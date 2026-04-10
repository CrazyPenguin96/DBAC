# -*- coding: utf-8 -*-
# 压测脚本：多线程高 QPS 发送 ReadTelemetry，用于验证 RateLimited 行为。

from __future__ import annotations

import time
import threading
import requests

PROXY = "http://localhost:18050"


def worker(action: str, duration_sec: int, qps: int):
    interval = 1.0 / max(qps, 1)
    end = time.time() + duration_sec
    ok = 0
    fail = 0
    while time.time() < end:
        try:
            payload = {
                "u": {"subject_id": "vendor_user_1", "org": "vendorA", "role": "maintainer"},
                "o": "telemetry_api",
                "a": action,
                "x": {"ts_ms": int(time.time() * 1000), "ip": "10.0.0.2", "device_posture": "ok", "session_risk": 0.1, "emergency": False},
                "params": {}
            }
            r = requests.post(f"{PROXY}/api/read_telemetry", json=payload, timeout=3)
            if r.status_code == 200:
                ok += 1
            else:
                fail += 1
        except Exception:
            fail += 1
        time.sleep(interval)
    print(f"[{threading.current_thread().name}] ok={ok} fail={fail}")


def main():
    threads = []
    for i in range(10):
        t = threading.Thread(target=worker, args=("ReadTelemetry", 10, 20), name=f"t{i}")
        t.start()
        threads.append(t)
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
