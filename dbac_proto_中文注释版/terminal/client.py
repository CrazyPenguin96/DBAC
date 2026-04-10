# -*- coding: utf-8 -*-
# Terminal 客户端：模拟 HMI 调用 Proxy 的三个动作。

from __future__ import annotations

import time
import requests

PROXY = "http://localhost:18050"


def make_request(action: str, params=None):
    params = params or {}
    return {
        "u": {"subject_id": "vendor_user_1", "org": "vendorA", "role": "maintainer"},
        "o": "telemetry_api" if action == "ReadTelemetry" else ("telemetry_export" if action == "ExportWindow" else "sampling_profile"),
        "a": action,
        "x": {"ts_ms": int(time.time() * 1000), "ip": "10.0.0.2", "device_posture": "ok", "session_risk": 0.1, "emergency": False},
        "params": params
    }


def main():
    r = requests.post(f"{PROXY}/api/read_telemetry", json=make_request("ReadTelemetry"), timeout=5)
    print("read:", r.status_code, r.json())

    r = requests.post(f"{PROXY}/api/export_window", json=make_request("ExportWindow", {"minutes": 20}), timeout=5)
    print("export:", r.status_code, r.json())

    r = requests.post(f"{PROXY}/api/write_sampling_profile", json=make_request("WriteSamplingProfile", {"sampling_freq_hz": 300}), timeout=5)
    print("write:", r.status_code, r.json())


if __name__ == "__main__":
    main()
