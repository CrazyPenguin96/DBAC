from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram, generate_latest, CONTENT_TYPE_LATEST
from starlette.responses import Response

REQUEST_COUNTER = Counter(
    "authz_requests_total",
    "Total authorization requests",
    ["service", "model", "action", "decision", "scenario"],
)

LATENCY_HIST = Histogram(
    "authz_latency_seconds",
    "Latency histogram",
    ["service", "model", "action", "stage"],
    buckets=(0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10),
)

CACHE_COUNTER = Counter(
    "authz_cache_total",
    "Cache hits and misses",
    ["service", "model", "cache_name", "result"],
)

RESOURCE_GAUGE = Gauge(
    "authz_resource_value",
    "Generic resource measurement",
    ["service", "metric_name"],
)

TRIGGER_COUNTER = Counter(
    "authz_triggers_total",
    "Re-evaluation/revocation triggers",
    ["service", "model", "trigger_type"],
)


def metrics_response() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
