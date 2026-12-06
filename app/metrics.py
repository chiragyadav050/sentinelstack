"""Prometheus metrics exposed at /metrics and scraped by Prometheus -> Grafana.

Gunicorn runs several worker processes. Without multiprocess mode every worker keeps its own
counters and each scrape returns whichever worker answered, so totals jump around. When
PROMETHEUS_MULTIPROC_DIR is set (docker-compose / Kubernetes set it to a tmpfs path) the workers
share their values through that directory and /metrics reports the sum over all workers.
"""
import os
import time

from flask import Response, g, request

MULTIPROC_DIR = os.environ.get("PROMETHEUS_MULTIPROC_DIR")
if MULTIPROC_DIR:
    os.makedirs(MULTIPROC_DIR, exist_ok=True)

from prometheus_client import (  # noqa: E402 - the directory must exist before metrics are created
    CONTENT_TYPE_LATEST,
    REGISTRY,
    CollectorRegistry,
    Counter,
    Histogram,
    generate_latest,
    multiprocess,
)

REQUEST_COUNT = Counter(
    "sentinelstack_http_requests_total", "HTTP requests", ["method", "endpoint", "status"]
)
REQUEST_LATENCY = Histogram(
    "sentinelstack_http_request_duration_seconds", "Request latency", ["endpoint"]
)
SECURITY_EVENTS = Counter(
    "sentinelstack_security_events_total", "Security events detected", ["event_type", "severity"]
)
ALERTS_SENT = Counter(
    "sentinelstack_alerts_total", "Security alerts raised", ["channel", "result"]
)


def init_metrics(app):
    @app.before_request
    def _start_timer():
        g._start = time.perf_counter()

    @app.after_request
    def _record(response):
        endpoint = request.url_rule.rule if request.url_rule else "unmatched"
        if endpoint != "/metrics":
            REQUEST_COUNT.labels(request.method, endpoint, response.status_code).inc()
            if hasattr(g, "_start"):
                REQUEST_LATENCY.labels(endpoint).observe(time.perf_counter() - g._start)
        return response

    @app.route("/metrics")
    def metrics():
        return Response(generate_latest(_registry()), mimetype=CONTENT_TYPE_LATEST)


def _registry():
    """Aggregate all gunicorn workers in multiprocess mode, else use the default registry."""
    if not MULTIPROC_DIR:
        return REGISTRY
    registry = CollectorRegistry()
    multiprocess.MultiProcessCollector(registry)
    return registry
