"""Prometheus metrics exposed at /metrics and scraped by Prometheus -> Grafana."""
import time

from flask import Response, g, request
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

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
        return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)
