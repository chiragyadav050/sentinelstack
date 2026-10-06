"""Request-level security: attack detection middleware and security headers."""
from flask import abort, request

from .detector import inspect_items
from .events import record_event

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    # Cross-origin isolation (OWASP ZAP rule 90004)
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
}

SKIP_PATHS = ("/static/", "/metrics", "/healthz")


def init_security(app):
    @app.before_request
    def detect_attacks():
        if request.path.startswith(SKIP_PATHS):
            return None
        items = list(request.args.items()) + list(request.form.items())
        if request.is_json:
            body = request.get_json(silent=True)
            if isinstance(body, dict):
                items += [(k, v) for k, v in body.items() if isinstance(v, (str, int, float))]
        detection = inspect_items(items)
        if detection:
            record_event(
                detection.attack_type,
                detection.severity,
                f"field={detection.field} payload={detection.sample}",
                username=request.form.get("username"),
                blocked=True,
            )
            abort(403, description=f"Request blocked by SentinelStack WAF ({detection.attack_type}).")
        return None

    @app.after_request
    def add_security_headers(response):
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        response.headers.pop("Server", None)
        return response
