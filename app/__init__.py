"""SentinelStack - secure Flask application used as the workload of the DevSecOps platform."""
import logging
import time

from flask import Flask, jsonify, render_template, request

from .config import Config
from .extensions import csrf, db, login_manager
from .metrics import init_metrics
from .security import init_security


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    init_metrics(app)
    init_security(app)

    from . import api, auth, main

    app.register_blueprint(auth.bp)
    app.register_blueprint(main.bp)
    app.register_blueprint(api.bp)

    @app.context_processor
    def inject_globals():
        return {"app_env": app.config["APP_ENV"], "app_version": app.config["APP_VERSION"]}

    _register_error_handlers(app)

    with app.app_context():
        _create_schema_with_retry(app)
        # gunicorn --preload runs this once in the master; drop pooled connections so forked
        # workers open their own MySQL sockets instead of sharing the parent's.
        # (Not for SQLite: disposing would discard an in-memory test database.)
        if db.engine.url.get_backend_name() != "sqlite":
            db.engine.dispose()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    return app


def _create_schema_with_retry(app, attempts=30, delay=2):
    """Create tables, waiting for the database if it is still starting (e.g. MySQL's first boot)."""
    from sqlalchemy.exc import OperationalError

    for attempt in range(1, attempts + 1):
        try:
            db.create_all()
            return
        except OperationalError:
            if attempt == attempts:
                raise
            app.logger.warning("Database not ready (attempt %d/%d), retrying in %ds", attempt, attempts, delay)
            time.sleep(delay)


def _register_error_handlers(app):
    def wants_json():
        return request.path.startswith("/api/")

    @app.errorhandler(403)
    def forbidden(err):
        if wants_json():
            return jsonify({"error": "forbidden", "detail": err.description}), 403
        return render_template("error.html", code=403, message=err.description), 403

    @app.errorhandler(404)
    def not_found(err):
        if wants_json():
            return jsonify({"error": "not found"}), 404
        return render_template("error.html", code=404, message="Page not found."), 404

    @app.errorhandler(500)
    def server_error(err):
        app.logger.exception("Unhandled error")
        if wants_json():
            return jsonify({"error": "internal error"}), 500
        return render_template("error.html", code=500, message="Something went wrong."), 500
