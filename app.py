"""RootHound IDS 2.0 application factory and local entry point."""

from __future__ import annotations

from typing import Any

from flask import Flask

from config import Config, STATIC_DIR, TEMPLATES_DIR, configure_logging
from database.db import DatabaseManager
from web.api import api_bp
from web.routes import web_bp
from web.security import apply_security_headers, get_csrf_token


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the RootHound IDS Flask application."""
    app = Flask(
        __name__,
        template_folder=str(TEMPLATES_DIR),
        static_folder=str(STATIC_DIR),
    )
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    configure_logging()

    db = DatabaseManager(app.config["DATABASE_PATH"])
    app.extensions["roothound_db"] = db

    app.register_blueprint(web_bp)
    app.register_blueprint(api_bp)

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "csrf_token": get_csrf_token,
            "app_name": app.config.get("APP_NAME", "RootHound IDS 2.0"),
            "app_version": app.config.get("APP_VERSION", "2.0.0"),
        }

    @app.after_request
    def set_security_headers(response):
        return apply_security_headers(response)

    return app


if __name__ == "__main__":  # pragma: no cover
    application = create_app()
    application.run(
        host=application.config["HOST"],
        port=application.config["PORT"],
        debug=False,
    )
