"""
CyberGuard Flask Application Factory.
"""

import os
import secrets
from datetime import timedelta
from flask import Flask, jsonify, render_template, request, session
from .db import close_db, init_db
from .security import apply_security_headers, get_csrf_token, limiter


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the CyberGuard Flask application."""
    app = Flask(__name__, instance_relative_config=False)

    base_dir = os.path.abspath(os.path.join(app.root_path, ".."))
    default_db_path = os.path.join(base_dir, "database", "cyberguard.db")

    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=os.environ.get("DATABASE_PATH") or default_db_path,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=(
            bool(os.environ.get("RENDER"))
            or os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
        ),
        PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
        MAX_CONTENT_LENGTH=16 * 1024,  # 16 KB max request payload
    )

    if test_config is not None:
        app.config.update(test_config)

    # Initialize rate limiter
    limiter.init_app(app)

    # Register database teardown and initialize schema on startup
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()

    # Make CSRF token and current user available to all Jinja templates
    @app.context_processor
    def inject_security_context():
        user = None
        if session.get("user_id"):
            user = {"id": session.get("user_id"), "username": session.get("username")}
        return {"csrf_token": get_csrf_token(), "current_user": user}

    # Apply security headers to every HTTP response
    @app.after_request
    def set_security_headers(response):
        return apply_security_headers(response)

    # Register routes blueprint
    from .routes import main_bp
    app.register_blueprint(main_bp)

    # Safe error handlers (never expose internal stack traces)
    @app.errorhandler(400)
    def bad_request(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Bad request."}), 400
        return render_template("error.html", code=400, message="Bad request."), 400

    @app.errorhandler(404)
    def not_found(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Resource not found."}), 404
        return render_template("error.html", code=404, message="Page not found."), 404

    @app.errorhandler(405)
    def method_not_allowed(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Method not allowed."}), 405
        return render_template("error.html", code=405, message="Method not allowed."), 405

    @app.errorhandler(413)
    def payload_too_large(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Request payload too large."}), 413
        return render_template("error.html", code=413, message="Request payload too large."), 413

    @app.errorhandler(429)
    def rate_limit_exceeded(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Rate limit exceeded. Please try again later."}), 429
        return render_template("error.html", code=429, message="Too many requests. Please try again later."), 429

    @app.errorhandler(500)
    def internal_error(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "An internal server error occurred."}), 500
        return render_template("error.html", code=500, message="An internal error occurred."), 500

    return app

