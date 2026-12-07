"""
Security utilities for CyberGuard.

Provides:
- HTTP security headers (strict CSP without 'unsafe-inline', X-Frame-Options, etc.)
- Session-based CSRF token generation and validation
- Authentication decorator (@login_required)
- Rate limiter instance (Flask-Limiter)
"""

import hmac
import os
import secrets
from functools import wraps
from flask import Response, jsonify, redirect, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=os.environ.get("RATELIMIT_STORAGE_URI", "memory://"),
    default_limits=[],
)


def get_csrf_token() -> str:
    """Return the current session's CSRF token, creating one if absent."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def validate_csrf_token() -> bool:
    """Validate the CSRF token sent via header or form against the session token."""
    expected = session.get("csrf_token")
    if not expected:
        return False

    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    if not provided:
        return False

    return hmac.compare_digest(str(expected), str(provided))


def csrf_protected(view_func):
    """Decorator to enforce CSRF validation on state-changing API endpoints."""
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not validate_csrf_token():
            return jsonify({"error": "Invalid or missing CSRF token."}), 403
        return view_func(*args, **kwargs)
    return wrapped


def login_required(view_func):
    """Require an authenticated user session for protected actions."""
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required. Please log in."}), 401
            return redirect(url_for("main.login_page"))
        return view_func(*args, **kwargs)
    return wrapped


def apply_security_headers(response: Response) -> Response:
    """Attach defensive HTTP security headers to every response."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' https://cdn.jsdelivr.net https://unpkg.com; "
        "style-src 'self' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self';"
    )
    return response
