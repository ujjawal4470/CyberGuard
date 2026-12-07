"""
Flask routes for CyberGuard pages, authentication, and JSON APIs.
"""

import re
import sqlite3
from flask import Blueprint, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from .analyzer import analyze_url
from .db import (
    clear_all_scans,
    create_user,
    delete_scan,
    get_all_scans,
    get_dashboard_stats,
    get_user_by_username,
    save_scan,
)
from .security import csrf_protected, limiter, login_required, validate_csrf_token

main_bp = Blueprint("main", __name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")


# ---------------------------------------------------------------------------
# HTML Page Routes
# ---------------------------------------------------------------------------

@main_bp.route("/")
def index():
    """Render the main CyberGuard Dashboard & Overview homepage."""
    stats = get_dashboard_stats(user_id=session.get("user_id"))
    return render_template("index.html", active_page="dashboard", stats=stats)


@main_bp.route("/phishing")
def phishing_page():
    """Render the Phishing URL Detector page."""
    return render_template("phishing.html", active_page="phishing")


@main_bp.route("/password")
def password_page():
    """Render the client-side Password Strength Checker page."""
    return render_template("password.html", active_page="password")


@main_bp.route("/history")
@login_required
def history_page():
    """Render the Scan History management page (requires authentication)."""
    return render_template("history.html", active_page="history")


@main_bp.route("/awareness")
def awareness_page():
    """Render the Cybersecurity Awareness learning hub."""
    return render_template("awareness.html", active_page="awareness")


# ---------------------------------------------------------------------------
# Authentication Routes
# ---------------------------------------------------------------------------

@main_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def register_page():
    """Register a new CyberGuard account with a salted password hash."""
    if request.method == "GET":
        return render_template("register.html", active_page="auth", error=None)

    if not validate_csrf_token():
        return render_template("register.html", active_page="auth", error="Invalid or missing CSRF token."), 403

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    if not USERNAME_RE.match(username):
        return render_template(
            "register.html",
            active_page="auth",
            error="Username must be 3–30 characters (letters, numbers, underscores).",
        ), 400

    if len(password) < 8:
        return render_template(
            "register.html",
            active_page="auth",
            error="Password must be at least 8 characters long.",
        ), 400

    password_hash = generate_password_hash(password)
    try:
        user_id = create_user(username, password_hash)
    except sqlite3.IntegrityError:
        return render_template(
            "register.html",
            active_page="auth",
            error="That username is already taken.",
        ), 409

    session.permanent = True
    session["user_id"] = user_id
    session["username"] = username
    return redirect(url_for("main.index"))


@main_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login_page():
    """Authenticate an existing CyberGuard user."""
    if request.method == "GET":
        return render_template("login.html", active_page="auth", error=None)

    if not validate_csrf_token():
        return render_template("login.html", active_page="auth", error="Invalid or missing CSRF token."), 403

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    user = get_user_by_username(username)
    if not user or not check_password_hash(user["password_hash"], password):
        return render_template(
            "login.html",
            active_page="auth",
            error="Invalid username or password.",
        ), 401

    session.permanent = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    return redirect(url_for("main.index"))


@main_bp.route("/logout", methods=["POST"])
def logout_page():
    """Log out the current user safely with CSRF validation."""
    if not validate_csrf_token():
        return render_template("error.html", code=403, message="Invalid or missing CSRF token."), 403

    session.pop("user_id", None)
    session.pop("username", None)
    return redirect(url_for("main.index"))


# ---------------------------------------------------------------------------
# JSON API Routes
# ---------------------------------------------------------------------------

@main_bp.route("/api/stats", methods=["GET"])
def api_stats():
    """Return live dashboard statistics from SQLite scoped to the current user."""
    stats = get_dashboard_stats(user_id=session.get("user_id"))
    return jsonify(stats), 200


@main_bp.route("/api/scan-url", methods=["POST"])
@csrf_protected
@limiter.limit("20 per minute")
def api_scan_url():
    """Analyze a submitted URL using heuristics and store the result in SQLite."""
    data = request.get_json(silent=True)
    if not data or "url" not in data:
        return jsonify({"error": "Request must include a 'url' field in JSON."}), 400

    try:
        result = analyze_url(data["url"])
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    scan_id = save_scan(
        url=result["url"],
        domain=result["domain"],
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        findings=result["findings"],
        user_id=session.get("user_id"),
    )
    result["id"] = scan_id
    return jsonify(result), 200


@main_bp.route("/api/history", methods=["GET"])
@login_required
@limiter.limit("60 per minute")
def api_history():
    """Return stored URL scan history for the authenticated user."""
    risk_level = request.args.get("risk_level", "").strip()
    search = request.args.get("search", "").strip()[:200]

    if risk_level and risk_level not in ("Low", "Medium", "High"):
        return jsonify({"error": "Invalid risk_level filter."}), 400

    scans = get_all_scans(
        limit=100,
        risk_level=risk_level or None,
        search=search or None,
        user_id=session.get("user_id"),
    )
    return jsonify({"scans": scans}), 200


@main_bp.route("/api/history/<int:scan_id>", methods=["DELETE"])
@login_required
@csrf_protected
@limiter.limit("30 per minute")
def api_delete_scan(scan_id: int):
    """Delete a single scan record owned by the authenticated user."""
    deleted = delete_scan(scan_id, user_id=session["user_id"])
    if not deleted:
        return jsonify({"error": "Scan record not found."}), 404
    return jsonify({"message": "Scan record deleted.", "id": scan_id}), 200


@main_bp.route("/api/history", methods=["DELETE"])
@login_required
@csrf_protected
@limiter.limit("10 per minute")
def api_clear_history():
    """Delete all scan records owned by the authenticated user."""
    count = clear_all_scans(user_id=session["user_id"])
    return jsonify({"message": f"Cleared {count} scan record(s).", "deleted": count}), 200
