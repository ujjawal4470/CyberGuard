"""
Database module for CyberGuard.

Uses Python's built-in sqlite3 module with parameterized queries
to prevent SQL injection vulnerabilities.
"""

import json
import os
import sqlite3
from flask import current_app, g


def get_db() -> sqlite3.Connection:
    """Return a per-request SQLite database connection."""
    if "db" not in g:
        db_path = current_app.config["DATABASE"]
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


def close_db(e=None) -> None:
    """Close the database connection at the end of the request."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    """Initialize the database tables and safely migrate existing schemas."""
    db = get_db()
    schema_path = os.path.join(current_app.root_path, "..", "database", "schema.sql")
    with open(schema_path, "r", encoding="utf-8") as f:
        db.executescript(f.read())

    # Non-destructive migration for existing url_scans tables missing user_id
    cols = {row["name"] for row in db.execute("PRAGMA table_info(url_scans)").fetchall()}
    if "user_id" not in cols:
        db.execute("ALTER TABLE url_scans ADD COLUMN user_id INTEGER")
    db.execute("CREATE INDEX IF NOT EXISTS idx_url_scans_user_id ON url_scans (user_id)")
    db.commit()


def _row_to_dict(row: sqlite3.Row) -> dict:
    """Convert a SQLite Row into a JSON-serializable dictionary."""
    findings = []
    try:
        findings = json.loads(row["findings_json"])
    except (ValueError, TypeError):
        findings = []

    return {
        "id": row["id"],
        "url": row["url"],
        "domain": row["domain"],
        "risk_score": row["risk_score"],
        "risk_level": row["risk_level"],
        "findings": findings,
        "scanned_at": str(row["scanned_at"]),
    }


def save_scan(
    url: str,
    domain: str,
    risk_score: int,
    risk_level: str,
    findings: list[dict],
    user_id: int | None = None,
) -> int:
    """Insert a new URL scan result into SQLite using a parameterized query."""
    db = get_db()
    cursor = db.execute(
        """
        INSERT INTO url_scans (url, domain, risk_score, risk_level, findings_json, user_id)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (url, domain, risk_score, risk_level, json.dumps(findings), user_id),
    )
    db.commit()
    return cursor.lastrowid


def get_all_scans(
    limit: int = 100,
    risk_level: str | None = None,
    search: str | None = None,
    user_id: int | None = None,
) -> list[dict]:
    """Fetch scan history scoped to user_id, ordered from newest to oldest."""
    db = get_db()
    query = "SELECT id, url, domain, risk_score, risk_level, findings_json, scanned_at FROM url_scans WHERE 1=1"
    params: list = []

    if user_id is not None:
        query += " AND user_id = ?"
        params.append(user_id)
    else:
        query += " AND user_id IS NULL"

    if risk_level in ("Low", "Medium", "High"):
        query += " AND risk_level = ?"
        params.append(risk_level)

    if search:
        escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query += " AND (url LIKE ? ESCAPE '\\' OR domain LIKE ? ESCAPE '\\')"
        like_term = f"%{escaped}%"
        params.extend([like_term, like_term])

    query += " ORDER BY scanned_at DESC, id DESC LIMIT ?"
    params.append(limit)

    rows = db.execute(query, params).fetchall()
    return [_row_to_dict(row) for row in rows]


def get_dashboard_stats(user_id: int | None = None) -> dict:
    """Compute real-time dashboard statistics scoped to the current user (or anonymous)."""
    db = get_db()
    where_clause = "WHERE user_id = ?" if user_id is not None else "WHERE user_id IS NULL"
    scope_params: tuple = (user_id,) if user_id is not None else ()

    counts = db.execute(
        f"""
        SELECT
            COUNT(*) AS total_scans,
            COALESCE(SUM(CASE WHEN risk_level = 'Low' THEN 1 ELSE 0 END), 0) AS low_count,
            COALESCE(SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END), 0) AS medium_count,
            COALESCE(SUM(CASE WHEN risk_level = 'High' THEN 1 ELSE 0 END), 0) AS high_count
        FROM url_scans
        {where_clause}
        """,
        scope_params,
    ).fetchone()

    total_scans = counts["total_scans"]
    low_count = counts["low_count"]
    medium_count = counts["medium_count"]
    high_count = counts["high_count"]
    suspicious_count = medium_count + high_count

    recent_rows = db.execute(
        f"""
        SELECT id, url, domain, risk_score, risk_level, findings_json, scanned_at
        FROM url_scans
        {where_clause}
        ORDER BY scanned_at DESC, id DESC
        LIMIT 5
        """,
        scope_params,
    ).fetchall()

    # Daily scan trend for the last 7 days with activity
    trend_rows = db.execute(
        f"""
        SELECT
            DATE(scanned_at) AS scan_date,
            COUNT(*) AS total,
            COALESCE(SUM(CASE WHEN risk_level IN ('Medium', 'High') THEN 1 ELSE 0 END), 0) AS suspicious
        FROM url_scans
        {where_clause}
        GROUP BY DATE(scanned_at)
        ORDER BY scan_date DESC
        LIMIT 7
        """,
        scope_params,
    ).fetchall()

    trend = [
        {
            "date": row["scan_date"],
            "total": row["total"],
            "suspicious": row["suspicious"],
        }
        for row in reversed(trend_rows)
    ]

    return {
        "total_scans": total_scans,
        "suspicious_count": suspicious_count,
        "safe_looking_count": low_count,
        "low_count": low_count,
        "medium_count": medium_count,
        "high_count": high_count,
        "recent_scans": [_row_to_dict(r) for r in recent_rows],
        "trend": trend,
    }


def delete_scan(scan_id: int, user_id: int) -> bool:
    """Delete a single scan record owned by user_id. Returns True if a row was deleted."""
    db = get_db()
    cursor = db.execute("DELETE FROM url_scans WHERE id = ? AND user_id = ?", (scan_id, user_id))
    db.commit()
    return cursor.rowcount > 0


def clear_all_scans(user_id: int) -> int:
    """Delete all scan records owned by user_id and return the number of removed rows."""
    db = get_db()
    cursor = db.execute("DELETE FROM url_scans WHERE user_id = ?", (user_id,))
    db.commit()
    return cursor.rowcount


def create_user(username: str, password_hash: str) -> int:
    """Create a new user account with a hashed password."""
    db = get_db()
    cursor = db.execute(
        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
        (username, password_hash),
    )
    db.commit()
    return cursor.lastrowid


def get_user_by_username(username: str) -> dict | None:
    """Fetch a user record by username using a parameterized query."""
    db = get_db()
    row = db.execute(
        "SELECT id, username, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    if row is None:
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "password_hash": row["password_hash"],
    }
