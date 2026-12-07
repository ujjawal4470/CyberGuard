"""Integration tests for CyberGuard Flask routes, SQLite persistence, and security headers."""

import re
import pytest
from app import create_app


@pytest.fixture
def client(tmp_path):
    db_file = tmp_path / "test_cyberguard.db"
    app = create_app({
        "TESTING": True,
        "DATABASE": str(db_file),
        "SECRET_KEY": "test-secret-key",
    })
    with app.test_client() as test_client:
        yield test_client


def _extract_csrf(html: str) -> str:
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert match, "CSRF meta tag not found in HTML"
    return match.group(1)


def _register_and_login(client, csrf: str, username: str = "admin_user", password: str = "StrongPass!99"):
    resp = client.post(
        "/register",
        data={"username": username, "password": password, "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 302


def test_pages_render_with_security_headers(client):
    for path in ["/", "/phishing", "/password", "/awareness", "/login", "/register"]:
        resp = client.get(path)
        assert resp.status_code == 200
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert "Content-Security-Policy" in resp.headers

    # /history requires login: redirects when unauthenticated, 200 when logged in
    unauth_hist = client.get("/history")
    assert unauth_hist.status_code == 302
    csrf = _extract_csrf(client.get("/").get_data(as_text=True))
    _register_and_login(client, csrf, username="page_tester")
    auth_hist = client.get("/history")
    assert auth_hist.status_code == 200
    assert "Content-Security-Policy" in auth_hist.headers


def test_csrf_required_on_scan_endpoint(client):
    resp = client.post("/api/scan-url", json={"url": "https://example.com"})
    assert resp.status_code == 403


def test_scan_url_saves_to_sqlite_and_updates_stats_and_history(client):
    home = client.get("/")
    csrf = _extract_csrf(home.get_data(as_text=True))
    _register_and_login(client, csrf)

    scan_resp = client.post(
        "/api/scan-url",
        json={"url": "http://192.168.1.10/login/verify"},
        headers={"X-CSRF-Token": csrf},
    )
    assert scan_resp.status_code == 200
    data = scan_resp.get_json()
    assert data["risk_level"] == "High"
    assert "id" in data

    stats_resp = client.get("/api/stats")
    stats = stats_resp.get_json()
    assert stats["total_scans"] == 1
    assert stats["high_count"] == 1
    assert stats["suspicious_count"] == 1

    hist_resp = client.get("/api/history?risk_level=High")
    scans = hist_resp.get_json()["scans"]
    assert len(scans) == 1
    assert scans[0]["domain"] == "192.168.1.10"

    del_resp = client.delete(f"/api/history/{data['id']}", headers={"X-CSRF-Token": csrf})
    assert del_resp.status_code == 200

    empty_stats = client.get("/api/stats").get_json()
    assert empty_stats["total_scans"] == 0


def test_clear_all_history_and_invalid_input(client):
    home = client.get("/")
    csrf = _extract_csrf(home.get_data(as_text=True))
    _register_and_login(client, csrf, username="clear_user")

    bad = client.post(
        "/api/scan-url",
        json={"url": "javascript:alert(1)"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad.status_code == 400

    client.post(
        "/api/scan-url",
        json={"url": "https://example.org"},
        headers={"X-CSRF-Token": csrf},
    )
    clear = client.delete("/api/history", headers={"X-CSRF-Token": csrf})
    assert clear.status_code == 200
    assert clear.get_json()["deleted"] == 1


def test_method_not_allowed_and_like_wildcard_escaping(client):
    resp_405 = client.get("/api/scan-url")
    assert resp_405.status_code == 405
    assert resp_405.get_json() == {"error": "Method not allowed."}

    home = client.get("/")
    csrf = _extract_csrf(home.get_data(as_text=True))
    _register_and_login(client, csrf, username="wildcard_user")
    client.post(
        "/api/scan-url",
        json={"url": "https://example.com"},
        headers={"X-CSRF-Token": csrf},
    )

    wildcard_search = client.get("/api/history?search=%25")
    assert wildcard_search.status_code == 200
    assert wildcard_search.get_json()["scans"] == []

