"""Security verification tests for CyberGuard (SQLi, XSS, CSRF, Session, Headers, Password Privacy)."""

import os
import re
import pytest
from app import create_app


@pytest.fixture
def sec_client(tmp_path):
    db_file = tmp_path / "sec_test.db"
    app = create_app({
        "TESTING": True,
        "DATABASE": str(db_file),
        "SECRET_KEY": "security-test-secret",
    })
    with app.test_client() as client:
        yield app, client


def _get_csrf(client) -> str:
    html = client.get("/").get_data(as_text=True)
    match = re.search(r'name="csrf-token" content="([^"]+)"', html)
    assert match
    return match.group(1)


def test_debug_disabled_and_secure_session_defaults(sec_client):
    app, client = sec_client
    assert app.debug is False
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"

    csp = client.get("/").headers.get("Content-Security-Policy", "")
    assert "'unsafe-inline'" not in csp
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp


def test_csrf_enforced_on_all_state_changing_endpoints(sec_client):
    _, client = sec_client
    assert client.post("/api/scan-url", json={"url": "https://example.com"}).status_code == 403
    assert client.post("/register", data={"username": "tester1", "password": "Password123!"}).status_code == 403
    assert client.post("/login", data={"username": "tester1", "password": "Password123!"}).status_code == 403
    assert client.post("/logout").status_code == 403

    csrf = _get_csrf(client)
    client.post(
        "/register",
        data={"username": "csrf_tester", "password": "Password123!", "csrf_token": csrf},
    )
    assert client.delete("/api/history/1").status_code == 403
    assert client.delete("/api/history").status_code == 403

    # Wrong token must also be rejected
    assert client.post(
        "/api/scan-url",
        json={"url": "https://example.com"},
        headers={"X-CSRF-Token": "wrong-token"},
    ).status_code == 403


def test_authentication_flow_and_protected_delete_endpoints(sec_client):
    _, client = sec_client
    csrf = _get_csrf(client)

    # Unauthenticated /history and DELETE must be blocked
    assert client.get("/history").status_code == 302
    assert client.get("/api/history").status_code == 401
    assert client.delete("/api/history/1", headers={"X-CSRF-Token": csrf}).status_code == 401
    assert client.delete("/api/history", headers={"X-CSRF-Token": csrf}).status_code == 401

    # Invalid registrations must be rejected (bad username, short password)
    bad_user = client.post(
        "/register",
        data={"username": "a!", "password": "MySecurePassword!1", "csrf_token": csrf},
    )
    assert bad_user.status_code == 400

    short_pw = client.post(
        "/register",
        data={"username": "valid_user", "password": "short", "csrf_token": csrf},
    )
    assert short_pw.status_code == 400

    # Register valid user
    reg = client.post(
        "/register",
        data={"username": "alice_sec", "password": "MySecurePassword!1", "csrf_token": csrf},
    )
    assert reg.status_code == 302

    # Duplicate username must be rejected with 409
    dup_user = client.post(
        "/register",
        data={"username": "alice_sec", "password": "MySecurePassword!1", "csrf_token": csrf},
    )
    assert dup_user.status_code == 409

    # Logout
    out = client.post("/logout", data={"csrf_token": csrf})
    assert out.status_code == 302
    assert client.delete("/api/history", headers={"X-CSRF-Token": csrf}).status_code == 401

    # Wrong password rejected
    bad_login = client.post(
        "/login",
        data={"username": "alice_sec", "password": "WrongPassword", "csrf_token": csrf},
    )
    assert bad_login.status_code == 401

    # Valid login succeeds and unlocks DELETE
    good_login = client.post(
        "/login",
        data={"username": "alice_sec", "password": "MySecurePassword!1", "csrf_token": csrf},
    )
    assert good_login.status_code == 302
    assert client.delete("/api/history", headers={"X-CSRF-Token": csrf}).status_code == 200


def test_rate_limiting_returns_429_json(sec_client):
    _, client = sec_client
    csrf = _get_csrf(client)
    statuses = []
    for _ in range(21):
        resp = client.post(
            "/api/scan-url",
            json={"url": "https://example.com"},
            headers={"X-CSRF-Token": csrf},
        )
        statuses.append(resp.status_code)

    assert statuses[:20] == [200] * 20
    assert statuses[20] == 429


def test_sql_injection_payload_handled_safely(sec_client):
    _, client = sec_client
    csrf = _get_csrf(client)
    client.post(
        "/register",
        data={"username": "sqli_tester", "password": "MySecurePassword!1", "csrf_token": csrf},
    )
    sqli_url = "https://example.com/?id=1';DROP/**/TABLE/**/url_scans;--"
    resp = client.post(
        "/api/scan-url",
        json={"url": sqli_url},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 200

    # Confirm the url_scans table still exists and holds exactly 1 row
    all_rows = client.get("/api/history").get_json()["scans"]
    assert len(all_rows) == 1

    search_resp = client.get("/api/history?search=' OR 1=1 --")
    assert search_resp.status_code == 200
    assert search_resp.get_json()["scans"] == []


def test_cross_user_scan_history_isolation_and_idor(sec_client):
    _, client = sec_client
    csrf = _get_csrf(client)

    # User A registers and creates a scan
    client.post(
        "/register",
        data={"username": "user_alpha", "password": "PasswordAlpha!1", "csrf_token": csrf},
    )
    scan_a = client.post(
        "/api/scan-url",
        json={"url": "https://alpha-private.example.com"},
        headers={"X-CSRF-Token": csrf},
    ).get_json()
    scan_a_id = scan_a["id"]
    client.post("/logout", data={"csrf_token": csrf})

    # User B registers and tries to read or delete User A's scan
    client.post(
        "/register",
        data={"username": "user_bravo", "password": "PasswordBravo!1", "csrf_token": csrf},
    )
    assert client.get("/api/history").get_json()["scans"] == []
    assert client.get("/api/stats").get_json()["total_scans"] == 0
    assert client.delete(f"/api/history/{scan_a_id}", headers={"X-CSRF-Token": csrf}).status_code == 404
    assert client.delete("/api/history", headers={"X-CSRF-Token": csrf}).get_json()["deleted"] == 0
    client.post("/logout", data={"csrf_token": csrf})

    # User A logs back in and still owns their scan
    client.post(
        "/login",
        data={"username": "user_alpha", "password": "PasswordAlpha!1", "csrf_token": csrf},
    )
    scans_a = client.get("/api/history").get_json()["scans"]
    assert len(scans_a) == 1
    assert scans_a[0]["id"] == scan_a_id


def test_xss_payload_is_escaped_in_ssr_html(sec_client):
    _, client = sec_client
    csrf = _get_csrf(client)
    xss_url = "https://example.com/?q=<script>alert(1)</script>"
    resp = client.post(
        "/api/scan-url",
        json={"url": xss_url},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 200

    html = client.get("/").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_oversized_payload_returns_413_json(sec_client):
    _, client = sec_client
    csrf = _get_csrf(client)
    big_body = '{"url": "' + ("a" * 20000) + '"}'
    resp = client.post(
        "/api/scan-url",
        data=big_body,
        content_type="application/json",
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 413
    assert resp.get_json() == {"error": "Request payload too large."}


def test_password_checker_has_no_network_or_storage_calls():
    js_path = os.path.join(os.path.dirname(__file__), "..", "app", "static", "js", "password.js")
    with open(js_path, "r", encoding="utf-8") as f:
        content = f.read()
    for forbidden in ["fetch(", "XMLHttpRequest", "localStorage", "sessionStorage", "navigator.sendBeacon"]:
        assert forbidden not in content
