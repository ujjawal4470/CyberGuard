"""Unit tests for CyberGuard's heuristic phishing URL analyzer."""

import pytest
from app.analyzer import analyze_url


def test_safe_https_url():
    result = analyze_url("https://www.wikipedia.org/wiki/Cybersecurity")
    assert result["domain"] == "www.wikipedia.org"
    assert result["risk_level"] == "Low"
    assert result["risk_score"] < 25


def test_ip_based_host_flagged():
    result = analyze_url("http://192.168.1.50/login/verify")
    assert result["domain"] == "192.168.1.50"
    assert result["risk_score"] >= 55
    assert result["risk_level"] == "High"
    checks = [f["check"] for f in result["findings"]]
    assert "IP-Based Host" in checks


def test_brand_impersonation_and_suspicious_chars():
    result = analyze_url("http://paypal.com.verify-account.tk/signin@redirect//auth")
    assert result["risk_level"] == "High"
    checks = [f["check"] for f in result["findings"]]
    assert "Potential Brand Impersonation" in checks
    assert "High-Risk TLD" in checks


def test_punycode_and_shortener():
    puny = analyze_url("https://xn--pple-43d.com/login")
    assert any(f["check"] == "Punycode / IDN Domain" for f in puny["findings"])

    short = analyze_url("https://bit.ly/3xExample")
    assert any(f["check"] == "URL Shortener" for f in short["findings"])


@pytest.mark.parametrize("bad_url", [
    "",
    "   ",
    "https://example .com",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "file:///etc/passwd",
    "https://example.com/" + ("a" * 2050),
])
def test_invalid_or_dangerous_urls_rejected(bad_url):
    with pytest.raises(ValueError):
        analyze_url(bad_url)

