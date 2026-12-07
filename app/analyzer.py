"""
Phishing URL Heuristic Analyzer for CyberGuard.

IMPORTANT SECURITY DESIGN:
This module inspects URL syntax and structural patterns ONLY.
It NEVER makes network requests, resolves DNS, visits, or executes submitted URLs.
"""

import ipaddress
import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "verify", "update", "secure", "account",
    "banking", "confirm", "suspended", "wallet", "password",
    "credential", "recover", "unlock", "billing", "invoice",
}

BRAND_KEYWORDS = {
    "paypal", "google", "microsoft", "apple", "amazon", "netflix",
    "instagram", "facebook", "linkedin", "chase", "wellsfargo",
    "dropbox", "github", "adobe", "icloud",
}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "mov", "work", "support",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy", "cutt.ly",
}

DISALLOWED_SCHEMES = ("javascript:", "data:", "vbscript:", "file:")

DISCLAIMER = (
    "Heuristic analysis inspects URL structure only and never visits or executes the link. "
    "A low score does not guarantee a URL is safe, and a high score does not prove it is malicious."
)


def _is_ip_address(hostname: str) -> bool:
    """Return True if the hostname is a raw IPv4 or IPv6 address."""
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _extract_registered_domain(hostname: str) -> str:
    """
    Approximate the primary domain (e.g. 'example.com' from 'login.example.com').
    This is a lightweight heuristic without external PSL dependencies.
    """
    parts = hostname.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return hostname


def analyze_url(raw_url: str) -> dict:
    """
    Analyze a URL string using cybersecurity heuristics and return a structured report.

    Raises:
        ValueError: If the URL is empty, too long, uses a dangerous scheme, or lacks a valid host.
    """
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a text string.")

    url = raw_url.strip()
    if not url:
        raise ValueError("Please enter a URL to analyze.")

    if any(ch.isspace() for ch in url):
        raise ValueError("Invalid URL: URLs cannot contain spaces.")

    if len(url) > 2048:
        raise ValueError("URL exceeds maximum allowed length of 2048 characters.")

    lowered = url.lower()
    if lowered.startswith(DISALLOWED_SCHEMES):
        raise ValueError("Unsafe URI scheme detected. Only HTTP/HTTPS web URLs are supported.")

    scheme_missing = False
    if "://" not in url:
        scheme_missing = True
        url_for_parsing = f"http://{url}"
    else:
        url_for_parsing = url

    parsed = urlparse(url_for_parsing)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http:// and https:// URLs can be analyzed.")

    hostname = (parsed.hostname or "").lower().strip(".")
    if not hostname or ("." not in hostname and not _is_ip_address(hostname) and hostname != "localhost"):
        raise ValueError("Invalid URL: could not extract a valid domain or IP host.")

    findings: list[dict] = []
    score = 0

    # 1. HTTPS usage check
    if scheme_missing:
        score += 10
        findings.append({
            "check": "Missing Protocol",
            "severity": "medium",
            "points": 10,
            "detail": "No protocol (http/https) was specified; defaulted to HTTP for inspection.",
        })
    elif parsed.scheme.lower() != "https":
        score += 15
        findings.append({
            "check": "Insecure HTTP Protocol",
            "severity": "medium",
            "points": 15,
            "detail": "URL uses unencrypted HTTP instead of HTTPS.",
        })
    else:
        findings.append({
            "check": "HTTPS Protocol",
            "severity": "safe",
            "points": 0,
            "detail": "URL uses HTTPS (note: phishing sites can also have HTTPS certificates).",
        })

    # 2. Raw IP address host check
    is_ip = _is_ip_address(hostname)
    if is_ip:
        score += 30
        findings.append({
            "check": "IP-Based Host",
            "severity": "high",
            "points": 30,
            "detail": f"Host '{hostname}' is a raw IP address rather than a domain name.",
        })

    # 3. Unusual URL length
    url_len = len(url)
    if url_len > 100:
        score += 15
        findings.append({
            "check": "Excessive URL Length",
            "severity": "medium",
            "points": 15,
            "detail": f"URL is {url_len} characters long (>100), which can hide the true destination.",
        })
    elif url_len > 75:
        score += 8
        findings.append({
            "check": "Long URL",
            "severity": "low",
            "points": 8,
            "detail": f"URL is {url_len} characters long (>75).",
        })

    # 4. Misleading or excessive subdomains & brand impersonation
    domain_parts = hostname.split(".")
    if not is_ip and len(domain_parts) >= 4:
        score += 20
        findings.append({
            "check": "Excessive Subdomains",
            "severity": "high",
            "points": 20,
            "detail": f"Domain has {len(domain_parts)} dot-separated levels, often used to mimic trusted domains.",
        })

    registered_domain = _extract_registered_domain(hostname)
    subdomain_and_path = f"{'.'.join(domain_parts[:-2])}.{parsed.path}".lower()
    impersonated_brands = [
        brand for brand in BRAND_KEYWORDS
        if brand in subdomain_and_path and brand not in registered_domain
    ]
    if impersonated_brands:
        score += 25
        findings.append({
            "check": "Potential Brand Impersonation",
            "severity": "high",
            "points": 25,
            "detail": (
                f"Brand keyword(s) ({', '.join(sorted(impersonated_brands))}) appear in the subdomain or path "
                f"while the primary domain is '{registered_domain}'."
            ),
        })

    # 5. Suspicious characters (@ symbol, // in path, hyphens, punycode)
    if "@" in parsed.netloc or "@" in url_for_parsing.split("?")[0]:
        score += 25
        findings.append({
            "check": "'@' Symbol in URL",
            "severity": "high",
            "points": 25,
            "detail": "Contains '@', which browsers interpret as userinfo to obscure the real host.",
        })

    if "//" in parsed.path:
        score += 10
        findings.append({
            "check": "Double Slash in Path",
            "severity": "medium",
            "points": 10,
            "detail": "Contains '//' inside the URL path, which can indicate redirect obfuscation.",
        })

    hyphen_count = hostname.count("-")
    if hyphen_count >= 3:
        score += 12
        findings.append({
            "check": "Multiple Hyphens in Domain",
            "severity": "medium",
            "points": 12,
            "detail": f"Domain contains {hyphen_count} hyphens, common in lookalike domains.",
        })

    if "xn--" in hostname:
        score += 20
        findings.append({
            "check": "Punycode / IDN Domain",
            "severity": "high",
            "points": 20,
            "detail": "Contains 'xn--' Punycode encoding, which can be used in homograph attacks.",
        })

    # 6. Suspicious keywords
    tokens = set(re.split(r"[^a-z0-9]+", lowered))
    matched_keywords = sorted(tokens.intersection(SUSPICIOUS_KEYWORDS))
    if len(matched_keywords) >= 2:
        score += 15
        findings.append({
            "check": "Multiple Phishing Keywords",
            "severity": "medium",
            "points": 15,
            "detail": f"Found sensitive keywords: {', '.join(matched_keywords[:5])}.",
        })
    elif len(matched_keywords) == 1:
        score += 7
        findings.append({
            "check": "Sensitive Keyword Detected",
            "severity": "low",
            "points": 7,
            "detail": f"Contains keyword '{matched_keywords[0]}' commonly seen in credential prompts.",
        })

    # 7. High-risk TLD check
    tld = domain_parts[-1] if not is_ip else ""
    if tld in SUSPICIOUS_TLDS:
        score += 12
        findings.append({
            "check": "High-Risk TLD",
            "severity": "medium",
            "points": 12,
            "detail": f"Top-level domain '.{tld}' is frequently abused in phishing campaigns.",
        })

    # 8. URL shortener check
    if hostname in URL_SHORTENERS or registered_domain in URL_SHORTENERS:
        score += 12
        findings.append({
            "check": "URL Shortener",
            "severity": "medium",
            "points": 12,
            "detail": "URL shorteners conceal the final destination address.",
        })

    risk_score = min(100, score)
    if risk_score >= 55:
        risk_level = "High"
    elif risk_score >= 25:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    if not any(f["points"] > 0 for f in findings):
        findings.append({
            "check": "Clean URL Structure",
            "severity": "safe",
            "points": 0,
            "detail": "No common structural phishing indicators were triggered.",
        })

    return {
        "url": url,
        "domain": hostname,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings": findings,
        "disclaimer": DISCLAIMER,
    }

