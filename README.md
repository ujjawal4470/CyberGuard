# CyberGuard – Cybersecurity Threat Detection Platform

**CyberGuard** is a full-stack cybersecurity web application built with **Python Flask**, **SQLite**, **HTML5/CSS3**, **JavaScript**, and **Chart.js**. Designed as a clean, beginner-friendly cybersecurity portfolio and college major project, it provides static heuristic phishing URL detection, privacy-first browser-only password strength analysis, authenticated per-user scan history, real-time threat telemetry, and a cybersecurity awareness hub.

---

## Features

- **Threat Dashboard (`/`)**: Live KPI counters (Total URLs, Suspicious URLs, Safe-Looking URLs, High-Risk Alerts), Chart.js visualizations (Risk Distribution & Daily Scan Activity), Quick URL Scanner, and recent scan history—backed by real SQLite data.
- **Phishing URL Detector (`/phishing`)**: Analyzes URLs using Python security heuristics (HTTPS usage, raw IP hosts, URL length, excessive subdomains, brand impersonation, `@` symbols, `//` path redirects, multiple hyphens, Punycode `xn--`, phishing keywords, high-risk TLDs, and URL shorteners). **Never visits, fetches, or executes submitted URLs.**
- **Password Strength Checker (`/password`)**: Evaluates length, character diversity, entropy bits, and common weak patterns (dictionary words, keyboard walks, repeated characters). **Runs 100% in the browser—passwords are never sent to the server, logged, or saved.**
- **Authenticated Scan History (`/history`)**: Protected by user authentication (`/register`, `/login`, `/logout`). Each user can only search, filter, and delete their own SQLite-stored scan records.
- **Cybersecurity Awareness (`/awareness`)**: Educational modules covering phishing red flags, password hygiene, safe browsing, and OWASP web security fundamentals.

---

## Technology Stack

- **Frontend:** HTML5, CSS3, Vanilla JavaScript, Lucide Icons, Chart.js
- **Backend:** Python 3, Flask 3.1, Flask-Limiter 3.10, Gunicorn 23.0
- **Database:** SQLite (`sqlite3` with parameterized SQL queries)
- **Testing:** Pytest (`pytest`)
- **Deployment Config:** Render (`Procfile`, `render.yaml`)

---

## Architecture Overview

CyberGuard follows Flask's **Application Factory** pattern (`create_app` in `app/__init__.py`) with modular separation of concerns:

```text
CyberGuard/
├── app/
│   ├── __init__.py          # Flask app factory, session config, security headers, error handlers
│   ├── analyzer.py          # Static heuristic phishing URL analysis engine (no network calls)
│   ├── db.py                # SQLite connection, schema migration & parameterized queries
│   ├── routes.py            # Page routes, auth routes (/login, /register, /logout), & JSON APIs
│   ├── security.py          # CSRF validation, @login_required, strict CSP, & Flask-Limiter
│   ├── static/
│   │   ├── css/style.css    # Dark-navy SaaS stylesheet & CSP-safe utility classes
│   │   └── js/              # main.js, dashboard.js, phishing.js, password.js, history.js
│   └── templates/           # Jinja2 templates (base, index, phishing, password, history, awareness, login, register, error)
├── database/
│   └── schema.sql           # SQLite table & index definitions (auto-initialized on startup)
├── docs/
│   └── architecture.md      # Architecture & viva/interview guide
├── tests/
│   ├── test_analyzer.py     # Unit tests for URL heuristics
│   ├── test_routes.py       # Integration tests for routes, SQLite CRUD, & filtering
│   └── test_security.py     # Security tests (CSRF, CSP, Auth/IDOR, Rate Limiting, SQLi, XSS, 413, Password Privacy)
├── .env.example             # Optional environment variable template
├── .gitignore               # Excludes venv/, .env, __pycache__/, .pytest_cache/, *.log, *.db
├── Procfile                 # Gunicorn startup command for Render
├── pytest.ini               # Pytest configuration
├── render.yaml              # Render deployment blueprint
├── requirements.txt         # Python dependencies
└── run.py                   # Local entry point (defaults to 127.0.0.1:5050 with port fallback)
```

On a fresh clone, `create_app()` automatically initializes `database/cyberguard.db` from `database/schema.sql`.

---

## Installation Instructions

1. **Clone the repository:**
   ```bash
   git clone <your-github-repo-url>
   cd CyberGuard
   ```
2. **Create and activate a Python virtual environment:**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```
3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

---

## How to Run Locally

1. **Start the Flask server:**
   *(Defaults to `127.0.0.1:5050` to avoid macOS AirPlay Receiver on port `5000`, with automatic fallback to `5051–5059` if `5050` is busy.)*
   ```bash
   ./venv/bin/python run.py
   ```
2. **Open in your browser:**
   Navigate to `http://127.0.0.1:5050`

---

## Testing Instructions

Run the complete automated test suite (`25` unit, integration, and security tests):
```bash
./venv/bin/pytest -v
```

Verify dependency integrity:
```bash
./venv/bin/python -m pip check
```

---

## Security Features

- **SQL Injection Prevention:** All SQLite queries in `app/db.py` use parameterized `?` placeholders (plus `ESCAPE '\'` for `LIKE` searches).
- **XSS & Strict CSP:** Jinja2 auto-escaping, `textContent` DOM updates in JavaScript, and a strict `Content-Security-Policy` header with no `'unsafe-inline'` in `script-src` or `style-src`.
- **CSRF Protection:** Per-session cryptographic tokens (`secrets.token_hex(32)`) validated via `hmac.compare_digest` on all `POST` and `DELETE` endpoints.
- **Authentication & IDOR Prevention:** Salted password hashing (`werkzeug.security`), `@login_required` on `/history` and `/api/history*`, and user-scoped database queries (`WHERE user_id = ?`).
- **Rate Limiting:** `Flask-Limiter` protects `/api/scan-url`, `/api/history`, `/login`, and `/register` against abuse (`429` JSON on limit exceeded).
- **SSRF Prevention & Privacy:** `analyzer.py` never visits or executes submitted URLs; `password.js` evaluates passwords 100% in the browser.
- **Hardened Sessions & Payloads:** `HttpOnly`, `SameSite=Lax`, `Secure` (in production), 2-hour session lifetime, and a `16 KB` max request payload (`413` JSON).

---

## Known Limitations

- **Static Heuristics Only:** The Phishing URL Detector inspects URL syntax and structural patterns only. It does not perform live DNS lookups, WHOIS domain-age checks, SSL certificate inspection, or external threat-intelligence API queries.
- **Multi-Part Country TLDs:** Without an external Public Suffix List, domains like `sub.domain.co.uk` count 4 dot-separated parts and may trigger the excessive-subdomain heuristic.
- **Single-Node SQLite & In-Memory Rate Limiting:** SQLite and `memory://` rate-limit storage are suited for local and single-worker deployments. Multi-worker production deployments (e.g., multiple Gunicorn workers) should use PostgreSQL, set a persistent `SECRET_KEY`, and configure Redis-backed storage (`RATELIMIT_STORAGE_URI=redis://...`) for `Flask-Limiter`.
- **Ephemeral Filesystem on Render:** Render's default filesystem is ephemeral, so SQLite data (`database/cyberguard.db`) will **not** persist across redeployments or container restarts.

---

## Deploying to Render (Demo / Portfolio)

1. Push your repository to GitHub.
2. In Render, create a new **Web Service** connected to your GitHub repository (or deploy using [render.yaml](render.yaml)).
3. Configure the service settings:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn --workers 1 --bind 0.0.0.0:$PORT run:app`
   - **Environment Variables:**
     - `SECRET_KEY`: Auto-generated (`generateValue: true` in `render.yaml`)
     - `SESSION_COOKIE_SECURE`: `"true"`
4. On startup, Flask automatically initializes a fresh SQLite database from `database/schema.sql`. Because Render's default filesystem is ephemeral, treat the SQLite database on Render as demonstration-only (use a managed PostgreSQL database if persistent storage is needed).

---

## Screenshots

*(Capture screenshots of your running application into `docs/screenshots/` before pushing to GitHub.)*

- **Dashboard Overview:** `docs/screenshots/dashboard.png`
- **Phishing URL Detector:** `docs/screenshots/phishing-detector.png`
- **Password Strength Checker:** `docs/screenshots/password-checker.png`
- **Scan History:** `docs/screenshots/scan-history.png`
