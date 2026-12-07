# CyberGuard – Cybersecurity Threat Detection Platform

A full-stack cybersecurity web application built with **Python Flask**, **SQLite**, **HTML5/CSS3**, **Vanilla JavaScript**, and **Chart.js**. CyberGuard provides static heuristic phishing URL detection, privacy-first browser-only password strength analysis, authenticated per-user scan history, real-time threat telemetry, and a cybersecurity awareness hub.

**GitHub Repository:** [https://github.com/ujjawal4470/CyberGuard](https://github.com/ujjawal4470/CyberGuard)  
**Live Website (Render):** [https://cyberguard-platform.onrender.com](https://cyberguard-platform.onrender.com)

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.1.0-000000?style=for-the-badge&logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-3-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-ES6%2B-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![Chart.js](https://img.shields.io/badge/Chart.js-4.4-FF6384?style=for-the-badge&logo=chartdotjs&logoColor=white)
![Pytest](https://img.shields.io/badge/Pytest-25%20Passed-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white)
![Render](https://img.shields.io/badge/Render-Free%20Tier-46E3B7?style=for-the-badge&logo=render&logoColor=black)

---

## Features

- **Threat Dashboard (`/`)**
  - Live KPI counters (Total URLs Analyzed, Suspicious URLs, Safe-Looking URLs, High-Risk Alerts) backed by real SQLite data.
  - Interactive Chart.js visualizations (Risk Level Distribution doughnut chart and Daily Scan Activity bar chart).
  - Quick URL Threat Scan widget and 5 most recent scan records.
- **Phishing URL Detector (`/phishing`)**
  - Evaluates URL structure using Python security heuristics: HTTPS usage, raw IPv4/IPv6 hosts, unusual URL length, excessive subdomains, brand impersonation, `@` symbols, `//` path redirects, multiple hyphens, Punycode (`xn--`), phishing keywords, high-risk TLDs, and URL shorteners.
  - Displays a 0–100 risk score, risk level badge (`Low`, `Medium`, `High`), and itemized explanations for every triggered rule.
  - **Never visits, fetches, or executes submitted URLs.**
- **Password Strength Checker (`/password`)**
  - Evaluates password length, character diversity (uppercase, lowercase, numbers, symbols), entropy bits, and weak patterns (dictionary words, keyboard walks, repeated characters).
  - **Runs 100% in the browser** via JavaScript—passwords are never transmitted to the server, logged, or stored.
- **Authenticated Scan History (`/history`)**
  - Protected by user registration and login (`/register`, `/login`, `/logout`).
  - Users can search by URL/domain, filter by risk level (`Low`, `Medium`, `High`), and delete individual or all of their own scan records.
- **Cybersecurity Awareness Hub (`/awareness`)**
  - Educational cards covering phishing red flags, password security best practices, safe browsing habits, and OWASP web security fundamentals.

---

## Application Screenshots

### Dashboard Overview
![CyberGuard Threat Dashboard showing live KPI cards, Quick URL Scanner, and Chart.js threat visualizations](docs/screenshots/dashboard.png)

### Phishing URL Detector
![CyberGuard Phishing URL Detector displaying risk score meter, risk badge, and itemized heuristic findings](docs/screenshots/phishing-detector.png)

### Password Strength Checker
![CyberGuard browser-only Password Strength Checker showing entropy bits, complexity checklist, and weak pattern warnings](docs/screenshots/password-checker.png)

### Scan History
![CyberGuard authenticated Scan History table with search, risk-level filter, and delete actions](docs/screenshots/scan-history.png)

---

## System Architecture

CyberGuard uses Flask's **Application Factory** pattern (`create_app` in `app/__init__.py`) with modular separation of concerns:

```text
CyberGuard/
├── app/
│   ├── __init__.py          # App factory, session config, security headers, error handlers
│   ├── analyzer.py          # Static heuristic phishing URL engine (no outbound network calls)
│   ├── db.py                # SQLite connection, schema migration & parameterized queries
│   ├── routes.py            # Page routes, auth routes (/register, /login, /logout), & JSON APIs
│   ├── security.py          # CSRF validation, @login_required, strict CSP, & Flask-Limiter
│   ├── static/
│   │   ├── css/style.css    # Dark-navy SaaS stylesheet & CSP-safe utility classes
│   │   └── js/              # main.js, dashboard.js, phishing.js, password.js, history.js
│   └── templates/           # Jinja2 templates (base, index, phishing, password, history, awareness, login, register, error)
├── database/
│   └── schema.sql           # SQLite table & index definitions (auto-initialized on startup)
├── docs/
│   ├── architecture.md      # Architecture & viva/interview guide
│   └── screenshots/         # Application UI screenshots
├── tests/
│   ├── test_analyzer.py     # Unit tests for URL heuristics
│   ├── test_routes.py       # Integration tests for routes, SQLite CRUD, & filtering
│   └── test_security.py     # Security tests (CSRF, CSP, Auth/IDOR, Rate Limiting, SQLi, XSS, 413, Password Privacy)
├── .env.example             # Optional environment variable template
├── .gitignore               # Excludes venv/, .env, __pycache__/, .pytest_cache/, *.log, *.db
├── Procfile                 # Gunicorn startup command for Render
├── pytest.ini               # Pytest configuration
├── render.yaml              # Render free-tier Blueprint configuration
├── requirements.txt         # Python dependencies
└── run.py                   # Local entry point (defaults to 127.0.0.1:5050 with port fallback)
```

---

## Installation & Local Execution

1. **Clone the repository:**
   ```bash
   git clone https://github.com/ujjawal4470/CyberGuard.git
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

4. **Run the application locally:**
   *(Defaults to `127.0.0.1:5050` to avoid macOS AirPlay Receiver on port `5000`, with automatic fallback to `5051–5059` if `5050` is busy.)*
   ```bash
   ./venv/bin/python run.py
   ```

5. **Open in your browser:**
   Navigate to `http://127.0.0.1:5050`

---

## Testing

Run the full automated test suite (**25 tests passed** across unit, integration, and security suites):

```bash
./venv/bin/pytest -v
```

Verify dependency consistency:

```bash
./venv/bin/python -m pip check
```

---

## Security Features

- **SQL Injection Prevention:** All SQLite queries in `app/db.py` use parameterized `?` placeholders (with `ESCAPE '\'` for `LIKE` searches).
- **XSS & Strict CSP:** Jinja2 auto-escaping, `textContent` DOM updates in JavaScript, and a strict `Content-Security-Policy` header with no `'unsafe-inline'` in `script-src` or `style-src`.
- **CSRF Protection:** Per-session cryptographic tokens (`secrets.token_hex(32)`) validated via `hmac.compare_digest` on all `POST` and `DELETE` endpoints.
- **Authentication & IDOR Prevention:** Salted password hashing (`werkzeug.security`), `@login_required` on `/history` and `/api/history*`, and user-scoped database queries (`WHERE user_id = ?`).
- **Rate Limiting:** `Flask-Limiter` protects `/api/scan-url`, `/api/history`, `/login`, and `/register` against abuse (`429` JSON on limit exceeded).
- **SSRF Prevention & Privacy:** `analyzer.py` never visits or executes submitted URLs; `password.js` evaluates passwords 100% in the browser.
- **Hardened Sessions & Payloads:** `HttpOnly`, `SameSite=Lax`, `Secure` (in production), 2-hour session lifetime, `debug=False` by default, and a `16 KB` max request payload (`413` JSON).

---

## Deploying to Render (Free Tier)

1. Push your repository to GitHub.
2. In Render, create a new **Blueprint** or **Web Service** connected to `https://github.com/ujjawal4470/CyberGuard` (configured in [render.yaml](render.yaml)):
   - **Runtime:** `python` (`3.12.0`)
   - **Plan:** `free`
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn --workers 1 --bind 0.0.0.0:$PORT run:app`
   - **Environment Variables:** `SECRET_KEY` (`generateValue: true`), `SESSION_COOKIE_SECURE: "true"`

### Render Free-Tier & Known Limitations

- **Ephemeral Filesystem on Render:** Render's free-tier filesystem is **ephemeral**. While CyberGuard automatically initializes a fresh SQLite database (`database/cyberguard.db`) from `database/schema.sql` on startup, **all SQLite scan history and user accounts will be reset whenever the service redeploys, restarts, or spins down**. Treat the free-tier SQLite deployment as a demonstration/portfolio preview.
- **Single-Worker SQLite & In-Memory Rate Limiting:** Running 1 Gunicorn worker with `memory://` rate-limit storage avoids multi-process SQLite locking and split rate-limit counters. Scaling to multiple workers requires migrating to PostgreSQL and configuring Redis (`RATELIMIT_STORAGE_URI=redis://...`).
- **Static Heuristics Only:** The Phishing URL Detector inspects URL syntax and structural patterns without live DNS lookups, WHOIS domain-age checks, or external threat-intelligence feeds. A low score does not guarantee a URL is safe.
- **Multi-Part Country TLDs:** Without an external Public Suffix List, domains such as `sub.domain.co.uk` count 4 dot-separated parts and may trigger the excessive-subdomain heuristic.

---

## Future Improvements

- Migrate from SQLite to managed **PostgreSQL** for persistent production storage across deployments.
- Back `Flask-Limiter` with **Redis** (`RATELIMIT_STORAGE_URI=redis://...`) to support multi-worker Gunicorn scaling.
- Integrate a **Public Suffix List** (e.g., `publicsuffix2`) for more accurate domain vs. subdomain parsing on multi-part TLDs.
- Add optional offline/rate-limited threat-intelligence feeds (such as PhishTank or OpenPhish) while keeping user-submitted URLs unvisited.
- Add CSV/PDF export for authenticated scan history reports.
