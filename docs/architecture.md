# CyberGuard Architecture & Viva Guide

## 1. System Architecture
CyberGuard follows a clean **MVC-inspired Flask architecture**:
- **Presentation Layer (`app/templates/`, `app/static/`)**: Responsive HTML5/CSS3 dark-navy SaaS UI with Chart.js for data visualization and vanilla JavaScript for async API calls and browser-only password analysis.
- **Application Layer (`app/routes.py`, `app/analyzer.py`, `app/security.py`)**: Flask Blueprint routes, heuristic URL scoring engine, CSRF validation, and HTTP security headers.
- **Data Layer (`app/db.py`, `database/schema.sql`)**: SQLite database using parameterized SQL queries (`?` placeholders).

## 2. Key Design Decisions
1. **Static Heuristic URL Analysis**: CyberGuard never makes outbound HTTP requests or DNS lookups for user-submitted URLs. This prevents SSRF (Server-Side Request Forgery) and ensures the server never executes malicious payloads.
2. **Client-Side Password Checking**: Password strength evaluation runs 100% in `password.js` inside the user's browser. Passwords are never transmitted over the network or stored in SQLite.
3. **Defense-in-Depth**:
   - **SQL Injection**: Prevented via parameterized queries in `app/db.py`.
   - **XSS**: Prevented via Jinja2 auto-escaping, `textContent` DOM updates in JavaScript, and a strict `Content-Security-Policy` header.
   - **CSRF**: Prevented via per-session cryptographic tokens checked on all `POST` and `DELETE` API routes.

