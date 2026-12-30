# WebGuard v2.3

**WebGuard** is a lightweight, non-intrusive **Passive Web Security Scanner, Keyless OSINT Reconnaissance, DevSecOps Utility, and Integrated GRC (Governance, Risk & Compliance) Suite** built with Python, FastAPI, SQLite, ReportLab, and vanilla HTML/CSS/JS.

> Scan and assess only websites and domains you own or have explicit permission to test.

## Features

- **Passive Web Security Scanner (`scanner.py`)**
  - Overall **Low / Medium / High** risk classification (project-defined, not CVSS) with 0–100 score gauge
  - TLS protocol, cipher, certificate validity & expiry checks
  - HTTP security headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`)
  - Cookie flags (`Secure`, `HttpOnly`, `SameSite`), `Server` / `X-Powered-By` disclosure, CORS reflection & wildcard checks, mixed content, directory listing
  - Passive HTML discovery (links, missing SRI integrity attributes, HTTP forms, `/api/` references, meta generators)
  - 7 built-in + custom same-origin passive `GET` templates (`/.env`, `/.git/HEAD`, `/server-status`, `/wp-config.php.bak`, `/openapi.json`, `/.well-known/security.txt`, `/robots.txt`)
  - Bulk scanning (up to 10 URLs), recurring scheduled monitors, scan comparison (**New / Fixed / Unchanged**), and historical **Risk Score Trend SVG chart**
- **Authentication, RBAC & Tool Self-Protection (`auth.py`, `app.py`)**
  - First-time Admin account setup with `scrypt` salted password hashing & SHA-256 hashed server-side sessions (`HttpOnly; SameSite=Strict`)
  - 4-tier RBAC (`Viewer`, `Auditor`, `Risk Manager`, `Admin`)
  - Login rate limiting (5 failures / 5 min → 60s lockout, `HTTP 429`)
  - `Host` header allowlist, cross-origin `Origin` blocking, `X-CSRF-Token` validation, and defensive response headers
  - Verified SSRF guard checking `ipaddress.is_global` and pinning the socket IP on initial request **and every redirect hop** (blocking `file://`, loopback, RFC1918, and link-local metadata targets)
  - Append-only (through the app) **SHA-256 hash-chained audit log** with tamper verification & root-hash anchor export
- **Integrated GRC Governance Suite (`grc.py`)**
  - 5×5 Risk Register & Heat Map (`Likelihood × Impact`), treatments (`Mitigate`, `Accept`, `Transfer`, `Avoid`), due dates & overdue alerts
  - Direct **Scanner / ZAP → Risk Register** import with deduplication
  - Guidance control mapping across **ISO/IEC 27001:2022**, **NIST CSF 2.0**, **PCI DSS v4.0.1**, and **India DPDP Act 2023**
  - Policy management (+ acknowledgements), control testing & evidence (10 starter controls), audits, vendor risk scoring, and incident tracking
- **Keyless OSINT Recon & Google Dorks (`osint.py`)**
  - `crt.sh` Certificate Transparency subdomains & certs, `rdap.org` ownership (+ `whois` fallback), DNS + SPF/DMARC checks, optional passive `subfinder`/`amass` hooks
  - OWASP ZAP baseline `-J report.json` importer
  - 14 domain-scoped defensive search-audit queries (Google / Bing / DuckDuckGo manual links) + custom query builder
- **DevSecOps Utilities & Exports (`tools.py`)**
  - Safe read-only HTTP Inspector (`GET` / `HEAD` / `OPTIONS`)
  - Encoder/Decoder & read-only JWT viewer
  - Offline **CycloneDX 1.5 SBOM** generator, 6 masked secret hygiene rules, and opt-in **OSV.dev** free CVE lookup
  - CI/CD risk gate (`POST /api/ci/scan`) and exports: **PDF**, **Executive GRC Pack PDF**, **JSON**, **CSV**, **SARIF 2.1.0**

## Quick Start

Requires Python 3.10+.

```powershell
cd webguard
pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** and complete the one-time **Create Admin Account** setup (password ≥ 8 characters).

### Optional Environment Variables

| Variable | Purpose |
|---|---|
| `ALLOW_PRIVATE=1` | Allow scanning local lab targets (e.g., Juice Shop / DVWA). Never enable on a shared server. |
| `WG_ALLOWED_HOSTS` | Comma-separated allowed `Host` headers (default: `127.0.0.1:8000,localhost:8000,127.0.0.1,localhost,testserver`). |
| `WG_COOKIE_SECURE=1` | Set the `Secure` attribute on session cookies when behind HTTPS. |
| `WG_ALERT_WEBHOOK` | Optional HTTPS webhook URL for High-risk scheduled scan alerts. |

## Accuracy Evaluation

Run the controlled local fixture harness:

```powershell
python webguard/eval_accuracy.py
```

On the 3 included local test fixtures (`VulnerableApp`, `HardenedApp`, `Soft404App`), this reports `TP=18, FP=1, FN=0` (**Precision 94.74%, Recall 100.0%, F1 97.30%**). Note: automated passive checks do not replace manual penetration testing, authenticated DAST, or formal compliance audits.

## Documentation

See [WebGuard_Project_Report.pdf](./WebGuard_Project_Report.pdf) for the full technical report, architecture & ER diagrams, screenshots, tool comparison, and references.
