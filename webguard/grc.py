"""GRC helpers: 5x5 risk scoring, framework control mappings, and starter controls.

Framework references are provided as educational/project guidance mappings
and do not constitute formal certification or legal compliance advice.
"""
from datetime import datetime, timedelta

FRAMEWORKS = ["ISO 27001", "NIST CSF", "PCI DSS", "DPDP Act"]

TREATMENTS = ["Mitigate", "Accept", "Transfer", "Avoid"]
RISK_STATUSES = ["Open", "In Progress", "Mitigated", "Accepted", "Closed"]
POLICY_STATUSES = ["Draft", "In Review", "Approved", "Retired"]
CONTROL_STATUSES = ["Pass", "Partial", "Fail", "Untested"]
AUDIT_STATUSES = ["Planned", "In Progress", "Completed"]
INCIDENT_STATUSES = ["Open", "Investigating", "Contained", "Resolved"]
ROLES = ["Admin", "Risk Manager", "Auditor", "Viewer"]

# Keyword -> framework control mapping rules
CONTROL_RULES = [
    (
        ("https", "tls", "certificate", "strict-transport-security", "hsts", "mixed content"),
        {
            "ISO 27001": ["A.8.24", "A.8.20"],
            "NIST CSF": ["PR.DS-02"],
            "PCI DSS": ["4.2.1"],
            "DPDP Act": ["Sec 8(5)"],
        },
    ),
    (
        ("content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy"),
        {
            "ISO 27001": ["A.8.9", "A.8.26"],
            "NIST CSF": ["PR.PS-01"],
            "PCI DSS": ["6.4.1", "2.2.2"],
            "DPDP Act": ["Sec 8(4)"],
        },
    ),
    (
        ("cookie", "samesite", "httponly", "session"),
        {
            "ISO 27001": ["A.8.26", "A.8.28"],
            "NIST CSF": ["PR.AA-03"],
            "PCI DSS": ["6.2.4", "8.2.4"],
            "DPDP Act": ["Sec 8(5)"],
        },
    ),
    (
        ("cors", "origin"),
        {
            "ISO 27001": ["A.8.20", "A.8.26"],
            "NIST CSF": ["PR.IR-01"],
            "PCI DSS": ["6.4.1"],
            "DPDP Act": ["Sec 8(4)"],
        },
    ),
    (
        ("exposed", ".env", ".git", "server-status", "backup", "directory listing", "wp-config"),
        {
            "ISO 27001": ["A.8.9", "A.8.12"],
            "NIST CSF": ["PR.DS-01", "DE.CM-09"],
            "PCI DSS": ["2.2.2", "3.5.1"],
            "DPDP Act": ["Sec 8(5)", "Sec 8(6)"],
        },
    ),
    (
        ("software details", "server version", "generator", "powered-by", "robots", "openapi"),
        {
            "ISO 27001": ["A.8.9"],
            "NIST CSF": ["PR.PS-01"],
            "PCI DSS": ["2.2.1"],
            "DPDP Act": ["Sec 8(4)"],
        },
    ),
    (
        ("sri", "integrity", "script", "form over http", "dependency"),
        {
            "ISO 27001": ["A.8.28", "A.5.21"],
            "NIST CSF": ["GV.SC-06", "PR.DS-02"],
            "PCI DSS": ["6.4.3", "6.3.2"],
            "DPDP Act": ["Sec 8(5)"],
        },
    ),
]

STARTER_CONTROLS = [
    ("ISO-A.8.24", "Encrypt data in transit (HTTPS / TLS 1.2+)", "ISO 27001", "Enforce HTTPS with valid TLS certificates and HSTS.", "Platform Lead", "Pass"),
    ("ISO-A.8.9", "Hardened web server & dotfile configuration", "ISO 27001", "Block .env/.git/backup files, disable directory listings, hide versions.", "SecOps", "Partial"),
    ("ISO-A.8.26", "Application security headers & CSP", "ISO 27001", "Send CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy.", "Web Engineering", "Partial"),
    ("NIST-PR.DS-02", "Data-in-transit confidentiality protection", "NIST CSF", "Ensure forms, scripts, and APIs transmit over TLS.", "Platform Lead", "Pass"),
    ("NIST-PR.PS-01", "Baseline configuration management", "NIST CSF", "Maintain documented secure HTTP and server configurations.", "SecOps", "Partial"),
    ("NIST-DE.CM-09", "Continuous exposure monitoring", "NIST CSF", "Run scheduled passive scans and review findings promptly.", "Risk Manager", "Untested"),
    ("PCI-4.2.1", "Strong cryptography for public networks", "PCI DSS", "Disable outdated TLS 1.0/1.1 and renew certs before expiry.", "Platform Lead", "Pass"),
    ("PCI-6.4.1", "Public-facing web application protection", "PCI DSS", "Apply strict CORS allowlists, secure cookies, and browser headers.", "Web Engineering", "Partial"),
    ("DPDP-S8(5)", "Reasonable security safeguards", "DPDP Act", "Protect personal data against accidental exposure or leakage.", "DPO / Risk Team", "Partial"),
    ("DPDP-S8(6)", "Breach awareness & incident readiness", "DPDP Act", "Track security incidents, root causes, and corrective actions.", "Security Lead", "Untested"),
]


def calc_risk_score(likelihood, impact):
    """5x5 risk matrix scoring -> score (1..25) and level (Low/Medium/High)."""
    l_val = max(1, min(5, int(likelihood)))
    i_val = max(1, min(5, int(impact)))
    score = l_val * i_val
    if score >= 15:
        level = "High"
    elif score >= 6:
        level = "Medium"
    else:
        level = "Low"
    return l_val, i_val, score, level


def severity_to_li(severity):
    """Convert passive scanner finding severity to default likelihood & impact."""
    mapping = {
        "High": (4, 4),     # 16 -> High
        "Medium": (3, 3),   # 9 -> Medium
        "Low": (2, 2),      # 4 -> Low
        "Info": (1, 2),     # 2 -> Low
    }
    return mapping.get(severity, (2, 2))


def default_due_date(level):
    days = {"High": 14, "Medium": 30, "Low": 60}.get(level, 30)
    return (datetime.now() + timedelta(days=days)).strftime("%Y-%m-%d")


def map_finding_to_controls(title, category=""):
    """Return dict of framework -> list of control IDs matching the finding."""
    text = f"{title} {category}".lower()
    merged = {}
    for kws, mapping in CONTROL_RULES:
        if any(k in text for k in kws):
            for fw, codes in mapping.items():
                existing = merged.setdefault(fw, [])
                for code in codes:
                    if code not in existing:
                        existing.append(code)
    if not merged:
        merged = {
            "ISO 27001": ["A.8.9"],
            "NIST CSF": ["PR.PS-01"],
            "PCI DSS": ["2.2.2"],
            "DPDP Act": ["Sec 8(4)"],
        }
    return merged


def flatten_controls(ctrl_map):
    """Short pill labels like ['ISO 27001 A.8.24', 'NIST CSF PR.DS-02', ...]."""
    out = []
    for fw, codes in (ctrl_map or {}).items():
        for code in codes:
            out.append(f"{fw}: {code}")
    return out


def vendor_risk_from_score(score, data_access="Internal"):
    """Compute vendor risk rating from questionnaire score (0-100) and data sensitivity."""
    s = max(0, min(100, int(score)))
    if data_access == "PII" and s < 80:
        return "High"
    if s < 55:
        return "High"
    if s < 80 or data_access in ("Confidential", "PII"):
        return "Medium" if s < 90 else "Low"
    return "Low"


def is_overdue(due_date_str, status):
    if status in ("Mitigated", "Accepted", "Closed") or not due_date_str:
        return False
    try:
        due = datetime.strptime(due_date_str[:10], "%Y-%m-%d").date()
        return due < datetime.now().date()
    except ValueError:
        return False


# Demo starter records for GRC presentations (never overwrites existing data)
DEMO_POLICIES = [
    ("Web Application Security Policy", "1.2", "Application Security", "CISO / Security Lead", "Approved",
     "All public web applications must enforce HTTPS/TLS 1.2+, CSP, HSTS, Secure/HttpOnly/SameSite cookies, and quarterly passive reviews."),
    ("Vulnerability & Patch Management Policy", "1.0", "Operations", "Platform Lead", "Approved",
     "High-risk findings must be remediated within 14 days, Medium within 30 days, and Low within 60 days. Track exceptions in the Risk Register."),
    ("Data Protection & Privacy Policy (DPDP)", "0.9", "Compliance", "DPO / Risk Team", "In Review",
     "Personal data collected via web forms must be encrypted in transit, minimized, and protected with documented incident response procedures."),
]

DEMO_AUDITS = [
    ("Q4 Public Web Baseline Audit", "Public web portals & APIs", "Internal Audit", "Completed", "2026-12-10",
     "Reviewed TLS posture, HTTP security headers, and dotfile blocking across 5 properties. 2 CSP gaps tracked in Risk Register."),
    ("Q1 PCI DSS v4.0.1 Readiness Review", "Payment-adjacent web apps", "External Assessor", "Planned", "2027-01-25",
     "Scheduled review of TLS configuration, client-side script SRI integrity, and security header baselines."),
]

DEMO_VENDORS = [
    ("CloudHost India Pvt Ltd", "Cloud Infrastructure", "Platform Lead", "PII", 88, "Active", "ISO 27001 certificate verified; TLS 1.3 enforced."),
    ("FastCDN Edge Services", "CDN / WAF", "SecOps", "Confidential", 76, "Active", "SOC 2 Type II reviewed; HSTS header rule pending rollout."),
    ("LegacyMail Relay Co", "Email Delivery", "IT Ops", "Internal", 48, "Review", "DMARC alignment missing; remediation plan requested."),
]

DEMO_INCIDENTS = [
    ("Exposed staging .env file detected", "High", "SecOps", "Resolved",
     "Missing dotfile deny rule on staging reverse proxy.", "Added Nginx location ~ /\\. deny rule, rotated staging secrets, and added scheduled scan."),
    ("Outdated TLS 1.1 enabled on legacy portal", "Medium", "Platform Lead", "Investigating",
     "Legacy load-balancer profile retained TLS 1.1 compatibility.", "Migrating clients to TLS 1.2/1.3 and scheduling retirement of legacy cipher suite."),
]
