"""MITRE ATT&CK Enterprise mappings, Navigator layer export, and STIX summary helper.

Maps WebGuard's passive findings and OSINT capabilities to verified MITRE ATT&CK
Enterprise tactics and technique IDs for security research, triage, and reporting.
Official reference: https://attack.mitre.org/
"""
import json

TACTICS = [
    {"id": "TA0043", "name": "Reconnaissance", "url": "https://attack.mitre.org/tactics/TA0043/"},
    {"id": "TA0001", "name": "Initial Access", "url": "https://attack.mitre.org/tactics/TA0001/"},
    {"id": "TA0005", "name": "Defense Evasion", "url": "https://attack.mitre.org/tactics/TA0005/"},
    {"id": "TA0006", "name": "Credential Access", "url": "https://attack.mitre.org/tactics/TA0006/"},
    {"id": "TA0007", "name": "Discovery", "url": "https://attack.mitre.org/tactics/TA0007/"},
    {"id": "TA0009", "name": "Collection", "url": "https://attack.mitre.org/tactics/TA0009/"},
    {"id": "TA0010", "name": "Exfiltration", "url": "https://attack.mitre.org/tactics/TA0010/"},
]


def _tech_url(tid: str) -> str:
    return f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"


TECHNIQUES = {
    "T1592.002": {
        "id": "T1592.002",
        "name": "Gather Victim Host Information: Software",
        "tactic_id": "TA0043",
        "tactic_name": "Reconnaissance",
        "description": "Adversaries gather software product names and versions (web servers, frameworks, CMS generators) to find matching known vulnerabilities.",
        "detection": "WebGuard flags numeric Server headers, X-Powered-By headers, and HTML meta generator tags.",
        "mitigation": "Suppress version banners in reverse proxy / framework settings (M1016 / server hardening).",
    },
    "T1590.002": {
        "id": "T1590.002",
        "name": "Gather Victim Network Information: DNS",
        "tactic_id": "TA0043",
        "tactic_name": "Reconnaissance",
        "description": "Adversaries query DNS records (A, AAAA, MX, NS, TXT, CNAME, SOA) to map infrastructure and mail routing.",
        "detection": "WebGuard OSINT collects DNS records and verifies SPF/DMARC email protection.",
        "mitigation": "Minimize exposed internal hostnames in public DNS and enforce SPF/DMARC.",
    },
    "T1596.003": {
        "id": "T1596.003",
        "name": "Search Open Technical Databases: Digital Certificates",
        "tactic_id": "TA0043",
        "tactic_name": "Reconnaissance",
        "description": "Adversaries search Certificate Transparency (CT) logs like crt.sh to enumerate subdomains and certificate metadata.",
        "detection": "WebGuard OSINT queries crt.sh to surface publicly visible subdomains and certificates.",
        "mitigation": "Use wildcard certificates carefully and decommission unused staging/test subdomains.",
    },
    "T1593.002": {
        "id": "T1593.002",
        "name": "Search Open Websites/Domains: Search Engines",
        "tactic_id": "TA0043",
        "tactic_name": "Reconnaissance",
        "description": "Adversaries use search engine operators (dorks) to find accidentally indexed documents, portals, or debug pages.",
        "detection": "WebGuard generates domain-scoped self-audit queries for Google, Bing, and DuckDuckGo.",
        "mitigation": "Apply X-Robots-Tag: noindex, robots.txt, and authentication on non-public resources.",
    },
    "T1190": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "description": "Adversaries target weaknesses in internet-facing websites, APIs, missing browser protections (CSP), or vulnerable dependencies.",
        "detection": "WebGuard flags missing CSP, exposed OpenAPI specs, ZAP injection alerts, and OSV.dev CVE matches.",
        "mitigation": "Patch vulnerable packages, deploy strict CSP, validate inputs, and restrict public API exposure.",
    },
    "T1195.002": {
        "id": "T1195.002",
        "name": "Supply Chain Compromise: Software Supply Chain",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "description": "Adversaries tamper with third-party scripts or dependencies loaded by an application.",
        "detection": "WebGuard detects external <script> tags missing Subresource Integrity (SRI) and unpinned dependencies in SBOMs.",
        "mitigation": "Add SRI integrity= attributes to third-party scripts, pin versions, and scan SBOMs with OSV.dev.",
    },
    "T1562": {
        "id": "T1562",
        "name": "Impair Defenses",
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
        "description": "Missing or weakened browser security controls reduce defense-in-depth protections against MIME confusion, clickjacking, and leaks.",
        "detection": "WebGuard checks X-Content-Type-Options (nosniff), Referrer-Policy, Permissions-Policy, and X-Frame-Options.",
        "mitigation": "Enforce standardized baseline security headers across all responses.",
    },
    "T1552.001": {
        "id": "T1552.001",
        "name": "Unsecured Credentials: Credentials In Files",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "description": "Adversaries search for exposed configuration files, repository metadata, backups, or hardcoded tokens.",
        "detection": "WebGuard templates check /.env, /.git/HEAD, /wp-config.php.bak, and SBOM secret hygiene rules.",
        "mitigation": "Block dotfiles/backups on the web server, move secrets to env/vaults, and rotate exposed keys.",
    },
    "T1539": {
        "id": "T1539",
        "name": "Steal Web Session Cookie",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "description": "Cookies lacking Secure, HttpOnly, or SameSite flags increase exposure to theft via XSS, interception, or CSRF.",
        "detection": "WebGuard inspects Set-Cookie headers for Secure, HttpOnly, and SameSite attributes.",
        "mitigation": "Set Secure, HttpOnly, and SameSite=Lax/Strict on session cookies.",
    },
    "T1557": {
        "id": "T1557",
        "name": "Adversary-in-the-Middle",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "description": "Unencrypted HTTP, outdated TLS versions, invalid/expired certificates, or missing HSTS expose traffic to interception or downgrade.",
        "detection": "WebGuard checks HTTPS enforcement, TLS version (<1.2), certificate validity/expiry, HSTS, mixed content, and HTTP forms.",
        "mitigation": "Enforce HTTPS with TLS 1.2/1.3, valid certificates, and HSTS (includeSubDomains).",
    },
    "T1083": {
        "id": "T1083",
        "name": "File and Directory Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "description": "Adversaries enumerate server directories and status pages to locate sensitive files or internal endpoints.",
        "detection": "WebGuard flags 'Index of /' directory listings and exposed /server-status pages.",
        "mitigation": "Disable auto-indexing and restrict status endpoints to internal networks.",
    },
    "T1185": {
        "id": "T1185",
        "name": "Browser Session Hijacking",
        "tactic_id": "TA0009",
        "tactic_name": "Collection",
        "description": "Permissive CORS reflection with credentials or missing clickjacking protection can let malicious origins abuse authenticated browser sessions.",
        "detection": "WebGuard probes Origin reflection (with/without credentials), wildcard CORS, and X-Frame-Options / frame-ancestors.",
        "mitigation": "Use explicit CORS origin allowlists and set X-Frame-Options: DENY or CSP frame-ancestors.",
    },
    "T1040": {
        "id": "T1040",
        "name": "Network Sniffing",
        "tactic_id": "TA0010",
        "tactic_name": "Exfiltration",
        "description": "Sensitive traffic sent over plaintext HTTP or mixed-content subresources can be passively observed on the network.",
        "detection": "WebGuard flags plaintext HTTP pages, missing HSTS, mixed content, and forms submitting over HTTP.",
        "mitigation": "Migrate all endpoints, assets, and form actions to HTTPS with HSTS.",
    },
}

for _tid, _obj in TECHNIQUES.items():
    _obj["url"] = _tech_url(_tid)

# Keyword rules mapping WebGuard findings -> MITRE ATT&CK technique IDs
MITRE_RULES = [
    (("page served without https", "form submits over http", "mixed content", "strict-transport-security"), ["T1557", "T1040"]),
    (("certificate", "outdated tls", "tls protocol"), ["T1557"]),
    (("cookie", "samesite", "httponly"), ["T1539"]),
    (("cors",), ["T1185"]),
    (("x-frame-options", "frame-ancestors", "clickjacking"), ["T1185", "T1562"]),
    (("content-security-policy", "csp", "sql injection", "xss", "openapi", "cve", "actuator"), ["T1190"]),
    (("x-content-type-options", "referrer-policy", "permissions-policy"), ["T1562"]),
    ((".env", ".git/head", "wp-config", "secret", "password", "exposed file"), ["T1552.001"]),
    (("directory listing", "server-status"), ["T1083"]),
    (("software details", "generator", "server:", "x-powered-by"), ["T1592.002"]),
    (("sri", "integrity", "unpinned", "dependency"), ["T1195.002"]),
    (("robots.txt", "security.txt"), ["T1593.002"]),
]


def map_finding_to_mitre(title: str, category: str = "") -> list:
    """Return list of compact MITRE ATT&CK technique dicts matching a finding."""
    text = f"{title} {category}".lower()
    matched_ids = []
    for kws, tids in MITRE_RULES:
        if any(k in text for k in kws):
            for tid in tids:
                if tid not in matched_ids and tid in TECHNIQUES:
                    matched_ids.append(tid)
    if not matched_ids:
        matched_ids = ["T1190"]
    return [
        {
            "id": tid,
            "name": TECHNIQUES[tid]["name"],
            "tactic_id": TECHNIQUES[tid]["tactic_id"],
            "tactic_name": TECHNIQUES[tid]["tactic_name"],
            "url": TECHNIQUES[tid]["url"],
        }
        for tid in matched_ids
    ]


def summarize_mitre_matrix(scans: list, osint_count: int = 0) -> dict:
    """Aggregate technique hit counts and linked findings across saved scans."""
    counts = {tid: 0 for tid in TECHNIQUES}
    samples = {tid: [] for tid in TECHNIQUES}
    total_links = 0

    for s in scans:
        target = s.get("target", "")
        sid = s.get("id")
        for f in s.get("findings", []):
            mapped = f.get("mitre") or map_finding_to_mitre(f.get("title", ""), f.get("category", ""))
            for m in mapped:
                tid = m["id"]
                if tid not in counts:
                    continue
                counts[tid] += 1
                total_links += 1
                if len(samples[tid]) < 12:
                    samples[tid].append({
                        "scan_id": sid,
                        "target": target,
                        "title": f.get("title", ""),
                        "severity": f.get("severity", "Info"),
                    })

    # Reflect passive OSINT module coverage for reconnaissance techniques
    osint_used = {"T1590.002", "T1596.003", "T1593.002"}
    tactics_out = []
    hit_techs = 0
    for tac in TACTICS:
        techs = []
        for tid, info in TECHNIQUES.items():
            if info["tactic_id"] != tac["id"]:
                continue
            c = counts.get(tid, 0)
            if c > 0:
                hit_techs += 1
            techs.append({
                **info,
                "hits": c,
                "osint_active": bool(osint_count > 0 and tid in osint_used),
                "sample_count": len(samples[tid]),
            })
        tactics_out.append({
            **tac,
            "techniques": techs,
            "total_hits": sum(t["hits"] for t in techs),
        })

    return {
        "tactics_count": len(TACTICS),
        "techniques_total": len(TECHNIQUES),
        "techniques_hit": hit_techs,
        "total_links": total_links,
        "osint_count": osint_count,
        "tactics": tactics_out,
        "reference": "https://attack.mitre.org/",
    }


def get_technique_detail(tid: str, scans: list) -> dict:
    """Return full research context + matching WebGuard findings for one technique."""
    tid_norm = tid.strip().upper()
    if tid_norm not in TECHNIQUES:
        raise KeyError(f"Unknown technique ID: {tid_norm}")
    info = dict(TECHNIQUES[tid_norm])
    matches = []
    for s in scans:
        for f in s.get("findings", []):
            mapped = f.get("mitre") or map_finding_to_mitre(f.get("title", ""), f.get("category", ""))
            if any(m["id"] == tid_norm for m in mapped):
                matches.append({
                    "scan_id": s.get("id"),
                    "target": s.get("target", ""),
                    "at": s.get("at", ""),
                    "title": f.get("title", ""),
                    "severity": f.get("severity", "Info"),
                    "evidence": f.get("evidence", ""),
                })
    info["hits"] = len(matches)
    info["matches"] = matches[:30]
    return info


def export_navigator_layer(scans: list) -> dict:
    """Export MITRE ATT&CK Navigator Layer v4.5 JSON from WebGuard scan findings."""
    counts = {}
    comments = {}
    for s in scans:
        for f in s.get("findings", []):
            mapped = f.get("mitre") or map_finding_to_mitre(f.get("title", ""), f.get("category", ""))
            for m in mapped:
                tid = m["id"]
                counts[tid] = counts.get(tid, 0) + 1
                comments.setdefault(tid, set()).add(f"{f.get('severity', 'Info')}: {f.get('title', '')}")

    techniques_layer = []
    max_c = max(counts.values()) if counts else 1
    for tid, cnt in sorted(counts.items()):
        t_info = TECHNIQUES.get(tid, {})
        techniques_layer.append({
            "techniqueID": tid,
            "tactic": (t_info.get("tactic_name") or "").lower().replace(" ", "-"),
            "score": cnt,
            "color": "#e11d48" if cnt >= max(2, max_c * 0.66) else ("#f59e0b" if cnt >= 2 else "#4f46e5"),
            "comment": "; ".join(sorted(comments[tid])[:4]),
            "enabled": True,
        })

    return {
        "name": "WebGuard Passive Security Coverage",
        "versions": {"attack": "16", "navigator": "5.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Generated by WebGuard from passive web security findings and OSINT mappings.",
        "techniques": techniques_layer,
        "gradient": {
            "colors": ["#4f46e5", "#f59e0b", "#e11d48"],
            "minValue": 0,
            "maxValue": max(1, max_c),
        },
        "legendItems": [
            {"label": "1 hit", "color": "#4f46e5"},
            {"label": "Multiple hits", "color": "#f59e0b"},
            {"label": "High frequency", "color": "#e11d48"},
        ],
    }


def parse_stix_bundle(content: str) -> dict:
    """Parse an uploaded MITRE enterprise-attack.json STIX bundle for offline research stats."""
    data = json.loads(content)
    objs = data.get("objects")
    if not isinstance(objs, list):
        raise ValueError("Invalid STIX bundle: missing 'objects' array.")
    tech_count = 0
    tactic_count = 0
    group_count = 0
    mitigation_count = 0
    matched_local = 0
    stix_tech_ids = set()
    for o in objs:
        if not isinstance(o, dict) or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        otype = o.get("type")
        if otype == "attack-pattern":
            tech_count += 1
            for ref in o.get("external_references") or []:
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    stix_tech_ids.add(ref["external_id"])
        elif otype == "x-mitre-tactic":
            tactic_count += 1
        elif otype == "intrusion-set":
            group_count += 1
        elif otype == "course-of-action":
            mitigation_count += 1
    matched_local = sum(1 for tid in TECHNIQUES if tid in stix_tech_ids)
    return {
        "bundle_type": data.get("type", "bundle"),
        "tactics": tactic_count,
        "techniques": tech_count,
        "groups": group_count,
        "mitigations": mitigation_count,
        "webguard_mapped_verified": matched_local,
        "webguard_mapped_total": len(TECHNIQUES),
    }
