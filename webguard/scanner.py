"""Non-intrusive passive checks. Scan only sites you own or may test."""
import html.parser, http.client, ipaddress, os, re, socket, ssl, time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

ALLOW_PRIVATE = os.getenv("ALLOW_PRIVATE") == "1"  # local labs only (Juice Shop)
SCORE = {"High": 7, "Medium": 4, "Low": 2, "Info": 0}
THRESHOLDS = {"low_max": 9, "medium_max": 24, "high_min": 25}
WEAK_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

# Built-in passive check templates (Nuclei / Nikto inspired, non-intrusive GET only)
BUILTIN_TEMPLATES = [
    {
        "id": "tpl-env",
        "name": "Exposed .env file",
        "category": "Exposure",
        "severity": "High",
        "path": "/.env",
        "match_type": "status_200_regex",
        "match_value": r"(DB_PASSWORD|SECRET_KEY|AWS_SECRET_ACCESS_KEY|APP_KEY)=",
        "fix": "Block access to dotfiles on the web server and rotate any exposed secrets.",
        "kind": "Confirmed",
        "builtin": True,
    },
    {
        "id": "tpl-git-head",
        "name": "Exposed .git/HEAD",
        "category": "Exposure",
        "severity": "High",
        "path": "/.git/HEAD",
        "match_type": "status_200_contains",
        "match_value": "ref: refs/",
        "fix": "Deny access to .git directories in web server configuration.",
        "kind": "Confirmed",
        "builtin": True,
    },
    {
        "id": "tpl-server-status",
        "name": "Apache server-status exposed",
        "category": "Exposure",
        "severity": "Medium",
        "path": "/server-status",
        "match_type": "status_200_contains",
        "match_value": "Apache Server Status",
        "fix": "Restrict /server-status to localhost or internal monitoring networks.",
        "kind": "Confirmed",
        "builtin": True,
    },
    {
        "id": "tpl-wp-config-bak",
        "name": "WordPress config backup exposed",
        "category": "Exposure",
        "severity": "High",
        "path": "/wp-config.php.bak",
        "match_type": "status_200_contains",
        "match_value": "DB_PASSWORD",
        "fix": "Remove backup files from the public web root and rotate credentials.",
        "kind": "Confirmed",
        "builtin": True,
    },
    {
        "id": "tpl-openapi",
        "name": "Public OpenAPI / Swagger spec",
        "category": "Discovery",
        "severity": "Info",
        "path": "/openapi.json",
        "match_type": "status_200_contains",
        "match_value": "\"openapi\"",
        "fix": "Confirm this API specification is intended to be publicly accessible.",
        "kind": "Warning",
        "builtin": True,
    },
    {
        "id": "tpl-security-txt",
        "name": "security.txt present",
        "category": "Compliance",
        "severity": "Info",
        "path": "/.well-known/security.txt",
        "match_type": "status_200_contains",
        "match_value": "Contact:",
        "invert_pass": True,
        "fix": "Consider publishing /.well-known/security.txt for vulnerability disclosure.",
        "kind": "Warning",
        "builtin": True,
    },
    {
        "id": "tpl-robots",
        "name": "robots.txt available",
        "category": "Discovery",
        "severity": "Info",
        "path": "/robots.txt",
        "match_type": "status_200_regex",
        "match_value": r"(?i)(user-agent|disallow|sitemap):",
        "invert_pass": True,
        "fix": "Review robots.txt to ensure sensitive paths are not listed unnecessarily.",
        "kind": "Warning",
        "builtin": True,
    },
]

COMPLIANCE_CATEGORIES = [
    ("Transport & TLS", ("https", "tls", "certificate", "strict-transport-security", "mixed content")),
    ("Security Headers", ("content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy")),
    ("Cookies & Session", ("cookie",)),
    ("CORS & Access Policy", ("cors",)),
    ("Information Disclosure", ("software details", "server version", "generator")),
    ("Sensitive Exposure", ("exposed", "directory listing", ".env", ".git", "server-status", "backup")),
    ("Frontend & Supply Chain", ("sri", "integrity", "form over http", "mixed content")),
]


def _category_for(title):
    low = title.lower()
    for cat, kws in COMPLIANCE_CATEGORIES:
        if any(k in low for k in kws):
            return cat
    return "General Hardening"


def compute_compliance(findings, passed):
    """Map passive findings and passed checks onto baseline control categories."""
    buckets = {}
    for cat, _ in COMPLIANCE_CATEGORIES:
        buckets[cat] = {"category": cat, "passed": 0, "failed": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for item in passed:
        cat = _category_for(item.get("title", ""))
        b = buckets.setdefault(cat, {"category": cat, "passed": 0, "failed": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
        b["passed"] += 1
    for f in findings:
        cat = f.get("category") or _category_for(f.get("title", ""))
        if cat == "Exposure":
            cat = "Sensitive Exposure"
        b = buckets.setdefault(cat, {"category": cat, "passed": 0, "failed": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
        sev = f.get("severity", "Info")
        if sev in ("High", "Medium", "Low"):
            b["failed"] += 1
            b[sev.lower()] += 1
        else:
            b["info"] += 1
    out = []
    for b in buckets.values():
        total = b["passed"] + b["failed"]
        if total == 0 and b["info"] == 0:
            continue
        pct = round((b["passed"] / total) * 100) if total else 100
        if b["high"] > 0:
            status = "Fail"
        elif b["medium"] > 0 or pct < 70:
            status = "Partial"
        else:
            status = "Pass"
        out.append({**b, "score_pct": pct, "status": status})
    return out


def classify_risk(score, findings):
    """Project-defined overall risk level (Low / Medium / High), not CVSS."""
    counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        sev = f.get("severity", "Info")
        counts[sev] = counts.get(sev, 0) + 1
    counts["total"] = len(findings)

    if counts["High"] > 0:
        n = counts["High"]
        level = "High"
        reason = f"{n} high-severity finding{'s' if n != 1 else ''} detected"
    elif score >= THRESHOLDS["high_min"]:
        level = "High"
        reason = f"Cumulative risk score {score}/100 reached High threshold ({THRESHOLDS['high_min']}+)"
    elif counts["Medium"] > 0:
        n = counts["Medium"]
        level = "Medium"
        reason = f"{n} medium-severity finding{'s' if n != 1 else ''} detected"
    elif score >= THRESHOLDS["low_max"] + 1:
        level = "Medium"
        reason = f"Cumulative risk score {score}/100 reached Medium threshold ({THRESHOLDS['low_max'] + 1}+)"
    elif counts["total"] > 0:
        level = "Low"
        reason = "Only low-severity or informational findings detected"
    else:
        level = "Low"
        reason = "No issues found by automated checks"

    return {
        "risk_level": level,
        "risk_reason": reason,
        "summary": counts,
        "thresholds": THRESHOLDS,
    }


def _validate_url(url):
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username:
        raise ValueError("Enter a full http:// or https:// address.")
    port = u.port or (443 if u.scheme == "https" else 80)
    ips = [r[4][0] for r in socket.getaddrinfo(u.hostname, port, type=socket.SOCK_STREAM)]
    if not ALLOW_PRIVATE and not all(ipaddress.ip_address(i).is_global for i in ips):
        raise ValueError("Private or internal addresses are blocked.")
    return u, port, ips[0]


def _extract_cert_name(dn_tuple):
    if not dn_tuple:
        return None
    flat = {}
    for rdn in dn_tuple:
        for k, v in rdn:
            flat[k] = v
    return flat.get("commonName") or flat.get("organizationName")


def _fetch_with_info(url, verify=True, headers=None, method="GET"):
    if method not in SAFE_METHODS:
        raise ValueError(f"Only {', '.join(sorted(SAFE_METHODS))} methods are allowed.")
    u, port, ip = _validate_url(url)
    # Connect to the checked IP, so DNS cannot change between check and use
    sock = socket.create_connection((ip, port), timeout=8)
    tls_info = {
        "tls_version": None,
        "cipher": None,
        "cert_expires": None,
        "cert_days_left": None,
        "cert_issuer": None,
        "cert_subject": None,
    }
    if u.scheme == "https":
        ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
        sock = ctx.wrap_socket(sock, server_hostname=u.hostname)
        tls_info["tls_version"] = sock.version()
        ciph = sock.cipher()
        if ciph:
            tls_info["cipher"] = ciph[0]
        if verify:
            cert = sock.getpeercert() or {}
            tls_info["cert_issuer"] = _extract_cert_name(cert.get("issuer"))
            tls_info["cert_subject"] = _extract_cert_name(cert.get("subject"))
            not_after = cert.get("notAfter")
            if not_after:
                expires_ts = ssl.cert_time_to_seconds(not_after)
                tls_info["cert_expires"] = datetime.fromtimestamp(
                    expires_ts, tz=timezone.utc
                ).strftime("%d %b %Y")
                tls_info["cert_days_left"] = int((expires_ts - time.time()) // 86400)
    c = http.client.HTTPConnection(u.hostname, port, timeout=8)
    c.sock = sock
    try:
        req_headers = {"Host": u.netloc, "User-Agent": "WebGuard/1.0"}
        if headers:
            for k, v in headers.items():
                if k and "\r" not in str(k) and "\n" not in str(k) and "\r" not in str(v) and "\n" not in str(v):
                    req_headers[str(k)] = str(v)
        c.request(method, (u.path or "/") + (f"?{u.query}" if u.query else ""), headers=req_headers)
        r = c.getresponse()
        body = "" if method == "HEAD" else r.read(500_000).decode("utf-8", "replace")
        return r.status, r.getheaders(), body, tls_info
    finally:
        c.close()


def fetch(url, verify=True, headers=None):
    status, raw, body, _ = _fetch_with_info(url, verify, headers)
    return status, raw, body


def inspect_http(url, method="GET", headers=None):
    """Safe single-request HTTP inspector (Repeater-style, GET/HEAD/OPTIONS only)."""
    method = (method or "GET").upper().strip()
    if method not in SAFE_METHODS:
        raise ValueError("Only safe read-only methods (GET, HEAD, OPTIONS) are permitted.")
    safe_headers = {}
    if isinstance(headers, dict):
        blocked = {"host", "content-length", "transfer-encoding"}
        for k, v in headers.items():
            kl = str(k).strip().lower()
            if kl and kl not in blocked:
                safe_headers[str(k).strip()] = str(v)
    started = time.perf_counter()
    status, raw, body, tls_info = _fetch_with_info(url, verify=True, headers=safe_headers, method=method)
    elapsed_ms = round((time.perf_counter() - started) * 1000)
    h_low = {k.lower(): v for k, v in raw}
    sec_headers = [
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "permissions-policy",
    ]
    return {
        "url": url,
        "method": method,
        "status": status,
        "duration_ms": elapsed_ms,
        "headers": [[k, v] for k, v in raw],
        "security_headers": {name: h_low.get(name) for name in sec_headers},
        "tls": tls_info,
        "body_preview": body[:12000],
        "body_bytes": len(body.encode("utf-8", "replace")),
        "truncated": len(body) > 12000,
    }


class _PassiveHTMLParser(html.parser.HTMLParser):
    """Extract links, forms, external scripts (SRI check), and meta generator."""
    def __init__(self, base_url):
        super().__init__()
        self.base_url = base_url
        self.base_host = (urlsplit(base_url).hostname or "").lower()
        self.internal_links = set()
        self.external_links = set()
        self.scripts = []
        self.forms = []
        self.generators = []
        self.title_parts = []
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "title":
            self._in_title = True
        elif t == "a" and a.get("href"):
            href = a["href"].strip()
            if href.startswith(("javascript:", "mailto:", "tel:", "#")):
                return
            full = urljoin(self.base_url, href)
            sp = urlsplit(full)
            if sp.scheme in ("http", "https"):
                if (sp.hostname or "").lower() == self.base_host:
                    self.internal_links.add(full)
                else:
                    self.external_links.add(full)
        elif t == "script" and a.get("src"):
            full = urljoin(self.base_url, a["src"].strip())
            sp = urlsplit(full)
            ext = bool(sp.hostname and sp.hostname.lower() != self.base_host)
            self.scripts.append({
                "src": full,
                "external": ext,
                "has_sri": bool(a.get("integrity")),
                "insecure": sp.scheme == "http",
            })
        elif t == "form":
            raw_action = a.get("action", "").strip()
            full_action = urljoin(self.base_url, raw_action) if raw_action else self.base_url
            self.forms.append({
                "action": full_action,
                "method": (a.get("method") or "GET").upper(),
                "insecure": full_action.lower().startswith("http://"),
            })
        elif t == "meta" and a.get("name", "").lower() == "generator" and a.get("content"):
            self.generators.append(a["content"].strip()[:80])

    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title and data:
            self.title_parts.append(data)


def _discover(url, body):
    parser = _PassiveHTMLParser(url)
    try:
        parser.feed(body)
    except Exception:
        pass
    api_refs = sorted(set(re.findall(r"""['"](/api/[a-zA-Z0-9_\-/]{1,60})['"]""", body)))[:20]
    missing_sri = [s["src"] for s in parser.scripts if s["external"] and not s["has_sri"]]
    insecure_forms = [f for f in parser.forms if f["insecure"]]
    return {
        "title": "".join(parser.title_parts).strip()[:120],
        "internal_links": sorted(parser.internal_links)[:25],
        "internal_count": len(parser.internal_links),
        "external_links": sorted(parser.external_links)[:15],
        "external_count": len(parser.external_links),
        "scripts_total": len(parser.scripts),
        "missing_sri": missing_sri[:15],
        "forms": parser.forms[:15],
        "insecure_forms": insecure_forms[:10],
        "api_endpoints": api_refs,
        "generators": parser.generators[:5],
    }


def validate_template(tpl):
    """Validate a custom passive check template."""
    name = str(tpl.get("name", "")).strip()
    path = str(tpl.get("path", "")).strip()
    severity = str(tpl.get("severity", "Info")).strip().title()
    match_type = str(tpl.get("match_type", "status_200_contains")).strip()
    match_value = str(tpl.get("match_value", "")).strip()
    fix = str(tpl.get("fix", "Review this endpoint configuration.")).strip()
    if not name or len(name) > 80:
        raise ValueError("Template name must be 1–80 characters.")
    if not path.startswith("/") or path.startswith("//") or ".." in path or len(path) > 120:
        raise ValueError("Template path must start with a single '/' and contain no '..'.")
    if severity not in SCORE:
        raise ValueError("Severity must be High, Medium, Low, or Info.")
    if match_type not in ("status_200", "status_200_contains", "status_200_regex", "header_exists", "header_missing"):
        raise ValueError("Unsupported match_type.")
    if match_type in ("status_200_contains", "status_200_regex", "header_exists", "header_missing") and not match_value:
        raise ValueError("match_value is required for this match_type.")
    if match_type == "status_200_regex":
        re.compile(match_value)
    return {
        "name": name,
        "category": str(tpl.get("category", "Custom")).strip()[:40] or "Custom",
        "severity": severity,
        "path": path,
        "match_type": match_type,
        "match_value": match_value[:200],
        "fix": fix[:300],
        "kind": "Warning",
    }


def _run_template(base_url, tpl, verify, add, ok):
    target = urljoin(base_url, tpl["path"])
    # Ensure template cannot escape the target origin
    if urlsplit(target).netloc != urlsplit(base_url).netloc:
        return
    try:
        s, raw, b = fetch(target, verify)
    except (OSError, http.client.HTTPException, ValueError):
        return
    h = {k.lower(): v for k, v in raw}
    mt = tpl["match_type"]
    mv = tpl.get("match_value", "")
    matched = False
    if mt == "status_200":
        matched = s == 200
    elif mt == "status_200_contains":
        matched = s == 200 and mv in b
    elif mt == "status_200_regex":
        try:
            matched = s == 200 and bool(re.search(mv, b))
        except re.error:
            matched = False
    elif mt == "header_exists":
        matched = mv.lower() in h
    elif mt == "header_missing":
        matched = mv.lower() not in h

    if tpl.get("invert_pass"):
        if matched:
            ok(tpl["name"], f"{tpl['path']} returned HTTP {s} with expected content.")
        else:
            add(f"Missing {tpl['path']}", tpl["severity"], f"Returned HTTP {s}", tpl["fix"], tpl.get("kind", "Warning"), tpl.get("category"))
    else:
        if matched:
            add(
                tpl["name"],
                tpl["severity"],
                f"{tpl['path']} matched template rule ({mt})",
                tpl["fix"],
                tpl.get("kind", "Confirmed" if tpl["severity"] == "High" else "Warning"),
                tpl.get("category"),
            )
        else:
            ok(f"{tpl['name']} not triggered", f"{tpl['path']} returned HTTP {s}.")


def scan(url, custom_templates=None):
    started = time.perf_counter()
    found = []
    passed = []

    def add(title, severity, evidence, fix, kind="Warning", category=None):
        found.append(dict(
            title=title,
            severity=severity,
            evidence=evidence,
            fix=fix,
            kind=kind,
            url=url,
            category=category or _category_for(title),
        ))

    def ok(title, detail=""):
        passed.append(dict(title=title, detail=detail))

    verify = True
    cert_failed = False
    redirects = 0
    redirect_chain = []
    tls_info = {
        "tls_version": None, "cipher": None, "cert_expires": None,
        "cert_days_left": None, "cert_issuer": None, "cert_subject": None,
    }

    for _ in range(5):
        # Validate every hop (including redirects) against SSRF rules before connecting
        _validate_url(url)
        try:
            status, raw, body, tls_info = _fetch_with_info(url, verify)
        except ssl.SSLCertVerificationError as e:
            if not cert_failed:
                add(
                    "Certificate failed verification",
                    "High",
                    e.verify_message,
                    "Install a valid certificate with the full chain.",
                    "Confirmed",
                )
                cert_failed = True
            verify = False
            status, raw, body, tls_info = _fetch_with_info(url, verify)
        h = {k.lower(): v for k, v in raw}
        if status in (301, 302, 303, 307, 308) and "location" in h:
            next_url = urljoin(url, h["location"].strip())
            next_scheme = urlsplit(next_url).scheme.lower()
            if next_scheme not in ("http", "https"):
                raise ValueError(f"Blocked redirect to unsupported scheme '{next_scheme}'.")
            # Re-validate redirect target IP BEFORE following it
            _validate_url(next_url)
            redirect_chain.append({"from": url, "to": next_url, "status": status})
            url = next_url
            redirects += 1
            continue
        break
    else:
        raise ValueError("Too many redirects.")

    https = url.startswith("https:")
    if not https:
        add("Page served without HTTPS", "High", url, "Redirect all traffic to HTTPS.", "Confirmed")
    else:
        ok("HTTPS enabled", "Page served over an encrypted connection.")
        if not cert_failed:
            ok("TLS certificate valid", "Server certificate passed verification.")
        tls_ver = tls_info.get("tls_version")
        if tls_ver in WEAK_TLS:
            add(
                f"Outdated TLS protocol ({tls_ver})",
                "Medium",
                f"Negotiated {tls_ver}",
                "Disable TLS 1.0/1.1 and older; require TLS 1.2 or TLS 1.3.",
                "Confirmed",
            )
        elif tls_ver:
            ok(f"Modern TLS protocol ({tls_ver})", "Encrypted with a current protocol version.")
        days = tls_info.get("cert_days_left")
        if days is not None:
            exp = tls_info.get("cert_expires")
            if days < 0:
                add(
                    "TLS certificate expired",
                    "High",
                    f"Expired on {exp}",
                    "Renew and deploy a valid TLS certificate immediately.",
                    "Confirmed",
                )
            elif days < 30:
                add(
                    "TLS certificate expiring soon",
                    "Medium",
                    f"Expires on {exp} ({days} day{'s' if days != 1 else ''} left)",
                    "Renew the certificate before it expires.",
                    "Warning",
                )
            else:
                ok("TLS certificate expiry healthy", f"Valid until {exp} ({days} days remaining).")

    wanted = [
        ("content-security-policy", "Medium", "Define a Content-Security-Policy."),
        ("x-content-type-options", "Low", "Send X-Content-Type-Options: nosniff."),
        ("referrer-policy", "Low", "Send a Referrer-Policy such as strict-origin-when-cross-origin."),
        ("permissions-policy", "Info", "Consider adding a Permissions-Policy header to limit browser APIs."),
    ]
    if https:
        wanted.append(("strict-transport-security", "Medium", "Send Strict-Transport-Security."))
    if "frame-ancestors" not in h.get("content-security-policy", ""):
        wanted.append(("x-frame-options", "Low", "Set X-Frame-Options or CSP frame-ancestors."))

    for name, sev, fix in wanted:
        if name not in h:
            add(f"Missing {name} header", sev, f"Not in response (HTTP {status})", fix)
        elif name == "x-content-type-options" and "nosniff" not in h[name].lower():
            add(
                "Weak x-content-type-options header",
                "Low",
                f"Header value is '{h[name]}' instead of 'nosniff'",
                fix,
            )
        else:
            ok(f"{name} header present", h[name][:120])

    cookie_headers = [v for k, v in raw if k.lower() == "set-cookie"]
    weak_cookies = 0
    for v in cookie_headers:
        cookie = v.split("=")[0].strip()
        attrs = {p.strip().split("=")[0].lower() for p in v.split(";")[1:]}
        missing = [a for a in ("Secure", "HttpOnly", "SameSite") if a.lower() not in attrs]
        if missing:
            weak_cookies += 1
            add(
                f"Cookie '{cookie}' lacks {', '.join(missing)}",
                "Medium" if "Secure" in missing else "Low",
                "Set-Cookie attributes absent",
                "Add the flags that suit this cookie.",
            )
    if cookie_headers and weak_cookies == 0:
        ok("Cookie security flags set", f"Checked {len(cookie_headers)} cookie(s).")

    disclosed = False
    for name in ("server", "x-powered-by"):
        if name in h and (name != "server" or any(ch.isdigit() for ch in h[name])):
            disclosed = True
            add("Software details disclosed", "Low", f"{name}: {h[name]}", "Hide product and version headers.")
    if not disclosed:
        ok("No detailed server version disclosed", "Server and X-Powered-By version details are hidden.")

    origin = "https://webguard.invalid"
    try:
        ch = {k.lower(): v for k, v in fetch(url, verify, {"Origin": origin})[1]}
        acao = ch.get("access-control-allow-origin")
        cred = ch.get("access-control-allow-credentials", "").lower() == "true"
        if acao == origin:
            add(
                "CORS reflects any origin",
                "High" if cred else "Medium",
                f"Allowed {origin}" + (" with credentials" if cred else ""),
                "Use an explicit origin allowlist.",
            )
        elif acao == "*":
            add(
                "CORS allows wildcard origin (*)",
                "Medium" if cred else "Info",
                "Access-Control-Allow-Origin: *" + (" with credentials" if cred else ""),
                "Restrict allowed origins if the response is not strictly public.",
            )
        else:
            ok("CORS origin reflection not detected", "Test origin was not echoed back.")
    except (OSError, http.client.HTTPException, ValueError):
        pass

    low = body.lower()
    if https:
        if any(x in low for x in ('src="http://', "src='http://")):
            add("Mixed content", "Medium", "HTTPS page loads an http:// resource", "Load resources over HTTPS.")
        else:
            ok("No mixed content detected", "No http:// src references found in HTML.")

    if "<title>index of /" in low:
        add(
            "Directory listing enabled",
            "Medium",
            "Page title begins 'Index of /'",
            "Disable auto-indexing.",
            "Confirmed",
        )
    else:
        ok("No directory listing detected", "Page does not appear to expose a file index.")

    # Passive HTML discovery (spider summary, SRI, insecure forms)
    discovery = _discover(url, body)
    if discovery["generators"]:
        add(
            "HTML generator meta disclosed",
            "Info",
            ", ".join(discovery["generators"]),
            "Remove generator meta tags if you prefer not to advertise CMS versions.",
        )
    if discovery["missing_sri"]:
        add(
            "External scripts missing SRI integrity attribute",
            "Low",
            f"{len(discovery['missing_sri'])} external script(s), e.g. {discovery['missing_sri'][0][:80]}",
            "Add Subresource Integrity (integrity= and crossorigin=) to third-party scripts.",
        )
    elif discovery["scripts_total"] > 0:
        ok("External script integrity check passed", f"Reviewed {discovery['scripts_total']} script tag(s).")

    if https and discovery["insecure_forms"]:
        add(
            "Form submits over HTTP",
            "High",
            f"Form action targets {discovery['insecure_forms'][0]['action'][:80]}",
            "Change form action URLs to HTTPS.",
            "Confirmed",
        )

    # Run built-in + custom passive templates (limit custom templates to avoid noisy scans)
    templates_to_run = list(BUILTIN_TEMPLATES)
    if custom_templates:
        templates_to_run.extend(custom_templates[:15])
    for tpl in templates_to_run:
        _run_template(url, tpl, verify, add, ok)

    found.sort(key=lambda f: -SCORE.get(f["severity"], 0))
    score = min(100, sum(SCORE.get(f["severity"], 0) for f in found))
    risk = classify_risk(score, found)
    compliance = compute_compliance(found, passed)
    duration_ms = round((time.perf_counter() - started) * 1000)

    tech_profile = {
        "server": h.get("server"),
        "powered_by": h.get("x-powered-by"),
        "content_type": h.get("content-type"),
        "generators": discovery["generators"],
        "cache_control": h.get("cache-control"),
    }

    return dict(
        target=url,
        score=score,
        risk_level=risk["risk_level"],
        risk_reason=risk["risk_reason"],
        summary=risk["summary"],
        thresholds=risk["thresholds"],
        findings=found,
        passed=passed,
        compliance=compliance,
        discovery=discovery,
        tech=tech_profile,
        templates_run=len(templates_to_run),
        meta=dict(
            status=status,
            https=https,
            redirects=redirects,
            redirect_chain=redirect_chain,
            duration_ms=duration_ms,
            passed_count=len(passed),
            checks_total=len(passed) + len(found),
            **tls_info,
        ),
    )
