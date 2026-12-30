"""Keyless passive OSINT helpers & ZAP baseline JSON report importer.

Only passive public lookups (DNS, RDAP/WHOIS, crt.sh Certificate Transparency)
and optional passive CLI integrations (subfinder/amass) are run automatically.
"""
import importlib.util, ipaddress, json, re, shutil, socket, subprocess, time, urllib.error, urllib.request
from urllib.parse import quote, urlsplit

from grc import map_finding_to_controls
from scanner import SCORE, classify_risk, compute_compliance

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
UA = "WebGuard-OSINT/2.1"


def validate_domain(raw):
    """Normalize and strictly validate a domain name (prevents injection/SSRF)."""
    text = (raw or "").strip().lower()
    if "://" in text:
        text = urlsplit(text).hostname or ""
    else:
        text = text.split("/", 1)[0].split(":", 1)[0]
    text = text.strip(".")
    try:
        ipaddress.ip_address(text)
        raise ValueError("Enter a domain name (e.g. example.com), not an IP address.")
    except ValueError as e:
        if "domain name" in str(e):
            raise
    if not DOMAIN_RE.match(text):
        raise ValueError("Enter a valid domain name such as example.com.")
    return text


def detect_tools():
    """Report which optional OSINT CLIs/libraries are available locally."""
    tools = {
        "crt.sh": {"available": True, "kind": "built-in HTTPS", "note": "Keyless Certificate Transparency API"},
        "rdap.org": {"available": True, "kind": "built-in HTTPS", "note": "Keyless domain ownership (RDAP)"},
        "dnspython": {"available": importlib.util.find_spec("dns") is not None, "kind": "Python pkg", "note": "Optional enhanced DNS resolver"},
        "nslookup": {"available": shutil.which("nslookup") is not None, "kind": "CLI", "note": "DNS lookup fallback"},
        "dig": {"available": shutil.which("dig") is not None, "kind": "CLI", "note": "DNS lookup"},
        "whois": {"available": shutil.which("whois") is not None, "kind": "CLI", "note": "Domain WHOIS fallback"},
        "subfinder": {"available": shutil.which("subfinder") is not None, "kind": "CLI (passive)", "note": "Runs automatically if installed"},
        "amass": {"available": shutil.which("amass") is not None, "kind": "CLI (passive)", "note": "Runs in -passive mode if installed"},
        "theHarvester": {"available": shutil.which("theHarvester") is not None, "kind": "CLI (manual)", "note": "Run locally with keyless sources"},
        "nmap": {"available": shutil.which("nmap") is not None, "kind": "CLI (manual)", "note": "Active port scanner — run manually with permission"},
    }
    return tools


def _http_get_json(url, timeout=12):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(2_000_000).decode("utf-8", "replace")
        return json.loads(raw)


def _nslookup(domain, rtype):
    if not shutil.which("nslookup"):
        return []
    try:
        proc = subprocess.run(
            ["nslookup", f"-type={rtype}", domain],
            capture_output=True,
            text=True,
            timeout=6,
            shell=False,
        )
        out = (proc.stdout or "")
    except Exception:
        return []

    items = []
    if rtype == "MX":
        for m in re.finditer(r"mail exchanger\s*=\s*([^\r\n]+)", out, re.I):
            items.append(m.group(1).strip())
    elif rtype == "NS":
        for m in re.finditer(r"nameserver\s*=\s*([^\r\n]+)", out, re.I):
            items.append(m.group(1).strip())
    elif rtype == "TXT":
        for m in re.finditer(r'"([^"]+)"', out):
            items.append(m.group(1).strip())
    elif rtype == "CNAME":
        for m in re.finditer(r"canonical name\s*=\s*([^\r\n]+)", out, re.I):
            items.append(m.group(1).strip())
    elif rtype == "SOA":
        for m in re.finditer(r"primary name server\s*=\s*([^\r\n]+)", out, re.I):
            items.append(m.group(1).strip())
    return sorted(set(items))[:20]


def lookup_dns(domain):
    """Resolve DNS records using dnspython if installed, else socket + nslookup."""
    records = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": [], "SOA": []}
    resolver_used = "socket + nslookup"

    if importlib.util.find_spec("dns") is not None:
        try:
            import dns.resolver  # type: ignore
            resolver_used = "dnspython"
            for rtype in records:
                try:
                    ans = dns.resolver.resolve(domain, rtype, lifetime=6)
                    records[rtype] = sorted({str(r).strip() for r in ans})[:20]
                except Exception:
                    pass
        except Exception:
            resolver_used = "socket + nslookup"

    if resolver_used != "dnspython":
        # A / AAAA via stdlib socket
        try:
            infos = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
            a_set, aaaa_set = set(), set()
            for fam, _, _, _, sockaddr in infos:
                ip = sockaddr[0]
                if fam == socket.AF_INET:
                    a_set.add(ip)
                elif fam == socket.AF_INET6:
                    aaaa_set.add(ip)
            records["A"] = sorted(a_set)[:20]
            records["AAAA"] = sorted(aaaa_set)[:20]
        except OSError:
            pass
        for rtype in ("MX", "NS", "TXT", "CNAME", "SOA"):
            records[rtype] = _nslookup(domain, rtype)

    # Check DMARC TXT record
    dmarc_records = []
    if resolver_used == "dnspython":
        try:
            import dns.resolver  # type: ignore
            ans = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=5)
            dmarc_records = [str(r).strip().strip('"') for r in ans]
        except Exception:
            pass
    else:
        dmarc_records = _nslookup(f"_dmarc.{domain}", "TXT")

    spf = [t for t in records["TXT"] if t.lower().startswith("v=spf1")]
    dmarc = [t for t in dmarc_records if t.lower().startswith("v=dmarc1")]
    dmarc_policy = None
    if dmarc:
        mp = re.search(r"\bp=([a-z]+)", dmarc[0], re.I)
        dmarc_policy = mp.group(1).lower() if mp else None

    return {
        "resolver": resolver_used,
        "records": records,
        "email_security": {
            "spf_present": bool(spf),
            "spf": spf[0][:180] if spf else None,
            "dmarc_present": bool(dmarc),
            "dmarc_policy": dmarc_policy,
            "dmarc": dmarc[0][:180] if dmarc else None,
        },
        "status": "ok",
    }


def lookup_rdap(domain):
    """Query keyless public RDAP (with optional whois CLI fallback)."""
    try:
        data = _http_get_json(f"https://rdap.org/domain/{quote(domain)}", timeout=10)
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) if isinstance(e, dict)}
        registrar = None
        for ent in data.get("entities", []):
            if "registrar" in (ent.get("roles") or []):
                vcard = (ent.get("vcardArray") or [None, []])[1]
                for item in vcard:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        registrar = str(item[3])
                        break
        nameservers = sorted({
            str(ns.get("ldhName", "")).lower()
            for ns in data.get("nameservers", [])
            if isinstance(ns, dict) and ns.get("ldhName")
        })[:12]
        return {
            "source": "rdap.org",
            "status": "ok",
            "registrar": registrar,
            "created": (events.get("registration") or "")[:10] or None,
            "expires": (events.get("expiration") or "")[:10] or None,
            "updated": (events.get("last changed") or "")[:10] or None,
            "domain_status": (data.get("status") or [])[:8],
            "nameservers": nameservers,
        }
    except urllib.error.HTTPError as e:
        err_msg = f"RDAP returned HTTP {e.code}"
    except Exception as e:
        err_msg = f"RDAP lookup unavailable: {e}"

    if shutil.which("whois"):
        try:
            proc = subprocess.run(["whois", domain], capture_output=True, text=True, timeout=10, shell=False)
            text = (proc.stdout or "")[:4000]
            reg_m = re.search(r"Registrar:\s*(.+)", text, re.I)
            exp_m = re.search(r"(?:Registry Expiry Date|Expiry Date|Expiration Date):\s*(.+)", text, re.I)
            cre_m = re.search(r"Creation Date:\s*(.+)", text, re.I)
            return {
                "source": "whois CLI",
                "status": "ok",
                "registrar": reg_m.group(1).strip() if reg_m else None,
                "created": cre_m.group(1).strip()[:10] if cre_m else None,
                "expires": exp_m.group(1).strip()[:10] if exp_m else None,
                "updated": None,
                "domain_status": [],
                "nameservers": [],
                "raw_excerpt": text[:1500],
            }
        except Exception:
            pass
    return {"source": "rdap.org", "status": "unavailable", "error": err_msg}


def lookup_crtsh(domain):
    """Query public crt.sh Certificate Transparency logs for passive subdomains & certs."""
    url = f"https://crt.sh/?q=%25.{quote(domain)}&output=json"
    try:
        data = _http_get_json(url, timeout=14)
        if not isinstance(data, list):
            return {"source": "crt.sh", "status": "unavailable", "error": "Unexpected response format.", "subdomains": [], "certificates": []}
        subs = set()
        issuers = set()
        certs = []
        seen_ids = set()
        for entry in data:
            if not isinstance(entry, dict):
                continue
            name_val = str(entry.get("name_value", ""))
            for line in name_val.splitlines():
                host = line.strip().lower().lstrip("*.")
                if host.endswith(domain) and DOMAIN_RE.match(host):
                    subs.add(host)
            issuer = str(entry.get("issuer_name", ""))
            cn_m = re.search(r"CN=([^,]+)", issuer)
            if cn_m:
                issuers.add(cn_m.group(1).strip())
            cid = entry.get("id")
            if cid and cid not in seen_ids and len(certs) < 12:
                seen_ids.add(cid)
                certs.append({
                    "common_name": str(entry.get("common_name", ""))[:80],
                    "issuer": (cn_m.group(1).strip() if cn_m else issuer[:60]),
                    "not_before": str(entry.get("not_before", ""))[:10],
                    "not_after": str(entry.get("not_after", ""))[:10],
                })
        return {
            "source": "crt.sh",
            "status": "ok",
            "cert_count": len(data),
            "subdomains": sorted(subs)[:150],
            "subdomain_count": len(subs),
            "issuers": sorted(issuers)[:10],
            "certificates": certs,
        }
    except urllib.error.HTTPError as e:
        return {"source": "crt.sh", "status": "rate_limited" if e.code == 429 else "unavailable", "error": f"crt.sh returned HTTP {e.code} (public API may throttle frequent requests).", "subdomains": [], "certificates": []}
    except Exception as e:
        return {"source": "crt.sh", "status": "unavailable", "error": f"crt.sh lookup unavailable: {e}", "subdomains": [], "certificates": []}


def _run_passive_sub_cli(domain):
    """Run subfinder or amass in passive mode if installed locally."""
    extra = set()
    sources = []
    for tool, args in (
        ("subfinder", ["subfinder", "-d", domain, "-silent"]),
        ("amass", ["amass", "enum", "-passive", "-d", domain]),
    ):
        if shutil.which(tool):
            try:
                proc = subprocess.run(args, capture_output=True, text=True, timeout=25, shell=False)
                for line in (proc.stdout or "").splitlines():
                    h = line.strip().lower()
                    if h.endswith(domain) and DOMAIN_RE.match(h):
                        extra.add(h)
                sources.append(tool)
            except Exception:
                pass
    return sorted(extra)[:150], sources


def run_osint(raw_domain, include_crt=True, include_rdap=True, include_dns=True):
    """Run keyless passive OSINT collection for an authorized domain."""
    domain = validate_domain(raw_domain)
    started = time.perf_counter()

    dns_res = lookup_dns(domain) if include_dns else {"status": "skipped", "records": {}, "email_security": {}}
    rdap_res = lookup_rdap(domain) if include_rdap else {"status": "skipped"}
    crt_res = lookup_crtsh(domain) if include_crt else {"status": "skipped", "subdomains": [], "certificates": []}
    cli_subs, cli_sources = _run_passive_sub_cli(domain)

    all_subs = sorted(set(crt_res.get("subdomains", [])) | set(cli_subs))
    sub_sources = []
    if crt_res.get("status") == "ok":
        sub_sources.append("crt.sh")
    sub_sources.extend(cli_sources)

    duration_ms = round((time.perf_counter() - started) * 1000)
    return {
        "domain": domain,
        "duration_ms": duration_ms,
        "dns": dns_res,
        "rdap": rdap_res,
        "crtsh": crt_res,
        "subdomains": all_subs[:200],
        "subdomain_count": len(all_subs),
        "subdomain_sources": sub_sources,
        "manual_commands": {
            "nmap": f"nmap -sV -T3 --top-ports 100 {domain}",
            "harvester": f"theHarvester -d {domain} -b crtsh,anubis,rapiddns",
            "zap_baseline": f"docker run --rm -v $(pwd):/zap/wrk/:rw ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://{domain} -J report.json",
        },
        "note": "Passive public OSINT only. Use active tools like Nmap or ZAP only with explicit permission.",
    }


def parse_zap_baseline_json(content):
    """Parse an OWASP ZAP baseline JSON report (-J report.json) into a WebGuard scan."""
    data = json.loads(content)
    sites = data.get("site")
    if not isinstance(sites, list) or not sites:
        raise ValueError("Invalid ZAP JSON: missing non-empty 'site' array.")
    site = sites[0]
    target = str(site.get("@name") or site.get("@host") or "zap-target").strip()
    risk_map = {"3": "High", "2": "Medium", "1": "Low", "0": "Info"}
    findings = []
    for alert in site.get("alerts") or []:
        if not isinstance(alert, dict):
            continue
        code = str(alert.get("riskcode", "0"))
        sev = risk_map.get(code, "Info")
        title = str(alert.get("name") or alert.get("alert") or "ZAP Alert").strip()
        desc = re.sub(r"<[^>]+>", " ", str(alert.get("desc", ""))).strip()
        sol = re.sub(r"<[^>]+>", " ", str(alert.get("solution", ""))).strip()
        count = int(alert.get("count") or len(alert.get("instances") or []) or 1)
        evidence = f"{desc[:220]} (instances: {count})" if desc else f"Reported by ZAP ({count} instance(s))"
        findings.append({
            "title": title,
            "severity": sev,
            "evidence": evidence,
            "fix": sol[:300] or "Review ZAP alert guidance and remediate.",
            "kind": "ZAP Alert",
            "url": target,
            "category": "ZAP Baseline",
            "controls": map_finding_to_controls(title, "ZAP Baseline"),
        })

    findings.sort(key=lambda f: -SCORE.get(f["severity"], 0))
    score = min(100, sum(SCORE.get(f["severity"], 0) for f in findings))
    risk = classify_risk(score, findings)
    return {
        "target": target,
        "score": score,
        "risk_level": risk["risk_level"],
        "risk_reason": risk["risk_reason"],
        "summary": risk["summary"],
        "thresholds": risk["thresholds"],
        "findings": findings,
        "passed": [],
        "compliance": compute_compliance(findings, []),
        "discovery": {},
        "tech": {"source_tool": "OWASP ZAP Baseline JSON"},
        "source": "zap-import",
        "meta": {"passed_count": 0, "checks_total": len(findings)},
    }


def build_dorks(raw_domain):
    """Generate defensive, domain-scoped search queries (Google/Bing/DuckDuckGo).

    Does NOT scrape search engines or bypass anti-bot protections; users open
    queries manually in their browser to audit their own authorized domains.
    """
    domain = validate_domain(raw_domain)
    specs = [
        ("Indexed Footprint", "All indexed pages", f"site:{domain}",
         "Review every URL search engines currently index for your domain.",
         "Remove obsolete pages and apply noindex or robots.txt rules where needed."),
        ("Indexed Footprint", "Indexed subdomains", f"site:{domain} -www.{domain}",
         "Spot forgotten staging, test, or legacy subdomains appearing in search.",
         "Decommission unused subdomains or restrict them behind VPN/auth."),
        ("Public Documents", "PDF documents", f"site:{domain} filetype:pdf",
         "Check whether internal memos, invoices, or drafts are publicly indexed.",
         "Move sensitive PDFs behind authentication and request search removal."),
        ("Public Documents", "Office documents", f"site:{domain} (filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx)",
         "Verify no internal spreadsheets or reports are exposed.",
         "Remove public access and strip metadata from intended public files."),
        ("Public Documents", "Plain text & CSV files", f"site:{domain} (filetype:txt OR filetype:csv)",
         "Identify accidental public logs, notes, or exported CSV files.",
         "Block access to internal text exports and configure proper headers."),
        ("Attack Surface", "Login & admin portals", f"site:{domain} (inurl:admin OR inurl:login OR inurl:portal)",
         "Confirm administrative interfaces are protected by MFA and IP restrictions.",
         "Hide internal admin panels from public indexing and enforce strong auth."),
        ("Attack Surface", "Staging / dev / test hosts", f"site:{domain} (inurl:staging OR inurl:dev OR inurl:test OR inurl:beta)",
         "Non-production environments often have weaker headers or debug mode enabled.",
         "Gate non-prod sites with authentication and X-Robots-Tag: noindex."),
        ("Attack Surface", "API & docs endpoints", f"site:{domain} (inurl:api OR inurl:swagger OR inurl:openapi OR inurl:graphql)",
         "Ensure only intentionally public API specs and endpoints are indexed.",
         "Restrict internal API documentation to authenticated developers."),
        ("Exposure Hygiene", "Directory listings", f'site:{domain} intitle:"index of"',
         "Detect web server auto-indexing that exposes file trees.",
         "Disable directory indexing in Apache/Nginx configuration."),
        ("Exposure Hygiene", "Verbose error pages", f'site:{domain} ("stack trace" OR "internal server error" OR "debug mode")',
         "Catch pages leaking framework errors or stack traces in search snippets.",
         "Disable debug mode in production and serve generic error pages."),
        ("Exposure Hygiene", "Backup & archive naming", f"site:{domain} (inurl:backup OR inurl:bak OR inurl:old OR inurl:archive)",
         "Review whether outdated or backup pages remain accessible.",
         "Delete unused backups from public web roots."),
        ("Governance & Trust", "Security & privacy pages", f"site:{domain} (inurl:security OR inurl:privacy OR inurl:terms)",
         "Verify disclosure, privacy policy, and legal pages are discoverable.",
         "Keep /.well-known/security.txt and DPDP/privacy notices up to date."),
        ("External Mentions", "Public GitHub references", f'"{domain}" site:github.com',
         "Check if public repos accidentally reference internal hosts or config examples.",
         "Audit public repositories and rotate any mistakenly committed tokens."),
        ("External Mentions", "Public GitLab references", f'"{domain}" site:gitlab.com',
         "Check for unintended mentions of your domain in public GitLab projects.",
         "Review repository visibility and apply secret-scanning hooks."),
    ]
    items = []
    for cat, label, query, why, fix in specs:
        q = quote(query, safe="")
        items.append({
            "category": cat,
            "label": label,
            "query": query,
            "why": why,
            "fix": fix,
            "links": {
                "google": f"https://www.google.com/search?q={q}",
                "bing": f"https://www.bing.com/search?q={q}",
                "duckduckgo": f"https://duckduckgo.com/?q={q}",
            },
        })
    return {
        "domain": domain,
        "count": len(items),
        "dorks": items,
        "note": "Manual browser links only — WebGuard does not scrape search engines or bypass anti-bot controls.",
    }
