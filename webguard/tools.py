"""Defensive developer utilities: encoder/decoder, secret hygiene, and SBOM generator."""
import base64, binascii, html, json, re, urllib.error, urllib.request, uuid
from datetime import datetime, timezone
from urllib.parse import quote, unquote

SECRET_RULES = [
    ("AWS Access Key ID", "High", r"\bAKIA[0-9A-Z]{16}\b"),
    ("Private Key Block", "High", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ("GitHub Token", "High", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    ("Generic API Key / Token", "Medium", r"(?i)\b(?:api_key|apikey|access_token|auth_token|secret_key)\s*[:=]\s*['\"]?[A-Za-z0-9_\-/.+=]{10,}"),
    ("Hardcoded Password", "Medium", r"(?i)\b(?:db_password|password|passwd|pwd)\s*[:=]\s*['\"]?[^\s'\",;]{6,}"),
    ("Slack Token", "High", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
]


def _mask(val):
    val = val.strip()
    if len(val) <= 8:
        return "*" * len(val)
    return val[:4] + "…" + "*" * 6 + val[-2:]


def codec_transform(mode, text):
    """Safe encode/decode utility (Burp Decoder inspired, read-only JWT view)."""
    text = text if text is not None else ""
    if mode == "base64_encode":
        return {"output": base64.b64encode(text.encode("utf-8")).decode("ascii")}
    if mode == "base64_decode":
        padded = text.strip() + "=" * ((4 - len(text.strip()) % 4) % 4)
        return {"output": base64.b64decode(padded, validate=False).decode("utf-8", "replace")}
    if mode == "url_encode":
        return {"output": quote(text, safe="")}
    if mode == "url_decode":
        return {"output": unquote(text)}
    if mode == "html_encode":
        return {"output": html.escape(text, quote=True)}
    if mode == "html_decode":
        return {"output": html.unescape(text)}
    if mode == "hex_encode":
        return {"output": text.encode("utf-8").hex()}
    if mode == "hex_decode":
        cleaned = re.sub(r"\s+", "", text)
        return {"output": binascii.unhexlify(cleaned).decode("utf-8", "replace")}
    if mode == "jwt_decode":
        parts = text.strip().split(".")
        if len(parts) < 2:
            raise ValueError("Enter a JWT with at least header.payload segments.")
        def _b64u(seg):
            seg += "=" * ((4 - len(seg) % 4) % 4)
            return json.loads(base64.urlsafe_b64decode(seg).decode("utf-8"))
        header = _b64u(parts[0])
        payload = _b64u(parts[1])
        notes = []
        if str(header.get("alg", "")).lower() == "none":
            notes.append("Warning: header uses 'alg: none' (unsigned token).")
        exp = payload.get("exp")
        if isinstance(exp, (int, float)):
            exp_dt = datetime.fromtimestamp(exp, tz=timezone.utc)
            state = "expired" if exp_dt < datetime.now(tz=timezone.utc) else "not expired"
            notes.append(f"Token exp claim: {exp_dt.strftime('%Y-%m-%d %H:%M UTC')} ({state}).")
        notes.append("Read-only decode: signature is NOT verified.")
        return {
            "output": json.dumps({"header": header, "payload": payload, "notes": notes}, indent=2),
            "jwt": {"header": header, "payload": payload, "notes": notes},
        }
    raise ValueError(f"Unsupported mode: {mode}")


def scan_secrets(text):
    """Find potential hardcoded secrets in user-provided text (values masked)."""
    findings = []
    for idx, line in enumerate((text or "").splitlines(), start=1):
        for rule_name, sev, pattern in SECRET_RULES:
            m = re.search(pattern, line)
            if m:
                findings.append({
                    "rule": rule_name,
                    "severity": sev,
                    "line": idx,
                    "match": _mask(m.group(0)),
                    "fix": "Move secrets to environment variables or a secret manager and rotate exposed values.",
                })
    return findings


def _parse_requirements(content):
    components = []
    issues = []
    for idx, raw in enumerate(content.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        # Skip KEY=VALUE environment assignments (not pip requirement syntax)
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=[^=]", line):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)\s*(==|>=|<=|~=|!=|>|<)?\s*([^\s;=]+)?\s*$", line)
        if not m:
            continue
        name, op, ver = m.group(1), m.group(2) or "", m.group(3) or "unspecified"
        components.append({
            "type": "library",
            "name": name,
            "version": ver,
            "purl": f"pkg:pypi/{name.lower()}@{ver}" if op == "==" else f"pkg:pypi/{name.lower()}",
            "pinned": op == "==",
            "ecosystem": "pypi",
        })
        if op != "==":
            issues.append({
                "severity": "Low",
                "title": f"Unpinned dependency: {name}",
                "line": idx,
                "detail": f"Declared as '{line}'. Pin exact versions (==) for reproducible builds.",
            })
    return components, issues


def _parse_package_json(content):
    data = json.loads(content)
    components = []
    issues = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, raw_ver in deps.items():
            ver = str(raw_ver).strip()
            pinned = bool(re.match(r"^\d+\.\d+\.\d+(-[A-Za-z0-9.\-]+)?$", ver))
            clean_ver = ver.lstrip("^~>=< ")
            components.append({
                "type": "library",
                "name": name,
                "version": ver,
                "scope": "optional" if section == "optionalDependencies" else "required",
                "purl": f"pkg:npm/{name}@{clean_ver}" if clean_ver and clean_ver != "*" else f"pkg:npm/{name}",
                "pinned": pinned,
                "ecosystem": "npm",
            })
            if ver in ("*", "latest", "") or ver.startswith(("http://", "git://")):
                issues.append({
                    "severity": "Medium",
                    "title": f"Risky dependency specifier: {name}",
                    "line": 0,
                    "detail": f"Specified as '{ver}' in {section}. Pin a verified version range.",
                })
            elif not pinned:
                issues.append({
                    "severity": "Info",
                    "title": f"Floating version range: {name}",
                    "line": 0,
                    "detail": f"Specified as '{ver}' in {section}. Commit a lockfile for reproducible builds.",
                })
    return components, issues


def query_osv(components):
    """Query free keyless OSV.dev batch API for known vulnerabilities (PyPI / npm)."""
    queries = []
    indexed = []
    for c in components:
        eco = c.get("ecosystem")
        name = c.get("name")
        raw_ver = str(c.get("version") or "").strip()
        if eco not in ("pypi", "npm") or not name:
            continue
        clean_ver = raw_ver.lstrip("^~>=< ")
        if not re.match(r"^[0-9][A-Za-z0-9.\-+]*$", clean_ver):
            continue
        osv_eco = "PyPI" if eco == "pypi" else "npm"
        queries.append({"package": {"name": name, "ecosystem": osv_eco}, "version": clean_ver})
        indexed.append((name, osv_eco, clean_ver))
        if len(queries) >= 50:
            break

    if not queries:
        return {"status": "skipped", "vulnerabilities": [], "queried": 0, "message": "No pinned PyPI/npm versions to query."}

    try:
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=json.dumps({"queries": queries}).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "WebGuard/2.2"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            payload = json.loads(resp.read(2_000_000).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return {"status": "unavailable", "vulnerabilities": [], "queried": len(queries), "message": f"OSV.dev returned HTTP {e.code}."}
    except Exception as e:
        return {"status": "offline", "vulnerabilities": [], "queried": len(queries), "message": f"OSV.dev unreachable: {e}"}

    vulns = []
    results = payload.get("results") or []
    for (name, eco, ver), item in zip(indexed, results):
        for v in (item.get("vulns") or [])[:5]:
            vid = str(v.get("id", ""))
            if not vid:
                continue
            vulns.append({
                "id": vid,
                "package": name,
                "ecosystem": eco,
                "version": ver,
                "modified": str(v.get("modified", ""))[:10],
                "url": f"https://osv.dev/vulnerability/{vid}",
            })
    return {
        "status": "ok",
        "queried": len(queries),
        "vulnerabilities": vulns,
        "count": len(vulns),
        "message": f"Checked {len(queries)} package(s) on OSV.dev — {len(vulns)} advisory match(es).",
    }


def analyze_manifest(filename, content, check_cve=False):
    """Analyze pasted/uploaded manifest content (Trivy-inspired SBOM + secret hygiene)."""
    content = content or ""
    if len(content) > 250_000:
        raise ValueError("Input is too large (max 250 KB).")
    fname = (filename or "manifest.txt").strip().lower()
    secrets = scan_secrets(content)
    components = []
    dep_issues = []
    detected_type = "text"

    if fname.endswith(".json") or content.lstrip().startswith("{"):
        try:
            components, dep_issues = _parse_package_json(content)
            detected_type = "package.json"
        except json.JSONDecodeError as e:
            if fname.endswith(".json"):
                raise ValueError(f"Invalid JSON: {e}")
    elif fname.endswith(".txt") or "requirements" in fname or re.search(r"^[A-Za-z0-9_.\-]+[=<>~]=", content, re.M):
        components, dep_issues = _parse_requirements(content)
        detected_type = "requirements.txt"

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{"vendor": "WebGuard", "name": "WebGuard SBOM Helper", "version": "1.0"}],
            "component": {"type": "application", "name": filename or detected_type},
        },
        "components": [
            {
                "type": c["type"],
                "name": c["name"],
                "version": c["version"],
                "purl": c["purl"],
            }
            for c in components
        ],
    }

    osv_res = query_osv(components) if check_cve else {"status": "skipped", "vulnerabilities": [], "queried": 0, "message": "Enable OSV.dev lookup to check known CVEs (free, no API key)."}
    has_osv = len(osv_res.get("vulnerabilities") or []) > 0
    high_s = sum(1 for s in secrets if s["severity"] == "High")
    med_s = sum(1 for s in secrets if s["severity"] == "Medium")
    risk = "High" if (high_s or has_osv) else ("Medium" if (med_s or any(i["severity"] == "Medium" for i in dep_issues)) else "Low")

    return {
        "filename": filename or detected_type,
        "detected_type": detected_type,
        "risk_level": risk,
        "component_count": len(components),
        "components": components,
        "dependency_issues": dep_issues,
        "secrets": secrets,
        "osv": osv_res,
        "sbom": sbom,
        "note": (
            "Includes live OSV.dev advisory matches (no API key required)."
            if check_cve else
            "Offline hygiene & SBOM check only — toggle OSV.dev lookup for live CVE advisories."
        ),
    }
