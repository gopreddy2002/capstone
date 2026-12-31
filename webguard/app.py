import csv, io, json, os, sqlite3, threading, time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional
from xml.sax.saxutils import escape

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from ai_assistant import (
    analyze_grc_decision,
    analyze_scan_decision,
    ask_advisor,
    detect_ai_provider,
)
from auth import (
    COOKIE_NAME,
    ROLES,
    check_login_lockout,
    clear_login_failures,
    compute_audit_hash,
    has_role,
    hash_password,
    hash_token,
    new_session_tokens,
    record_login_failure,
    sign_session,
    verify_password,
    verify_signed_session,
)
from grc import (
    CONTROL_STATUSES,
    DEMO_AUDITS,
    DEMO_INCIDENTS,
    DEMO_POLICIES,
    DEMO_VENDORS,
    FRAMEWORKS,
    POLICY_STATUSES,
    RISK_STATUSES,
    STARTER_CONTROLS,
    TREATMENTS,
    calc_risk_score,
    default_due_date,
    flatten_controls,
    is_overdue,
    map_finding_to_controls,
    severity_to_li,
    vendor_risk_from_score,
)
from mitre import (
    export_navigator_layer,
    get_technique_detail,
    map_finding_to_mitre,
    parse_stix_bundle,
    summarize_mitre_matrix,
)
from osint import build_dorks, detect_tools, parse_zap_baseline_json, run_osint
from scanner import (
    BUILTIN_TEMPLATES,
    classify_risk,
    compute_compliance,
    inspect_http,
    scan,
    validate_template,
)
from tools import analyze_manifest, codec_transform

BASE_DIR = Path(__file__).resolve().parent


def _load_dotenv_file(path: Path):
    """Load simple KEY=VALUE pairs from a gitignored local .env file (never overrides existing env)."""
    if not path.is_file():
        return
    try:
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except Exception:
        pass


_load_dotenv_file(BASE_DIR.parent / ".env")
_load_dotenv_file(BASE_DIR / ".env")

IS_VERCEL = bool(os.getenv("VERCEL"))
DB_PATH = Path(os.getenv("WG_DB_PATH")) if os.getenv("WG_DB_PATH") else (
    Path("/tmp/webguard.db") if IS_VERCEL else BASE_DIR / "webguard.db"
)
INDEX_PATH = BASE_DIR / "static" / "index.html"

RISK_COLORS = {
    "High": colors.HexColor("#e11d48"),
    "Medium": colors.HexColor("#d97706"),
    "Low": colors.HexColor("#059669"),
    "Info": colors.HexColor("#0284c7"),
}
RISK_RANK = {"Low": 1, "Medium": 2, "High": 3}

_stop_event = threading.Event()


def db(sql, args=()):
    con = sqlite3.connect(DB_PATH, timeout=15)
    with con:
        con.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, at TEXT, data TEXT)")
        con.execute(
            "CREATE TABLE IF NOT EXISTS templates("
            "id INTEGER PRIMARY KEY, name TEXT, category TEXT, severity TEXT, "
            "path TEXT, match_type TEXT, match_value TEXT, fix TEXT, created_at TEXT)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS schedules("
            "id INTEGER PRIMARY KEY, url TEXT, interval_hours INTEGER, enabled INTEGER, "
            "next_run_ts REAL, last_run_at TEXT, last_scan_id INTEGER, last_risk TEXT)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS risks("
            "id INTEGER PRIMARY KEY, title TEXT, description TEXT, source TEXT, scan_id INTEGER, "
            "target TEXT, category TEXT, owner TEXT, likelihood INTEGER, impact INTEGER, score INTEGER, "
            "risk_level TEXT, treatment TEXT, treatment_plan TEXT, due_date TEXT, status TEXT, "
            "controls_json TEXT, created_at TEXT, updated_at TEXT)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS policies("
            "id INTEGER PRIMARY KEY, title TEXT, version TEXT, category TEXT, owner TEXT, "
            "status TEXT, content TEXT, ack_json TEXT, updated_at TEXT)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS controls("
            "id INTEGER PRIMARY KEY, code TEXT, name TEXT, framework TEXT, description TEXT, "
            "owner TEXT, status TEXT, evidence_note TEXT, last_tested_at TEXT)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS audits("
            "id INTEGER PRIMARY KEY, title TEXT, scope TEXT, auditor TEXT, status TEXT, "
            "audit_date TEXT, findings_summary TEXT, created_at TEXT)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS vendors("
            "id INTEGER PRIMARY KEY, name TEXT, category TEXT, owner TEXT, data_access TEXT, "
            "questionnaire_score INTEGER, risk_level TEXT, status TEXT, notes TEXT, last_reviewed TEXT)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS incidents("
            "id INTEGER PRIMARY KEY, title TEXT, severity TEXT, owner TEXT, status TEXT, "
            "root_cause TEXT, corrective_action TEXT, reported_at TEXT, resolved_at TEXT)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS audit_log("
            "id INTEGER PRIMARY KEY, at TEXT, actor TEXT, role TEXT, action TEXT, "
            "entity_type TEXT, entity_id TEXT, details TEXT, prev_hash TEXT, entry_hash TEXT)"
        )
        # Upgrade existing audit_log table cleanly if created before hash chaining
        cols = {r[1] for r in con.execute("PRAGMA table_info(audit_log)").fetchall()}
        if "prev_hash" not in cols:
            con.execute("ALTER TABLE audit_log ADD COLUMN prev_hash TEXT DEFAULT ''")
        if "entry_hash" not in cols:
            con.execute("ALTER TABLE audit_log ADD COLUMN entry_hash TEXT DEFAULT ''")
        con.execute(
            "CREATE TABLE IF NOT EXISTS users("
            "id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, "
            "salt TEXT NOT NULL, role TEXT NOT NULL, created_at TEXT NOT NULL)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS sessions("
            "token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, csrf_token TEXT NOT NULL, "
            "created_at REAL NOT NULL, expires_at REAL NOT NULL)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS osint_scans("
            "id INTEGER PRIMARY KEY, domain TEXT, at TEXT, data TEXT)"
        )
        cur = con.execute(sql, args)
        out = cur.fetchall(), cur.lastrowid, cur.rowcount
    con.close()
    return out


def get_custom_templates():
    rows = db(
        "SELECT id, name, category, severity, path, match_type, match_value, fix, created_at "
        "FROM templates ORDER BY id DESC"
    )[0]
    return [
        {
            "id": r[0],
            "name": r[1],
            "category": r[2],
            "severity": r[3],
            "path": r[4],
            "match_type": r[5],
            "match_value": r[6],
            "fix": r[7],
            "created_at": r[8],
            "builtin": False,
        }
        for r in rows
    ]


def enrich(data):
    """Ensure older scans also expose risk_level, summary, compliance, passed, and meta."""
    findings = data.get("findings", [])
    score = data.get("score", 0)
    passed = data.get("passed", [])
    risk = classify_risk(score, findings)
    for f in findings:
        if "controls" not in f:
            f["controls"] = map_finding_to_controls(f.get("title", ""), f.get("category", ""))
        if "mitre" not in f:
            f["mitre"] = map_finding_to_mitre(f.get("title", ""), f.get("category", ""))
    data.setdefault("risk_level", risk["risk_level"])
    data.setdefault("risk_reason", risk["risk_reason"])
    data.setdefault("summary", risk["summary"])
    data.setdefault("thresholds", risk["thresholds"])
    data.setdefault("passed", passed)
    data.setdefault("compliance", compute_compliance(findings, passed))
    data.setdefault("discovery", {})
    data.setdefault("tech", {})
    data.setdefault("source", "manual")
    data.setdefault("meta", {
        "passed_count": len(passed),
        "checks_total": len(passed) + len(findings),
    })
    return data


def load(i):
    rows = db("SELECT at, data FROM scans WHERE id=?", (i,))[0]
    if not rows:
        raise HTTPException(404, "Scan not found")
    return enrich(dict(json.loads(rows[0][1]), id=i, at=rows[0][0]))


def _save_scan(result, source="manual"):
    result["source"] = source
    at = datetime.now().strftime("%d %b %Y, %H:%M")
    return db("INSERT INTO scans(at, data) VALUES(?,?)", (at, json.dumps(result)))[1]


def _run_schedule_row(sid):
    rows = db("SELECT id, url, interval_hours, enabled FROM schedules WHERE id=?", (sid,))[0]
    if not rows:
        raise HTTPException(404, "Schedule not found")
    _, url, interval_hours, _ = rows[0]
    result = scan(url, custom_templates=get_custom_templates())
    scan_id = _save_scan(result, source="scheduled")
    now_str = datetime.now().strftime("%d %b %Y, %H:%M")
    next_ts = time.time() + max(1, int(interval_hours)) * 3600
    db(
        "UPDATE schedules SET last_run_at=?, last_scan_id=?, last_risk=?, next_run_ts=? WHERE id=?",
        (now_str, scan_id, result["risk_level"], next_ts, sid),
    )
    loaded = load(scan_id)
    _send_webhook_alert(loaded)
    return loaded


def _scheduler_loop():
    while not _stop_event.wait(60):
        try:
            now_ts = time.time()
            due = db("SELECT id FROM schedules WHERE enabled=1 AND next_run_ts<=?", (now_ts,))[0]
            for (sid,) in due:
                try:
                    _run_schedule_row(sid)
                except Exception:
                    # Back off failed schedule by 15 minutes
                    db("UPDATE schedules SET next_run_ts=? WHERE id=?", (time.time() + 900, sid))
        except Exception:
            pass


def _seed_controls():
    cnt = db("SELECT COUNT(*) FROM controls")[0][0][0]
    if cnt == 0:
        now = datetime.now().strftime("%d %b %Y, %H:%M")
        for code, name, fw, desc, owner, status in STARTER_CONTROLS:
            db(
                "INSERT INTO controls(code, name, framework, description, owner, status, evidence_note, last_tested_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (code, name, fw, desc, owner, status, "Starter baseline control — attach test evidence.", now),
            )


def _actor_role(request: Optional[Request]):
    """Read verified actor & role ONLY from the server-side session (never client headers)."""
    if request is not None and hasattr(request, "state") and getattr(request.state, "user", None):
        u = request.state.user
        return u["username"], u["role"]
    if request is not None and hasattr(request, "headers"):
        # Only used by direct unit-test stubs without middleware
        return "System", "Admin"
    return "Scheduler", "Admin"


def _log_audit(actor, role, action, entity_type, entity_id, details):
    """Append-only through the app with SHA-256 hash chaining (tamper-evident)."""
    at = datetime.now().strftime("%d %b %Y, %H:%M")
    details_s = str(details)[:260]
    last_rows = db("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1")[0]
    prev_hash = (last_rows[0][0] if last_rows and last_rows[0][0] else "GENESIS")
    entry_hash = compute_audit_hash(prev_hash, at, actor, role, action, entity_type, str(entity_id), details_s)
    db(
        "INSERT INTO audit_log(at, actor, role, action, entity_type, entity_id, details, prev_hash, entry_hash) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (at, actor, role, action, entity_type, str(entity_id), details_s, prev_hash, entry_hash),
    )


def verify_audit_chain():
    """Recompute SHA-256 hash chain over audit_log to detect direct DB tampering."""
    rows = db(
        "SELECT id, at, actor, role, action, entity_type, entity_id, details, prev_hash, entry_hash "
        "FROM audit_log ORDER BY id ASC"
    )[0]
    expected_prev = "GENESIS"
    checked = 0
    legacy_skipped = 0
    for r in rows:
        rid, at, actor, role, action, etype, eid, details, prev_h, entry_h = r
        if not entry_h:
            legacy_skipped += 1
            continue
        checked += 1
        if prev_h != expected_prev:
            return {"valid": False, "checked": checked, "legacy_unhashed": legacy_skipped, "broken_at": rid, "reason": "Previous hash link mismatch."}
        recomputed = compute_audit_hash(prev_h, at, actor, role, action, etype, str(eid), details)
        if recomputed != entry_h:
            return {"valid": False, "checked": checked, "legacy_unhashed": legacy_skipped, "broken_at": rid, "reason": "Entry hash mismatch (record modified)."}
        expected_prev = entry_h
    return {"valid": True, "checked": checked, "legacy_unhashed": legacy_skipped, "broken_at": None, "reason": "All chained audit entries match."}


ALLOWED_HOSTS = {
    h.strip().lower()
    for h in os.getenv("WG_ALLOWED_HOSTS", "127.0.0.1:8000,localhost:8000,127.0.0.1,localhost,testserver").split(",")
    if h.strip()
}
for _env_host in ("VERCEL_URL", "VERCEL_PROJECT_PRODUCTION_URL", "RENDER_EXTERNAL_HOSTNAME", "RAILWAY_PUBLIC_DOMAIN"):
    _hv = (os.getenv(_env_host) or "").strip().lower()
    if _hv:
        ALLOWED_HOSTS.add(_hv)
ALLOWED_ORIGINS = {
    f"http://{h}" for h in ALLOWED_HOSTS
} | {
    f"https://{h}" for h in ALLOWED_HOSTS
}


def _host_allowed(host: str) -> bool:
    if not host:
        return True
    h = host.strip().lower()
    if h in ALLOWED_HOSTS:
        return True
    if IS_VERCEL and h.endswith(".vercel.app"):
        return True
    return False


def _origin_allowed(origin: str) -> bool:
    if not origin:
        return True
    o = origin.strip().lower()
    if o in ALLOWED_ORIGINS:
        return True
    if IS_VERCEL and o.startswith("https://") and o.endswith(".vercel.app"):
        return True
    return False


def _session_secret() -> str:
    env_key = os.getenv("WG_SECRET_KEY", "").strip()
    if env_key:
        return env_key
    rows = db("SELECT value FROM settings WHERE key='session_secret'")[0]
    if rows:
        return rows[0][0]
    import secrets
    new_key = secrets.token_hex(32)
    db("INSERT OR REPLACE INTO settings(key, value) VALUES('session_secret', ?)", (new_key,))
    return new_key


def _get_session_user(token: str):
    if not token:
        return None
    # 1. Check stateful SQLite session row (supports immediate logout/revocation)
    th = hash_token(token)
    rows = db(
        "SELECT s.token_hash, s.csrf_token, s.expires_at, u.id, u.username, u.role "
        "FROM sessions s JOIN users u ON s.user_id = u.id WHERE s.token_hash=?",
        (th,),
    )[0]
    if rows:
        token_hash, csrf_token, expires_at, uid, username, role = rows[0]
        if time.time() > float(expires_at):
            db("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
            return None
        return {"id": uid, "username": username, "role": role, "csrf_token": csrf_token, "token_hash": token_hash}
    # 2. Fallback: verify HMAC-SHA256 signed stateless token (for multi-instance Vercel serverless)
    signed = verify_signed_session(_session_secret(), token)
    if signed:
        signed["token_hash"] = th
        return signed
    return None


def _required_role(method: str, path: str) -> str:
    m = method.upper()
    if path.startswith("/api/auth/users") or path == "/api/grc/seed-demo":
        return "Admin"
    if m == "DELETE" and (path.startswith("/api/scans/") or path.startswith("/api/osint/") or path.startswith("/api/grc/")):
        return "Admin"
    if m in ("POST", "PATCH", "PUT", "DELETE"):
        if path.startswith("/api/ai/"):
            return "Viewer"
        if path.startswith("/api/grc/controls") or path.startswith("/api/grc/audits") or path.endswith("/ack"):
            return "Auditor"
        return "Risk Manager"
    return "Viewer"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _seed_controls()
    if not IS_VERCEL:
        _stop_event.clear()
        t = threading.Thread(target=_scheduler_loop, daemon=True)
        t.start()
    yield
    if not IS_VERCEL:
        _stop_event.set()


app = FastAPI(title="WebGuard", lifespan=lifespan)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # 1. Host header allowlist (blocks DNS rebinding attacks against 127.0.0.1)
    host = (request.headers.get("host") or "").strip().lower()
    if host and not _host_allowed(host):
        return JSONResponse({"detail": "Disallowed Host header."}, status_code=403)

    path = request.url.path
    method = request.method.upper()

    # 2. Cross-origin Origin check on state-changing requests
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = (request.headers.get("origin") or "").strip().lower()
        if origin and not _origin_allowed(origin):
            return JSONResponse({"detail": "Cross-origin request blocked."}, status_code=403)

    # 3. Authentication, CSRF & RBAC enforcement on /api/*
    public_api = path in ("/api/auth/me", "/api/auth/setup", "/api/auth/login", "/api/auth/logout")
    if path.startswith("/api/") and not public_api:
        user = _get_session_user(request.cookies.get(COOKIE_NAME, ""))
        if not user:
            return JSONResponse({"detail": "Authentication required. Please sign in."}, status_code=401)
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            csrf_hdr = (request.headers.get("x-csrf-token") or "").strip()
            if not csrf_hdr or csrf_hdr != user["csrf_token"]:
                return JSONResponse({"detail": "Invalid or missing CSRF token."}, status_code=403)
        needed = _required_role(method, path)
        if not has_role(user["role"], needed):
            return JSONResponse({"detail": f"Insufficient permissions. Requires {needed} role."}, status_code=403)
        request.state.user = user

    response = await call_next(request)
    # 4. Defensive security headers on WebGuard's own responses
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
    )
    return response


# --- Models ---
class Req(BaseModel):
    url: str
    authorised: bool


class BatchReq(BaseModel):
    urls: List[str]
    authorised: bool


class CiReq(BaseModel):
    url: str
    authorised: bool
    fail_on: str = "High"


class TemplateReq(BaseModel):
    name: str
    category: str = "Custom"
    severity: str = "Info"
    path: str
    match_type: str = "status_200_contains"
    match_value: str = ""
    fix: str = "Review this endpoint configuration."


class ScheduleReq(BaseModel):
    url: str
    authorised: bool
    interval_hours: int = 24


class SchedulePatch(BaseModel):
    enabled: bool


class InspectReq(BaseModel):
    url: str
    authorised: bool
    method: str = "GET"
    headers: Optional[Dict[str, str]] = None


class CodecReq(BaseModel):
    mode: str
    text: str


class SbomReq(BaseModel):
    filename: str = "requirements.txt"
    content: str
    check_cve: bool = False


class AuthSetupReq(BaseModel):
    username: str
    password: str


class AuthLoginReq(BaseModel):
    username: str
    password: str


class UserCreateReq(BaseModel):
    username: str
    password: str
    role: str = "Viewer"


# --- Auth & User Management ---
@app.get("/api/auth/me")
def auth_me(request: Request):
    user_count = db("SELECT COUNT(*) FROM users")[0][0][0]
    user = _get_session_user(request.cookies.get(COOKIE_NAME, ""))
    if not user:
        return {"needs_setup": user_count == 0, "authenticated": False, "user": None, "csrf_token": None}
    return {
        "needs_setup": False,
        "authenticated": True,
        "user": {"id": user["id"], "username": user["username"], "role": user["role"]},
        "csrf_token": user["csrf_token"],
    }


COOKIE_SECURE = os.getenv("WG_COOKIE_SECURE") == "1" or IS_VERCEL
ALERT_WEBHOOK = os.getenv("WG_ALERT_WEBHOOK", "").strip()


def _send_webhook_alert(result):
    """Send optional HTTPS webhook when a scheduled scan escalates to High risk."""
    if not ALERT_WEBHOOK or result.get("risk_level") != "High":
        return False
    import ipaddress, socket, urllib.request
    from urllib.parse import urlsplit
    u = urlsplit(ALERT_WEBHOOK)
    if u.scheme != "https" or not u.hostname:
        return False
    try:
        ips = [r[4][0] for r in socket.getaddrinfo(u.hostname, u.port or 443, type=socket.SOCK_STREAM)]
        if not all(ipaddress.ip_address(i).is_global for i in ips):
            return False
        payload = json.dumps({
            "text": (
                f"WebGuard HIGH RISK alert: {result['target']} "
                f"(score {result['score']}/100) — {result.get('risk_reason', '')}"
            ),
            "target": result["target"],
            "risk_level": result["risk_level"],
            "score": result["score"],
            "summary": result.get("summary", {}),
        }).encode("utf-8")
        req = urllib.request.Request(
            ALERT_WEBHOOK,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "WebGuard/2.3"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5):
            return True
    except Exception:
        return False


def _issue_session_response(uid: int, username: str, role: str):
    _, _, csrf, exp = new_session_tokens()
    signed_tok = sign_session(_session_secret(), uid, username, role, csrf, exp)
    tok_hash = hash_token(signed_tok)
    db("INSERT INTO sessions(token_hash, user_id, csrf_token, created_at, expires_at) VALUES(?,?,?,?,?)",
       (tok_hash, uid, csrf, time.time(), exp))
    resp = JSONResponse({
        "authenticated": True,
        "user": {"id": uid, "username": username, "role": role},
        "csrf_token": csrf,
    })
    resp.set_cookie(COOKIE_NAME, signed_tok, httponly=True, samesite="strict", secure=COOKIE_SECURE, max_age=12 * 3600, path="/")
    return resp


@app.post("/api/auth/setup")
def auth_setup(req: AuthSetupReq):
    if db("SELECT COUNT(*) FROM users")[0][0][0] > 0:
        raise HTTPException(403, "Initial setup already completed. Please sign in.")
    uname = req.username.strip()
    if len(uname) < 3 or len(uname) > 40:
        raise HTTPException(400, "Username must be 3–40 characters.")
    try:
        pw_hash, salt = hash_password(req.password)
    except ValueError as e:
        raise HTTPException(400, str(e))
    now = datetime.now().strftime("%d %b %Y, %H:%M")
    try:
        uid = db("INSERT INTO users(username, password_hash, salt, role, created_at) VALUES(?,?,?,?,?)",
                 (uname, pw_hash, salt, "Admin", now))[1]
    except sqlite3.IntegrityError:
        raise HTTPException(403, "Initial setup already completed. Please sign in.")
    _log_audit(uname, "Admin", "SETUP", "User", uid, "Created initial Admin account")
    return _issue_session_response(uid, uname, "Admin")


@app.post("/api/auth/login")
def auth_login(req: AuthLoginReq, request: Request):
    uname = req.username.strip()
    client_ip = (request.client.host if request and request.client else "local")
    wait_sec = check_login_lockout(client_ip, uname)
    if wait_sec > 0:
        return JSONResponse(
            {"detail": f"Too many failed attempts. Try again in {wait_sec}s."},
            status_code=429,
            headers={"Retry-After": str(wait_sec)},
        )
    rows = db("SELECT id, username, password_hash, salt, role FROM users WHERE username=?", (uname,))[0]
    if not rows or not verify_password(req.password, rows[0][2], rows[0][3]):
        locked_for = record_login_failure(client_ip, uname)
        if locked_for > 0:
            return JSONResponse(
                {"detail": f"Account temporarily locked for {locked_for}s after repeated failures."},
                status_code=429,
                headers={"Retry-After": str(locked_for)},
            )
        raise HTTPException(401, "Invalid username or password.")
    clear_login_failures(client_ip, uname)
    uid, u_name, _, _, role = rows[0]
    _log_audit(u_name, role, "LOGIN", "User", uid, "Signed in")
    return _issue_session_response(uid, u_name, role)


@app.post("/api/auth/logout")
def auth_logout(request: Request):
    tok = request.cookies.get(COOKIE_NAME, "")
    if tok:
        db("DELETE FROM sessions WHERE token_hash=?", (hash_token(tok),))
    resp = JSONResponse({"logged_out": True})
    resp.delete_cookie(COOKIE_NAME, path="/")
    return resp


@app.get("/api/auth/users")
def list_users():
    rows = db("SELECT id, username, role, created_at FROM users ORDER BY id ASC")[0]
    return [{"id": r[0], "username": r[1], "role": r[2], "created_at": r[3]} for r in rows]


@app.post("/api/auth/users")
def create_user(req: UserCreateReq, request: Request):
    uname = req.username.strip()
    if len(uname) < 3 or len(uname) > 40:
        raise HTTPException(400, "Username must be 3–40 characters.")
    if req.role not in ROLES:
        raise HTTPException(400, f"Role must be one of: {', '.join(ROLES)}.")
    try:
        pw_hash, salt = hash_password(req.password)
    except ValueError as e:
        raise HTTPException(400, str(e))
    now = datetime.now().strftime("%d %b %Y, %H:%M")
    try:
        uid = db("INSERT INTO users(username, password_hash, salt, role, created_at) VALUES(?,?,?,?,?)",
                 (uname, pw_hash, salt, req.role, now))[1]
    except sqlite3.IntegrityError:
        raise HTTPException(400, "Username already exists.")
    actor, role = _actor_role(request)
    _log_audit(actor, role, "CREATE", "User", uid, f"Created user '{uname}' with role {req.role}")
    return {"id": uid, "username": uname, "role": req.role, "created_at": now}


@app.delete("/api/auth/users/{uid}")
def delete_user(uid: int, request: Request):
    cur_user = getattr(request.state, "user", None) if request else None
    if cur_user and cur_user["id"] == uid:
        raise HTTPException(400, "You cannot delete your own active Admin account.")
    _, _, count = db("DELETE FROM users WHERE id=?", (uid,))
    if not count:
        raise HTTPException(404, "User not found.")
    db("DELETE FROM sessions WHERE user_id=?", (uid,))
    actor, role = _actor_role(request)
    _log_audit(actor, role, "DELETE", "User", uid, "Removed user account")
    return {"deleted": uid}


# --- Core Endpoints ---
@app.get("/")
def home():
    return FileResponse(INDEX_PATH)


@app.post("/api/scans")
def create(r: Req):
    if not r.authorised:
        raise HTTPException(400, "Confirm that you may test this site.")
    try:
        result = scan(r.url.strip(), custom_templates=get_custom_templates())
    except (ValueError, OSError) as e:
        raise HTTPException(400, f"Scan failed: {e}")
    except Exception:
        raise HTTPException(502, "The site sent a response WebGuard could not read.")
    i = _save_scan(result, source="manual")
    return load(i)


@app.post("/api/scans/batch")
def create_batch(r: BatchReq):
    if not r.authorised:
        raise HTTPException(400, "Confirm that you may test all listed sites.")
    cleaned = [u.strip() for u in r.urls if u.strip()]
    if not cleaned:
        raise HTTPException(400, "Provide at least one URL.")
    if len(cleaned) > 10:
        raise HTTPException(400, "Batch scans are limited to 10 URLs at a time.")
    custom_tpls = get_custom_templates()
    results = []
    errors = []
    for url in cleaned:
        try:
            res = scan(url, custom_templates=custom_tpls)
            i = _save_scan(res, source="batch")
            results.append(load(i))
        except (ValueError, OSError) as e:
            errors.append({"url": url, "error": str(e)})
        except Exception:
            errors.append({"url": url, "error": "Unreadable response from target."})
    return {"scans": results, "errors": errors, "total": len(cleaned), "succeeded": len(results)}


@app.post("/api/ci/scan")
def ci_scan(r: CiReq):
    """CI/CD gate endpoint (ZAP / Acunetix style automation)."""
    if not r.authorised:
        raise HTTPException(400, "Confirm that you may test this site.")
    fail_on = r.fail_on.strip().title()
    if fail_on not in RISK_RANK:
        raise HTTPException(400, "fail_on must be Low, Medium, or High.")
    try:
        res = scan(r.url.strip(), custom_templates=get_custom_templates())
    except (ValueError, OSError) as e:
        raise HTTPException(400, f"Scan failed: {e}")
    except Exception:
        raise HTTPException(502, "The site sent a response WebGuard could not read.")
    scan_id = _save_scan(res, source="ci")
    s = load(scan_id)
    gate_passed = RISK_RANK[s["risk_level"]] < RISK_RANK[fail_on]
    return {
        "scan_id": scan_id,
        "target": s["target"],
        "risk_level": s["risk_level"],
        "score": s["score"],
        "fail_on": fail_on,
        "passed": gate_passed,
        "summary": s["summary"],
        "risk_reason": s["risk_reason"],
        "sarif_url": f"/api/scans/{scan_id}/sarif",
        "pdf_url": f"/api/reports/{scan_id}",
    }


@app.get("/api/scans")
def history():
    return [load(r[0]) for r in db("SELECT id FROM scans ORDER BY id DESC LIMIT 50")[0]]


@app.get("/api/stats")
def stats():
    rows = db("SELECT id FROM scans ORDER BY id DESC")[0]
    scans = [load(r[0]) for r in rows]
    by_level = {"High": 0, "Medium": 0, "Low": 0}
    for s in scans:
        lvl = s.get("risk_level", "Low")
        by_level[lvl] = by_level.get(lvl, 0) + 1
    avg_score = round(sum(s.get("score", 0) for s in scans) / len(scans), 1) if scans else 0
    return {
        "total_scans": len(scans),
        "by_level": by_level,
        "average_score": avg_score,
    }


@app.get("/api/scans/trend")
def scans_trend(target: Optional[str] = None):
    """Return chronological scan score trend for dashboard charting."""
    rows = db("SELECT id FROM scans ORDER BY id ASC LIMIT 100")[0]
    points = []
    targets = set()
    for (sid,) in rows:
        s = load(sid)
        targets.add(s["target"])
        if target and target != "All" and s["target"] != target:
            continue
        points.append({
            "id": s["id"],
            "target": s["target"],
            "at": s["at"],
            "score": s["score"],
            "risk_level": s["risk_level"],
        })
    return {"targets": sorted(targets), "points": points[-30:]}


@app.get("/api/scans/compare")
def compare_scans(base: int, target: int):
    """Compare two saved scans to highlight New, Fixed, and Unchanged findings."""
    s1 = load(base)
    s2 = load(target)
    b_map = {f["title"].lower(): f for f in s1.get("findings", [])}
    t_map = {f["title"].lower(): f for f in s2.get("findings", [])}
    new_f = [f for k, f in t_map.items() if k not in b_map]
    fixed_f = [f for k, f in b_map.items() if k not in t_map]
    unchanged_f = [f for k, f in t_map.items() if k in b_map]
    return {
        "base": {"id": s1["id"], "target": s1["target"], "at": s1["at"], "score": s1["score"], "risk_level": s1["risk_level"]},
        "target": {"id": s2["id"], "target": s2["target"], "at": s2["at"], "score": s2["score"], "risk_level": s2["risk_level"]},
        "score_delta": s2["score"] - s1["score"],
        "risk_change": f"{s1['risk_level']} → {s2['risk_level']}",
        "new_count": len(new_f),
        "fixed_count": len(fixed_f),
        "unchanged_count": len(unchanged_f),
        "new_findings": new_f,
        "fixed_findings": fixed_f,
        "unchanged_findings": unchanged_f,
    }


@app.get("/api/scans/{i}")
def get_scan(i: int):
    return load(i)


@app.delete("/api/scans/{i}")
def delete_scan(i: int):
    _, _, count = db("DELETE FROM scans WHERE id=?", (i,))
    if not count:
        raise HTTPException(404, "Scan not found")
    return {"deleted": i}


@app.get("/api/scans/{i}/json")
def export_json(i: int):
    s = load(i)
    return Response(
        json.dumps(s, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=webguard-{i}.json"},
    )


@app.get("/api/scans/{i}/csv")
def export_csv(i: int):
    s = load(i)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["severity", "category", "title", "kind", "evidence", "fix", "url"])
    for f in s.get("findings", []):
        writer.writerow([
            f.get("severity", ""),
            f.get("category", ""),
            f.get("title", ""),
            f.get("kind", ""),
            f.get("evidence", ""),
            f.get("fix", ""),
            f.get("url", s["target"]),
        ])
    return Response(
        buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=webguard-{i}.csv"},
    )


@app.get("/api/scans/{i}/sarif")
def export_sarif(i: int):
    """Export findings in SARIF 2.1.0 format for GitHub Code Scanning / CI/CD."""
    s = load(i)
    level_map = {"High": "error", "Medium": "warning", "Low": "note", "Info": "note"}
    results = []
    rules = {}
    for idx, f in enumerate(s.get("findings", []), start=1):
        rule_id = f"WG-{idx:03d}"
        rules[rule_id] = {
            "id": rule_id,
            "name": f.get("title", "Finding"),
            "shortDescription": {"text": f.get("title", "")},
            "help": {"text": f.get("fix", "")},
            "properties": {"severity": f.get("severity", "Info"), "category": f.get("category", "")},
        }
        results.append({
            "ruleId": rule_id,
            "level": level_map.get(f.get("severity", "Info"), "note"),
            "message": {"text": f"{f.get('title', '')} — {f.get('evidence', '')}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.get("url", s["target"])},
                }
            }],
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "WebGuard",
                    "version": "2.0",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }],
    }
    return Response(
        json.dumps(sarif, indent=2),
        media_type="application/sarif+json",
        headers={"Content-Disposition": f"attachment; filename=webguard-{i}.sarif"},
    )


# --- Templates (Nuclei / Nikto inspired, passive only) ---
@app.get("/api/templates")
def list_templates():
    return {"builtin": BUILTIN_TEMPLATES, "custom": get_custom_templates()}


@app.post("/api/templates")
def add_template(req: TemplateReq):
    try:
        tpl = validate_template(req.model_dump())
    except Exception as e:
        raise HTTPException(400, str(e))
    created_at = datetime.now().strftime("%d %b %Y, %H:%M")
    tid = db(
        "INSERT INTO templates(name, category, severity, path, match_type, match_value, fix, created_at) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (tpl["name"], tpl["category"], tpl["severity"], tpl["path"], tpl["match_type"], tpl["match_value"], tpl["fix"], created_at),
    )[1]
    return {**tpl, "id": tid, "created_at": created_at, "builtin": False}


@app.delete("/api/templates/{tid}")
def delete_template(tid: int):
    _, _, count = db("DELETE FROM templates WHERE id=?", (tid,))
    if not count:
        raise HTTPException(404, "Template not found")
    return {"deleted": tid}


# --- Schedules (OpenVAS / Acunetix inspired) ---
@app.get("/api/schedules")
def list_schedules():
    rows = db(
        "SELECT id, url, interval_hours, enabled, next_run_ts, last_run_at, last_scan_id, last_risk "
        "FROM schedules ORDER BY id DESC"
    )[0]
    out = []
    for r in rows:
        next_at = datetime.fromtimestamp(r[4], tz=timezone.utc).strftime("%d %b %Y, %H:%M UTC") if r[4] else "—"
        out.append({
            "id": r[0],
            "url": r[1],
            "interval_hours": r[2],
            "enabled": bool(r[3]),
            "next_run_at": next_at,
            "last_run_at": r[5],
            "last_scan_id": r[6],
            "last_risk": r[7],
        })
    return out


@app.post("/api/schedules")
def create_schedule(req: ScheduleReq):
    if not req.authorised:
        raise HTTPException(400, "Confirm that you may test this site.")
    url = req.url.strip()
    if not url.startswith(("http://", "https://")):
        raise HTTPException(400, "Enter a full http:// or https:// address.")
    hours = max(1, min(720, int(req.interval_hours)))
    next_ts = time.time() + hours * 3600
    sid = db(
        "INSERT INTO schedules(url, interval_hours, enabled, next_run_ts, last_run_at, last_scan_id, last_risk) "
        "VALUES(?,?,1,?,NULL,NULL,NULL)",
        (url, hours, next_ts),
    )[1]
    return {"id": sid, "url": url, "interval_hours": hours, "enabled": True}


@app.patch("/api/schedules/{sid}")
def toggle_schedule(sid: int, patch: SchedulePatch):
    _, _, count = db("UPDATE schedules SET enabled=? WHERE id=?", (1 if patch.enabled else 0, sid))
    if not count:
        raise HTTPException(404, "Schedule not found")
    return {"id": sid, "enabled": patch.enabled}


@app.delete("/api/schedules/{sid}")
def delete_schedule(sid: int):
    _, _, count = db("DELETE FROM schedules WHERE id=?", (sid,))
    if not count:
        raise HTTPException(404, "Schedule not found")
    return {"deleted": sid}


@app.post("/api/schedules/{sid}/run")
def run_schedule_now(sid: int):
    try:
        return _run_schedule_row(sid)
    except HTTPException:
        raise
    except (ValueError, OSError) as e:
        raise HTTPException(400, f"Scheduled scan failed: {e}")
    except Exception:
        raise HTTPException(502, "The site sent a response WebGuard could not read.")


# --- Defensive Tools ---
@app.post("/api/tools/inspect")
def tool_inspect(req: InspectReq):
    if not req.authorised:
        raise HTTPException(400, "Confirm that you may inspect this site.")
    try:
        return inspect_http(req.url.strip(), method=req.method, headers=req.headers)
    except (ValueError, OSError) as e:
        raise HTTPException(400, f"Inspect failed: {e}")
    except Exception:
        raise HTTPException(502, "Could not read response from target.")


@app.post("/api/tools/codec")
def tool_codec(req: CodecReq):
    try:
        return codec_transform(req.mode, req.text)
    except Exception as e:
        raise HTTPException(400, f"Conversion failed: {e}")


@app.post("/api/tools/sbom")
def tool_sbom(req: SbomReq):
    try:
        return analyze_manifest(req.filename, req.content, check_cve=req.check_cve)
    except Exception as e:
        raise HTTPException(400, f"Analysis failed: {e}")


# --- PDF Report ---
@app.get("/api/project-report")
def project_report_pdf():
    pdf_path = BASE_DIR.parent / "WebGuard_Project_Report.pdf"
    if not pdf_path.exists():
        raise HTTPException(404, "Project report PDF not found.")
    return FileResponse(
        pdf_path,
        media_type="application/pdf",
        filename="WebGuard_Project_Report.pdf",
    )


@app.get("/api/reports/{i}")
def report(i: int):
    s = load(i)
    st = getSampleStyleSheet()
    buf = io.BytesIO()
    level = s["risk_level"]
    level_color = RISK_COLORS.get(level, colors.HexColor("#0284c7"))
    banner_style = ParagraphStyle(
        "Banner",
        parent=st["Heading2"],
        textColor=colors.white,
        spaceAfter=0,
        spaceBefore=0,
    )
    p = lambda t, style="BodyText": Paragraph(escape(str(t)), st[style])

    story = [p("WebGuard assessment report", "Title"), Spacer(1, 8)]

    banner = Table(
        [[Paragraph(escape(f"Overall Risk: {level.upper()} ({s['score']}/100)"), banner_style)]],
        colWidths=[6.5 * inch],
    )
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), level_color),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
    ]))
    story += [banner, Spacer(1, 10)]

    meta = s.get("meta", {})
    meta_rows = [
        ["Target", escape(s["target"])],
        ["Date", escape(s["at"])],
        ["Risk Reason", escape(s["risk_reason"])],
        ["Score Note", "Project-defined indicator (0-100), not CVSS"],
    ]
    if meta.get("status"):
        meta_rows.append(["HTTP Status", escape(str(meta["status"]))])
    if meta.get("tls_version"):
        cert_note = f" (cert expires in {meta['cert_days_left']} days)" if meta.get("cert_days_left") is not None else ""
        meta_rows.append(["TLS", escape(f"{meta['tls_version']}{cert_note}")])

    meta_table = Table(
        [[Paragraph(f"<b>{k}</b>", st["BodyText"]), Paragraph(v, st["BodyText"])] for k, v in meta_rows],
        colWidths=[1.5 * inch, 5.0 * inch],
    )
    meta_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story += [meta_table, Spacer(1, 12)]

    summary = s.get("summary", {})
    counts_table = Table(
        [
            ["High", "Medium", "Low", "Info", "Passed"],
            [
                str(summary.get("High", 0)),
                str(summary.get("Medium", 0)),
                str(summary.get("Low", 0)),
                str(summary.get("Info", 0)),
                str(len(s.get("passed", []))),
            ],
        ],
        colWidths=[1.3 * inch] * 5,
    )
    counts_table.setStyle(TableStyle([
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, 1), 13),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("TEXTCOLOR", (0, 1), (0, 1), RISK_COLORS["High"]),
        ("TEXTCOLOR", (1, 1), (1, 1), RISK_COLORS["Medium"]),
        ("TEXTCOLOR", (2, 1), (2, 1), RISK_COLORS["Info"]),
        ("TEXTCOLOR", (4, 1), (4, 1), RISK_COLORS["Low"]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story += [counts_table, Spacer(1, 12)]

    comp = s.get("compliance", [])
    if comp:
        story.append(p("Compliance Baseline", "Heading2"))
        c_rows = [["Category", "Status", "Passed", "Failed", "Score"]]
        for c in comp:
            c_rows.append([c["category"], c["status"], str(c["passed"]), str(c["failed"]), f"{c['score_pct']}%"])
        ct = Table(c_rows, colWidths=[2.5 * inch, 1.0 * inch, 0.9 * inch, 0.9 * inch, 1.2 * inch])
        ct.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("ALIGN", (1, 0), (-1, -1), "CENTER"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story += [ct, Spacer(1, 12)]

    story.append(p("Findings", "Heading2"))
    if not s["findings"]:
        story.append(p("No issues found by these automated checks. This does not prove the site is secure."))
    for f in s["findings"]:
        sev = f.get("severity", "Info")
        hex_c = RISK_COLORS.get(sev, colors.black).hexval().replace("0x", "#")
        story += [
            Spacer(1, 8),
            Paragraph(
                f'<font color="{hex_c}"><b>[{escape(sev.upper())}]</b></font> '
                f'<b>{escape(f["title"])}</b> ({escape(f.get("kind", "Warning"))})',
                st["Heading4"],
            ),
            p(f"Evidence: {f['evidence']}"),
            p(f"Fix: {f['fix']}"),
        ]

    passed = s.get("passed", [])
    if passed:
        story += [Spacer(1, 14), p(f"Passed checks ({len(passed)})", "Heading2")]
        for item in passed:
            detail = f" — {item['detail']}" if item.get("detail") else ""
            story.append(Paragraph(
                f'<font color="#059669"><b>[PASS]</b></font> {escape(item["title"])}{escape(detail)}',
                st["BodyText"],
            ))

    story += [
        Spacer(1, 16),
        p("These are limited automated checks. No findings does not prove a site is secure."),
    ]
    SimpleDocTemplate(buf).build(story)
    return Response(
        buf.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=webguard-{i}.pdf"},
    )


# =====================================================================
# GRC (Governance, Risk & Compliance) API
# =====================================================================

class RiskReq(BaseModel):
    title: str
    description: str = ""
    source: str = "Manual"
    scan_id: Optional[int] = None
    target: str = ""
    category: str = "Security"
    owner: str = "Security Team"
    likelihood: int = 3
    impact: int = 3
    treatment: str = "Mitigate"
    treatment_plan: str = ""
    due_date: str = ""
    status: str = "Open"


class RiskPatch(BaseModel):
    owner: Optional[str] = None
    likelihood: Optional[int] = None
    impact: Optional[int] = None
    treatment: Optional[str] = None
    treatment_plan: Optional[str] = None
    due_date: Optional[str] = None
    status: Optional[str] = None


class ImportScanReq(BaseModel):
    owner: str = "Security Team"
    include_info: bool = False
    finding_index: Optional[int] = None


class PolicyReq(BaseModel):
    title: str
    version: str = "1.0"
    category: str = "Security"
    owner: str = "CISO / Lead"
    status: str = "Draft"
    content: str = ""


class PolicyPatch(BaseModel):
    version: Optional[str] = None
    status: Optional[str] = None
    content: Optional[str] = None


class AckReq(BaseModel):
    name: str


class ControlReq(BaseModel):
    code: str
    name: str
    framework: str = "ISO 27001"
    description: str = ""
    owner: str = "Security Team"
    status: str = "Untested"
    evidence_note: str = ""


class ControlPatch(BaseModel):
    status: Optional[str] = None
    owner: Optional[str] = None
    evidence_note: Optional[str] = None


class AuditReq(BaseModel):
    title: str
    scope: str = ""
    auditor: str = "Internal Audit"
    status: str = "Planned"
    audit_date: str = ""
    findings_summary: str = ""


class AuditPatch(BaseModel):
    status: Optional[str] = None
    findings_summary: Optional[str] = None


class VendorReq(BaseModel):
    name: str
    category: str = "SaaS"
    owner: str = "Procurement"
    data_access: str = "Internal"
    questionnaire_score: int = 75
    status: str = "Active"
    notes: str = ""


class VendorPatch(BaseModel):
    questionnaire_score: Optional[int] = None
    data_access: Optional[str] = None
    status: Optional[str] = None
    notes: Optional[str] = None


class IncidentReq(BaseModel):
    title: str
    severity: str = "Medium"
    owner: str = "SecOps"
    status: str = "Open"
    root_cause: str = ""
    corrective_action: str = ""


class IncidentPatch(BaseModel):
    status: Optional[str] = None
    root_cause: Optional[str] = None
    corrective_action: Optional[str] = None


def _row_to_risk(r):
    controls = json.loads(r[16] or "{}")
    overdue = is_overdue(r[14], r[15])
    return {
        "id": r[0], "title": r[1], "description": r[2], "source": r[3],
        "scan_id": r[4], "target": r[5], "category": r[6], "owner": r[7],
        "likelihood": r[8], "impact": r[9], "score": r[10], "risk_level": r[11],
        "treatment": r[12], "treatment_plan": r[13], "due_date": r[14],
        "status": r[15], "controls": controls,
        "control_tags": flatten_controls(controls),
        "overdue": overdue, "created_at": r[17], "updated_at": r[18],
    }


def _row_to_policy(r):
    acks = json.loads(r[7] or "[]")
    return {
        "id": r[0], "title": r[1], "version": r[2], "category": r[3],
        "owner": r[4], "status": r[5], "content": r[6],
        "acknowledgements": acks, "ack_count": len(acks), "updated_at": r[8],
    }


def _row_to_control(r):
    return {
        "id": r[0], "code": r[1], "name": r[2], "framework": r[3],
        "description": r[4], "owner": r[5], "status": r[6],
        "evidence_note": r[7], "last_tested_at": r[8],
    }


def _row_to_audit(r):
    return {
        "id": r[0], "title": r[1], "scope": r[2], "auditor": r[3],
        "status": r[4], "audit_date": r[5], "findings_summary": r[6], "created_at": r[7],
    }


def _row_to_vendor(r):
    return {
        "id": r[0], "name": r[1], "category": r[2], "owner": r[3],
        "data_access": r[4], "questionnaire_score": r[5], "risk_level": r[6],
        "status": r[7], "notes": r[8], "last_reviewed": r[9],
    }


def _row_to_incident(r):
    return {
        "id": r[0], "title": r[1], "severity": r[2], "owner": r[3],
        "status": r[4], "root_cause": r[5], "corrective_action": r[6],
        "reported_at": r[7], "resolved_at": r[8],
    }


@app.get("/api/grc/overview")
def grc_overview():
    _seed_controls()
    risks = [_row_to_risk(r) for r in db("SELECT * FROM risks ORDER BY score DESC, id DESC")[0]]
    policies = [_row_to_policy(r) for r in db("SELECT * FROM policies ORDER BY id DESC")[0]]
    controls = [_row_to_control(r) for r in db("SELECT * FROM controls ORDER BY framework, code")[0]]
    audits = [_row_to_audit(r) for r in db("SELECT * FROM audits ORDER BY id DESC")[0]]
    vendors = [_row_to_vendor(r) for r in db("SELECT * FROM vendors ORDER BY id DESC")[0]]
    incidents = [_row_to_incident(r) for r in db("SELECT * FROM incidents ORDER BY id DESC")[0]]
    logs = db("SELECT id, at, actor, role, action, entity_type, entity_id, details FROM audit_log ORDER BY id DESC LIMIT 12")[0]

    open_risks = [r for r in risks if r["status"] not in ("Mitigated", "Accepted", "Closed")]
    by_level = {"High": 0, "Medium": 0, "Low": 0}
    heatmap = [[0] * 5 for _ in range(5)]  # row = impact 5..1 (index 5-i), col = likelihood 1..5 (index l-1)
    for r in open_risks:
        by_level[r["risk_level"]] = by_level.get(r["risk_level"], 0) + 1
        li = max(1, min(5, int(r["likelihood"])))
        im = max(1, min(5, int(r["impact"])))
        heatmap[5 - im][li - 1] += 1

    overdue_risks = [r for r in open_risks if r["overdue"]]

    # Compliance framework readiness
    fw_stats = []
    total_pass = 0
    total_ctrls = len(controls)
    for fw in FRAMEWORKS:
        fcs = [c for c in controls if c["framework"] == fw]
        if not fcs:
            continue
        passed = sum(1 for c in fcs if c["status"] == "Pass")
        partial = sum(1 for c in fcs if c["status"] == "Partial")
        failed = sum(1 for c in fcs if c["status"] == "Fail")
        total_pass += passed
        pct = round(((passed + 0.5 * partial) / len(fcs)) * 100)
        fw_stats.append({
            "framework": fw, "total": len(fcs), "pass": passed,
            "partial": partial, "fail": failed, "readiness_pct": pct,
        })

    overall_readiness = round((sum(f["readiness_pct"] for f in fw_stats) / len(fw_stats))) if fw_stats else 0
    vendor_high = sum(1 for v in vendors if v["risk_level"] == "High")
    open_incidents = sum(1 for inc in incidents if inc["status"] != "Resolved")
    approved_policies = sum(1 for p in policies if p["status"] == "Approved")

    return {
        "risks_total": len(risks),
        "risks_open": len(open_risks),
        "risks_by_level": by_level,
        "overdue_count": len(overdue_risks),
        "overdue_risks": overdue_risks[:8],
        "heatmap": heatmap,
        "frameworks": fw_stats,
        "overall_readiness": overall_readiness,
        "controls_total": total_ctrls,
        "controls_passed": total_pass,
        "policies_total": len(policies),
        "policies_approved": approved_policies,
        "audits_total": len(audits),
        "audits_active": sum(1 for a in audits if a["status"] != "Completed"),
        "vendors_total": len(vendors),
        "vendors_high": vendor_high,
        "incidents_open": open_incidents,
        "incidents_total": len(incidents),
        "recent_audit_log": [
            {"id": l[0], "at": l[1], "actor": l[2], "role": l[3], "action": l[4], "entity_type": l[5], "entity_id": l[6], "details": l[7]}
            for l in logs
        ],
    }


@app.get("/api/grc/risks")
def list_risks():
    return [_row_to_risk(r) for r in db("SELECT * FROM risks ORDER BY score DESC, id DESC")[0]]


@app.post("/api/grc/risks")
def create_risk(req: RiskReq, request: Request):
    title = req.title.strip()
    if not title:
        raise HTTPException(400, "Risk title is required.")
    li, im, score, level = calc_risk_score(req.likelihood, req.impact)
    treatment = req.treatment if req.treatment in TREATMENTS else "Mitigate"
    status = req.status if req.status in RISK_STATUSES else "Open"
    due = req.due_date.strip() or default_due_date(level)
    controls = map_finding_to_controls(title, req.category)
    now = datetime.now().strftime("%d %b %Y, %H:%M")
    rid = db(
        "INSERT INTO risks(title, description, source, scan_id, target, category, owner, likelihood, impact, score, "
        "risk_level, treatment, treatment_plan, due_date, status, controls_json, created_at, updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (title, req.description.strip(), req.source, req.scan_id, req.target.strip(), req.category.strip() or "Security",
         req.owner.strip() or "Security Team", li, im, score, level, treatment, req.treatment_plan.strip(),
         due, status, json.dumps(controls), now, now),
    )[1]
    actor, role = _actor_role(request)
    _log_audit(actor, role, "CREATE", "Risk", rid, f"Added '{title}' ({level}, score {score})")
    return _row_to_risk(db("SELECT * FROM risks WHERE id=?", (rid,))[0][0])


@app.patch("/api/grc/risks/{rid}")
def update_risk(rid: int, patch: RiskPatch, request: Request):
    rows = db("SELECT * FROM risks WHERE id=?", (rid,))[0]
    if not rows:
        raise HTTPException(404, "Risk not found")
    cur = _row_to_risk(rows[0])
    li = patch.likelihood if patch.likelihood is not None else cur["likelihood"]
    im = patch.impact if patch.impact is not None else cur["impact"]
    li, im, score, level = calc_risk_score(li, im)
    owner = patch.owner.strip() if patch.owner is not None else cur["owner"]
    treatment = patch.treatment if patch.treatment in TREATMENTS else cur["treatment"]
    plan = patch.treatment_plan.strip() if patch.treatment_plan is not None else cur["treatment_plan"]
    due = patch.due_date.strip() if patch.due_date is not None else cur["due_date"]
    status = patch.status if patch.status in RISK_STATUSES else cur["status"]
    now = datetime.now().strftime("%d %b %Y, %H:%M")
    db(
        "UPDATE risks SET owner=?, likelihood=?, impact=?, score=?, risk_level=?, treatment=?, "
        "treatment_plan=?, due_date=?, status=?, updated_at=? WHERE id=?",
        (owner, li, im, score, level, treatment, plan, due, status, now, rid),
    )
    actor, role = _actor_role(request)
    _log_audit(actor, role, "UPDATE", "Risk", rid, f"Status={status}, Treatment={treatment}, Score={score} ({level})")
    return _row_to_risk(db("SELECT * FROM risks WHERE id=?", (rid,))[0][0])


@app.delete("/api/grc/risks/{rid}")
def delete_risk(rid: int, request: Request):
    _, _, count = db("DELETE FROM risks WHERE id=?", (rid,))
    if not count:
        raise HTTPException(404, "Risk not found")
    actor, role = _actor_role(request)
    _log_audit(actor, role, "DELETE", "Risk", rid, "Removed risk from register")
    return {"deleted": rid}


@app.get("/api/grc/risks/csv")
def export_risks_csv():
    risks = [_row_to_risk(r) for r in db("SELECT * FROM risks ORDER BY score DESC, id DESC")[0]]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "title", "risk_level", "score", "likelihood", "impact", "owner", "treatment", "due_date", "status", "target", "controls"])
    for r in risks:
        w.writerow([r["id"], r["title"], r["risk_level"], r["score"], r["likelihood"], r["impact"],
                    r["owner"], r["treatment"], r["due_date"], r["status"], r["target"], "; ".join(r["control_tags"])])
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=webguard-risk-register.csv"})


@app.post("/api/grc/import-scan/{scan_id}")
def import_scan_to_risks(scan_id: int, req: ImportScanReq, request: Request):
    """Bridge passive scanner alerts directly into the GRC Risk Register."""
    s = load(scan_id)
    findings = s.get("findings", [])
    if req.finding_index is not None:
        if req.finding_index < 0 or req.finding_index >= len(findings):
            raise HTTPException(404, "Finding not found in scan")
        selected = [findings[req.finding_index]]
    else:
        selected = [f for f in findings if req.include_info or f.get("severity") != "Info"]

    existing = {
        (r[0].lower(), r[1].lower())
        for r in db("SELECT title, target FROM risks")[0]
    }
    now = datetime.now().strftime("%d %b %Y, %H:%M")
    imported = 0
    skipped = 0
    for f in selected:
        title = f.get("title", "Finding").strip()
        target = s["target"]
        key = (title.lower(), target.lower())
        if key in existing:
            skipped += 1
            continue
        li, im = severity_to_li(f.get("severity", "Low"))
        li, im, score, level = calc_risk_score(li, im)
        controls = f.get("controls") or map_finding_to_controls(title, f.get("category", ""))
        due = default_due_date(level)
        db(
            "INSERT INTO risks(title, description, source, scan_id, target, category, owner, likelihood, impact, score, "
            "risk_level, treatment, treatment_plan, due_date, status, controls_json, created_at, updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (title, f.get("evidence", ""), "WebGuard Scanner", scan_id, target, f.get("category", "Web Security"),
             req.owner.strip() or "Security Team", li, im, score, level, "Mitigate", f.get("fix", ""),
             due, "Open", json.dumps(controls), now, now),
        )
        existing.add(key)
        imported += 1

    actor, role = _actor_role(request)
    _log_audit(actor, role, "IMPORT", "Scan", scan_id, f"Imported {imported} finding(s) from {s['target']} (skipped {skipped} dupes)")
    return {"imported": imported, "skipped": skipped, "target": s["target"]}


# --- Policies ---
@app.get("/api/grc/policies")
def list_policies():
    return [_row_to_policy(r) for r in db("SELECT * FROM policies ORDER BY id DESC")[0]]


@app.post("/api/grc/policies")
def create_policy(req: PolicyReq, request: Request):
    title = req.title.strip()
    if not title:
        raise HTTPException(400, "Policy title is required.")
    status = req.status if req.status in POLICY_STATUSES else "Draft"
    now = datetime.now().strftime("%d %b %Y, %H:%M")
    pid = db(
        "INSERT INTO policies(title, version, category, owner, status, content, ack_json, updated_at) VALUES(?,?,?,?,?,?,?,?)",
        (title, req.version.strip() or "1.0", req.category.strip() or "Security", req.owner.strip() or "CISO",
         status, req.content.strip(), "[]", now),
    )[1]
    actor, role = _actor_role(request)
    _log_audit(actor, role, "CREATE", "Policy", pid, f"Created policy '{title}' v{req.version}")
    return _row_to_policy(db("SELECT * FROM policies WHERE id=?", (pid,))[0][0])


@app.patch("/api/grc/policies/{pid}")
def update_policy(pid: int, patch: PolicyPatch, request: Request):
    rows = db("SELECT * FROM policies WHERE id=?", (pid,))[0]
    if not rows:
        raise HTTPException(404, "Policy not found")
    cur = _row_to_policy(rows[0])
    ver = patch.version.strip() if patch.version is not None else cur["version"]
    status = patch.status if patch.status in POLICY_STATUSES else cur["status"]
    content = patch.content if patch.content is not None else cur["content"]
    now = datetime.now().strftime("%d %b %Y, %H:%M")
    db("UPDATE policies SET version=?, status=?, content=?, updated_at=? WHERE id=?", (ver, status, content, now, pid))
    actor, role = _actor_role(request)
    _log_audit(actor, role, "UPDATE", "Policy", pid, f"'{cur['title']}' -> v{ver}, status={status}")
    return _row_to_policy(db("SELECT * FROM policies WHERE id=?", (pid,))[0][0])


@app.post("/api/grc/policies/{pid}/ack")
def ack_policy(pid: int, req: AckReq, request: Request):
    rows = db("SELECT * FROM policies WHERE id=?", (pid,))[0]
    if not rows:
        raise HTTPException(404, "Policy not found")
    cur = _row_to_policy(rows[0])
    name = req.name.strip()
    if not name:
        raise HTTPException(400, "Name is required to acknowledge.")
    acks = cur["acknowledgements"]
    if not any(a["name"].lower() == name.lower() for a in acks):
        acks.append({"name": name, "at": datetime.now().strftime("%d %b %Y, %H:%M")})
    db("UPDATE policies SET ack_json=? WHERE id=?", (json.dumps(acks), pid))
    actor, role = _actor_role(request)
    _log_audit(actor, role, "ACKNOWLEDGE", "Policy", pid, f"{name} acknowledged '{cur['title']}'")
    return _row_to_policy(db("SELECT * FROM policies WHERE id=?", (pid,))[0][0])


@app.delete("/api/grc/policies/{pid}")
def delete_policy(pid: int, request: Request):
    _, _, count = db("DELETE FROM policies WHERE id=?", (pid,))
    if not count:
        raise HTTPException(404, "Policy not found")
    actor, role = _actor_role(request)
    _log_audit(actor, role, "DELETE", "Policy", pid, "Deleted policy")
    return {"deleted": pid}


# --- Controls ---
@app.get("/api/grc/controls")
def list_controls():
    _seed_controls()
    return [_row_to_control(r) for r in db("SELECT * FROM controls ORDER BY framework, code")[0]]


@app.post("/api/grc/controls")
def create_control(req: ControlReq, request: Request):
    status = req.status if req.status in CONTROL_STATUSES else "Untested"
    fw = req.framework if req.framework in FRAMEWORKS else "ISO 27001"
    now = datetime.now().strftime("%d %b %Y, %H:%M")
    cid = db(
        "INSERT INTO controls(code, name, framework, description, owner, status, evidence_note, last_tested_at) VALUES(?,?,?,?,?,?,?,?)",
        (req.code.strip(), req.name.strip(), fw, req.description.strip(), req.owner.strip() or "Security Team",
         status, req.evidence_note.strip(), now),
    )[1]
    actor, role = _actor_role(request)
    _log_audit(actor, role, "CREATE", "Control", cid, f"Added {fw} {req.code}")
    return _row_to_control(db("SELECT * FROM controls WHERE id=?", (cid,))[0][0])


@app.patch("/api/grc/controls/{cid}")
def update_control(cid: int, patch: ControlPatch, request: Request):
    rows = db("SELECT * FROM controls WHERE id=?", (cid,))[0]
    if not rows:
        raise HTTPException(404, "Control not found")
    cur = _row_to_control(rows[0])
    status = patch.status if patch.status in CONTROL_STATUSES else cur["status"]
    owner = patch.owner.strip() if patch.owner is not None else cur["owner"]
    ev = patch.evidence_note.strip() if patch.evidence_note is not None else cur["evidence_note"]
    now = datetime.now().strftime("%d %b %Y, %H:%M")
    db("UPDATE controls SET status=?, owner=?, evidence_note=?, last_tested_at=? WHERE id=?", (status, owner, ev, now, cid))
    actor, role = _actor_role(request)
    _log_audit(actor, role, "TEST", "Control", cid, f"{cur['code']} marked {status}")
    return _row_to_control(db("SELECT * FROM controls WHERE id=?", (cid,))[0][0])


# --- Audits ---
@app.get("/api/grc/audits")
def list_audits():
    return [_row_to_audit(r) for r in db("SELECT * FROM audits ORDER BY id DESC")[0]]


@app.post("/api/grc/audits")
def create_audit(req: AuditReq, request: Request):
    now = datetime.now().strftime("%d %b %Y, %H:%M")
    aid = db(
        "INSERT INTO audits(title, scope, auditor, status, audit_date, findings_summary, created_at) VALUES(?,?,?,?,?,?,?)",
        (req.title.strip(), req.scope.strip(), req.auditor.strip() or "Internal Audit", req.status,
         req.audit_date.strip(), req.findings_summary.strip(), now),
    )[1]
    actor, role = _actor_role(request)
    _log_audit(actor, role, "CREATE", "Audit", aid, f"Planned audit '{req.title}'")
    return _row_to_audit(db("SELECT * FROM audits WHERE id=?", (aid,))[0][0])


@app.patch("/api/grc/audits/{aid}")
def update_audit(aid: int, patch: AuditPatch, request: Request):
    rows = db("SELECT * FROM audits WHERE id=?", (aid,))[0]
    if not rows:
        raise HTTPException(404, "Audit not found")
    cur = _row_to_audit(rows[0])
    status = patch.status if patch.status is not None else cur["status"]
    summary = patch.findings_summary.strip() if patch.findings_summary is not None else cur["findings_summary"]
    db("UPDATE audits SET status=?, findings_summary=? WHERE id=?", (status, summary, aid))
    actor, role = _actor_role(request)
    _log_audit(actor, role, "UPDATE", "Audit", aid, f"Status={status}")
    return _row_to_audit(db("SELECT * FROM audits WHERE id=?", (aid,))[0][0])


@app.delete("/api/grc/audits/{aid}")
def delete_audit(aid: int, request: Request):
    _, _, count = db("DELETE FROM audits WHERE id=?", (aid,))
    if not count:
        raise HTTPException(404, "Audit not found")
    actor, role = _actor_role(request)
    _log_audit(actor, role, "DELETE", "Audit", aid, "Deleted audit")
    return {"deleted": aid}


# --- Vendors ---
@app.get("/api/grc/vendors")
def list_vendors():
    return [_row_to_vendor(r) for r in db("SELECT * FROM vendors ORDER BY id DESC")[0]]


@app.post("/api/grc/vendors")
def create_vendor(req: VendorReq, request: Request):
    level = vendor_risk_from_score(req.questionnaire_score, req.data_access)
    now = datetime.now().strftime("%Y-%m-%d")
    vid = db(
        "INSERT INTO vendors(name, category, owner, data_access, questionnaire_score, risk_level, status, notes, last_reviewed) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (req.name.strip(), req.category.strip(), req.owner.strip(), req.data_access,
         max(0, min(100, int(req.questionnaire_score))), level, req.status, req.notes.strip(), now),
    )[1]
    actor, role = _actor_role(request)
    _log_audit(actor, role, "CREATE", "Vendor", vid, f"Assessed vendor '{req.name}' ({level}, {req.questionnaire_score}/100)")
    return _row_to_vendor(db("SELECT * FROM vendors WHERE id=?", (vid,))[0][0])


@app.patch("/api/grc/vendors/{vid}")
def update_vendor(vid: int, patch: VendorPatch, request: Request):
    rows = db("SELECT * FROM vendors WHERE id=?", (vid,))[0]
    if not rows:
        raise HTTPException(404, "Vendor not found")
    cur = _row_to_vendor(rows[0])
    sc = patch.questionnaire_score if patch.questionnaire_score is not None else cur["questionnaire_score"]
    da = patch.data_access if patch.data_access is not None else cur["data_access"]
    level = vendor_risk_from_score(sc, da)
    status = patch.status if patch.status is not None else cur["status"]
    notes = patch.notes.strip() if patch.notes is not None else cur["notes"]
    now = datetime.now().strftime("%Y-%m-%d")
    db("UPDATE vendors SET questionnaire_score=?, data_access=?, risk_level=?, status=?, notes=?, last_reviewed=? WHERE id=?",
       (max(0, min(100, int(sc))), da, level, status, notes, now, vid))
    actor, role = _actor_role(request)
    _log_audit(actor, role, "UPDATE", "Vendor", vid, f"Re-rated {level} ({sc}/100)")
    return _row_to_vendor(db("SELECT * FROM vendors WHERE id=?", (vid,))[0][0])


@app.delete("/api/grc/vendors/{vid}")
def delete_vendor(vid: int, request: Request):
    _, _, count = db("DELETE FROM vendors WHERE id=?", (vid,))
    if not count:
        raise HTTPException(404, "Vendor not found")
    actor, role = _actor_role(request)
    _log_audit(actor, role, "DELETE", "Vendor", vid, "Deleted vendor")
    return {"deleted": vid}


# --- Incidents ---
@app.get("/api/grc/incidents")
def list_incidents():
    return [_row_to_incident(r) for r in db("SELECT * FROM incidents ORDER BY id DESC")[0]]


@app.post("/api/grc/incidents")
def create_incident(req: IncidentReq, request: Request):
    now = datetime.now().strftime("%d %b %Y, %H:%M")
    resolved_at = now if req.status == "Resolved" else None
    iid = db(
        "INSERT INTO incidents(title, severity, owner, status, root_cause, corrective_action, reported_at, resolved_at) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (req.title.strip(), req.severity, req.owner.strip() or "SecOps", req.status,
         req.root_cause.strip(), req.corrective_action.strip(), now, resolved_at),
    )[1]
    actor, role = _actor_role(request)
    _log_audit(actor, role, "CREATE", "Incident", iid, f"Logged '{req.title}' ({req.severity})")
    return _row_to_incident(db("SELECT * FROM incidents WHERE id=?", (iid,))[0][0])


@app.patch("/api/grc/incidents/{iid}")
def update_incident(iid: int, patch: IncidentPatch, request: Request):
    rows = db("SELECT * FROM incidents WHERE id=?", (iid,))[0]
    if not rows:
        raise HTTPException(404, "Incident not found")
    cur = _row_to_incident(rows[0])
    status = patch.status if patch.status is not None else cur["status"]
    rc = patch.root_cause.strip() if patch.root_cause is not None else cur["root_cause"]
    ca = patch.corrective_action.strip() if patch.corrective_action is not None else cur["corrective_action"]
    resolved_at = datetime.now().strftime("%d %b %Y, %H:%M") if status == "Resolved" else cur["resolved_at"]
    db("UPDATE incidents SET status=?, root_cause=?, corrective_action=?, resolved_at=? WHERE id=?",
       (status, rc, ca, resolved_at, iid))
    actor, role = _actor_role(request)
    _log_audit(actor, role, "UPDATE", "Incident", iid, f"Status={status}")
    return _row_to_incident(db("SELECT * FROM incidents WHERE id=?", (iid,))[0][0])


@app.delete("/api/grc/incidents/{iid}")
def delete_incident(iid: int, request: Request):
    _, _, count = db("DELETE FROM incidents WHERE id=?", (iid,))
    if not count:
        raise HTTPException(404, "Incident not found")
    actor, role = _actor_role(request)
    _log_audit(actor, role, "DELETE", "Incident", iid, "Deleted incident")
    return {"deleted": iid}


@app.get("/api/grc/audit-log/verify")
def grc_verify_audit_log():
    return verify_audit_chain()


@app.get("/api/grc/audit-log/anchor")
def grc_audit_anchor():
    """Export current audit-log root hash so Admins can store an external tamper anchor."""
    status = verify_audit_chain()
    last = db("SELECT id, entry_hash, at FROM audit_log WHERE entry_hash != '' ORDER BY id DESC LIMIT 1")[0]
    anchor = {
        "exported_at": datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "last_entry_id": last[0][0] if last else None,
        "last_entry_at": last[0][2] if last else None,
        "root_hash": last[0][1] if last else "GENESIS",
        "chained_entries": status["checked"],
        "legacy_unhashed": status["legacy_unhashed"],
        "chain_valid": status["valid"],
        "note": "Save this anchor outside SQLite to detect full-chain rewrites.",
    }
    return Response(
        json.dumps(anchor, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=webguard-audit-anchor.json"},
    )


@app.get("/api/grc/alert-status")
def grc_alert_status():
    """Expose boolean status only (never leaks the webhook URL)."""
    return {
        "webhook_configured": bool(ALERT_WEBHOOK),
        "cookie_secure": COOKIE_SECURE,
        "login_rate_limit": "5 failures / 5 min -> 60s lockout",
    }


@app.get("/api/grc/executive-pack")
def grc_executive_pack():
    """Generate a live combined Executive Security & GRC PDF Pack."""
    _seed_controls()
    st = getSampleStyleSheet()
    buf = io.BytesIO()
    p = lambda t, style="BodyText": Paragraph(escape(str(t)), st[style])

    s_stats = stats()
    ov = grc_overview()
    risks = [_row_to_risk(r) for r in db("SELECT * FROM risks ORDER BY score DESC, id DESC LIMIT 15")[0]]
    chain = verify_audit_chain()
    scans_list = history()
    latest = scans_list[0] if scans_list else None

    story = [
        p("WebGuard Executive Security & GRC Pack", "Title"),
        p(f"Generated: {datetime.now().strftime('%d %b %Y, %H:%M')}  |  Framework mapping: ISO 27001, NIST CSF 2.0, PCI DSS v4.0.1, India DPDP Act 2023 (guidance)"),
        Spacer(1, 10),
    ]

    # KPI Summary Table
    kpi_t = Table(
        [
            ["Total Scans", "High / Med / Low Scans", "Open Risks", "Overdue Risks", "GRC Readiness"],
            [
                str(s_stats["total_scans"]),
                f"{s_stats['by_level'].get('High', 0)} / {s_stats['by_level'].get('Medium', 0)} / {s_stats['by_level'].get('Low', 0)}",
                str(ov["risks_open"]),
                str(ov["overdue_count"]),
                f"{ov['overall_readiness']}%",
            ],
        ],
        colWidths=[1.0 * inch, 1.65 * inch, 1.0 * inch, 1.05 * inch, 1.3 * inch],
    )
    kpi_t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4f46e5")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, 1), 11),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story += [kpi_t, Spacer(1, 12)]

    # Latest Scan Snapshot
    if latest:
        story.append(p("Latest Security Scan Snapshot", "Heading2"))
        ls_t = Table(
            [
                [p(f"<b>Target:</b> {latest['target']}"), p(f"<b>Risk:</b> {latest['risk_level']} ({latest['score']}/100)")],
                [p(f"<b>Date:</b> {latest['at']}"), p(f"<b>Reason:</b> {latest['risk_reason']}")],
            ],
            colWidths=[3.8 * inch, 2.7 * inch],
        )
        ls_t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story += [ls_t, Spacer(1, 12)]

    # Colored 5x5 Risk Heat Map
    story.append(p("GRC 5x5 Risk Heat Map (Open Risks: Likelihood x Impact)", "Heading2"))
    hm_data = [["Imp \\ Like", "L1", "L2", "L3", "L4", "L5"]]
    hm_styles = [
        ("GRID", (0, 0), (-1, -1), 0.5, colors.white),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#f1f5f9")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]
    matrix = ov.get("heatmap", [[0] * 5 for _ in range(5)])
    for r_idx in range(5):
        imp = 5 - r_idx
        row = [f"Imp {imp}"]
        for c_idx in range(5):
            sc = imp * (c_idx + 1)
            cnt = matrix[r_idx][c_idx]
            row.append(f"{cnt}\n({sc})")
            bg = colors.HexColor("#e11d48") if sc >= 15 else (colors.HexColor("#f59e0b") if sc >= 6 else colors.HexColor("#10b981"))
            hm_styles.append(("BACKGROUND", (c_idx + 1, r_idx + 1), (c_idx + 1, r_idx + 1), bg))
            hm_styles.append(("TEXTCOLOR", (c_idx + 1, r_idx + 1), (c_idx + 1, r_idx + 1), colors.white))
        hm_data.append(row)
    hm_t = Table(hm_data, colWidths=[1.0 * inch] + [0.9 * inch] * 5)
    hm_t.setStyle(TableStyle(hm_styles))
    story += [hm_t, Spacer(1, 12)]

    # Framework Readiness
    story.append(p("Compliance Framework Readiness", "Heading2"))
    fw_rows = [["Framework", "Pass", "Partial", "Fail", "Total", "Readiness"]]
    for fw in ov.get("frameworks", []):
        fw_rows.append([fw["framework"], str(fw["pass"]), str(fw["partial"]), str(fw["fail"]), str(fw["total"]), f"{fw['readiness_pct']}%"])
    fw_t = Table(fw_rows, colWidths=[1.8 * inch, 0.8 * inch, 0.8 * inch, 0.8 * inch, 0.8 * inch, 1.1 * inch])
    fw_t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story += [fw_t, Spacer(1, 12)]

    # Risk Register Table
    story.append(p(f"Top Risks in Register ({len(risks)} shown)", "Heading2"))
    if risks:
        rr = [["Risk Title", "Level (Score)", "Owner", "Treatment", "Due", "Status"]]
        for r in risks:
            due_s = r["due_date"] + (" (OVERDUE)" if r["overdue"] else "")
            rr.append([p(r["title"]), f"{r['risk_level']} ({r['score']})", r["owner"], r["treatment"], due_s, r["status"]])
        rt = Table(rr, colWidths=[2.3 * inch, 0.9 * inch, 0.9 * inch, 0.8 * inch, 0.9 * inch, 0.7 * inch])
        rt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4f46e5")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 1), (-1, -1), 7.5),
            ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(rt)
    else:
        story.append(p("No risks currently recorded in the Risk Register."))
    story.append(Spacer(1, 12))

    # Governance Summary & Integrity
    story.append(p("Governance & Audit-Log Integrity Summary", "Heading2"))
    gov_t = Table(
        [
            ["Approved Policies", "Active Audits", "High-Risk Vendors", "Open Incidents", "Hash Chain Valid"],
            [
                f"{ov['policies_approved']} / {ov['policies_total']}",
                f"{ov['audits_active']} / {ov['audits_total']}",
                f"{ov['vendors_high']} / {ov['vendors_total']}",
                f"{ov['incidents_open']} / {ov['incidents_total']}",
                "YES" if chain["valid"] else "TAMPERED",
            ],
        ],
        colWidths=[1.3 * inch] * 5,
    )
    gov_t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#059669")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story += [gov_t, Spacer(1, 10), p("Note: Automated checks are passive and limited; framework mappings are educational guidance, not formal certification.")]

    SimpleDocTemplate(buf).build(story)
    return Response(
        buf.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=WebGuard_Executive_Pack.pdf"},
    )


@app.post("/api/grc/seed-demo")
def grc_seed_demo(request: Request):
    """Populate demo policies, audits, vendors & incidents ONLY if each table is empty."""
    added = {"policies": 0, "audits": 0, "vendors": 0, "incidents": 0}
    now = datetime.now().strftime("%d %b %Y, %H:%M")
    today = datetime.now().strftime("%Y-%m-%d")

    if db("SELECT COUNT(*) FROM policies")[0][0][0] == 0:
        for title, ver, cat, owner, status, content in DEMO_POLICIES:
            acks = json.dumps([{"name": owner, "at": now}]) if status == "Approved" else "[]"
            db("INSERT INTO policies(title, version, category, owner, status, content, ack_json, updated_at) VALUES(?,?,?,?,?,?,?,?)",
               (title, ver, cat, owner, status, content, acks, now))
            added["policies"] += 1

    if db("SELECT COUNT(*) FROM audits")[0][0][0] == 0:
        for title, scope, auditor, status, adate, summary in DEMO_AUDITS:
            db("INSERT INTO audits(title, scope, auditor, status, audit_date, findings_summary, created_at) VALUES(?,?,?,?,?,?,?)",
               (title, scope, auditor, status, adate, summary, now))
            added["audits"] += 1

    if db("SELECT COUNT(*) FROM vendors")[0][0][0] == 0:
        for name, cat, owner, da, sc, status, notes in DEMO_VENDORS:
            lvl = vendor_risk_from_score(sc, da)
            db("INSERT INTO vendors(name, category, owner, data_access, questionnaire_score, risk_level, status, notes, last_reviewed) VALUES(?,?,?,?,?,?,?,?,?)",
               (name, cat, owner, da, sc, lvl, status, notes, today))
            added["vendors"] += 1

    if db("SELECT COUNT(*) FROM incidents")[0][0][0] == 0:
        for title, sev, owner, status, rc, ca in DEMO_INCIDENTS:
            res_at = now if status == "Resolved" else None
            db("INSERT INTO incidents(title, severity, owner, status, root_cause, corrective_action, reported_at, resolved_at) VALUES(?,?,?,?,?,?,?,?)",
               (title, sev, owner, status, rc, ca, now, res_at))
            added["incidents"] += 1

    actor, role = _actor_role(request)
    _log_audit(actor, role, "SEED", "GRC", "demo", f"Seeded demo data: {added}")
    return {"added": added}


@app.get("/api/grc/audit-log")
def get_audit_log():
    rows = db("SELECT id, at, actor, role, action, entity_type, entity_id, details, entry_hash FROM audit_log ORDER BY id DESC LIMIT 100")[0]
    return [
        {"id": l[0], "at": l[1], "actor": l[2], "role": l[3], "action": l[4], "entity_type": l[5], "entity_id": l[6], "details": l[7], "hash": (l[8] or "")[:12]}
        for l in rows
    ]


# =====================================================================
# OSINT (Keyless Passive Recon) & ZAP Baseline JSON Import
# =====================================================================

class OsintReq(BaseModel):
    domain: str
    authorised: bool
    include_crt: bool = True
    include_rdap: bool = True
    include_dns: bool = True


class ZapImportReq(BaseModel):
    content: str


class DorkReq(BaseModel):
    domain: str
    authorised: bool


@app.post("/api/osint/dorks")
def osint_dorks(req: DorkReq, request: Request):
    if not req.authorised:
        raise HTTPException(400, "Confirm that you have permission to audit this domain.")
    try:
        res = build_dorks(req.domain)
    except ValueError as e:
        raise HTTPException(400, str(e))
    actor, role = _actor_role(request)
    _log_audit(actor, role, "DORKS", "Domain", res["domain"], f"Generated {res['count']} defensive search queries")
    return res


@app.get("/api/osint/tools")
def osint_tools():
    return detect_tools()


@app.post("/api/osint/scan")
def osint_scan(req: OsintReq, request: Request):
    if not req.authorised:
        raise HTTPException(400, "Confirm that you have permission to assess this domain.")
    try:
        res = run_osint(
            req.domain,
            include_crt=req.include_crt,
            include_rdap=req.include_rdap,
            include_dns=req.include_dns,
        )
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception:
        raise HTTPException(502, "Passive OSINT lookup failed.")
    at = datetime.now().strftime("%d %b %Y, %H:%M")
    oid = db("INSERT INTO osint_scans(domain, at, data) VALUES(?,?,?)", (res["domain"], at, json.dumps(res)))[1]
    actor, role = _actor_role(request)
    _log_audit(actor, role, "OSINT", "Domain", oid, f"Recon on {res['domain']} ({res['subdomain_count']} subdomains)")
    return dict(res, id=oid, at=at)


@app.get("/api/osint/history")
def osint_history():
    rows = db("SELECT id, domain, at, data FROM osint_scans ORDER BY id DESC LIMIT 30")[0]
    return [dict(json.loads(r[3]), id=r[0], domain=r[1], at=r[2]) for r in rows]


@app.delete("/api/osint/{oid}")
def osint_delete(oid: int):
    _, _, count = db("DELETE FROM osint_scans WHERE id=?", (oid,))
    if not count:
        raise HTTPException(404, "OSINT record not found")
    return {"deleted": oid}


@app.post("/api/osint/import-zap")
def osint_import_zap(req: ZapImportReq, request: Request):
    if not (req.content or "").strip():
        raise HTTPException(400, "Paste or upload a ZAP baseline report.json file.")
    try:
        parsed = parse_zap_baseline_json(req.content)
    except Exception as e:
        raise HTTPException(400, f"Invalid ZAP JSON report: {e}")
    scan_id = _save_scan(parsed, source="zap-import")
    actor, role = _actor_role(request)
    _log_audit(actor, role, "IMPORT", "ZAP Report", scan_id, f"Imported {len(parsed['findings'])} alerts for {parsed['target']}")
    return load(scan_id)


# =====================================================================
# MITRE ATT&CK Enterprise Research & Navigator Export
# =====================================================================

class StixReq(BaseModel):
    content: str


@app.get("/api/mitre/overview")
def mitre_overview():
    scans = history()
    osint_cnt = db("SELECT COUNT(*) FROM osint_scans")[0][0][0]
    return summarize_mitre_matrix(scans, osint_count=osint_cnt)


@app.get("/api/mitre/techniques/{tid}")
def mitre_technique(tid: str):
    try:
        return get_technique_detail(tid, history())
    except KeyError as e:
        raise HTTPException(404, str(e))


@app.get("/api/mitre/navigator")
def mitre_navigator():
    layer = export_navigator_layer(history())
    return Response(
        json.dumps(layer, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=webguard-attack-navigator.json"},
    )


@app.post("/api/mitre/stix-summary")
def mitre_stix_summary(req: StixReq, request: Request):
    if not (req.content or "").strip():
        raise HTTPException(400, "Upload or paste a MITRE enterprise-attack.json STIX bundle.")
    try:
        summary = parse_stix_bundle(req.content)
    except Exception as e:
        raise HTTPException(400, f"Invalid STIX bundle: {e}")
    actor, role = _actor_role(request)
    _log_audit(actor, role, "IMPORT", "MITRE STIX", "bundle", f"Verified {summary['webguard_mapped_verified']}/{summary['webguard_mapped_total']} techniques")
    return summary


# =====================================================================
# AI Decision-Support Assistant (Multi-Provider LLM + Offline Fallback)
# =====================================================================

class AiAskReq(BaseModel):
    question: str
    scan_id: Optional[int] = None


@app.get("/api/ai/status")
def ai_status():
    return {
        **detect_ai_provider(),
        "supported_env_vars": ["ANTHROPIC_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY", "OLLAMA_URL", "WG_AI_MODEL"],
    }


@app.post("/api/ai/analyze-scan/{scan_id}")
def ai_analyze_scan(scan_id: int):
    s = load(scan_id)
    return analyze_scan_decision(s)


@app.post("/api/ai/analyze-grc")
def ai_analyze_grc():
    return analyze_grc_decision(grc_overview())


@app.post("/api/ai/ask")
def ai_ask(req: AiAskReq):
    s = load(req.scan_id) if req.scan_id else None
    try:
        return ask_advisor(req.question, s)
    except ValueError as e:
        raise HTTPException(400, str(e))
