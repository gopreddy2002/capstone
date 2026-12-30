"""Authentication, session management, CSRF tokens, and RBAC for WebGuard.

Uses only Python standard library primitives:
- hashlib.scrypt for salted password hashing (constant-time hmac.compare_digest)
- secrets.token_urlsafe for opaque session IDs & CSRF tokens
- SHA-256 hash stored server-side so leaked session rows cannot impersonate users
"""
import hashlib, hmac, secrets, time

ROLES = ("Viewer", "Auditor", "Risk Manager", "Admin")
ROLE_LEVEL = {r: i for i, r in enumerate(ROLES)}
SESSION_TTL_SEC = 12 * 3600  # 12 hours
COOKIE_NAME = "wg_session"

# scrypt parameters (balanced for responsive local auth while memory-hard)
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1


def hash_password(password: str, salt_hex: str = None):
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if salt_hex is None:
        salt = secrets.token_bytes(16)
        salt_hex = salt.hex()
    else:
        salt = bytes.fromhex(salt_hex)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    return digest.hex(), salt_hex


def verify_password(password: str, stored_hash: str, salt_hex: str) -> bool:
    try:
        salt = bytes.fromhex(salt_hex)
        computed = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32).hex()
        return hmac.compare_digest(computed, stored_hash)
    except Exception:
        return False


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_session_tokens():
    """Return (raw_session_token, hashed_session_token, csrf_token, expires_at_ts)."""
    raw = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    return raw, hash_token(raw), csrf, time.time() + SESSION_TTL_SEC


def has_role(user_role: str, required_role: str) -> bool:
    return ROLE_LEVEL.get(user_role, -1) >= ROLE_LEVEL.get(required_role, 999)


def compute_audit_hash(prev_hash: str, at: str, actor: str, role: str, action: str, entity_type: str, entity_id: str, details: str) -> str:
    payload = "|".join([
        prev_hash or "GENESIS",
        str(at),
        str(actor),
        str(role),
        str(action),
        str(entity_type),
        str(entity_id),
        str(details),
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# Sliding-window failed-login throttle (in-memory, local server protection)
_MAX_FAILED_LOGINS = 5
_WINDOW_SEC = 300       # 5 minutes
_LOCKOUT_SEC = 60       # 1 minute cooldown
_failed_attempts = {}   # (ip, username_lower) -> list[float]
_locked_until = {}      # (ip, username_lower) -> float


def _key(ip: str, username: str):
    return ((ip or "local").strip(), (username or "").strip().lower())


def check_login_lockout(ip: str, username: str) -> int:
    """Return remaining lockout seconds (0 if allowed)."""
    k = _key(ip, username)
    now = time.time()
    until = _locked_until.get(k, 0.0)
    if until > now:
        return max(1, int(until - now))
    if k in _locked_until:
        del _locked_until[k]
    return 0


def record_login_failure(ip: str, username: str) -> int:
    """Record a failed attempt; returns lockout seconds if newly locked."""
    k = _key(ip, username)
    now = time.time()
    attempts = [t for t in _failed_attempts.get(k, []) if now - t < _WINDOW_SEC]
    attempts.append(now)
    _failed_attempts[k] = attempts
    if len(attempts) >= _MAX_FAILED_LOGINS:
        _locked_until[k] = now + _LOCKOUT_SEC
        _failed_attempts.pop(k, None)
        return _LOCKOUT_SEC
    return 0


def clear_login_failures(ip: str, username: str):
    k = _key(ip, username)
    _failed_attempts.pop(k, None)
    _locked_until.pop(k, None)


# HMAC-SHA256 signed stateless session cookies (works across serverless instances)
import base64 as _b64
import json as _json


def _b64u_enc(data: bytes) -> str:
    return _b64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_dec(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return _b64.urlsafe_b64decode(text + pad)


def sign_session(secret: str, uid: int, username: str, role: str, csrf_token: str, expires_at: float) -> str:
    payload = _b64u_enc(_json.dumps({
        "uid": uid,
        "username": username,
        "role": role,
        "csrf": csrf_token,
        "exp": int(expires_at),
    }, separators=(",", ":")).encode("utf-8"))
    sig = _b64u_enc(hmac.new(secret.encode("utf-8"), payload.encode("ascii"), hashlib.sha256).digest())
    return f"{payload}.{sig}"


def verify_signed_session(secret: str, token: str):
    """Return session user dict if signature & expiry are valid, else None."""
    if not secret or not token or "." not in token:
        return None
    parts = token.split(".")
    if len(parts) != 2:
        return None
    payload, sig = parts
    expected_sig = _b64u_enc(hmac.new(secret.encode("utf-8"), payload.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        data = _json.loads(_b64u_dec(payload).decode("utf-8"))
    except Exception:
        return None
    if time.time() > float(data.get("exp", 0)):
        return None
    return {
        "id": data["uid"],
        "username": data["username"],
        "role": data["role"],
        "csrf_token": data["csrf"],
    }
