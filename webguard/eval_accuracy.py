"""Reproducible local accuracy evaluation harness for WebGuard's passive scanner.

Runs scanner.scan() against controlled local HTTP test apps with known seeded
misconfigurations (ground truth) and reports exact TP, FP, FN, Precision, Recall,
and F1.

Note: This evaluates deterministic local fixtures, NOT OWASP Juice Shop / DVWA.
Run WebGuard with ALLOW_PRIVATE=1 against your own Juice Shop or DVWA container
and compare against ZAP baseline JSON for external benchmark testing.
"""
import http.server, json, os, sys, threading

os.environ["ALLOW_PRIVATE"] = "1"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scanner  # noqa: E402


def _serve(handler_cls):
    srv = http.server.HTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}/"


class VulnerableApp(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/.env":
            self.send_response(200); self.end_headers(); self.wfile.write(b"DB_PASSWORD=demo123\n"); return
        if self.path == "/.git/HEAD":
            self.send_response(200); self.end_headers(); self.wfile.write(b"ref: refs/heads/main\n"); return
        if self.path == "/server-status":
            self.send_response(200); self.end_headers(); self.wfile.write(b"<h1>Apache Server Status</h1>"); return
        if self.path in ("/wp-config.php.bak", "/openapi.json", "/.well-known/security.txt", "/robots.txt"):
            self.send_response(404); self.end_headers(); return
        self.send_response(200)
        self.send_header("Server", "Apache/2.4.49")
        self.send_header("Set-Cookie", "session=abc123")
        if self.headers.get("Origin") == "https://webguard.invalid":
            self.send_header("Access-Control-Allow-Origin", "https://webguard.invalid")
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(b"<html><head><title>Index of /</title></head><body><script src='https://cdn.example/app.js'></script></body></html>")
    def log_message(self, *args): pass


class HardenedApp(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/.well-known/security.txt":
            self.send_response(200); self.end_headers(); self.wfile.write(b"Contact: mailto:sec@example.com"); return
        if self.path == "/robots.txt":
            self.send_response(200); self.end_headers(); self.wfile.write(b"User-agent: *\nDisallow: /private"); return
        if self.path in ("/.env", "/.git/HEAD", "/server-status", "/wp-config.php.bak", "/openapi.json"):
            self.send_response(404); self.end_headers(); return
        self.send_response(200)
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "geolocation=()")
        self.send_header("Set-Cookie", "session=xyz; Secure; HttpOnly; SameSite=Strict")
        self.send_header("Server", "nginx")
        self.end_headers()
        self.wfile.write(b"<html><head><title>Hardened App</title></head><body>OK</body></html>")
    def log_message(self, *args): pass


class Soft404App(http.server.BaseHTTPRequestHandler):
    """Returns HTTP 200 generic HTML for unknown paths — should NOT trigger exposed file false positives."""
    def do_GET(self):
        if self.path == "/.well-known/security.txt":
            self.send_response(200); self.end_headers(); self.wfile.write(b"Contact: mailto:sec@example.com"); return
        if self.path == "/robots.txt":
            self.send_response(200); self.end_headers(); self.wfile.write(b"User-agent: *"); return
        self.send_response(200)
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=()")
        self.end_headers()
        self.wfile.write(b"<html><head><title>Not Found</title></head><body>Page does not exist</body></html>")
    def log_message(self, *args): pass


EXPECTED = [
    ("VulnerableApp", VulnerableApp, {
        "Page served without HTTPS",
        "Missing content-security-policy header",
        "Missing x-content-type-options header",
        "Missing referrer-policy header",
        "Missing permissions-policy header",
        "Missing x-frame-options header",
        "Cookie 'session' lacks Secure, HttpOnly, SameSite",
        "Software details disclosed",
        "CORS reflects any origin",
        "Directory listing enabled",
        "External scripts missing SRI integrity attribute",
        "Exposed .env file",
        "Exposed .git/HEAD",
        "Apache server-status exposed",
        "Missing /.well-known/security.txt",
        "Missing /robots.txt",
    }),
    ("HardenedApp", HardenedApp, {
        "Page served without HTTPS",  # HTTP test fixture
    }),
    ("Soft404App", Soft404App, {
        "Page served without HTTPS",  # HTTP test fixture; must NOT falsely report .env/.git/server-status
    }),
]


def run_evaluation():
    total_tp = total_fp = total_fn = 0
    details = []
    for name, cls, truth in EXPECTED:
        srv, url = _serve(cls)
        try:
            res = scanner.scan(url)
            detected = {f["title"] for f in res["findings"]}
            tp = len(detected & truth)
            fp = len(detected - truth)
            fn = len(truth - detected)
            total_tp += tp; total_fp += fp; total_fn += fn
            details.append({
                "fixture": name,
                "risk_level": res["risk_level"],
                "score": res["score"],
                "tp": tp, "fp": fp, "fn": fn,
                "false_positives": sorted(detected - truth),
                "false_negatives": sorted(truth - detected),
            })
        finally:
            srv.shutdown()

    precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else 0.0
    recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "fixtures": details,
        "total_tp": total_tp,
        "total_fp": total_fp,
        "total_fn": total_fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


if __name__ == "__main__":
    print(json.dumps(run_evaluation(), indent=2))
