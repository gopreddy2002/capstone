"""AI Decision-Support Engine for WebGuard (multi-provider + offline fallback).

Supports external LLM providers via environment variables (no keys hardcoded):
  - ANTHROPIC_API_KEY  (Claude Messages API)
  - GEMINI_API_KEY     (Google Gemini API)
  - OPENAI_API_KEY     (OpenAI Chat Completions API)
  - OLLAMA_URL         (Local Ollama server, e.g. http://127.0.0.1:11434)
Optional override:
  - WG_AI_MODEL        (override default model for the active provider)

When no API key / local LLM is configured, WebGuard automatically uses its
deterministic Built-in Decision Engine so decision briefs work offline.
"""
import json, os, urllib.error, urllib.request
from typing import Optional

DEFAULT_MODELS = {
    "anthropic": "claude-sonnet-4-20250514",
    "gemini": "gemini-2.5-flash",
    "openai": "gpt-4o-mini",
    "ollama": "llama3.1",
}

FIX_SNIPPETS = {
    "content-security-policy": "add_header Content-Security-Policy \"default-src 'self'; frame-ancestors 'none'; base-uri 'self';\" always;",
    "strict-transport-security": "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
    "x-content-type-options": "add_header X-Content-Type-Options \"nosniff\" always;",
    "x-frame-options": "add_header X-Frame-Options \"DENY\" always;",
    "referrer-policy": "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
    "permissions-policy": "add_header Permissions-Policy \"geolocation=(), microphone=(), camera=()\" always;",
}


def detect_ai_provider() -> dict:
    """Detect configured LLM provider without exposing any API key."""
    custom_model = os.getenv("WG_AI_MODEL", "").strip()
    if os.getenv("ANTHROPIC_API_KEY", "").strip():
        return {"provider": "anthropic", "label": "Anthropic Claude", "model": custom_model or DEFAULT_MODELS["anthropic"], "mode": "llm"}
    if os.getenv("GEMINI_API_KEY", "").strip():
        return {"provider": "gemini", "label": "Google Gemini", "model": custom_model or DEFAULT_MODELS["gemini"], "mode": "llm"}
    if os.getenv("OPENAI_API_KEY", "").strip():
        return {"provider": "openai", "label": "OpenAI", "model": custom_model or DEFAULT_MODELS["openai"], "mode": "llm"}
    if os.getenv("OLLAMA_URL", "").strip():
        return {"provider": "ollama", "label": "Local Ollama", "model": custom_model or DEFAULT_MODELS["ollama"], "mode": "llm"}
    return {
        "provider": "builtin",
        "label": "Built-in Decision Engine (Offline)",
        "model": "rule-based-v1",
        "mode": "offline",
    }


def _call_llm(system_prompt: str, user_prompt: str, provider_info: dict) -> str:
    prov = provider_info["provider"]
    model = provider_info["model"]

    if prov == "anthropic":
        key = os.getenv("ANTHROPIC_API_KEY", "").strip()
        body = json.dumps({
            "model": model,
            "max_tokens": 900,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=body,
            headers={
                "Content-Type": "application/json",
                "x-api-key": key,
                "anthropic-version": "2023-06-01",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read(1_000_000).decode("utf-8", "replace"))
        parts = [c.get("text", "") for c in data.get("content", []) if c.get("type") == "text"]
        return "\n".join(parts).strip()

    if prov == "gemini":
        key = os.getenv("GEMINI_API_KEY", "").strip()
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"
        body = json.dumps({
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {"maxOutputTokens": 900, "temperature": 0.2},
        }).encode("utf-8")
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read(1_000_000).decode("utf-8", "replace"))
        cands = data.get("candidates") or []
        parts = ((cands[0].get("content") or {}).get("parts") or []) if cands else []
        return "\n".join(p.get("text", "") for p in parts).strip()

    if prov == "openai":
        key = os.getenv("OPENAI_API_KEY", "").strip()
        body = json.dumps({
            "model": model,
            "max_tokens": 900,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.openai.com/v1/chat/completions",
            data=body,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read(1_000_000).decode("utf-8", "replace"))
        choices = data.get("choices") or []
        return (choices[0].get("message", {}).get("content", "") if choices else "").strip()

    if prov == "ollama":
        base = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
        body = json.dumps({
            "model": model,
            "stream": False,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{base}/api/chat",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read(1_000_000).decode("utf-8", "replace"))
        return (data.get("message", {}).get("content", "")).strip()

    raise RuntimeError("No external LLM provider configured.")


def _effort_for(title: str) -> str:
    low = title.lower()
    if any(k in low for k in ("header", "server", "powered-by", "generator", "robots", "security.txt")):
        return "Low (~15 min)"
    if any(k in low for k in ("cookie", "cors", "directory listing", ".env", ".git", "server-status", "backup")):
        return "Medium (~1–2 hrs)"
    if any(k in low for k in ("content-security-policy", "https", "certificate", "tls", "mixed content", "sri")):
        return "Medium–High (half day)"
    return "Medium (~1–2 hrs)"


def _priority_for(severity: str, kind: str = "") -> str:
    if severity == "High":
        return "P0 — Immediate" if kind == "Confirmed" else "P0 — Urgent (24–72h)"
    if severity == "Medium":
        return "P1 — Soon (7–14d)"
    if severity == "Low":
        return "P2 — Backlog (30–60d)"
    return "P3 — Informational"


def _decision_badge(risk_level: str, score: int, high_count: int) -> tuple:
    if high_count > 0 or risk_level == "High":
        return (
            "FIX BEFORE DEPLOY",
            "High",
            "At least one High-severity exposure or cumulative score threshold (25+) was reached. Remediate P0 items before treating this target as production-ready.",
        )
    if risk_level == "Medium" or score >= 10:
        return (
            "REMEDIATE SOON",
            "Medium",
            "No critical/High blockers were found by passive checks, but browser hardening or transport gaps warrant scheduled P1 remediation.",
        )
    return (
        "ACCEPTABLE BASELINE",
        "Low",
        "Passive baseline looks healthy. Keep monitoring on schedule and validate dynamic/authenticated flows separately.",
    )


def _compact_scan_context(scan: dict) -> str:
    findings = [
        {
            "severity": f.get("severity"),
            "title": f.get("title"),
            "kind": f.get("kind"),
            "evidence": str(f.get("evidence", ""))[:140],
            "mitre": [m["id"] for m in f.get("mitre", [])],
        }
        for f in scan.get("findings", [])[:20]
    ]
    return json.dumps({
        "target": scan.get("target"),
        "risk_level": scan.get("risk_level"),
        "score": scan.get("score"),
        "risk_reason": scan.get("risk_reason"),
        "summary": scan.get("summary"),
        "passed_count": len(scan.get("passed", [])),
        "findings": findings,
    }, indent=2)


def analyze_scan_decision(scan: dict) -> dict:
    """Generate a structured AI decision brief for a scan (LLM or offline fallback)."""
    prov = detect_ai_provider()
    findings = scan.get("findings", [])
    summary = scan.get("summary", {})
    decision, decision_level, decision_note = _decision_badge(
        scan.get("risk_level", "Low"), scan.get("score", 0), summary.get("High", 0)
    )

    actions = []
    nginx_lines = []
    seen_snippets = set()
    mitre_ids = set()
    for f in findings:
        title = f.get("title", "")
        sev = f.get("severity", "Info")
        for m in f.get("mitre", []):
            mitre_ids.add(f"{m['id']} ({m['tactic_name']})")
        actions.append({
            "priority": _priority_for(sev, f.get("kind", "")),
            "severity": sev,
            "title": title,
            "effort": _effort_for(title),
            "treatment": "Mitigate" if sev in ("High", "Medium") else "Accept / Hardening",
            "action": f.get("fix", "Review configuration."),
        })
        tl = title.lower()
        for hdr, snip in FIX_SNIPPETS.items():
            if hdr in tl and hdr not in seen_snippets:
                seen_snippets.add(hdr)
                nginx_lines.append(snip)

    # Sort highest severity first
    sev_order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    actions.sort(key=lambda a: sev_order.get(a["severity"], 4))

    narrative = (
        f"Target {scan.get('target')} scored {scan.get('score')}/100 ({scan.get('risk_level')} risk) with "
        f"{summary.get('High', 0)} High, {summary.get('Medium', 0)} Medium, {summary.get('Low', 0)} Low, "
        f"and {summary.get('Info', 0)} Info findings. "
        f"Decision: {decision}. {decision_note}"
    )
    if actions:
        top = actions[0]
        narrative += f" Start with '{top['title']}' ({top['priority']}, {top['effort']})."

    used_provider = prov["label"]
    mode = "offline"
    llm_error = None
    if prov["mode"] == "llm":
        sys_p = (
            "You are WebGuard's concise defensive security decision advisor. "
            "Given passive scan findings JSON, return a crisp executive brief covering: "
            "(1) Go/No-Go deployment decision, (2) top 3 prioritized actions with effort, "
            "(3) GRC risk treatment advice (Mitigate/Accept/Transfer/Avoid), and (4) business impact. "
            "Do not invent vulnerabilities beyond the provided findings."
        )
        try:
            llm_text = _call_llm(sys_p, _compact_scan_context(scan), prov)
            if llm_text:
                narrative = llm_text
                mode = "llm"
        except Exception as e:
            llm_error = str(e)[:160]
            used_provider = f"Built-in Decision Engine (fallback; {prov['label']} failed)"

    return {
        "provider": used_provider,
        "model": prov["model"] if mode == "llm" else "rule-based-v1",
        "mode": mode,
        "llm_error": llm_error,
        "decision": decision,
        "decision_level": decision_level,
        "decision_note": decision_note,
        "narrative": narrative,
        "prioritized_actions": actions[:12],
        "mitre_context": sorted(mitre_ids)[:8],
        "nginx_snippet": "\n".join(nginx_lines) if nginx_lines else None,
        "target": scan.get("target"),
        "scan_id": scan.get("id"),
        "score": scan.get("score"),
        "risk_level": scan.get("risk_level"),
    }


def analyze_grc_decision(overview: dict) -> dict:
    """Produce an executive GRC prioritization brief (LLM or offline fallback)."""
    prov = detect_ai_provider()
    recommendations = []

    if overview.get("overdue_count", 0) > 0:
        recommendations.append({
            "priority": "P0 — Immediate",
            "area": "Overdue Risk Treatments",
            "recommendation": f"Resolve or formally re-approve {overview['overdue_count']} overdue risk(s) past due date.",
        })
    if overview.get("risks_by_level", {}).get("High", 0) > 0:
        recommendations.append({
            "priority": "P0 — Immediate",
            "area": "High-Severity Open Risks",
            "recommendation": f"Assign dedicated mitigation owners to {overview['risks_by_level']['High']} open High risk(s) (target 14-day SLA).",
        })
    if overview.get("vendors_high", 0) > 0:
        recommendations.append({
            "priority": "P1 — Soon",
            "area": "Third-Party Vendor Risk",
            "recommendation": f"Request updated security attestations / remediation plans from {overview['vendors_high']} high-risk vendor(s).",
        })
    if overview.get("incidents_open", 0) > 0:
        recommendations.append({
            "priority": "P1 — Soon",
            "area": "Open Incidents",
            "recommendation": f"Drive root-cause analysis and corrective actions to closure for {overview['incidents_open']} open incident(s).",
        })
    for fw in overview.get("frameworks", []):
        if fw.get("readiness_pct", 100) < 60:
            recommendations.append({
                "priority": "P2 — Planned",
                "area": f"{fw['framework']} Readiness",
                "recommendation": f"Focus control testing & evidence collection on {fw['framework']} (currently {fw['readiness_pct']}%).",
            })
    if not recommendations:
        recommendations.append({
            "priority": "P3 — Maintain",
            "area": "Continuous Governance",
            "recommendation": "Maintain recurring scans, quarterly control tests, and policy acknowledgements.",
        })

    readiness = overview.get("overall_readiness", 0)
    decision = "ESCALATE TO LEADERSHIP" if (overview.get("overdue_count", 0) > 0 or overview.get("risks_by_level", {}).get("High", 0) > 0) else ("IMPROVE CONTROLS" if readiness < 75 else "ON TRACK")
    decision_level = "High" if decision == "ESCALATE TO LEADERSHIP" else ("Medium" if decision == "IMPROVE CONTROLS" else "Low")
    narrative = (
        f"GRC posture shows {overview.get('risks_open', 0)} open risk(s), "
        f"{overview.get('overdue_count', 0)} overdue alert(s), "
        f"{readiness}% overall framework readiness, and {overview.get('incidents_open', 0)} open incident(s). "
        f"Executive decision: {decision}."
    )

    used_provider = prov["label"]
    mode = "offline"
    llm_error = None
    if prov["mode"] == "llm":
        sys_p = (
            "You are a concise GRC advisor. Summarize executive priorities based solely on the provided metrics "
            "(open risks, overdue count, framework readiness, vendors, incidents). Suggest the top 3 concrete decisions."
        )
        compact = json.dumps({k: overview.get(k) for k in ("risks_open", "risks_by_level", "overdue_count", "overall_readiness", "frameworks", "vendors_high", "incidents_open", "policies_approved")}, indent=2)
        try:
            llm_text = _call_llm(sys_p, compact, prov)
            if llm_text:
                narrative = llm_text
                mode = "llm"
        except Exception as e:
            llm_error = str(e)[:160]
            used_provider = f"Built-in Decision Engine (fallback; {prov['label']} failed)"

    return {
        "provider": used_provider,
        "model": prov["model"] if mode == "llm" else "rule-based-v1",
        "mode": mode,
        "llm_error": llm_error,
        "decision": decision,
        "decision_level": decision_level,
        "narrative": narrative,
        "recommendations": recommendations,
    }


def ask_advisor(question: str, scan: Optional[dict] = None) -> dict:
    """Answer a user question grounded in the optional selected scan."""
    q = (question or "").strip()
    if not q:
        raise ValueError("Enter a question.")
    prov = detect_ai_provider()

    if prov["mode"] == "llm":
        sys_p = (
            "You are WebGuard's defensive web security assistant. Answer concisely and practically "
            "using only defensive guidance. Do not generate exploit payloads."
        )
        ctx = f"\n\nSelected scan context:\n{_compact_scan_context(scan)}" if scan else ""
        try:
            ans = _call_llm(sys_p, q + ctx, prov)
            if ans:
                return {"answer": ans, "provider": prov["label"], "model": prov["model"], "mode": "llm"}
        except Exception:
            pass

    # Deterministic grounded offline answer
    ql = q.lower()
    if scan and any(k in ql for k in ("first", "priority", "fix", "start", "important", "worst", "deploy")):
        brief = analyze_scan_decision(scan)
        top = brief["prioritized_actions"][:3]
        lines = [f"Decision for {scan['target']}: {brief['decision']} ({scan['score']}/100, {scan['risk_level']} risk)."]
        for i, a in enumerate(top, 1):
            lines.append(f"{i}. [{a['priority']}] {a['title']} ({a['effort']}) — {a['action']}")
        ans = "\n".join(lines)
    elif "csp" in ql or "content-security-policy" in ql:
        ans = "Start with a Report-Only CSP (Content-Security-Policy-Report-Only: default-src 'self'; frame-ancestors 'none'; base-uri 'self'), verify no browser console blocks, then switch to enforcing mode."
    elif "hsts" in ql or "tls" in ql or "https" in ql:
        ans = "Enforce HTTPS redirects globally, disable TLS 1.0/1.1, renew certificates before 30 days left, and send: Strict-Transport-Security: max-age=31536000; includeSubDomains."
    elif "cookie" in ql or "session" in ql:
        ans = "Set session cookies with HttpOnly (blocks JS theft), Secure (HTTPS only), and SameSite=Strict or Lax (mitigates CSRF)."
    elif "cors" in ql:
        ans = "Avoid echoing arbitrary Origin headers or combining wildcard '*' with credentials. Validate Origin against an explicit server-side allowlist."
    elif "mitre" in ql or "att&ck" in ql:
        ans = "Open the MITRE ATT&CK tab to see exact technique mappings (e.g., T1557 AiTM for HTTP/HSTS, T1539 for weak cookies, T1552.001 for exposed .env/.git) and export a Navigator Layer v4.5 JSON."
    elif "score" in ql or "risk" in ql:
        ans = "WebGuard weights findings as High=7, Medium=4, Low=2, Info=0 (capped at 100). Overall level is High if any High finding exists or score >= 25; Medium if any Medium exists or score >= 10; else Low."
    elif scan:
        ans = f"For {scan['target']} ({scan['risk_level']}, {scan['score']}/100): focus first on any High findings, then add missing CSP/HSTS/X-Content-Type-Options/X-Frame-Options headers and push open items into the GRC Risk Register."
    else:
        ans = "Select a scan in the AI Advisor tab to get prioritized remediation guidance, or set ANTHROPIC_API_KEY / GEMINI_API_KEY / OPENAI_API_KEY / OLLAMA_URL for full conversational LLM answers."

    return {"answer": ans, "provider": "Built-in Decision Engine (Offline)", "model": "rule-based-v1", "mode": "offline"}
