#!/usr/bin/env python3
"""
Reconix engine bridge — stdin/stdout JSON lines. No HTTP, no localhost, no port.

The WPF desktop app spawns this process and talks to it over pipes.
One command per process: the app starts a fresh bridge for each command
and kills the process to stop a long-running one (scan / 403 tester).

  IN  (one JSON object on stdin):
    {"cmd": "ping"}
    {"cmd": "scan", "target": ..., "profile": ..., "options": {...}}
    {"cmd": "export", "format": "pdf|docx|xlsx|har", "result": {...},
     "out_path": "C:\\...\\report.pdf"}
    {"cmd": "retest", "finding": {...}}
    {"cmd": "diff", "old": {result}, "new": {result}}
    {"cmd": "ticket", "provider": "jira|github", "findings": [...],
     "settings": {...}, "single_summary": false, "target": ...}
    {"cmd": "repeat", "method": "GET", "url": ..., "headers": {},
     "body": "..."}
    {"cmd": "a403", "urls": [...], "options": {...}}
    {"cmd": "custom_checks", "action": "list|create|delete|test", ...}
    {"cmd": "rules", "action": "list|create|delete", ...}
    {"cmd": "login_sessions", "action": "list|check|delete|record", ...}
    {"cmd": "nuclei", "action": "status|update"}

  OUT (one JSON object per line on stdout):
    {"type": "ready", "engine": "4.9"}
    {"type": "phase"|"progress"|"finding"|"done"|"error", ...}
    {"type": "result", "data": {...}}   one-shot command answer

Secrets (passwords, cookies, API tokens) arrive over the pipe only,
are used for that one command, and are never emitted back, logged,
or written to disk by this bridge. Engine print() output is
redirected to stderr so stdout stays pure JSON lines.
"""
import contextlib
import glob
import json
import os
import re
import sys
import threading
import time

# Engine location: packaged app puts webscan next to this file's parent
# (engine/webscan), dev layout points at ../../webscan via env override.
_HERE = os.path.dirname(os.path.abspath(__file__))
_CANDIDATES = [
    os.environ.get("RECONIX_ENGINE_DIR", ""),
    os.path.join(_HERE, "webscan"),
    os.path.join(_HERE, "..", "..", "webscan"),
]
ENGINE_DIR = next((os.path.abspath(p) for p in _CANDIDATES
                   if p and os.path.isfile(os.path.join(p, "webscan.py"))), None)

ENGINE_VERSION = "4.9"
_FINDING_KEYS = ("severity", "title", "url", "param", "detail", "about",
                 "proof", "payload", "confidence", "cwe", "remediation",
                 "status", "fp_suspect", "fp_reason", "fp",
                 "response_snippet")

_REAL_STDOUT = sys.stdout
_EMIT_LOCK = threading.Lock()
# Pause gate: set = running, cleared = paused. The gate is checked
# before every engine HTTP request (Client.fetch is wrapped in
# cmd_scan), so Pause really stops new traffic, not just the UI.
# In-flight requests finish; no new request starts while paused.
_RUN_GATE = threading.Event()
_RUN_GATE.set()


def emit(obj):
    # Always the real pipe, even while engine print() is redirected away.
    # Locked: the control thread (pause/resume acks) emits too.
    with _EMIT_LOCK:
        _REAL_STDOUT.write(json.dumps(obj, ensure_ascii=False,
                                      default=str) + "\n")
        _REAL_STDOUT.flush()


def log(message):
    emit({"type": "log", "message": str(message)})


def _control_reader():
    """After the scan command, stdin carries control lines:
    {"cmd": "pause"} / {"cmd": "resume"}. Stop stays process-kill
    from the app (immediate, even while paused)."""
    for line in sys.stdin:
        line = line.strip().lstrip("\ufeff")
        if not line:
            continue
        try:
            cmd = json.loads(line)
        except ValueError:
            continue
        name = cmd.get("cmd")
        if name == "pause":
            _RUN_GATE.clear()
            emit({"type": "paused"})
            log("Scan paused — no new requests will be sent.")
        elif name == "resume":
            _RUN_GATE.set()
            emit({"type": "resumed"})
            log("Scan resumed.")


def _sanitize_request(text):
    """Stored attack request, minus credential headers. Retest/HAR need
    the request line + body; Cookie/Authorization values must never
    reach the UI, history DB, or an exported file."""
    if not text:
        return ""
    out = []
    for ln in str(text).replace("\r\n", "\n").split("\n"):
        low = ln.lower()
        if low.startswith(("cookie:", "authorization:", "x-api-key:")):
            name = ln.split(":", 1)[0]
            out.append(f"{name}: [redacted]")
        else:
            out.append(ln)
    return "\n".join(out)[:6000]


def clean_finding(f):
    out = {}
    for k in _FINDING_KEYS:
        v = f.get(k)
        if v is None or v == "" or v is False:
            continue
        out[k] = str(v)[:4000] if isinstance(v, str) else v
    req = _sanitize_request(f.get("request") or "")
    if req:
        out["request"] = req
    out.setdefault("severity", "Info")
    out.setdefault("title", "(untitled)")
    out.setdefault("url", "")
    out.setdefault("status", "Open")
    return out


def _data_dir(cmd):
    """App data folder (history DB, user rules, sessions). The desktop
    app passes it; fall back to a folder next to the engine."""
    d = cmd.get("data_dir") or os.environ.get("RECONIX_DATA_DIR") or \
        os.path.join(_HERE, "data")
    os.makedirs(d, exist_ok=True)
    return d


def _result_from(cmd):
    """Normalise a result dict coming back from the UI for exporters:
    findings must carry the keys the PDF/DOCX writers index directly."""
    result = dict(cmd.get("result") or {})
    findings = []
    for f in result.get("findings") or []:
        f = dict(f)
        if f.get("request"):
            f["request"] = _sanitize_request(f["request"])
        for k in ("severity", "title", "url", "detail", "remediation",
                  "confidence", "param", "proof", "cwe", "about",
                  "payload", "status"):
            f.setdefault(k, "")
        findings.append(f)
    result["findings"] = findings
    result.setdefault("target", cmd.get("target", ""))
    result.setdefault("profile", cmd.get("profile", ""))
    return result


# ------------------------------------------------------------------ scan

def cmd_scan(cmd):
    from wscan.engine import PROFILES, run_scan
    from wscan.client import ensure_url_scheme

    target = ensure_url_scheme(str(cmd.get("target", "")).strip())
    if not target:
        emit({"type": "error", "message": "target is required"})
        return 1
    profile = cmd.get("profile", "full")
    if profile not in PROFILES:
        emit({"type": "error",
              "message": f"unknown profile {profile!r}; "
                         f"use one of {sorted(PROFILES)}"})
        return 1
    opts_in = cmd.get("options") or {}
    opts = {"profile": profile}
    for k in ("max_pages", "max_depth", "threads"):
        if k in opts_in:
            opts[k] = int(opts_in[k])
    if opts_in.get("delay"):
        opts["delay"] = float(opts_in["delay"])
    # Pass-through scan options (same names the Android/web UI sends).
    # Secrets (cookies, auth password, ZAP key) go to the engine only:
    # they are never emitted back, logged, or written to history.
    for k in ("cookie", "cookie_b", "cookie_admin", "proxy", "openapi",
              "client_name", "company", "har_file", "zap_url", "zap_key",
              "nuclei_file", "nuclei_templates_dir", "nuclei_severities",
              "nuclei_tags"):
        if opts_in.get(k):
            opts[k] = str(opts_in[k])
    for k in ("auth_test", "idor_anon", "waf_adaptive", "bizlogic",
              "nuclei"):
        if opts_in.get(k):
            opts[k] = True
    if opts_in.get("nuclei_timeout"):
        opts["nuclei_timeout"] = int(opts_in["nuclei_timeout"])
    if isinstance(opts_in.get("nuclei_templates"), list) and \
            opts_in["nuclei_templates"]:
        opts["nuclei_templates"] = [str(p) for p in
                                    opts_in["nuclei_templates"] if p]
    if isinstance(opts_in.get("headers"), dict) and opts_in["headers"]:
        opts["headers"] = {str(k): str(v)
                           for k, v in opts_in["headers"].items()}
    if isinstance(opts_in.get("seed_urls"), list) and opts_in["seed_urls"]:
        opts["seed_urls"] = [str(u) for u in opts_in["seed_urls"] if u]
    auth_in = opts_in.get("auth") or {}
    if auth_in.get("username"):
        auth_cfg = {"username": str(auth_in["username"]),
                    "password": str(auth_in.get("password", ""))}
        if auth_in.get("login_url"):
            auth_cfg["login_url"] = str(auth_in["login_url"])
        opts["auth"] = auth_cfg
    # Recorded session by NAME only; values are read from the session
    # store inside the engine side and never cross back to the UI.
    if opts_in.get("recorded_session"):
        from wscan import loginrec
        sess = loginrec.load_session(
            str(opts_in["recorded_session"]),
            base_dir=os.path.join(_data_dir(cmd), "sessions"))
        opts = loginrec.apply_to_opts(
            opts, sess, role=opts_in.get("recorded_role") or "primary")
    # Custom checks live in the app history DB; user rules in
    # <data>/rules, merged over the engine's bundled example rules.
    data = _data_dir(cmd)
    opts["custom_checks_db"] = os.path.join(data, "reconix.db")
    user_rules = os.path.join(data, "rules")
    os.makedirs(user_rules, exist_ok=True)
    opts["rules_dir"] = _merged_rules_dir(user_rules)

    def on_event(kind, msg, finding=None):
        if kind == "finding" and finding:
            f = clean_finding(finding)
            emit({"type": "finding", "finding": f})
            log(f"[{f['severity']}] {f['title']} — {f['url']}")
        elif kind == "progress":
            pct = (finding or {}).get("pct", 0)
            emit({"type": "progress", "pct": int(pct), "message": msg or ""})
            if msg:
                log(f"{int(pct)}% — {msg}")
        elif kind == "phase":
            emit({"type": "phase", "message": msg or ""})
            if msg:
                log(msg)

    emit({"type": "phase",
          "message": f"Scan started: {target} (profile {profile})"})
    log(f"Scan started: {target} (profile {profile})")
    # Pause gate on every engine HTTP request. The engine has no
    # pause of its own, so the bridge wraps Client.fetch: while
    # paused, worker threads wait here and send nothing.
    from wscan.client import Client as _Client
    _orig_fetch = _Client.fetch

    def _gated_fetch(self, *a, **kw):
        while not _RUN_GATE.wait(0.2):
            pass
        return _orig_fetch(self, *a, **kw)

    _Client.fetch = _gated_fetch
    # DNS too: ExtRecon resolves names on its own threads, outside
    # Client.fetch. Gate getaddrinfo so Pause stops that work as well.
    import socket as _socket
    _orig_gai = _socket.getaddrinfo

    def _gated_gai(*a, **kw):
        while not _RUN_GATE.wait(0.2):
            pass
        return _orig_gai(*a, **kw)

    _socket.getaddrinfo = _gated_gai
    try:
        # Engine print() chatter must not corrupt the JSON pipe.
        with contextlib.redirect_stdout(sys.stderr):
            result = run_scan(target, opts, on_event=on_event)
    finally:
        _Client.fetch = _orig_fetch
        _socket.getaddrinfo = _orig_gai
        _RUN_GATE.set()
    if result.get("error"):
        emit({"type": "error", "message": str(result["error"])})
        return 1
    emit({"type": "done", "result": {
        "target": result.get("target", target),
        "profile": result.get("profile", profile),
        "counts": result.get("counts", {}),
        "pages": result.get("pages", 0),
        "risk_score": result.get("risk_score", 0),
        "risk_grade": result.get("risk_grade", ""),
        "duration_s": result.get("duration_s", 0),
        "findings_total": len(result.get("findings", [])),
        "coverage": result.get("coverage") or {},
    }})
    return 0


def _merged_rules_dir(user_rules):
    """Engine example rules + user rules in one folder the engine can
    load. Copies are refreshed each scan; user files win on name clash."""
    merged = os.path.join(os.path.dirname(user_rules), "rules-merged")
    os.makedirs(merged, exist_ok=True)
    for src_dir in (os.path.join(ENGINE_DIR, "rules"), user_rules):
        if os.path.isdir(src_dir):
            for fp in glob.glob(os.path.join(src_dir, "*.json")):
                try:
                    with open(fp, encoding="utf-8") as fh:
                        data = fh.read()
                    with open(os.path.join(merged, os.path.basename(fp)),
                              "w", encoding="utf-8") as fh:
                        fh.write(data)
                except OSError:
                    pass
    return merged


# ------------------------------------------------------------- one-shots

def cmd_export(cmd):
    fmt = str(cmd.get("format", "")).lower()
    out_path = str(cmd.get("out_path", "")).strip()
    if not out_path:
        emit({"type": "error", "message": "out_path is required"})
        return 1
    result = _result_from(cmd)
    with contextlib.redirect_stdout(sys.stderr):
        if fmt == "pdf":
            from wscan.report3 import to_pdf
            data = to_pdf(result)
        elif fmt == "docx":
            from wscan.report_docx import to_docx
            data = to_docx(result)
        elif fmt == "xlsx":
            from wscan.exporters import to_xlsx
            data = to_xlsx(result)
        elif fmt == "har":
            from wscan.har import build_har
            # Findings carry their (sanitised) stored requests; page
            # captures are not kept by the desktop app, so the HAR
            # holds the finding requests only. Said plainly in the UI.
            data = build_har([], result["findings"]).encode()
        else:
            emit({"type": "error", "message": f"unknown format {fmt!r}"})
            return 1
    with open(out_path, "wb") as fh:
        fh.write(data)
    emit({"type": "result", "data": {"path": out_path,
                                     "bytes": len(data), "format": fmt}})
    return 0


def cmd_retest(cmd):
    from wscan.client import Client
    from wscan.retest import retest_finding
    finding = cmd.get("finding") or {}
    if not finding.get("url"):
        emit({"type": "error", "message": "finding with url is required"})
        return 1
    with contextlib.redirect_stdout(sys.stderr):
        verdict = retest_finding(Client(), finding)
    emit({"type": "result", "data": verdict})
    return 0


def cmd_diff(cmd):
    from wscan import scandiff
    old = _result_from({"result": cmd.get("old") or {}})
    new = _result_from({"result": cmd.get("new") or {}})
    with contextlib.redirect_stdout(sys.stderr):
        d = scandiff.diff_scans(old, new, strict_target=False)
        section = scandiff.diff_to_report_section(d)
    emit({"type": "result", "data": {
        "summary": section.get("summary", ""),
        "warning": section.get("warning"),
        "new": [clean_finding(f) for f in d.get("new", [])],
        "changed": d.get("changed", []),
        "fixed": [clean_finding(f) for f in d.get("fixed", [])],
        "unchanged_count": len(d.get("unchanged", [])),
    }})
    return 0


def cmd_ticket(cmd):
    from wscan import ticketing
    provider = str(cmd.get("provider", "")).lower()
    findings = cmd.get("findings") or []
    if not findings:
        emit({"type": "error", "message": "no findings selected"})
        return 1
    # Settings are per-request only: never stored, never logged, and
    # the ticketing module redacts secrets from every error string.
    settings = dict(cmd.get("settings") or {})
    with contextlib.redirect_stdout(sys.stderr):
        if provider == "jira":
            results = ticketing.send_to_jira(
                findings, settings,
                single_summary=bool(cmd.get("single_summary")),
                target=cmd.get("target", ""))
        elif provider == "github":
            results = ticketing.send_to_github(
                findings, settings,
                single_summary=bool(cmd.get("single_summary")),
                target=cmd.get("target", ""))
        else:
            emit({"type": "error",
                  "message": f"unknown provider {provider!r}"})
            return 1
    emit({"type": "result", "data": {"results": results}})
    return 0


def cmd_repeat(cmd):
    from wscan.client import Client, ensure_url_scheme
    url = ensure_url_scheme(str(cmd.get("url", "")).strip())
    if not url:
        emit({"type": "error", "message": "URL required"})
        return 1
    method = str(cmd.get("method", "GET")).upper()
    headers = cmd.get("headers") or {}
    raw = (cmd.get("body") or "").encode() or None
    client = Client()
    with contextlib.redirect_stdout(sys.stderr):
        r = client.fetch(url, method=method, headers=headers,
                         raw_body=raw)
    emit({"type": "result", "data": {
        "status": r.status or 0,
        "elapsed": round(r.elapsed or 0, 2),
        "body": (r.body or "")[:60000],
        "request": _sanitize_request(r.request_text or ""),
        "error": "" if r.status else
                 "No response — host unreachable, DNS failed, or the "
                 "connection was refused or timed out.",
    }})
    return 0


def cmd_a403(cmd):
    from wscan import access403
    urls = [str(u).strip() for u in (cmd.get("urls") or []) if str(u).strip()]
    if not urls:
        emit({"type": "error", "message": "at least one target URL required"})
        return 1
    clean, errors = [], []
    for u in urls[:access403.MAX_URLS]:
        c, err = access403.validate_url(u)
        if err:
            errors.append(f"{u}: {err}")
        elif c not in clean:
            clean.append(c)
    if errors:
        emit({"type": "error",
              "message": "invalid target URL(s): " + "; ".join(errors)})
        return 1
    o = cmd.get("options") or {}
    opts = {
        "mode": o.get("mode") or "diagnostics",
        "cookie": o.get("cookie") or "",
        "origin": o.get("origin") or "",
        "concurrency": int(o.get("concurrency") or 3),
        "timeout": int(o.get("timeout") or 12),
        "max_requests": int(o.get("max_requests") or 1200),
    }

    def progress(**kw):
        pct = kw.get("pct")
        if pct is None and kw.get("total"):
            pct = int(100 * (kw.get("done") or 0) / kw["total"])
        emit({"type": "progress", "pct": int(pct or 0),
              "message": str(kw.get("log") or kw.get("message") or "")})

    emit({"type": "phase",
          "message": f"403 tester started: {', '.join(clean)}"})
    with contextlib.redirect_stdout(sys.stderr):
        run = access403.analyze(clean, opts, progress=progress)
    summary = run.get("summary") or {}
    results = run.get("records") or []
    emit({"type": "result", "data": {
        "summary": summary,
        "rollup": run.get("rollup") or {},
        "results": [{
            "url": r.get("url", ""),
            "classification": r.get("classification", ""),
            "test_type": r.get("type", ""),
            "label": r.get("technique", ""),
            "status": (r.get("test") or {}).get("status"),
            "detail": str(r.get("evidence") or r.get("reason")
                          or r.get("about") or "")[:600],
        } for r in results[:300]],
        "log_tail": (run.get("log") or [])[-30:],
    }})
    return 0


def cmd_custom_checks(cmd):
    from wscan import customchecks as cc
    db = os.path.join(_data_dir(cmd), "reconix.db")
    action = cmd.get("action", "list")
    with contextlib.redirect_stdout(sys.stderr):
        if action == "list":
            data = {"checks": cc.list_custom_checks(db)}
        elif action == "create":
            defn = cmd.get("definition") or {}
            errors = cc.check_definition(defn)
            if errors:
                emit({"type": "error", "message": "; ".join(errors)})
                return 1
            cc.create_custom_check(db, defn, overwrite=True)
            data = {"ok": True, "name": defn.get("name", "")}
        elif action == "delete":
            data = {"ok": bool(cc.delete_custom_check(
                db, str(cmd.get("name", ""))))}
        elif action == "test":
            from wscan.client import Client
            defn = cc.get_custom_check(db, str(cmd.get("name", "")))
            if not defn:
                emit({"type": "error", "message": "custom check not found"})
                return 1
            data = cc.run_custom_check(defn, Client(),
                                       str(cmd.get("url", "")))
        else:
            emit({"type": "error", "message": f"unknown action {action!r}"})
            return 1
    emit({"type": "result", "data": data})
    return 0


def cmd_rules(cmd):
    action = cmd.get("action", "list")
    user_dir = os.path.join(_data_dir(cmd), "rules")
    os.makedirs(user_dir, exist_ok=True)
    if action == "list":
        rules = []
        for src, origin in ((os.path.join(ENGINE_DIR, "rules"), "bundled"),
                            (user_dir, "yours")):
            if not os.path.isdir(src):
                continue
            for fp in sorted(glob.glob(os.path.join(src, "*.json"))):
                try:
                    with open(fp, encoding="utf-8") as fh:
                        data = json.load(fh)
                    for rule in data if isinstance(data, list) else [data]:
                        rules.append({
                            "file": os.path.basename(fp),
                            "name": rule.get("name", ""),
                            "severity": rule.get("severity", ""),
                            "origin": origin})
                except Exception:
                    pass
        emit({"type": "result", "data": {"rules": rules}})
        return 0
    if action == "create":
        name = str(cmd.get("name") or "custom rule").strip()
        slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "rule"
        match = {}
        if cmd.get("url"):
            match["url"] = str(cmd["url"])
        if cmd.get("body"):
            match["body"] = str(cmd["body"])
        if cmd.get("header_name"):
            match["header"] = {str(cmd["header_name"]):
                               str(cmd.get("header_value") or ".*")}
        if cmd.get("status"):
            match["status"] = int(cmd["status"])
        if not match:
            emit({"type": "error",
                  "message": "a rule needs at least one match field "
                             "(URL, body, header or status)"})
            return 1
        for key in ("url", "body"):
            if key in match:
                try:
                    re.compile(match[key])
                except re.error as exc:
                    emit({"type": "error",
                          "message": f"invalid {key} regex: {exc}"})
                    return 1
        rule = {"name": name,
                "severity": str(cmd.get("severity") or "Medium"),
                "detail": str(cmd.get("detail")
                              or "Custom rule matched."),
                "match": match}
        fname = f"ui-{slug}.json"
        with open(os.path.join(user_dir, fname), "w",
                  encoding="utf-8") as fh:
            json.dump([rule], fh, indent=1)
        emit({"type": "result", "data": {"ok": True, "file": fname}})
        return 0
    if action == "delete":
        fname = os.path.basename(str(cmd.get("file", "")))
        fpath = os.path.join(user_dir, fname)
        if os.path.isfile(fpath):
            os.unlink(fpath)
            emit({"type": "result", "data": {"ok": True}})
        else:
            emit({"type": "error",
                  "message": "only your own rules can be deleted; "
                             "bundled example rules stay"})
            return 1
        return 0
    emit({"type": "error", "message": f"unknown action {action!r}"})
    return 1


def cmd_login_sessions(cmd):
    from wscan import loginrec
    base = os.path.join(_data_dir(cmd), "sessions")
    os.makedirs(base, exist_ok=True)
    action = cmd.get("action", "list")
    with contextlib.redirect_stdout(sys.stderr):
        if action == "list":
            out = []
            for name in loginrec.list_sessions(base_dir=base):
                # Names + origin + cookie NAMES only — never values.
                try:
                    sess = loginrec.load_session(name, base_dir=base)
                    out.append({
                        "name": name,
                        "origin": sess.get("origin", ""),
                        "created_at": sess.get("created_at", ""),
                        "cookie_names": [c.get("name", "") for c in
                                         sess.get("cookies") or []],
                        "token_keys": sorted(
                            (sess.get("tokens") or {}).keys())})
                except Exception:
                    out.append({"name": name, "origin": "",
                                "created_at": ""})
            data = {"sessions": out}
        elif action == "check":
            sess = loginrec.load_session(str(cmd.get("name", "")),
                                         base_dir=base)
            data = {"name": cmd.get("name", ""),
                    "check": loginrec.check_session(sess)}
        elif action == "delete":
            loginrec.delete_session(str(cmd.get("name", "")),
                                    base_dir=base)
            data = {"ok": True}
        elif action == "record":
            name = str(cmd.get("name") or "").strip()
            if not name:
                emit({"type": "error",
                      "message": "session name required"})
                return 1
            login_url = str(cmd.get("login_url") or "")
            emit({"type": "phase",
                  "message": "Recording in Chromium — watch the "
                             "browser window"})
            session = loginrec.record_with_browser(
                cmd.get("steps") or [], base_url=login_url,
                headless=bool(cmd.get("headless", False)))
            session["name"] = name
            if login_url:
                session["probe_url"] = login_url
            loginrec.save_session(session, name=name, base_dir=base)
            # Sanitised summary only — never a password/session value.
            data = {"ok": True, "name": name,
                    "origin": session.get("origin", ""),
                    "created_at": session.get("created_at", ""),
                    "cookie_names": [c.get("name", "") for c in
                                     session.get("cookies") or []],
                    "token_keys": sorted(
                        (session.get("tokens") or {}).keys())}
        else:
            emit({"type": "error",
                  "message": f"unknown action {action!r}"})
            return 1
    emit({"type": "result", "data": data})
    return 0


def cmd_nuclei(cmd):
    from wscan import nuclei as nuclei_mod
    action = cmd.get("action", "status")
    with contextlib.redirect_stdout(sys.stderr):
        if action == "status":
            binary = nuclei_mod.find_nuclei_binary()
            data = {"installed": bool(binary), "binary": binary or "",
                    "update_command":
                        nuclei_mod.update_templates_command() or "",
                    "note": "" if binary else
                            getattr(nuclei_mod, "NOT_INSTALLED_NOTE",
                                    "nuclei binary not found on PATH")}
        elif action == "update":
            # Explicit click only — never during a scan.
            ok, note = nuclei_mod.run_template_update()
            data = {"ok": bool(ok), "note": str(note)}
        else:
            emit({"type": "error",
                  "message": f"unknown action {action!r}"})
            return 1
    emit({"type": "result", "data": data})
    return 0


_COMMANDS = {
    "scan": cmd_scan,
    "export": cmd_export,
    "retest": cmd_retest,
    "diff": cmd_diff,
    "ticket": cmd_ticket,
    "repeat": cmd_repeat,
    "a403": cmd_a403,
    "custom_checks": cmd_custom_checks,
    "rules": cmd_rules,
    "login_sessions": cmd_login_sessions,
    "nuclei": cmd_nuclei,
}


def run(cmd):
    if ENGINE_DIR is None:
        emit({"type": "error",
              "message": "Reconix engine not found next to bridge.py"})
        return 1
    sys.path.insert(0, ENGINE_DIR)
    name = cmd.get("cmd")
    if name == "ping":
        from wscan.engine import PROFILES
        emit({"type": "pong", "engine": ENGINE_VERSION,
              "profiles": sorted(PROFILES),
              "commands": sorted(_COMMANDS)})
        return 0
    handler = _COMMANDS.get(name)
    if handler is None:
        emit({"type": "error", "message": f"unknown cmd: {name!r}"})
        return 1
    return handler(cmd)


def main():
    try:
        # utf-8-sig on stdin: tolerate a BOM if the sender ever writes one
        # (.NET Encoding.UTF8 does); json.loads rejects a BOM-prefixed line.
        sys.stdin.reconfigure(encoding="utf-8-sig", errors="replace")
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    emit({"type": "ready", "engine": ENGINE_VERSION})
    for line in sys.stdin:
        line = line.strip().lstrip("\ufeff")
        if not line:
            continue
        try:
            cmd = json.loads(line)
        except ValueError:
            emit({"type": "error", "message": "invalid JSON on stdin"})
            continue
        if cmd.get("cmd") == "scan":
            # Control lines (pause/resume) arrive on stdin while the
            # scan runs on this thread.
            threading.Thread(target=_control_reader, daemon=True).start()
        try:
            return run(cmd)
        except Exception as exc:  # never die without telling the UI
            emit({"type": "error", "message": f"{type(exc).__name__}: {exc}"})
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
