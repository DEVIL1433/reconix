#!/usr/bin/env python3
"""
Reconix web interface — dashboard on http://127.0.0.1:8777

Features: projects, scan profiles, live progress (expand-safe), risk score,
finding management (status / notes / false-positive suppression), scan
diffing, HTTP repeater, scheduled scans (+webhook alerts), trends, site map,
CSV/PDF/HTML/JSON reports, optional API token. Stdlib only; SQLite storage.
"""
import argparse
import base64
import hmac
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wscan.client import Client, ensure_url_scheme          # noqa: E402
from wscan.core import fingerprint_of    # noqa: E402
from wscan.engine import diff_scans, run_scan   # noqa: E402
from wscan.report3 import attacks_for, to_csv, to_pdf        # noqa: E402
from wscan.report_docx import to_docx          # noqa: E402
from wscan.retest import retest_finding        # noqa: E402
# 4.0 integrations (all stdlib; a broken optional module must never
# take the scanner down, so each import is guarded like access403).
try:
    from wscan import ai as _ai_mod
except Exception:
    _ai_mod = None
try:
    from wscan import customchecks as _cc_mod
except Exception:
    _cc_mod = None
try:
    from wscan import exporters as _exporters
except Exception:
    _exporters = None
try:
    from wscan import falsepositives as _fp_mod
except Exception:
    _fp_mod = None
try:
    from wscan import loginrec as _loginrec
except Exception:
    _loginrec = None
try:
    from wscan import nuclei as _nuclei_mod
except Exception:
    _nuclei_mod = None
try:
    from wscan import scandiff as _scandiff
except Exception:
    _scandiff = None
try:
    from wscan import ticketing as _ticket_mod
except Exception:
    _ticket_mod = None

try:
    from wscan import access403 as _a403   # standalone 403 Tester module
except Exception:                          # a broken module must never
    _a403 = None                           # take the scanner down with it

RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
from webscan import write_html           # noqa: E402

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scans.db")


def _asset_uri(name):
    try:
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "assets", name)
        with open(p, "rb") as fh:
            return "data:image/png;base64," + base64.b64encode(
                fh.read()).decode()
    except Exception:
        return ""


MARK_URI = _asset_uri("reconix-mark.png")
LOCKUP_URI = _asset_uri("reconix-lockup.png")
LIVE = {}
LIVE_LOCK = threading.Lock()
A403 = {}
A403_LOCK = threading.Lock()


def db():
    conn = sqlite3.connect(DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS scans (
        id TEXT PRIMARY KEY, target TEXT, started TEXT, finished TEXT,
        status TEXT, result TEXT, project TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS projects (
        id TEXT PRIMARY KEY, name TEXT, client TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS finding_meta (
        target TEXT, fp TEXT, status TEXT, notes TEXT,
        PRIMARY KEY (target, fp))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS schedules (
        id TEXT PRIMARY KEY, target TEXT, interval_hours REAL,
        opts TEXT, last_run TEXT, enabled INTEGER)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY, value TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS assets (
        domain TEXT, host TEXT, data TEXT, first_seen TEXT, last_seen TEXT,
        PRIMARY KEY (domain, host))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS repeater_log (
        id TEXT PRIMARY KEY, created TEXT, name TEXT, request TEXT,
        response TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS a403_runs (
        id TEXT PRIMARY KEY, target TEXT, started TEXT, finished TEXT,
        status TEXT, result TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS retest_runs (
        id TEXT PRIMARY KEY, scan_id TEXT, target TEXT, started TEXT,
        finished TEXT, status TEXT, result TEXT)""")
    # migrate older scans tables
    try:
        conn.execute("ALTER TABLE scans ADD COLUMN project TEXT")
    except Exception:
        pass
    try:
        conn.execute("ALTER TABLE scans ADD COLUMN opts TEXT")
    except Exception:
        pass
    return conn


def _asset_cleanup(conn, removed_targets):
    """Drop attack-surface inventory that no stored scan covers anymore.

    Assets live in their own table (a persistent inventory kept for
    cross-scan diffing), keyed by root domain — deleting scan rows alone
    used to leave them behind, so the Attack Surface page kept showing
    results after History was cleared. Rule: if no scans remain, the
    whole inventory goes; otherwise only the root domains whose scans
    were all removed. Returns how many asset rows were deleted.
    """
    from urllib.parse import urlparse

    from wscan.extrecon import root_domain

    def _root(target):
        t = target or ""
        host = urlparse(t if "://" in t else "https://" + t).hostname or ""
        return root_domain(host) if host else ""

    remaining = [r[0] for r in conn.execute("SELECT target FROM scans")]
    if not remaining:
        n = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        conn.execute("DELETE FROM assets")
        return n
    covered = {_root(t) for t in remaining} - {""}
    gone = {_root(t) for t in removed_targets} - covered - {""}
    n = 0
    for d in gone:
        n += conn.execute("DELETE FROM assets WHERE domain=?",
                          (d,)).rowcount
    return n


def get_setting(key, default=""):
    conn = db()
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    conn.close()
    return row[0] if row else default


def set_setting(key, value):
    conn = db()
    conn.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, value))
    conn.commit()
    conn.close()


def ensure_api_token():
    """First-run loopback auth: a fresh install has no token, which
    leaves the whole local API open to any local process. Generate a
    per-install random token once and keep it in the settings table
    (the app's private data directory — never in the repo, never in
    git). The token is delivered to the user's browser only by
    injection into the served HTML page, never via an API endpoint."""
    token = get_setting("api_token")
    if not token:
        token = secrets.token_urlsafe(32)
        set_setting("api_token", token)
    return token


def fp_suppress_set(target):
    conn = db()
    rows = conn.execute(
        "SELECT fp FROM finding_meta WHERE target=? AND status='fp'",
        (target,)).fetchall()
    conn.close()
    return {r[0] for r in rows}


def save_scan(scan_id, target, started, status, result=None, project="",
              opts_json=None):
    conn = db()
    if opts_json is None:
        row = conn.execute("SELECT opts FROM scans WHERE id=?",
                           (scan_id,)).fetchone()
        opts_json = row[0] if row else None
    conn.execute("INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?,?,?)",
                 (scan_id, target, started,
                  result.get("finished_at") if result else None, status,
                  json.dumps(result) if result else None, project,
                  opts_json))
    conn.commit()
    conn.close()


def fire_webhook(result):
    url = get_setting("webhook_url")
    if not url or not result:
        return
    changes = result.get("changes") or {}
    if result.get("counts", {}).get("Critical", 0) < 1 \
            and not changes.get("has_changes"):
        return
    try:
        text = (f"Reconix: {result['counts'].get('Critical', 0)} CRITICAL "
                f"finding(s) on {result['target']} "
                f"(risk {result.get('risk_score')}/100)")
        if changes.get("has_changes"):
            bits = []
            if changes.get("new_serious_findings"):
                bits.append("new serious: " + ", ".join(
                    changes["new_serious_findings"][:4]))
            if changes.get("new_subdomains"):
                bits.append("new subdomains: " + ", ".join(
                    changes["new_subdomains"][:4]))
            if changes.get("new_ports"):
                bits.append("new ports: " + ", ".join(
                    str(p) for p in changes["new_ports"][:6]))
            if changes.get("new_endpoints"):
                bits.append(f"{len(changes['new_endpoints'])} new endpoint(s)")
            if changes.get("new_tech"):
                bits.append("new tech: " + ", ".join(changes["new_tech"][:4]))
            text += " | Surface changes — " + "; ".join(bits)
        payload = json.dumps({
            "text": text, "target": result["target"],
            "counts": result["counts"], "changes": changes}).encode()
        req = urllib.request.Request(url, data=payload,
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=8)
    except Exception:
        pass


def compute_changes(target, result, scan_id=None):
    """Attack-surface diff vs the previous completed scan of this target."""
    changes = {"has_changes": False}
    try:
        conn = db()
        rows = conn.execute(
            "SELECT id, result FROM scans WHERE target=? AND status='done' "
            "ORDER BY started DESC, rowid DESC LIMIT 5", (target,)).fetchall()
        conn.close()
        prev = None
        for rid, rj in rows:
            if rj and rid != scan_id:
                prev = json.loads(rj)
                break
        if not prev:
            return changes
        cur_fp = {f.get("fp") for f in result.get("findings", [])}
        prev_fp = {f.get("fp") for f in prev.get("findings", [])}
        new_crit = [f["title"] for f in result.get("findings", [])
                    if f.get("fp") not in prev_fp
                    and f["severity"] in ("Critical", "High")]
        changes["new_serious_findings"] = new_crit
        pr, cr = prev.get("recon") or {}, result.get("recon") or {}
        changes["new_subdomains"] = sorted(
            set(cr.get("subdomains", [])) - set(pr.get("subdomains", [])))
        changes["new_ports"] = sorted(
            {p["port"] for p in cr.get("ports", [])}
            - {p["port"] for p in pr.get("ports", [])})
        changes["new_endpoints"] = sorted(
            set((result.get("sitemap") or {}).keys())
            - set((prev.get("sitemap") or {}).keys()))[:20]
        pext = prev.get("extrecon") or {}
        cext = result.get("extrecon") or {}
        if cext:
            p_hosts = {a["host"] for a in pext.get("assets", [])}
            c_hosts = {a["host"] for a in cext.get("assets", [])}
            changes["new_assets"] = sorted(c_hosts - p_hosts)[:20]
            changes["removed_assets"] = sorted(p_hosts - c_hosts)[:20]
            if changes["new_assets"] or changes["removed_assets"]:
                changes["has_changes"] = True
        ptech = set((pr.get("fingerprint") or {}).get("tech", []))
        ctech = set((cr.get("fingerprint") or {}).get("tech", []))
        changes["new_tech"] = sorted(ctech - ptech)
        changes["has_changes"] = any([
            changes["new_serious_findings"], changes["new_subdomains"],
            changes["new_ports"], changes["new_endpoints"],
            changes["new_tech"]])
    except Exception:
        pass
    return changes


SCAN_QUEUE = []          # [{scan_id, target, opts, project}]
QUEUE_LOCK = threading.Lock()
MAX_CONCURRENT_SCANS = 2
_SECRET_OPT_KEYS = ("cookie", "cookie_b", "cookie_admin", "nvd_api_key")


def _redact_opts(opts):
    """Opts as stored in SQLite for queue persistence / resume: secret
    values are replaced by a marker, never written to disk."""
    out = {}
    for k, v in (opts or {}).items():
        if k.startswith("_") or k == "suppress":
            continue
        if k in _SECRET_OPT_KEYS:
            out[k] = "__stored__" if v else v
        elif k == "recorded_session":
            # Name only by construction (the picker sends a session
            # name, never session material); stored verbatim as a name.
            out[k] = v
        elif k == "auth" and isinstance(v, dict):
            a = dict(v)
            if a.get("password"):
                a["password"] = "__stored__"
            out[k] = a
        else:
            out[k] = v
    return out


def _scan_key(target, opts):
    return (target, (opts or {}).get("profile", "full"))


def launch_scan(target, opts, project=""):
    """Dedupe + queue gate for scan starts. The same target+profile can
    never run twice: an identical start returns the existing scan.
    Beyond MAX_CONCURRENT_SCANS, scans queue and start automatically
    as slots free up. Returns (scan_id, state) with state in
    started | queued | duplicate."""
    target = ensure_url_scheme(target)
    key = _scan_key(target, opts)
    scan_id = uuid.uuid4().hex[:12]
    started = time.strftime("%Y-%m-%d %H:%M:%S")
    with QUEUE_LOCK:
        with LIVE_LOCK:
            for sid, st in LIVE.items():
                if st.get("status") in ("running", "queued") \
                        and st.get("scan_key") == key:
                    return sid, "duplicate"
            running = sum(1 for st in LIVE.values()
                          if st.get("status") == "running")
        if running >= MAX_CONCURRENT_SCANS:
            SCAN_QUEUE.append({"scan_id": scan_id, "target": target,
                               "opts": opts, "project": project})
            with LIVE_LOCK:
                LIVE[scan_id] = {
                    "id": scan_id, "target": target, "status": "queued",
                    "started": started,
                    "phase": "Queued — waiting for a free scan slot",
                    "progress": 0, "progress_label": "queued",
                    "findings": [], "log": [], "stop_event": None,
                    "project": project, "scan_key": key}
            save_scan(scan_id, target, started, "queued",
                      project=project,
                      opts_json=json.dumps(_redact_opts(opts)))
            return scan_id, "queued"
        threading.Thread(target=run_scan_thread,
                         args=(scan_id, target, opts, project),
                         daemon=True).start()
        return scan_id, "started"


def pump_queue():
    """Start queued scans while slots are free (called as scans end)."""
    with QUEUE_LOCK:
        while SCAN_QUEUE:
            with LIVE_LOCK:
                running = sum(1 for st in LIVE.values()
                              if st.get("status") == "running")
            if running >= MAX_CONCURRENT_SCANS:
                return
            job = SCAN_QUEUE.pop(0)
            threading.Thread(target=run_scan_thread,
                             args=(job["scan_id"], job["target"],
                                   job["opts"], job["project"]),
                             daemon=True).start()


def run_scan_thread(scan_id, target, opts, project=""):
    started = time.strftime("%Y-%m-%d %H:%M:%S")
    stop_event = threading.Event()
    opts = dict(opts)
    opts["_stop"] = stop_event
    opts["suppress"] = fp_suppress_set(target)
    opts.setdefault("rules_dir", RULES_DIR)
    if not opts.get("company"):
        opts["company"] = get_setting("company_name")
    if not opts.get("logo_data") and LOCKUP_URI and \
            not get_setting("logo_path"):
        opts["logo_data"] = LOCKUP_URI
    if not opts.get("logo_data") and get_setting("logo_path"):
        try:
            import base64 as _b64
            import mimetypes as _mt
            _lp = get_setting("logo_path")
            with open(_lp, "rb") as fh:
                opts["logo_data"] = (f"data:{_mt.guess_type(_lp)[0] or 'image/png'}"
                                      ";base64," + _b64.b64encode(fh.read()).decode())
        except Exception:
            pass

    def on_event(kind, msg, finding=None):
        with LIVE_LOCK:
            st = LIVE.get(scan_id)
            if not st:
                return
            if kind == "phase":
                st["phase"] = msg
                st["log"].append(msg)
            elif kind == "progress":
                st["progress"] = (finding or {}).get("pct", 0)
                if msg:
                    st["progress_label"] = msg
            elif kind == "finding" and finding:
                st["findings"].append(finding)
            st["log"] = st["log"][-60:]

    with LIVE_LOCK:
        LIVE[scan_id] = {"id": scan_id, "target": target, "status": "running",
                         "started": started, "phase": "starting",
                         "progress": 0, "progress_label": "",
                         "findings": [], "log": [], "stop_event": stop_event,
                         "project": project,
                         "scan_key": _scan_key(target, opts)}
    save_scan(scan_id, target, started, "running", project=project,
              opts_json=json.dumps(_redact_opts(opts)))
    # false-positive memory: verdicts from earlier scans of this target
    # suppress the same findings before the engine even starts
    try:
        _c = db()
        _fps = [r[0] for r in _c.execute(
            "SELECT fp FROM finding_meta WHERE target=? AND status='fp'",
            (target,)).fetchall()]
        _c.close()
        if _fps:
            opts["suppress"] = set(_fps)
    except Exception:
        pass
    try:
        result = run_scan(target, opts, on_event=on_event)
        status = "error" if result.get("error") else "done"
    except Exception as e:
        result = {"target": target, "error": str(e), "findings": [],
                  "counts": {}, "pages": 0,
                  "finished_at": time.strftime("%Y-%m-%d %H:%M:%S")}
        status = "error"
    if status == "done":
        ext = result.get("extrecon") or {}
        if ext.get("assets"):
            try:
                conn = db()
                for a in ext["assets"]:
                    conn.execute(
                        "INSERT OR REPLACE INTO assets VALUES (?,?,?,?,?)",
                        (ext.get("root_domain", ""), a["host"],
                         json.dumps(a), a.get("first_seen", ""),
                         a.get("last_seen", "")))
                conn.commit()
                conn.close()
            except Exception:
                pass
        result["changes"] = compute_changes(target, result, scan_id)
        if result["changes"].get("has_changes"):
            save_scan(scan_id, target, started, status, result, project)
    save_scan(scan_id, target, started, status, result, project)
    fire_webhook(result)
    with LIVE_LOCK:
        LIVE.pop(scan_id, None)  # results live in SQLite now — don't leak
    pump_queue()


def _save_retest(run_id, scan_id, target, started, status, result):
    conn = db()
    conn.execute("INSERT OR REPLACE INTO retest_runs VALUES (?,?,?,?,?,?,?)",
                 (run_id, scan_id, target, started,
                  time.strftime("%Y-%m-%d %H:%M:%S"), status,
                  json.dumps(result) if result else None))
    conn.commit()
    conn.close()


def run_retest_thread(run_id, scan_id):
    """One-click Verify-Fix retest of EVERY finding in a stored scan."""
    started = time.strftime("%Y-%m-%d %H:%M:%S")
    conn = db()
    row = conn.execute("SELECT target, result FROM scans WHERE id=?",
                       (scan_id,)).fetchone()
    conn.close()
    if not row or not row[1]:
        _save_retest(run_id, scan_id, "", started, "error",
                     {"error": "scan has no stored results"})
        return
    target = row[0]
    try:
        findings = json.loads(row[1]).get("findings", [])
    except Exception:
        findings = []
    client = Client()
    verdicts = []
    for f in findings:
        try:
            v = retest_finding(client, f)
        except Exception as e:
            v = {"verdict": "Changed", "detail": f"retest error: {e}"}
        verdicts.append({"id": f.get("id"), "title": f.get("title"),
                         "url": f.get("url"),
                         "severity": f.get("severity"),
                         "verdict": v["verdict"], "detail": v["detail"]})
    counts = {}
    for v in verdicts:
        counts[v["verdict"]] = counts.get(v["verdict"], 0) + 1
    _save_retest(run_id, scan_id, target, started, "done",
                 {"verdicts": verdicts, "counts": counts})


def scheduler_loop():
    while True:
        time.sleep(45)
        try:
            conn = db()
            rows = conn.execute(
                "SELECT id, target, interval_hours, opts, last_run FROM "
                "schedules WHERE enabled=1").fetchall()
            conn.close()
            now = time.time()
            for sid, target, hours, opts_json, last_run in rows:
                target = ensure_url_scheme(target)
                due = True
                if last_run:
                    last = time.mktime(time.strptime(last_run,
                                                     "%Y-%m-%d %H:%M:%S"))
                    due = (now - last) >= float(hours) * 3600
                if due:
                    with LIVE_LOCK:
                        already = any(
                            st.get("status") == "running"
                            and st.get("target") == target
                            for st in LIVE.values())
                    if already:
                        continue  # previous run still going — skip cycle
                    scan_id = uuid.uuid4().hex[:12]
                    conn = db()
                    conn.execute("UPDATE schedules SET last_run=? WHERE id=?",
                                 (time.strftime("%Y-%m-%d %H:%M:%S"), sid))
                    conn.commit()
                    conn.close()
                    threading.Thread(
                        target=run_scan_thread,
                        args=(scan_id, target, json.loads(opts_json or "{}")),
                        daemon=True).start()
        except Exception:
            pass


UI = r"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Reconix 4.10 — Vulnerability Scanner & Attack Surface</title>
<style>
:root{--bg:#0a0a0b;--panel:#101012;--panel2:#141416;--line:#232326;--txt:#dcdce0;
--mut:#8e8e96;--crit:#f4534a;--high:#f59e0b;--med:#eab308;--low:#22c55e;--info:#8e8e96;--navy:#f2f2f4}
*{box-sizing:border-box}
body{margin:0;font-family:'Segoe UI',system-ui,-apple-system,Roboto,'Helvetica Neue',Arial,sans-serif;font-size:14px;line-height:1.55;background:var(--bg);color:var(--txt);display:flex;min-height:100vh}
aside{width:224px;flex:none;background:var(--panel);border-right:1px solid var(--line);position:sticky;top:0;height:100vh;display:flex;flex-direction:column}
.logo{font-size:23px;font-weight:800;letter-spacing:.01em;color:var(--navy);padding:16px 18px 4px}
.logo .xgrad{color:#fafafa}
.logo .ver{font-size:13px;font-weight:700;color:var(--mut);vertical-align:super}
.logo span{color:#71717a}
.tagline{color:var(--mut);font-size:10px;letter-spacing:.22em;padding:0 18px 14px;border-bottom:1px solid var(--line)}
nav{padding:10px 8px;flex:1;overflow:auto}
nav button{display:flex;width:100%;align-items:center;gap:9px;background:none;border:0;border-left:3px solid transparent;color:var(--txt);font-size:14px;font-weight:600;padding:10px 12px;cursor:pointer;border-radius:0 8px 8px 0;text-align:left}
nav button:hover{background:var(--panel2)}
nav button.active{background:#161618;border-left-color:#fafafa;color:#fafafa}
nav .badge{background:#26262a;color:#e4e4e7;font-size:11px;border-radius:9px;padding:0 7px;margin-left:auto}
.sidefoot{padding:12px 18px;border-top:1px solid var(--line)}
.wrap{flex:1;min-width:0}
.topbar{display:flex;align-items:center;gap:12px;background:var(--panel);border-bottom:1px solid var(--line);padding:10px 22px;position:sticky;top:0;z-index:5}
.topbar h2{margin:0;font-size:17px;color:var(--navy)}
main{max-width:1240px;margin:0 auto;padding:24px 26px}
.view{display:none}.view.active{display:block}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px;margin-bottom:18px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
input,select,button{font-family:inherit}
input[type=text],input[type=password],select,textarea{background:var(--panel2);border:1px solid var(--line);color:var(--txt);padding:10px;border-radius:8px;font-size:14px}
input[type=text]{flex:1;min-width:200px}
input[type=number]{width:80px;background:var(--panel2);border:1px solid var(--line);color:var(--txt);padding:9px;border-radius:8px}
label{font-size:12px;color:var(--mut)}
button{background:#fafafa;color:#0a0a0b;border:0;padding:10px 20px;border-radius:8px;font-size:14px;font-weight:700;cursor:pointer}
button.alt{background:#1b1b1e;color:#e4e4e7;border:1px solid #2a2a2e;padding:9px 14px}
button.danger{background:#b3261e;color:#fff}
button:disabled{opacity:.5;cursor:wait}
.stats{display:flex;gap:10px;flex-wrap:wrap}
.stat{flex:1;min-width:100px;background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:10px;text-align:center}
.stat b{font-size:26px;display:block;font-weight:700;color:var(--navy)}
.finding{border:1px solid var(--line);border-left-width:3px;border-radius:8px;margin:12px 0;background:#0c0c0e}
.finding summary{cursor:pointer;padding:14px 16px;list-style:none;font-size:15px}
.finding .body{padding:0 16px 16px}
.sev{font-weight:700;text-transform:uppercase;font-size:11px;padding:2px 8px;border-radius:20px;letter-spacing:.5px;border:1px solid transparent}
.crit{background:rgba(244,83,74,.13);color:#f4534a;border-color:rgba(244,83,74,.45)}.high{background:rgba(245,158,11,.12);color:#f59e0b;border-color:rgba(245,158,11,.4)}.med{background:rgba(234,179,8,.12);color:#eab308;border-color:rgba(234,179,8,.4)}.low{background:rgba(34,197,94,.12);color:#4ade80;border-color:rgba(34,197,94,.4)}.info{background:rgba(142,142,150,.12);color:#a1a1aa;border-color:rgba(142,142,150,.35)}
.conf{color:var(--mut);font-size:12px;margin-left:8px}
pre{background:#0b0b0d;border:1px solid var(--line);border-radius:6px;padding:10px;overflow:auto;font-family:'Cascadia Code',Consolas,'Courier New',monospace;font-size:12.5px;line-height:1.5;white-space:pre-wrap;word-break:break-all}
h3{color:var(--navy);font-weight:700;letter-spacing:.01em}
h4{margin:14px 0 6px;color:#8e8e96;font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.log{font-family:'Cascadia Code',Consolas,monospace;font-size:12px;color:var(--mut);max-height:150px;overflow:auto}
.pbar{height:6px;background:#1f1f22;border-radius:3px;overflow:hidden;margin:6px 0 4px}
.pfill{height:100%;width:0%;background:#fafafa;border-radius:3px;transition:width .5s ease}
.pmeta{font-size:13px;color:var(--mut);margin-bottom:6px}
.pmeta b{color:#fafafa;font-size:14px}
.about{background:#101418;border-left:3px solid #3f3f46;padding:7px 10px;border-radius:0 8px 8px 0;margin:8px 0;font-size:13.5px}
table{width:100%;border-collapse:collapse}
td,th{padding:9px 8px;border-bottom:1px solid var(--line);text-align:left;font-size:13px}
th{text-transform:uppercase;font-size:11px;letter-spacing:.06em;color:var(--mut);font-weight:700}
a{color:#93c5fd;cursor:pointer}
.proof{border-left:3px solid #22c55e;padding-left:10px}
.hidden{display:none}.muted{color:var(--mut);font-size:12px}
textarea{width:100%;font-family:'Cascadia Code',Consolas,monospace;font-size:12.5px;line-height:1.5}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:860px){.grid2{grid-template-columns:1fr}body{flex-direction:column}aside{width:100%;height:auto;position:static}nav{display:flex;overflow:auto}nav button{white-space:nowrap}}
.pill{display:inline-block;background:#1b1b1e;color:#d4d4d8;border:1px solid #2a2a2e;border-radius:9px;padding:0 8px;font-size:11px;font-weight:700}
.pill.new{background:rgba(34,197,94,.15);color:#4ade80;border-color:rgba(34,197,94,.4)}
.riskbar{height:8px;border-radius:4px;background:#1f1f22;overflow:hidden;min-width:70px}
.riskbar i{display:block;height:100%}
.dl-add{background:rgba(34,197,94,.14)}.dl-del{background:rgba(244,83,74,.14)}
.cls-confirmed{color:var(--crit);font-weight:700}.cls-potential{color:var(--med);font-weight:700}
.cls-denied{color:#4ade80;font-weight:700}.cls-inconclusive{color:var(--info);font-weight:700}
.cls-bypass_verified{color:var(--crit);font-weight:700}.cls-weakness_verified{color:var(--crit);font-weight:700}.cls-bypass_candidate{color:#f59e0b;font-weight:700}.cls-misconfig_suspected{color:var(--med);font-weight:700}
.cls-waf_block{color:#a78bfa;font-weight:700}.cls-auth_required{color:var(--info);font-weight:700}
.cls-block_confirmed{color:#4ade80;font-weight:700}
.modebtn{padding:7px 16px;border:1px solid var(--line);background:var(--panel2);border-radius:8px;cursor:pointer;font-weight:600;color:var(--txt)}
.modebtn.on{background:#fafafa;color:#0a0a0b;border-color:#fafafa}
pre .hk{color:var(--navy);font-weight:700}
.secttl{font-size:11px;font-weight:800;letter-spacing:.08em;text-transform:uppercase;color:var(--navy);margin:22px 0 10px;border-bottom:1px solid var(--line);padding-bottom:5px}
#view-scanner .secttl,#view-vapt .secttl{margin:0 0 4px;border-bottom:none;padding-bottom:0}
/* --- Scan view redesign (4.7.2; Devil's supplied design) ---
   Scoped to #view-scanner so no other view changes. */
#view-scanner{font-family:Inter,system-ui,-apple-system,'Segoe UI',sans-serif;color:#e6e9ef}
#view-scanner .rx-intro{margin:4px 0 0;font-size:14px;color:#98a2b3}
#view-scanner .card{display:block;background:#151922;border:1px solid #252b38;border-radius:14px;padding:24px;margin-top:20px;margin-bottom:0}
#view-scanner .rx-adv{margin:32px 0 0;font-size:12px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:#98a2b3}
#view-scanner .ch{display:flex;gap:14px;align-items:center;margin-bottom:20px;list-style:none;cursor:default}
#view-scanner summary.ch{cursor:pointer}
#view-scanner summary.ch::-webkit-details-marker{display:none}
#view-scanner details:not([open]) .ch{margin-bottom:0}
#view-scanner details[open] .chev{transform:rotate(180deg)}
#view-scanner .ci{width:40px;height:40px;border-radius:10px;background:#1e2533;display:flex;align-items:center;justify-content:center;color:#7fb0ff;flex:none}
#view-scanner .ci svg{width:20px;height:20px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
#view-scanner .chev{margin-left:auto;width:20px;height:20px;fill:none;stroke:#98a2b3;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;flex:none}
#view-scanner .ct{margin:0;font-size:16px;font-weight:600;color:#e6e9ef}
#view-scanner .cs{margin:2px 0 0;font-size:13px;color:#98a2b3}
#view-scanner .g{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(220px,1fr))}
#view-scanner .row{display:flex;flex-wrap:wrap;gap:16px;align-items:flex-end}
#view-scanner .row .f{flex:1 1 200px}
#view-scanner .f{display:flex;flex-direction:column;gap:6px}
#view-scanner .l{font-size:13px;font-weight:500;color:#c9d0dc}
#view-scanner .f input,#view-scanner .f select{flex:none;width:100%;height:44px;border:1px solid #2c3445;border-radius:8px;background:#0d0f14;color:#e6e9ef;padding:0 12px;font:inherit;font-size:14px}
#view-scanner .f input::placeholder{color:#7b8596}
#view-scanner .f input:focus,#view-scanner .f select:focus{outline:2px solid #3b82f6;outline-offset:1px;border-color:#3b82f6}
#view-scanner .h{font-size:12px;color:#8b95a7}
#view-scanner .sub{border-top:1px solid #252b38;margin-top:24px;padding-top:20px}
#view-scanner .sh{margin:0 0 14px;font-size:12px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:#98a2b3}
#view-scanner .btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;height:44px;padding:0 20px;border-radius:8px;font:inherit;font-size:14px;font-weight:600;cursor:pointer;border:1px solid #2c3445;background:#1b2130;color:#e6e9ef}
#view-scanner .btn:hover{background:#242c40}
#view-scanner .btn:focus-visible{outline:2px solid #3b82f6;outline-offset:2px}
#view-scanner .pri{background:#2563eb;border-color:#2563eb;color:#fff}
#view-scanner .pri:hover{background:#1d4fd0}
#view-scanner .pri svg{width:14px;height:14px;fill:currentColor}
#view-scanner .btn.danger{background:#b3261e;border-color:#b3261e;color:#fff}
#view-scanner .chk{display:flex;gap:12px;align-items:flex-start;padding:12px 14px;border:1px solid #2c3445;border-radius:8px;background:#0d0f14;min-height:44px;cursor:pointer}
#view-scanner .chk input{width:18px;height:18px;margin:2px 0 0;accent-color:#3b82f6;flex:none}
#view-scanner .chk b{display:block;font-size:14px;font-weight:500;color:#e6e9ef}
#view-scanner .chk small{display:block;font-size:12px;color:#8b95a7;margin-top:2px}
#view-scanner .note{font-size:13px;color:#98a2b3;margin:0}
#view-scanner .bar{display:flex;justify-content:flex-end;margin-top:28px}
#view-scanner .btn.hidden{display:none}
#view-vapt .vapt-includes{list-style:none;padding:0;margin:0 0 14px;display:flex;flex-wrap:wrap;gap:8px}
#view-vapt .vapt-includes li{font-size:13px;color:#d4d4d8;background:#1b1b1e;border:1px solid #2a2a2e;border-radius:6px;padding:6px 10px}
.fgrid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
@media(max-width:860px){.fgrid{grid-template-columns:1fr}}
.fld label{display:block;font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--mut);margin-bottom:5px}
.fld input{width:100%}
.fld input[type=number]{width:100%}
.fld .hint{font-size:11.5px;color:var(--mut);margin-top:4px}
.tgl{display:inline-flex;align-items:center;gap:7px;background:var(--panel2);border:1px solid var(--line);border-radius:16px;padding:6px 13px;font-size:13px;font-weight:600;cursor:pointer;color:var(--txt)}
.tgl input{accent-color:var(--navy);width:15px;height:15px}
.authstrip{display:flex;gap:10px;align-items:flex-start;background:rgba(234,179,8,.07);border:1px solid rgba(234,179,8,.35);border-radius:8px;padding:11px 13px;margin-top:16px}
.authstrip input{width:17px;height:17px;margin-top:1px;accent-color:#b3261e;flex:none}
.howto{font-size:13px;color:var(--mut);margin:6px 0 2px;padding-left:18px}
.howto li{margin:4px 0}
.sumchip{display:inline-block;border-radius:11px;padding:3px 11px;font-size:12px;font-weight:700;color:#fff;margin:0 6px 6px 0}
.jrow{display:grid;grid-template-columns:132px 1fr;gap:18px;padding:16px 0;border-top:1px solid var(--line);align-items:start}
.jrow:first-child{border-top:none;padding-top:4px}
.jlab{font-size:11px;font-weight:700;letter-spacing:1.1px;text-transform:uppercase;color:#e4e4e7;padding-top:3px}
.jlab span{display:block;color:#5b5b63;font-weight:500;letter-spacing:.3px;text-transform:none;margin-top:3px;font-size:11.5px}
.jtxt{font-size:14px;line-height:1.65;color:var(--txt)}
.jtxt .mono{font-family:'Cascadia Code',Consolas,monospace;font-size:12.5px;color:#e4e4e7;word-break:break-all}
.atk{list-style:none;margin:0;padding:0}
.atk li{font-size:14px;line-height:1.55;padding:3px 0 3px 16px;position:relative;color:var(--txt)}
.atk li:before{content:"";position:absolute;left:0;top:10px;width:5px;height:5px;border-radius:50%;background:#fafafa}
.jfix{font-size:14px;line-height:1.6;color:#a3e635}
.jproof{font-family:'Cascadia Code',Consolas,monospace;font-size:12.5px;line-height:1.65;color:#b9b9c0;white-space:pre-wrap;word-break:break-word}
.jpayload{font-family:'Cascadia Code',Consolas,monospace;font-size:12.5px;line-height:1.65;color:#e4e4e7;background:var(--panel2);border:1px solid var(--line);border-radius:6px;padding:9px 11px;white-space:pre-wrap;word-break:break-word}
.tech{margin-top:8px;border-top:1px solid var(--line);padding-top:10px}
.tech>summary{cursor:pointer;color:#71717a;font-size:12.5px;list-style:none}
@media(max-width:860px){.jrow{grid-template-columns:1fr;gap:5px}}
.cf-overlay{position:fixed;inset:0;background:rgba(4,4,6,.68);display:flex;align-items:center;justify-content:center;z-index:60}
.cf-overlay.hidden{display:none}
.cf-card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px;width:min(430px,92vw);box-shadow:0 18px 50px rgba(0,0,0,.55)}
.cf-title{font-size:15px;font-weight:800;margin-bottom:6px}
.cf-msg{color:var(--mut);font-size:13.5px;line-height:1.55;white-space:pre-wrap}
.cf-actions{display:flex;justify-content:flex-end;gap:10px;margin-top:18px}
#toasts{position:fixed;right:18px;bottom:18px;display:flex;flex-direction:column;gap:8px;z-index:70;max-width:min(430px,90vw)}
.toast{background:var(--panel2);border:1px solid var(--line);border-left:3px solid var(--low);color:var(--txt);padding:11px 14px;border-radius:9px;font-size:13.5px;cursor:pointer;box-shadow:0 10px 30px rgba(0,0,0,.5);opacity:1;transition:opacity .3s}
.toast.err{border-left-color:var(--crit)}
.toast.out{opacity:0}
main{padding:28px 30px}
.card h3{letter-spacing:.01em}
.stat b{font-variant-numeric:tabular-nums}
.advblock{background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin:10px 0;font-size:13.5px;line-height:1.6}
.advblock h4{margin:2px 0 8px}
.advblock .lbl{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--mut);margin-right:6px}
.tickbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:10px 12px;margin:10px 0}
.tickbar input[type=text],.tickbar input[type=password]{min-width:160px}
.recstep{display:flex;gap:8px;flex-wrap:wrap;margin:6px 0}
.recstep select,.recstep input{flex:1;min-width:120px}
@media(max-width:860px){main{padding:16px 12px}.card{padding:14px}.tickbar{flex-direction:column;align-items:stretch}}

</style></head><body>
<aside>
  <div class="logo">RECONI<span class="xgrad">X</span> <span class="ver">4.10</span></div>
  <div class="tagline">DISCOVER · SCAN · SECURE</div>
  <nav id="nav">
    <button data-view="dashboard" class="active" onclick="show('dashboard')">Dashboard</button>
    <button data-view="scanner" onclick="show('scanner')">Scan</button>
    <button data-view="vapt" onclick="show('vapt')">VAPT</button>
    <button data-view="surface" onclick="show('surface')">Attack Surface <span class="badge" id="sfBadge">0</span></button>
    <button data-view="findings" onclick="show('findings')">Findings</button>
    <button data-view="repeater" onclick="show('repeater')">Repeater</button>
    <button data-view="a403" onclick="show('a403')">403 Tester</button>
    <button data-view="automation" onclick="show('automation')">Schedules &amp; Rules</button>
    <button data-view="history" onclick="show('history')">History</button>
    <button data-view="settings" onclick="show('settings')">Settings</button>
  </nav>
  <div class="sidefoot"><input type="text" id="apiToken" placeholder="API token (if set)" style="width:100%;min-width:0;flex:none" onchange="localStorage.setItem('wscan_token',this.value)"></div>
</aside>
<div class="wrap">
<div class="topbar"><h2 id="viewTitle">Dashboard</h2><span class="muted" id="topSub">Proof-based scanning with external reconnaissance</span></div>
<main>
<div id="live" class="hidden" style="margin-top:12px">
    <div class="pbar"><div class="pfill" id="pfill"></div></div>
    <div class="pmeta"><b id="ppct">0%</b> <span id="plabel"></span></div>
    <div><b id="phase">…</b></div><div class="log" id="log"></div>
  </div>
<div id="recorderCard" class="card hidden">
  <h3 style="margin:4px 0 10px">Recorded session — login recorder</h3>
  <div class="muted" style="margin-bottom:10px">Record a login once in Chromium, reuse the session for scans. The server stores only the session (cookies/tokens); passwords are stripped before anything is saved, and session values are never shown here or written into scan history.</div>
  <div class="row"><label style="flex:1">Session name <input type="text" id="recName" placeholder="e.g. main-account"></label>
  <label style="flex:1">Login URL <input type="text" id="recLoginUrl" placeholder="https://target/login"></label></div>
  <div id="recSteps" style="margin-top:8px"></div>
  <div class="row" style="margin-top:6px"><button class="alt" onclick="addRecStep()">+ Step</button>
  <button onclick="recordLogin()">&#9654; Record in browser</button>
  <button class="alt" onclick="showRecorder(false)">Close</button>
  <span id="recOut" class="muted"></span></div>
  <div id="recSessions" style="margin-top:10px"></div>
</div>

<!-- ================= DASHBOARD ================= -->
<section class="view active" id="view-dashboard">
  <div class="stats" id="dashStats"></div>
  <div class="grid2" style="margin-top:16px">
    <div class="card"><h3 style="margin:4px 0 10px">Current target</h3><div id="dashRecent"></div></div>
    <div class="card"><h3 style="margin:4px 0 10px">Risk trend <span class="muted" id="trendNote"></span></h3><div id="trend"></div>
    <div class="muted">Highest-risk assets right now:</div><div id="dashAssets"></div></div>
  </div>
</section>

<!-- ================= SCAN ================= -->
<!-- ================= SCAN ================= -->
<section class="view" id="view-scanner">
<p class="rx-intro">Run a single scan with the profile you pick. Results open in the report view; download the PDF when you want it.</p>

<section class="card">
<div class="ch"><div class="ci"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"></circle><circle cx="12" cy="12" r="4"></circle></svg></div><div><h2 class="ct">Target</h2><p class="cs">What to scan and which profile to use.</p></div></div>
<label class="f" style="margin-bottom:16px"><span class="l">Target URL</span><input type="text" id="target" placeholder="http://127.0.0.1:8080  or  https://example.com"></label>
<div class="row">
<label class="f"><span class="l">Scan profile</span><select id="profile"><option value="full">Full scan (incl. external recon)</option><option value="recon">External recon only</option><option value="quick">Quick</option><option value="api">API</option><option value="passive">Passive only</option></select></label>
<label class="f"><span class="l">Project</span><select id="project"><option value="">No project</option></select></label>
<button class="btn pri" type="button" id="scanBtn" onclick="startScan()">&#9654; Start Scan</button>
<button class="btn danger hidden" type="button" id="stopBtn" onclick="stopScan()">&#9632; Stop</button>
</div>
<div class="row" style="margin-top:16px">
<label class="f"><span class="l">New project name</span><input type="text" id="newProject" placeholder="New project name"></label>
<label class="f"><span class="l">Client (optional)</span><input type="text" id="newClient" placeholder="Client (optional)"></label>
<button class="btn" type="button" onclick="addProject()">+ Project</button>
</div>
</section>

<section class="card">
<div class="ch"><div class="ci"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"></circle><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"></path></svg></div><div><h2 class="ct">Crawl settings</h2><p class="cs">How far and how fast the scanner explores the target.</p></div></div>
<div class="row"><div class="g" style="flex:1 1 100%">
<label class="f"><span class="l">Max pages</span><input type="number" id="maxPages" value="60"></label>
<label class="f"><span class="l">Depth</span><input type="number" id="maxDepth" value="3"></label>
<label class="f"><span class="l">Threads</span><input type="number" id="threads" value="6"></label>
<label class="f"><span class="l">Session cookie</span><input type="text" id="cookie" placeholder="session=..."><span class="h">Optional. Paste a logged-in session.</span></label>
</div></div>
</section>

<h2 class="rx-adv">Advanced options</h2>

<details class="card" open>
<summary class="ch"><div class="ci"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="11" width="14" height="9" rx="2"></rect><path d="M8 11V8a4 4 0 018 0v3"></path></svg></div><div><h3 class="ct">Authentication</h3><p class="cs">Credentials and recorded logins for authenticated scanning.</p></div><svg class="chev" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 9l6 6 6-6"></path></svg></summary>
<div class="g">
<label class="f"><span class="l">Auth user</span><input type="text" id="authUser" autocomplete="off"></label>
<label class="f"><span class="l">Auth pass</span><input type="password" id="authPass" autocomplete="off"></label>
<label class="f"><span class="l">Login URL</span><input type="text" id="authUrl" placeholder="/login"><span class="h">Defaults to /login</span></label>
</div>
<div class="sub">
<h4 class="sh">Recorded sessions</h4>
<div class="row">
<label class="f" style="flex:2 1 280px"><span class="l">Recorded session</span><select id="recordedSession"><option value="">— none (use Cookie field instead) —</option></select></label>
<label class="f"><span class="l">Role</span><select id="recordedRole"><option value="primary">primary</option><option value="second">second user</option></select></label>
<button class="btn" type="button" onclick="loadLoginSessions()">Refresh sessions</button>
<button class="btn" type="button" onclick="showRecorder(true)">Record new login</button>
</div>
</div>
</details>

<details class="card" open>
<summary class="ch"><div class="ci"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="9" cy="8" r="3"></circle><path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6M16 5a3 3 0 010 6M18 14c1.8.7 3 2.5 3 5"></path></svg></div><div><h3 class="ct">Access control testing</h3><p class="cs">Compare what different users and roles can reach.</p></div><svg class="chev" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 9l6 6 6-6"></path></svg></summary>
<div class="g">
<label class="f"><span class="l">Cookie B (IDOR)</span><input type="text" id="cookieB" placeholder="second user's session"><span class="h">Used to check access across two users.</span></label>
<label class="f"><span class="l">Admin cookie (matrix)</span><input type="text" id="cookieAdmin" placeholder="admin session"><span class="h">Used to build the role access matrix.</span></label>
</div>
<div class="g" style="margin-top:16px">
<label class="chk"><input type="checkbox" id="idorAnon"><span><b>IDOR anon</b><small>Also test object access with no session.</small></span></label>
<label class="chk"><input type="checkbox" id="authTest"><span><b>Default-creds test</b><small>Try common default credentials.</small></span></label>
</div>
</details>

<details class="card" open>
<summary class="ch"><div class="ci"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 3v5M15 3v5M6 8h12v3a6 6 0 01-12 0zM12 17v4"></path></svg></div><div><h3 class="ct">Integrations &amp; reporting</h3><p class="cs">Proxy, imports and report branding.</p></div><svg class="chev" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 9l6 6 6-6"></path></svg></summary>
<div class="g">
<label class="f"><span class="l">Proxy (Burp)</span><input type="text" id="proxy" placeholder="http://127.0.0.1:8080"></label>
<label class="f"><span class="l">ZAP API URL</span><input type="text" id="zapUrl" placeholder="http://127.0.0.1:8090"></label>
<label class="f"><span class="l">OpenAPI URL</span><input type="text" id="openapi" placeholder="https://.../openapi.json"></label>
<label class="f"><span class="l">HAR file path (seed)</span><input type="text" id="harFile" placeholder="C:\\captures\\traffic.har"></label>
<label class="f"><span class="l">Client name (reports)</span><input type="text" id="clientName" placeholder="Acme Ltd"></label>
</div>
</details>

<details class="card" open>
<summary class="ch"><div class="ci"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"></path></svg></div><div><h3 class="ct">Nuclei</h3><p class="cs">Template-based checks that run alongside the scan.</p></div><svg class="chev" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 9l6 6 6-6"></path></svg></summary>
<label class="chk" style="margin-bottom:16px"><input type="checkbox" id="useNuclei"><span><b>Run Nuclei</b><small>Include Nuclei templates in this scan.</small></span></label>
<div class="g">
<label class="f"><span class="l">Template paths</span><input type="text" id="nucleiTemplates" placeholder="/path/to/template.yaml, ..."><span class="h">Comma-separated.</span></label>
<label class="f"><span class="l">Templates directory</span><input type="text" id="nucleiTemplatesDir" placeholder="/path/to/templates"></label>
<label class="f"><span class="l">Severities</span><input type="text" id="nucleiSeverities" placeholder="critical,high"></label>
<label class="f"><span class="l">Tags</span><input type="text" id="nucleiTags" placeholder="cve"></label>
<label class="f"><span class="l">Timeout (s)</span><input type="number" id="nucleiTimeout" value="300"></label>
</div>
<div class="sub">
<div class="row">
<button class="btn" type="button" onclick="nucleiUpdateCmd()">Show update command</button>
<button class="btn" type="button" onclick="nucleiUpdate()">Update templates now</button>
<span id="nucleiUpdOut" class="note" style="flex:1 1 260px;align-self:center">Template updates run only when you click — never during a scan.</span>
</div>
</div>
</details>

<section class="card">
<div class="ch"><div class="ci"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"></path><path d="M9 12l2 2 4-4"></path></svg></div><div><h2 class="ct">Scan behaviour</h2><p class="cs">Modes the engine uses on every scan.</p></div></div>
<div class="g">
<label class="chk"><input type="checkbox" id="wafAdaptive" checked><span><b>WAF-adaptive mode</b><small>Human pacing, evasion, quiet retry of blocked checks.</small></span></label>
<label class="chk"><input type="checkbox" id="bizlogicChk" checked><span><b>Business-logic attacks</b><small>Step-skip / replay / price tampering on the HAR workflow.</small></span></label>
<label class="chk"><input type="checkbox" id="aiChk"><span><b>AI assistance</b><small>Local model only — suggests payloads, logic tests and report text; the engine still proves every finding.</small></span></label>
</div>
</section>

<div class="bar"><button class="btn pri" type="button" onclick="startScan()">&#9654; Start Scan</button></div>
</section>

<!-- ================= VAPT ================= -->
<section class="view" id="view-vapt">
<div class="card">
  <div class="secttl">VAPT scan <span class="pill" style="color:#e8c468;border-color:#4a3a12;margin-left:8px">FULL REPORT</span></div>
  <div class="muted" style="margin-bottom:12px">The complete assessment in one run. Always the full profile — no profile picking here.</div>
  <ul class="vapt-includes">
    <li>&#10003; All checks, full profile</li>
    <li>&#10003; Role matrix (multi-user)</li>
    <li>&#10003; Business-logic tests</li>
    <li>&#10003; Proof before reporting</li>
    <li>&#10003; PDF report</li>
  </ul>
  <div class="row">
    <input type="text" id="vaptTarget" placeholder="http://127.0.0.1:8080  or  https://example.com">
    <select id="vaptProject"><option value="">No project</option></select>
    <button id="vaptBtn" onclick="startVapt()" title="Full profile scan; the PDF report downloads automatically when it finishes">&#9654; Run Full VAPT</button>
    <button id="vaptStopBtn" class="danger hidden" onclick="stopScan()">&#9632; Stop</button>
  </div>
  <div class="row" style="margin-top:10px">
    <label>Max pages <input type="number" id="vaptMaxPages" value="60"></label>
    <label>Depth <input type="number" id="vaptMaxDepth" value="3"></label>
    <label>Threads <input type="number" id="vaptThreads" value="6"></label>
    <label style="flex:1">Cookie <input type="text" id="vaptCookie" placeholder="session=..."></label>
  </div>
  <details style="margin-top:10px"><summary class="muted">Advanced: proxy, IDOR, auth, API spec, integrations</summary>
    <div class="row" style="margin-top:8px">
      <label style="flex:1">Proxy (Burp) <input type="text" id="vaptProxy" placeholder="http://127.0.0.1:8080"></label>
      <label style="flex:1">Cookie B (IDOR) <input type="text" id="vaptCookieB" placeholder="second user's session"></label>
      <label><input type="checkbox" id="vaptIdorAnon"> IDOR anon</label>
      <label><input type="checkbox" id="vaptAuthTest"> Default-creds test</label>
    </div>
    <div class="row" style="margin-top:8px">
      <label style="flex:1">Auth user <input type="text" id="vaptAuthUser"></label>
      <label style="flex:1">Auth pass <input type="password" id="vaptAuthPass"></label>
      <label style="flex:1">Login URL <input type="text" id="vaptAuthUrl" placeholder="(default /login)"></label>
      <label style="flex:1">OpenAPI URL <input type="text" id="vaptOpenapi" placeholder="https://.../openapi.json"></label>
    </div>
    <div class="row" style="margin-top:8px">
      <label style="flex:1">Admin cookie (matrix) <input type="text" id="vaptCookieAdmin" placeholder="admin session"></label>
      <label style="flex:1">HAR file path (seed) <input type="text" id="vaptHarFile" placeholder="C:\\captures\\traffic.har"></label>
      <label><input type="checkbox" id="vaptUseNuclei"> Run Nuclei</label>
      <label style="flex:1">ZAP API URL <input type="text" id="vaptZapUrl" placeholder="http://127.0.0.1:8090"></label>
    </div>
    <div class="row" style="margin-top:8px">
      <label style="flex:1">Client name (reports) <input type="text" id="vaptClientName" placeholder="Acme Ltd"></label>
    </div>
    <div class="row" style="margin-top:8px">
      <label style="flex:1">Recorded session <select id="vaptRecordedSession"><option value="">— none (use Cookie field instead) —</option></select></label>
      <label>Role <select id="vaptRecordedRole"><option value="primary">primary</option><option value="second">second user</option></select></label>
      <button class="alt" onclick="showRecorder(true)">Record new login</button>
    </div>
    <div class="row" style="margin-top:8px">
      <label style="flex:1">Nuclei template paths (comma-separated) <input type="text" id="vaptNucleiTemplates" placeholder="/path/to/template.yaml, ..."></label>
      <label style="flex:1">Nuclei templates dir <input type="text" id="vaptNucleiTemplatesDir" placeholder="/path/to/templates"></label>
      <label>Nuclei severities <input type="text" id="vaptNucleiSeverities" placeholder="critical,high"></label>
      <label>Nuclei tags <input type="text" id="vaptNucleiTags" placeholder="cve"></label>
      <label>Nuclei timeout (s) <input type="number" id="vaptNucleiTimeout" value="300"></label>
    </div>
    <div class="row" style="margin-top:8px">
      <label><input type="checkbox" id="vaptWafAdaptive" checked> WAF-adaptive mode (human pacing, evasion, quiet retry of blocked checks)</label>
      <label><input type="checkbox" id="vaptBizlogicChk" checked> Business-logic attacks on the HAR workflow (step-skip / replay / price tampering)</label>
      <label><input type="checkbox" id="vaptAiChk"> AI assistance (local model only — suggests payloads, logic tests and report text; the engine still proves every finding)</label>
    </div>
  </details>
  <div class="muted" style="margin-top:10px">When it finishes, the PDF report downloads automatically.</div>
</div>
</section>


<!-- ================= ATTACK SURFACE ================= -->
<section class="view" id="view-surface">
  <div class="stats" id="sfStats"></div>
  <div class="card" style="margin-top:16px">
    <div class="row"><input type="text" id="sfSearch" placeholder="Filter assets (host, org, tech)…" oninput="renderSfTable()">
    <select id="sfProvider" onchange="renderSfTable()"><option value="">All providers</option><option>AWS</option><option>Google Cloud</option><option>Azure</option><option>Cloudflare</option><option>DigitalOcean</option></select>
    <select id="sfSort" onchange="renderSfTable()"><option value="risk">Sort: highest risk</option><option value="host">Sort: hostname</option><option value="new">Sort: newest first</option></select></div>
    <div style="overflow:auto;margin-top:10px"><table><thead><tr><th>Host</th><th>IPs</th><th>Org / ASN</th><th>Country</th><th>Cloud / CDN</th><th>Ports</th><th>Tech</th><th>Env</th><th>Risk</th><th>First seen</th></tr></thead>
    <tbody id="sfTable"></tbody></table></div>
  </div>
  <div class="grid2">
    <div class="card"><h3 style="margin:4px 0 10px">DNS &amp; email security</h3><div id="sfDns" class="muted">Run an external-recon scan to populate.</div></div>
    <div class="card"><h3 style="margin:4px 0 10px">Certificates</h3><div id="sfCerts" class="muted">—</div></div>
  </div>
  <div class="grid2">
    <div class="card"><h3 style="margin:4px 0 10px">Cloud assets &amp; public emails</h3><div id="sfCloud" class="muted">—</div></div>
    <div class="card"><h3 style="margin:4px 0 10px">Exposed panels, APIs &amp; status pages</h3><div id="sfExposure" class="muted">—</div></div>
  </div>
</section>

<!-- ================= FINDINGS ================= -->
<section class="view" id="view-findings">
<div class="card hidden" id="resultsCard">
  <h3 style="margin:4px 0 12px">Scan results — <span id="resTarget"></span></h3>
  <div class="stats" id="stats"></div>
  <div style="margin:10px 0"><a id="dlHtml">HTML</a> · <a id="dlJson">JSON</a> · <a id="dlJsonExp">JSON (export)</a> · <a id="dlCsv">CSV</a> · <a id="dlPdf">PDF</a> · <a id="dlDocx">DOCX</a> · <a id="dlXlsx">Excel</a> · <a id="dlHar">HAR</a>
  &nbsp;|&nbsp; Compare with: <select id="diffSel" style="padding:5px"></select> <a onclick="doDiff()">diff</a>
  <span id="diffOut" class="muted"></span>
  &nbsp;|&nbsp; <label><input type="checkbox" id="groupToggle" onchange="renderFindings(window._curFindings||[], this.checked)"> Group by root cause</label></div>
  <div style="margin:10px 0"><button class="alt" onclick="retestAll()">⟳ Retest all findings (Verify-Fix)</button>
  <span id="retestOut" class="muted">Replays every finding's original attack against the live target and reports Fixed / Still vulnerable per finding.</span></div>
  <div id="retestPanel"></div>
  <div id="changes" class="hidden" style="background:rgba(56,189,248,.08);border:1px solid rgba(56,189,248,.3);border-radius:8px;padding:10px;margin:10px 0"></div>
  <div class="tickbar" id="tickBar">
    <b>Selected findings:</b>
    <button class="alt" onclick="toggleAllTicks(true)">Select all</button>
    <button class="alt" onclick="toggleAllTicks(false)">Clear</button>
    <label><input type="checkbox" id="singleSummary"> Single summary issue</label>
    <button class="alt" onclick="sendTicket('jira')">Send selected to Jira</button>
    <button class="alt" onclick="sendTicket('github')">Send selected to GitHub</button>
    <span id="tickOut" class="muted"></span>
  </div>
  <details style="margin:10px 0"><summary class="muted">Ticket settings (per-request only — never stored in scan history or reports)</summary>
    <div class="row" style="margin-top:8px">
      <label style="flex:1">Jira base URL <input type="text" id="jiraBase" placeholder="https://your-domain.atlassian.net"></label>
      <label style="flex:1">Jira email <input type="text" id="jiraEmail"></label>
      <label style="flex:1">Jira API token <input type="password" id="jiraToken"></label>
      <label>Jira project key <input type="text" id="jiraProject"></label>
      <label>Jira issue type <input type="text" id="jiraIssueType" placeholder="(optional)"></label>
      <label>Jira labels <input type="text" id="jiraLabels" placeholder="comma-separated"></label>
    </div>
    <div class="row" style="margin-top:8px">
      <label>GitHub owner <input type="text" id="ghOwner"></label>
      <label>GitHub repo <input type="text" id="ghRepo"></label>
      <label style="flex:1">GitHub token <input type="password" id="ghToken"></label>
      <label>GitHub labels <input type="text" id="ghLabels" placeholder="comma-separated"></label>
    </div>
  </details>
  <div id="cmsBlock"></div><div id="nucleiBlock"></div><div id="cveBlock"></div><div id="exclBox"></div>
  <div id="findings"></div>
  <div id="suppBox" style="margin-top:14px"></div>
  <details style="margin-top:12px"><summary class="muted">Permission matrix (who can see what)</summary><div id="matrix" style="overflow:auto"></div></details>
  <details style="margin-top:8px"><summary class="muted">Screenshots (browser engine)</summary><div id="shots" class="muted"></div></details>
  <details style="margin-top:8px"><summary class="muted">Site map (crawl graph)</summary><div id="sitemap" class="log" style="max-height:260px"></div></details>
</div>
<div class="card" id="noResults"><h3 style="margin:4px 0">No scan selected</h3><div class="muted">Start a scan, or open one from History.</div></div>
</section>

<!-- ================= REPEATER ================= -->
<section class="view" id="view-repeater">
<div class="card">
  <h3 style="margin:4px 0 10px">HTTP Repeater</h3>
  <div class="row"><select id="rpMethod"><option>GET</option><option>POST</option><option>PUT</option><option>DELETE</option><option>PATCH</option></select>
  <input type="text" id="rpUrl" placeholder="http://target/path?x=1"></div>
  <textarea id="rpHeaders" rows="3" placeholder="Headers, one per line: Name: value"></textarea>
  <textarea id="rpBody" rows="3" placeholder="Request body (POST)"></textarea>
  <div class="row" style="margin-top:8px"><button class="alt" onclick="sendRepeat()">Send</button>
  <button class="alt" onclick="saveRepeat()">Save</button><span id="rpStatus" class="muted"></span></div>
  <pre id="rpResp" style="max-height:300px"></pre>
  <div id="rpHistory" class="muted"></div>
</div>
</section>

<!-- ================= 403 TESTER ================= -->
<section class="view" id="view-a403">
<div class="card">
  <div class="row" style="justify-content:space-between;align-items:flex-start">
    <div>
      <h3 style="margin:0">403 Access-Control Assessment</h3>
      <div class="muted" style="font-size:12.5px;margin-top:3px">Standalone assessment engine · never runs during scans · non-destructive checks only · a status change alone never counts as a bypass</div>
    </div>
    <span class="pill" id="a403ModState">Module enabled</span>
  </div>
  <div id="a403Disabled" class="hidden" style="background:rgba(244,83,74,.08);border:1px solid rgba(244,83,74,.35);border-radius:8px;padding:10px;margin:10px 0">This module is disabled. Enable it under Settings → Modules.</div>
  <details style="margin-top:10px"><summary class="muted" style="cursor:pointer">How the assessment works</summary>
    <ul class="howto">
      <li><b>Mode A — Diagnostics</b> — each 403 is profiled against a nonexistent path; the engine identifies <b>who denied it</b> (F5 BIG-IP ASM, CDN/WAF, reverse proxy, application, or authentication layer), captures request IDs (including the F5 support ID for ASM log correlation), infers the likely rejection reason, then compares documented variant requests against the preserved original.</li>
      <li><b>Mode B — Validation</b> — you define the policy: test identities (anonymous + up to two owner test accounts), the access each identity <i>should</i> have, and a harmless test resource identified by a marker string. The engine checks enforcement consistency across equivalent spellings, identities and methods.</li>
      <li><b>VERIFIED means proven</b> — the harmless resource is served to an identity the policy denies, it reproduces on re-verification, and a nonexistent path does not serve the same content. A different status code alone is only ever <i>suspected</i>. HEAD can never verify (it has no body). Cookies and tokens are redacted from every record and report.</li>
    </ul>
  </details>

  <div class="secttl">Mode</div>
  <div class="row" style="gap:8px">
    <button type="button" class="modebtn on" id="a403ModeDiag" onclick="a403SetMode('diagnostics')">Mode A · 403 Diagnostics</button>
    <button type="button" class="modebtn" id="a403ModeVal" onclick="a403SetMode('validation')">Mode B · Access-Control Validation</button>
  </div>
  <div class="muted" id="a403ModeHint" style="font-size:12.5px;margin-top:6px">Diagnostics: find out who is denying the request and why, and whether documented variants are treated consistently.</div>

  <div class="secttl">Targets</div>
  <label>Target URLs <span class="muted">(one per line, max 20 · Mode A: URLs that return 403 · Mode B: the protected resources to validate · every request stays within the defined scope)</span></label>
  <textarea id="a403Urls" rows="4" placeholder="http://127.0.0.1:8080/vault&#10;http://127.0.0.1:8080/console" style="margin-top:5px"></textarea>

  <div class="secttl">Comparison options</div>
  <div class="fgrid">
    <div class="fld"><label>Test account A session cookie (optional)</label><input type="text" id="a403Cookie" placeholder="session=..."><div class="hint">Identity “role A” — anonymous vs signed-in comparison in both modes</div></div>
    <div class="fld"><label>Origin IP / host (optional)</label><input type="text" id="a403Origin" placeholder="203.0.113.10"><div class="hint">Enables edge vs origin comparison</div></div>
    <div class="fld"><label>Extra allowed hosts (optional)</label><input type="text" id="a403Allow" placeholder="staging.example.com"><div class="hint">Comma-separated additional scope</div></div>
    <div class="fld"><label>Known-public control URL (optional)</label><input type="text" id="a403Public" placeholder="https://target/"><div class="hint">Mode B sanity check — a resource that should answer everyone (defaults to the target root)</div></div>
    <div class="fld"><label>Alternate port (optional)</label><input type="number" id="a403AltPort" placeholder="e.g. 8080" min="1" max="65535"><div class="hint">Also test the same app on this port (origin group)</div></div>
  </div>
  <div class="fld" style="margin-top:10px"><label>F5 ASM log excerpt / policy notes (optional)</label><textarea id="a403F5Log" rows="2" placeholder="Paste F5 ASM event-log lines here — if a denial's support ID appears, the report confirms the block against the exact rule."></textarea><div class="hint">Used only for support-ID correlation; never sent anywhere.</div></div>
  <div class="secttl">Technique groups</div>
  <div class="row" style="margin-top:4px">
    <label class="tgl"><input type="checkbox" id="a403GrpPath" checked> A · Path &amp; URL normalization</label>
    <label class="tgl"><input type="checkbox" id="a403GrpOverride" checked> B · Override headers</label>
    <label class="tgl"><input type="checkbox" id="a403GrpHost" checked> C · Host &amp; proxy headers</label>
    <label class="tgl"><input type="checkbox" id="a403GrpIp" checked> D · Client-IP headers</label>
    <label class="tgl"><input type="checkbox" id="a403GrpMethods" checked> E · Methods &amp; verbs</label>
    <label class="tgl"><input type="checkbox" id="a403GrpProtocol" checked> F · Protocol &amp; connection</label>
    <label class="tgl"><input type="checkbox" id="a403GrpAuthctx" checked> G · Auth-context (session tests)</label>
    <label class="tgl"><input type="checkbox" id="a403GrpCache" checked> H · Cache deception</label>
    <label class="tgl"><input type="checkbox" id="a403GrpOrigin" checked> Origin / alternate port</label>
  </div>
  <div class="hint">Mode B runs the full verb set against your harmless resources. In Mode A, PUT/PATCH/DELETE stay behind the write-method opt-in below (diagnostics targets are real 403 pages).</div>

  <div id="a403ValPanel" class="hidden">
  <div class="secttl">Validation policy (Mode B) — define what SHOULD happen</div>
  <div class="fgrid">
    <div class="fld"><label>Test account B session cookie (optional)</label><input type="text" id="a403CookieB" placeholder="session=..."><div class="hint">Identity “role B” — e.g. a lower-privilege account that must stay locked out</div></div>
    <div class="fld"><label>Label for account A</label><input type="text" id="a403LabelA" placeholder="test account A"><div class="hint">Shown in the matrix and records</div></div>
    <div class="fld"><label>Label for account B</label><input type="text" id="a403LabelB" placeholder="test account B"><div class="hint">Shown in the matrix and records</div></div>
  </div>
  <div class="fgrid" style="margin-top:10px">
    <div class="fld"><label>Anonymous should be</label><select id="a403ExpAnon"><option value="deny" selected>Denied</option><option value="allow">Allowed</option></select></div>
    <div class="fld"><label>Account A should be</label><select id="a403ExpA"><option value="allow" selected>Allowed</option><option value="deny">Denied</option></select></div>
    <div class="fld"><label>Account B should be</label><select id="a403ExpB"><option value="deny" selected>Denied</option><option value="allow">Allowed</option></select></div>
  </div>
  <div class="fld" style="margin-top:10px"><label>Harmless test-resource marker</label><input type="text" id="a403Marker" placeholder="e.g. CANARY-TEST-RESOURCE-2026"><div class="hint">A unique string inside YOUR harmless test resource. A weakness is VERIFIED only when this exact content is served to an identity the policy denies — never real credentials or customer data.</div></div>
  <div class="row" style="margin-top:12px">
    <label class="tgl"><input type="checkbox" id="a403ChkWrite"> Write-method tests in Mode A too (PUT/PATCH/DELETE — off by default; Mode B always includes them against the harmless resource)</label>
  </div>
  <div class="fld" style="margin-top:10px"><label>Advanced per-resource policy (JSON, optional)</label><textarea id="a403Policy" rows="3" placeholder='{"https://target/harmless": {"marker": "CANARY-X", "expect": {"anon": "deny", "role_a": "allow", "role_b": "deny"}, "equivalents": ["https://target/harmless/"]}}'></textarea><div class="hint">Per-URL marker / expected access / equivalent URLs. Overrides the fields above for those URLs.</div></div>
  </div>

  <div class="secttl">Limits</div>
  <div class="fgrid">
    <div class="fld"><label>Concurrency</label><input type="number" id="a403Conc" value="3" min="1" max="8"><div class="hint">Parallel target workers (1–8)</div></div>
    <div class="fld"><label>Max requests</label><input type="number" id="a403MaxReq" value="1200" min="50" max="5000"><div class="hint">Hard request budget for the run</div></div>
    <div class="fld"><label>Timeout (seconds)</label><input type="number" id="a403Timeout" value="12" min="3" max="60"><div class="hint">Per-request timeout</div></div>
    <div class="fld"><label>Min interval (ms)</label><input type="number" id="a403Interval" value="100" min="0" max="5000"><div class="hint">Rate limit — minimum pause between requests to the same host</div></div>
  </div>

  <div class="authstrip">
    <input type="checkbox" id="a403Auth" onchange="a403Gate()">
    <div><b>Authorization</b><br><span style="font-size:13px">I confirm I am authorized to test these targets. The tester sends only non-destructive requests and never leaves the allowed scope.</span></div>
  </div>
  <div class="row" style="margin-top:14px">
    <button id="a403Start" onclick="startA403()" disabled>&#9654; Start Test</button>
    <button id="a403Stop" class="danger hidden" onclick="stopA403()">&#9632; Stop</button>
    <span style="flex:1"></span>
    <button class="alt" id="a403Json" onclick="exportA403('json')" disabled>Export JSON</button>
    <button class="alt" id="a403Html" onclick="exportA403('html')" disabled>Export HTML</button>
  </div>
  <div id="a403Msg" style="margin-top:8px;color:var(--crit);font-size:13px;min-height:16px"></div>
  <div id="a403Live" class="hidden" style="margin-top:6px">
    <div class="pbar"><div class="pfill" id="a403Fill"></div></div>
    <div class="pmeta"><b id="a403Pct">0%</b> <span id="a403Meta"></span></div>
    <div class="log" id="a403Log"></div>
  </div>
</div>
<div class="card hidden" id="a403Results">
  <div class="row" style="justify-content:space-between;align-items:flex-start">
    <h3 style="margin:0">Results</h3>
    <span class="muted" id="a403ResTarget" style="word-break:break-all;text-align:right"></span>
  </div>
  <div id="a403Stats" style="margin-top:12px"></div>
  <div class="secttl">Target profiles</div>
  <div id="a403Profiles"></div>
  <div id="a403Matrix"></div>
  <div class="secttl">Test results</div>
  <div class="row" style="margin:10px 0">
    <select id="a403FClass" onchange="renderA403()"><option value="">All classifications</option><option value="bypass_verified">BYPASS VERIFIED</option><option value="weakness_verified">Weakness VERIFIED</option><option value="bypass_candidate">Bypass candidate</option><option value="misconfig_suspected">Misconfiguration suspected</option><option value="waf_block">WAF block detected</option><option value="auth_required">Authentication required</option><option value="block_confirmed">Block confirmed</option><option value="inconclusive">Inconclusive</option><option value="confirmed">Confirmed (legacy)</option><option value="potential">Potential (legacy)</option><option value="denied">Denied (legacy)</option></select>
    <select id="a403FSev" onchange="renderA403()"><option value="">All severities</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option></select>
    <select id="a403FType" onchange="renderA403()"><option value="">All types</option><option>auth-state</option><option>equivalent</option><option>path-normalization</option><option>url-override</option><option>host-header</option><option>ip-header</option><option>trusted-header</option><option>method</option><option>verb-override</option><option>protocol</option><option>auth-context</option><option>cache</option><option>session</option><option>origin</option><option>baseline</option></select>
    <input type="text" id="a403FQ" placeholder="Filter by URL or technique…" oninput="renderA403()" style="flex:1">
  </div>
  <div style="overflow:auto"><table><thead><tr><th>URL</th><th>Type</th><th>Technique</th><th>Original</th><th>Test</th><th>Classification</th><th>Severity</th><th>Confidence</th><th></th></tr></thead><tbody id="a403Table"></tbody></table></div>
  <div id="a403Detail" style="margin-top:14px"></div>
</div>
<div class="card">
  <h3 style="margin:4px 0 10px">Previous 403 Tester runs</h3>
  <table><thead><tr><th>Started</th><th>Target</th><th>Status</th><th></th></tr></thead><tbody id="a403History"><tr><td colspan="4" class="muted">—</td></tr></tbody></table>
</div>
</section>

<!-- ================= AUTOMATION ================= -->
<section class="view" id="view-automation">
<div class="grid2">
<div class="card">
  <h3 style="margin:4px 0 10px">Scheduled scans</h3>
  <div class="row"><input type="text" id="schTarget" placeholder="Target URL">
  <label>every <input type="number" id="schHours" value="24"> h</label>
  <button class="alt" onclick="addSchedule()">Add</button></div>
  <table><thead><tr><th>Target</th><th>Every</th><th>Last run</th><th></th></tr></thead><tbody id="schedules"></tbody></table>
</div>
<div class="card">
  <h3 style="margin:4px 0 10px">Custom rule builder</h3>
  <div class="row"><input type="text" id="ruleName" placeholder="Rule name" style="flex:1">
  <select id="ruleSev"><option>High</option><option>Critical</option><option>Medium</option><option>Low</option><option>Info</option></select></div>
  <div class="row" style="margin-top:8px"><input type="text" id="ruleUrl" placeholder="URL regex (optional)">
  <input type="text" id="ruleBody" placeholder="Body regex (optional)"></div>
  <div class="row" style="margin-top:8px"><input type="text" id="ruleHdr" placeholder="Header name (optional)">
  <input type="text" id="ruleHdrVal" placeholder="Header value regex">
  <input type="text" id="ruleDetail" placeholder="Detail shown in the finding" style="flex:1"></div>
  <div class="row" style="margin-top:8px"><button class="alt" onclick="saveRule()">Save rule</button>
  <span class="muted">Rules apply to every scan (stored in the rules folder).</span></div>
  <div id="ruleList" class="muted" style="margin-top:8px"></div>
</div>
</div>
<div class="card" style="margin-top:16px">
  <h3 style="margin:4px 0 10px">Custom checks (builder)</h3>
  <div class="muted" style="margin-bottom:10px">A custom check runs against parameterized URLs in every scan (enabled ones only) and reports ONLY proven findings — the proof rule decides. Validation errors from the builder are shown verbatim.</div>
  <div class="row"><label style="flex:1">Name <input type="text" id="ccName" placeholder="Reflected marker in search"></label>
  <label style="flex:1">Title <input type="text" id="ccTitle" placeholder="(defaults to name)"></label>
  <label>Severity <select id="ccSev"><option>Medium</option><option>High</option><option>Critical</option><option>Low</option><option>Info</option></select></label>
  <label>CWE <input type="text" id="ccCwe" placeholder="CWE-79"></label>
  <label><input type="checkbox" id="ccEnabled" checked> Enabled</label></div>
  <div class="row" style="margin-top:8px"><input type="text" id="ccDesc" placeholder="Description" style="flex:1"></div>
  <div class="row" style="margin-top:8px">
    <label>Target kind <select id="ccKind"><option value="url_param">URL parameter</option><option value="form_field">Form field</option></select></label>
    <label style="flex:1">Param / field name <input type="text" id="ccParam" placeholder="q"></label>
    <label style="flex:1">URL must contain <input type="text" id="ccUrlContains" placeholder="(optional substring)"></label>
    <label>Method <select id="ccMethod"><option>GET</option><option>POST</option></select></label>
    <label>Payload mode <select id="ccPayloadMode"><option>replace</option><option>append</option></select></label>
  </div>
  <div class="row" style="margin-top:8px"><label style="flex:1">Payloads (one per line) <textarea id="ccPayloads" rows="3" placeholder="&lt;script&gt;alert(1)&lt;/script&gt;"></textarea></label></div>
  <div class="row" style="margin-top:8px">
    <label>Proof rule <select id="ccProofType"><option value="reflection">reflection</option><option value="error_string">error_string</option><option value="status">status</option><option value="differential">differential</option></select></label>
    <label style="flex:1">Proof field <input type="text" id="ccProofField" placeholder="reflection: marker ({payload} = payload) · error_string: comma-separated strings · status: expected code · differential: contains text"></label>
  </div>
  <div class="row" style="margin-top:8px"><button class="alt" onclick="saveCustomCheck()">Save custom check</button>
  <span id="ccOut" class="muted"></span></div>
  <div id="ccList" style="margin-top:10px"></div>
  <div class="row" style="margin-top:8px"><label style="flex:1">Dry-run URL <input type="text" id="ccTestUrl" placeholder="http://target/search?q=test"></label>
  <button class="alt" onclick="testCustomCheck()">Dry run selected check</button>
  <span id="ccTestOut" class="muted"></span></div>
</div>
</section>

<!-- ================= HISTORY ================= -->
<section class="view" id="view-history">
<div class="card">
  <div style="display:flex;justify-content:space-between;align-items:center">
  <h3 style="margin:4px 0 10px">Scan history</h3>
  <button class="alt" onclick="clearHistory()">Clear old results</button></div>
  <table><thead><tr><th>Started</th><th>Target</th><th>Project</th><th>Status</th><th>Risk</th><th>Findings</th><th></th></tr></thead>
  <tbody id="history"></tbody></table>
</div>
</section>

<!-- ================= SETTINGS ================= -->
<section class="view" id="view-settings">
<div class="card">
  <h3 style="margin:4px 0 10px">Notifications</h3>
  <div class="row"><input type="text" id="webhook" placeholder="Webhook URL (Slack/Teams/generic) — fires on Critical + surface changes">
  <button class="alt" onclick="saveSettings()">Save</button></div>
  <h4>API access</h4>
  <div class="row"><input type="text" id="apiTokenSet" placeholder="Set API token for /api (optional)">
  <button class="alt" onclick="saveToken()">Set token</button></div>
  <h4>Report branding</h4>
  <div class="row"><input type="text" id="companyName" placeholder="Your company name (report cover)">
  <input type="text" id="logoPath" placeholder="Logo file path (optional)">
  <button class="alt" onclick="saveBranding()">Save</button></div>
  <h4>Modules</h4>
  <div class="row"><label style="font-size:13px;color:var(--txt)"><input type="checkbox" id="a403Enabled" checked> 403 Access-Control Assessment Engine (standalone module — never runs during scans)</label>
  <button class="alt" onclick="saveA403Enabled()">Save</button></div>
</div>
</section>

</main></div>
<script>
const _f=window.fetch;window.fetch=(u,o={})=>{o.headers={...(o.headers||{}),'X-Api-Key':localStorage.getItem('wscan_token')||''};return _f(u,o)};
document.getElementById('apiToken').value=localStorage.getItem('wscan_token')||'';
let cur=null,timer=null,ALL_ASSETS=[],LAST_EXT=null;
const SEVC={Critical:'crit',High:'high',Medium:'med',Low:'low',Info:'info'};
const TITLES={dashboard:'Dashboard',scanner:'Scan',vapt:'VAPT',surface:'Attack Surface',findings:'Findings',repeater:'Repeater',a403:'403 Access-Control Assessment',automation:'Schedules & Rules',history:'History',settings:'Settings'};
const SUBS={a403:'Standalone diagnostic module — authorized targets only'};
function esc(s){const d=document.createElement('div');d.textContent=s??'';return d.innerHTML}
function show(v){document.querySelectorAll('.view').forEach(s=>s.classList.remove('active'));
  document.getElementById('view-'+v).classList.add('active');
  document.querySelectorAll('#nav button').forEach(b=>b.classList.toggle('active',b.dataset.view===v));
  document.getElementById('viewTitle').textContent=TITLES[v]||v;
  document.getElementById('topSub').textContent=SUBS[v]||'Proof-based scanning with external reconnaissance';
  if(v==='surface') loadAssets();
  if(v==='automation') loadCustomChecks();
  if(v==='scanner'||v==='vapt') loadLoginSessions();
  if(v==='a403') loadA403History();}
function fld(p,n){return document.getElementById(p?p+n.charAt(0).toUpperCase()+n.slice(1):n);}
function scanBody(p,profileOverride,target){
  const g=(n)=>fld(p,n);
  const gv=(n)=>{const e=g(n);return e?e.value.trim():'';};
  const gc=(n)=>{const e=g(n);return e?e.checked:false;};
  const body={target,profile:profileOverride||g('profile').value,
    project:gv('project'),
    max_pages:+g('maxPages').value,
    max_depth:+g('maxDepth').value,
    threads:+g('threads').value,
    cookie:gv('cookie')||null,
    cookie_b:gv('cookieB')||null,
    proxy:gv('proxy')||null,
    idor_anon:gc('idorAnon'),
    auth_test:gc('authTest'),
    openapi:gv('openapi')||null,
    cookie_admin:gv('cookieAdmin')||null,
    har_file:gv('harFile')||null,
    nuclei:gc('useNuclei'),
    zap_url:gv('zapUrl')||null,
    waf_adaptive:gc('wafAdaptive'),
    bizlogic:gc('bizlogicChk'),
    ai:gc('aiChk'),
    client_name:gv('clientName')||null,
    recorded_session:gv('recordedSession')||null,
    recorded_role:g('recordedRole').value,
    nuclei_templates:gv('nucleiTemplates').split(',').map(x=>x.trim()).filter(Boolean),
    nuclei_templates_dir:gv('nucleiTemplatesDir')||null,
    nuclei_severities:gv('nucleiSeverities').split(',').map(x=>x.trim()).filter(Boolean),
    nuclei_tags:gv('nucleiTags').split(',').map(x=>x.trim()).filter(Boolean),
    nuclei_timeout:+g('nucleiTimeout').value||300};
  const au=gv('authUser');
  if(au) body.auth={username:au,password:g('authPass').value,
    login_url:gv('authUrl')||undefined};
  return body;
}
async function startScan(){ await runScan(''); }
async function runScan(p,forcedTarget){
  const target=forcedTarget||document.getElementById(p?p+'Target':'target').value.trim(); if(!target) return;
  document.getElementById('scanBtn').disabled=true;
  document.getElementById('vaptBtn').disabled=true;
  document.getElementById('stopBtn').classList.remove('hidden');
  document.getElementById('vaptStopBtn').classList.remove('hidden');
  const body=scanBody(p,p==='vapt'?'full':null,target);
  const r=await fetch('/api/scans',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const j=await r.json(); cur=j.id; window._lastSig='';
  document.getElementById('live').classList.remove('hidden');
  if(j.state==='duplicate') document.getElementById('phase').textContent='Already running or queued — a scan of this target with this profile exists, so no copy was started. Showing that scan.';
  if(j.state==='queued') document.getElementById('phase').textContent='Queued — the scan slots are busy; this scan starts automatically when one frees up.';
  timer=setInterval(poll,1500); poll();
}
function startVapt(){
  const vt=document.getElementById('vaptTarget');
  const t=(vt&&vt.value.trim())||document.getElementById('target').value.trim(); if(!t) return;
  document.getElementById('profile').value='full';
  window._vaptAutoPdf=true;
  runScan('vapt',t);
}
async function stopScan(){ if(cur) await fetch('/api/scans/'+cur+'/stop',{method:'POST'}); }
async function poll(){
  if(!cur) return;
  const r=await fetch('/api/scans/'+cur); const j=await r.json();
  document.getElementById('phase').textContent=j.phase||j.status;
  const pct=j.status==='done'?100:(j.progress||0);
  document.getElementById('pfill').style.width=pct+'%';
  document.getElementById('ppct').textContent=pct+'% scanned';
  document.getElementById('plabel').textContent=j.progress_label||'';
  document.getElementById('log').innerHTML=(j.log||[]).map(esc).join('<br>');
  const fs=j.result?j.result.findings:j.findings;
  if(fs&&fs.length){
    const sig=fs.length+'|'+(j.status||'');
    if(sig!==window._lastSig){window._lastSig=sig;
      renderResults(j.result?j.result.target:j.target, fs, j.result?j.result.counts:null, j.result);}
  }
  if(j.status!=='running'&&j.status!=='queued'){clearInterval(timer);document.getElementById('scanBtn').disabled=false;
    document.getElementById('vaptBtn').disabled=false;
    if(window._vaptAutoPdf&&j.status==='done'){window._vaptAutoPdf=false;
      document.getElementById('phase').textContent='Full VAPT done \u2014 PDF report downloading.';
      const a=document.createElement('a'); a.href='/api/scans/'+cur+'/pdf?token='+encodeURIComponent(localStorage.getItem('wscan_token')||''); a.download=''; document.body.appendChild(a); a.click(); a.remove();}
    document.getElementById('stopBtn').classList.add('hidden');document.getElementById('vaptStopBtn').classList.add('hidden');loadHistory();loadDiffOptions();loadAssets();}
}
function badgePills(f){
  return `${f.fp_suspect?`<span class="pill" style="background:rgba(234,179,8,.14);color:#eab308" title="${esc(f.fp_reason||'')}">possible FP</span>`:''}
   ${f.is_chain?`<span class="pill" style="background:rgba(167,139,250,.15);color:#a78bfa">⛓ attack chain</span>`:''}
   ${f.proof_verified?`<span class="pill" style="background:rgba(34,197,94,.14);color:#4ade80">✔ auto-proven</span>`:''}`;
}
function simpleRows(f, whereHtml){
  const rows=[];
  if(f.about||f.detail) rows.push(`<div class="jrow"><div class="jlab">What<span>the vulnerability</span></div><div class="jtxt">${esc(f.about||f.detail)}</div></div>`);
  if(whereHtml) rows.push(`<div class="jrow"><div class="jlab">Where</div><div class="jtxt">${whereHtml}</div></div>`);
  if(f.payload) rows.push(`<div class="jrow"><div class="jlab">Payload<span>the exact input used</span></div><div class="jpayload">${esc(f.payload)}</div></div>`);
  if(f.detail&&f.about) rows.push(`<div class="jrow"><div class="jlab">Why<span>it is vulnerable</span></div><div class="jtxt">${esc(f.detail)}</div></div>`);
  if(f.attacks&&f.attacks.length) rows.push(`<div class="jrow"><div class="jlab">Attacks<span>what can be done</span></div><ul class="atk">${f.attacks.map(a=>`<li>${esc(a)}</li>`).join('')}</ul></div>`);
  if(f.proof) rows.push(`<div class="jrow"><div class="jlab">Proof</div><div class="jproof">${esc(f.proof)}</div></div>`);
  if(f.proof_data) rows.push(`<div class="jrow"><div class="jlab">Proof<span>data extracted</span></div><div class="jproof">${esc(f.proof_data)}</div></div>`);
  if(f.screenshot) rows.push(`<div class="jrow"><div class="jlab">Evidence</div><div class="jtxt muted">${esc(f.screenshot)}</div></div>`);
  rows.push(`<div class="jrow"><div class="jlab">Fix</div><div class="jfix">${esc(f.remediation||'')}</div></div>`);
  return rows.join('');
}
function techDetails(f){
  const parts=[];
  if(f.poc_curl) parts.push(`<h4>PoC — curl</h4><pre>${esc(f.poc_curl)}</pre>`);
  if(f.poc_python) parts.push(`<h4>PoC — python</h4><pre>${esc(f.poc_python)}</pre>`);
  if(f.poc_html) parts.push(`<h4>PoC — auto-submit page</h4><pre>${esc(f.poc_html)}</pre>`);
  if(f.request) parts.push(`<h4>Request — the one that found it</h4><pre>${esc(f.request)}</pre>`);
  if(f.response_snippet) parts.push(`<h4>Response (excerpt)</h4><pre>${esc(f.response_snippet)}</pre>`);
  if(!parts.length) return '';
  return `<details class="tech"><summary>Technical details — request, response, proof-of-concept</summary>${parts.join('')}</details>`;
}
function renderFindings(findings, grouped){
  const openIds=window._openIds||new Set();
  if(grouped){
    const groups={};
    findings.forEach(f=>{(groups[f.title]=groups[f.title]||[]).push(f)});
    document.getElementById('findings').innerHTML=Object.entries(groups).map(([title,items])=>{
      const f=items[0];
      const anyPills={fp_suspect:items.some(x=>x.fp_suspect),fp_reason:(items.find(x=>x.fp_suspect)||{}).fp_reason,is_chain:items.some(x=>x.is_chain),proof_verified:items.some(x=>x.proof_verified)};
      const where=items.map(x=>`<div><span class="mono" style="font-family:'Cascadia Code',Consolas,monospace;font-size:12.5px">${esc(x.url)}</span>${x.param?' &middot; input: <code>'+esc(x.param)+'</code>':''}</div>`).join('');
      return `<details class="finding" style="border-left-color:var(--${SEVC[f.severity]==='crit'?'crit':SEVC[f.severity]==='med'?'med':SEVC[f.severity]})">
       <summary><span class="sev ${SEVC[f.severity]}">${f.severity}</span> <b>${esc(title)}</b>
        <span class="pill">${items.length} instance${items.length>1?'s':''}</span>
        <span class="conf">${esc(f.confidence)}${f.cwe?' · '+esc(f.cwe):''}</span>
        ${badgePills(anyPills)}</summary>
       <div class="body">${simpleRows(f, where)}
        <div class="muted" style="margin-top:8px">Untick "Group by root cause" for per-instance analyst controls and Verify Fix.</div>
       </div></details>`}).join('');
    return;
  }
  document.getElementById('findings').innerHTML=findings.map(f=>`
   <details class="finding" data-fid="${f.fp||f.id}" ${openIds.has(String(f.fp||f.id))?'open':''} style="border-left-color:var(--${SEVC[f.severity]==='crit'?'crit':SEVC[f.severity]==='med'?'med':SEVC[f.severity]})">
    <summary><input type="checkbox" class="tickchk" data-fp="${f.fp}" title="Select for ticketing"> <span class="sev ${SEVC[f.severity]}">${f.severity}</span> <b>${esc(f.title)}</b>
     <span class="conf">${esc(f.confidence)}${f.cwe?' · '+esc(f.cwe):''}</span>
     ${f.status?`<span class="sev info">${esc(f.status)}</span>`:''}
     ${badgePills(f)}<br>
     <small style="color:var(--mut)">${esc(f.url)}</small>
     ${f.param?`<div style="margin-top:4px"><span class="sev info">Parameter</span> <code>${esc(f.param)}</code></div>`:''}</summary>
    <div class="body">
      ${simpleRows(f, `<span class="mono">${esc(f.url)}</span>${f.param?` &middot; input: <code>${esc(f.param)}</code>`:''}`)}
      ${techDetails(f)}
      <h4>Analyst</h4>
      <div class="row"><select id="st-${f.fp}" style="padding:6px">
        ${['open','confirmed','fp','fixed'].map(s=>`<option value="${s}" ${f.status===s?'selected':''}>${s==='fp'?'false positive':s}</option>`).join('')}
      </select>
      <input type="text" id="nt-${f.fp}" placeholder="Analyst note" value="${esc(f.notes||'')}" style="flex:1">
      <button class="alt" onclick="saveMeta('${f.fp}')">Save</button>
      <button class="alt" onclick="verifyFix('${f.fp}')">Verify Fix</button>
      <button class="alt" onclick="markFP('${f.fp}')">Mark false positive</button>
      <button class="alt" onclick="unmarkFP('${f.fp}')">Unmark FP</button>
      <button class="alt" onclick="showSuggestedFix('${f.fp}')">Suggested fix</button>
      <span id="vf-${f.fp}" class="muted"></span></div>
      <div id="sf-${f.fp}" class="muted" style="margin-top:8px"></div>
      <div class="row" style="margin-top:8px"><input type="text" id="fx-${f.fp}" placeholder="Describe the fix you applied (engine re-tests the original proof)" style="flex:1">
      <button class="alt" onclick="retestFixDesc('${f.fp}')">Re-test this fix</button>
      <span id="rf-${f.fp}" class="muted"></span></div>
      <div id="rfs-${f.fp}" class="muted" style="margin-top:6px"></div></div>
    </div></details>`).join('');
}
function renderResults(target, findings, counts, result){
  const sb=document.getElementById('suppBox');
  if(sb){const sup=(result&&result.suppressed_findings)||[];
    sb.innerHTML=sup.length?`<details class="finding" style="border-left-color:#eab308">
     <summary><span class="sev" style="background:rgba(234,179,8,.14);color:#eab308">Suppressed</span> <b>${sup.length} known false positive${sup.length>1?'s':''} hidden</b>
     <span class="conf">marked false-positive in an earlier scan of this target</span></summary>
     <div class="body">${sup.map(s=>`<div><small>${esc(s.severity)} · ${esc(s.title)} — ${esc(s.url)}</small></div>`).join('')}</div></details>`:'';}
  document.getElementById('resultsCard').classList.remove('hidden');
  document.getElementById('noResults').classList.add('hidden');
  document.getElementById('resTarget').textContent=target;
  counts=counts||findings.reduce((a,f)=>{a[f.severity]=(a[f.severity]||0)+1;return a},{});
  const order=['Critical','High','Medium','Low','Info'];
  const risk=result?result.risk_score:null;
  document.getElementById('stats').innerHTML=order.map(s=>
    `<div class="stat"><b>${counts[s]||0}</b>${s}</div>`).join('')
    +`<div class="stat"><b>${findings.length}</b>Total</div>`
    +(risk!==null&&risk!==undefined?`<div class="stat"><b style="color:${risk>=70?'var(--crit)':risk>=45?'var(--high)':risk>=25?'var(--med)':'var(--low)'}">${risk}</b>Risk /100</div>`:'');
  for(const [id,ext] of [['dlHtml','report.html'],['dlJson','report.json'],['dlCsv','report.csv'],['dlPdf','report.pdf'],['dlDocx','report.docx'],['dlHar','report.har'],['dlXlsx','report.xlsx'],['dlJsonExp','report.export.json']])
    document.getElementById(id).href='/api/scans/'+cur+'/'+ext+'?token='+encodeURIComponent(localStorage.getItem('wscan_token')||'');
  const cms=(result&&result.cms)||{};
  document.getElementById('cmsBlock').innerHTML=(cms.advisories||[]).length?
    `<div class="advblock"><h4>CMS advisories (not vulnerabilities)</h4>${(cms.advisories||[]).map(a=>`<div><span class="lbl">${esc(a.title||'advisory')}</span>${esc(a.detail||'')}</div>`).join('')}</div>`:'';
  const nuc=(result&&result.nuclei)||null;
  document.getElementById('nucleiBlock').innerHTML=nuc?
    `<div class="advblock"><h4>Nuclei template matches (Nuclei-sourced, not engine-proven)</h4>${nuc.note?`<div class="muted">${esc(nuc.note)}</div>`:''}${(nuc.matches||[]).map(m=>`<div>[${esc(m.severity)}] ${esc(m.name)} (template ${esc(m.template_id)}) → ${esc(m.matched_at)}<br><span class="muted">Evidence (Nuclei-sourced): ${esc(m.evidence||'')}</span></div>`).join('')||'<div class="muted">No template matches.</div>'}</div>`:'';
  const cve=(result&&result.cve_advisories)||null;
  document.getElementById('cveBlock').innerHTML=cve?
    `<div class="advblock"><h4>CVE advisories (informational only — not findings)</h4>${(cve.notes||[]).map(n=>`<div class="muted">${esc(n)}</div>`).join('')}${(cve.advisories||[]).map(a=>`<div>[${esc(a.severity)}${a.cvss_score!=null?' CVSS '+a.cvss_score:''}] ${esc(a.cve_id)} (${esc(a.tech||'')} ${esc(a.detected_version||'')})<br><span class="muted">${esc((a.description||'').slice(0,200))}</span>${(a.references||[]).length?`<br><span class="muted">Refs: ${(a.references||[]).slice(0,3).map(esc).join(', ')}</span>`:''}</div>`).join('')||'<div class="muted">No CVE advisories.</div>'}</div>`:'';
  const excl=(result&&result.excluded_false_positives)||[];
  document.getElementById('exclBox').innerHTML=excl.length?
    `<div class="advblock"><h4>Excluded as false positive (reason)</h4>${excl.map(e=>`<div>${esc(e.title)} — ${esc(e.url)}${e.param?' · param: '+esc(e.param):''}<br><span class="muted">Reason: ${esc(e.exclusion_reason||'')} · marked by ${esc(e.exclusion_marked_by||'')} at ${esc(e.exclusion_marked_at||'')}</span></div>`).join('')}</div>`:
    ((result&&result.exclusion_counts&&result.exclusion_counts.excluded)?`<div class="muted">Excluded as false positive: ${result.exclusion_counts.excluded}</div>`:'');
  window._curFindings=findings;
  window._openIds=new Set([...document.querySelectorAll('#findings details[open]')].map(d=>d.dataset.fid));
  renderFindings(findings, (document.getElementById('groupToggle')||{}).checked);
  const ch=(result&&result.changes)||{};
  const chEl=document.getElementById('changes');
  if(ch.has_changes){chEl.classList.remove('hidden');
    chEl.innerHTML='<b>Attack-surface changes since previous scan:</b> '+
      [ (ch.new_serious_findings||[]).length?('New serious findings: '+ch.new_serious_findings.map(esc).join(', ')):'',
        (ch.new_assets||[]).length?('New assets: '+ch.new_assets.map(esc).join(', ')):'',
        (ch.new_subdomains||[]).length?('New subdomains: '+ch.new_subdomains.map(esc).join(', ')):'',
        (ch.new_ports||[]).length?('New ports: '+Object.values(ch.new_ports).flat().join(', ')):'',
        (ch.new_endpoints||[]).length?(ch.new_endpoints.length+' new endpoint(s)'):'',
        (ch.new_tech||[]).length?('New tech: '+ch.new_tech.map(esc).join(', ')):''
      ].filter(Boolean).join(' · ');
  } else chEl.classList.add('hidden');
  const mx=(result&&result.permission_matrix)||[];
  document.getElementById('matrix').innerHTML=mx.length?('<table><thead><tr><th>URL</th>'+
    Object.keys(mx[0].results).map(k=>'<th>'+esc(k)+'</th>').join('')+'</tr></thead><tbody>'+
    mx.map(r=>'<tr><td style="word-break:break-all">'+esc(r.url)+'</td>'+
      Object.values(r.results).map(v=>'<td>'+(v.status??'—')+' ('+v.length+' B)</td>').join('')+'</tr>').join('')+'</tbody></table>'):'<span class="muted">No matrix for this scan.</span>';
  const shots=(result&&result.screenshots)||[];
  document.getElementById('shots').innerHTML=shots.length?shots.map(s=>esc(s.url)+' → '+esc(s.file)).join('<br>'):'No screenshots captured (browser engine off or unavailable).';
  const sm=(result&&result.sitemap)||{};
  document.getElementById('sitemap').innerHTML=Object.entries(sm).map(([u,links])=>
    `<b>${esc(u)}</b> → ${links.map(esc).join(', ')}`).join('<br>');
  if(result&&result.extrecon){LAST_EXT=result.extrecon;renderExtrecon(result.extrecon);}
}
async function verifyFix(fp){
  const el=document.getElementById('vf-'+fp); el.textContent='replaying original request…';
  const r=await fetch('/api/findings/retest',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({scan_id:cur,fp})});
  const j=await r.json();
  el.textContent=j.verdict?('→ '+j.verdict+': '+j.detail):(j.error||'error');
}
async function saveMeta(fp){
  const status=document.getElementById('st-'+fp).value;
  const notes=document.getElementById('nt-'+fp).value;
  const t=document.getElementById('resTarget').textContent;
  await fetch('/api/findings/meta',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({target:t,fp,status,notes})});
  toast('Saved. False positives are auto-suppressed in future scans of this target.');
}
async function loadDiffOptions(){
  const r=await fetch('/api/scans'); const j=await r.json();
  document.getElementById('diffSel').innerHTML=j.scans.filter(s=>s.id!==cur&&s.status==='done')
    .map(s=>`<option value="${s.id}">${esc(s.started)} — ${esc(s.target)}</option>`).join('');
}
async function doDiff(){
  const other=document.getElementById('diffSel').value; if(!other||!cur) return;
  const r=await fetch(`/api/scans/${cur}/diff/${other}`); const j=await r.json();
  if(j.error){document.getElementById('diffOut').textContent=j.error; return;}
  const sec=j.sections||{};
  const row=(k,items)=>(items||[]).length?`<div><b>${k} (${items.length}):</b> ${items.slice(0,8).map(f=>esc(f.title)+' — '+esc(f.url)).join('; ')}</div>`:'';
  document.getElementById('diffOut').innerHTML=
    (j.warning?`<div style="background:rgba(234,179,8,.12);border:1px solid rgba(234,179,8,.4);border-radius:6px;padding:6px 10px;margin:6px 0">⚠ ${esc(j.warning)}</div>`:'')+
    (j.summary?`<div>${esc(typeof j.summary==='string'?j.summary:JSON.stringify(j.summary))}</div>`:'')+
    row('NEW',sec.new||j.new)+row('CHANGED',sec.changed||j.changed)+row('FIXED',sec.fixed||j.fixed)+row('UNCHANGED',sec.unchanged||j.still_open);
}
async function loadHistory(){
  const r=await fetch('/api/scans'); const j=await r.json();
  document.getElementById('history').innerHTML=j.scans.map(s=>`<tr>
    <td>${esc(s.started||'')}</td><td>${esc(s.target)}</td><td>${esc(s.project||'')}</td><td>${esc(s.status)}</td>
    <td>${s.risk??''}</td><td>${s.total??''}</td><td><a onclick="viewScan('${s.id}')">view</a> · <a onclick="deleteScan('${s.id}')">delete</a>${(s.status==='interrupted'||s.status==='stopped')?` · <a onclick="resumeScan('${s.id}')">resume</a>`:''}</td></tr>`).join('');
  const done=j.scans.filter(s=>s.status==='done');
  const critScans=done.length;
  document.getElementById('dashStats').innerHTML=
    `<div class="stat"><b>${j.scans.length}</b>Total scans</div>
     <div class="stat"><b>${critScans}</b>Completed</div>
     <div class="stat"><b>${done[0]?done[0].risk??'—':'—'}</b>Latest risk</div>
     <div class="stat"><b>${done.reduce((a,s)=>a+(s.total||0),0)}</b>Findings (all scans)</div>`;
  const curScan=j.scans.find(s=>s.status==='running')||j.scans[0];
  document.getElementById('dashRecent').innerHTML=curScan?
    `<div style="padding:6px 0"><a onclick="viewScan('${curScan.id}')">${esc(curScan.target)}</a>
     <span class="muted">${esc(curScan.started||'')} · ${esc(curScan.status)} · risk ${curScan.risk??'—'}</span>
     <div class="muted" style="margin-top:4px">Previous scans are under History.</div></div>`
    :'<span class="muted">No scans yet.</span>';
  const byTarget={}; done.forEach(s=>{(byTarget[s.target]=byTarget[s.target]||[]).push(s)});
  const t=Object.keys(byTarget)[0];
  if(t&&byTarget[t].length>1){
    const arr=byTarget[t].slice().reverse();
    const max=Math.max(...arr.map(s=>s.risk||0),1);
    document.getElementById('trendNote').textContent='— '+t;
    document.getElementById('trend').innerHTML='<svg width="100%" height="60">'+arr.map((s,i)=>
      `<rect x="${i*36+4}" y="${58-(s.risk||0)/max*52}" width="26" height="${(s.risk||0)/max*52}" fill="${(s.risk||0)>=70?'#f4534a':(s.risk||0)>=45?'#f59e0b':'#eab308'}"><title>${esc(s.started)} risk ${s.risk}</title></rect>`).join('')+'</svg>';
  }
}
async function viewScan(id){
  cur=id; window._lastSig='';
  const r=await fetch('/api/scans/'+id); const j=await r.json();
  const fs=j.result?j.result.findings:j.findings;
  renderResults(j.result?j.result.target:j.target, fs||[], j.result?j.result.counts:null, j.result);
  loadDiffOptions(); show('findings');
}
async function deleteScan(id){
  if(!await uiConfirm('Delete scan','Delete this scan and its results? If it was the last scan of its domain, its assets are removed from Attack Surface too. This cannot be undone.','Delete')) return;
  const r=await fetch('/api/scans/'+id,{method:'DELETE'}); const j=await r.json();
  if(cur===id) cur=null;
  loadHistory();
  if(j.assets_cleared) toast(j.assets_cleared+' asset(s) removed from Attack Surface.');
}
async function resumeScan(id){
  const r=await fetch('/api/scans/'+id+'/resume',{method:'POST'}); const j=await r.json();
  if(j.error){toast(j.error,'err'); return;}
  toast('Resumed as a new scan ('+(j.state||'started')+').'+(j.note?' Note: '+j.note:''));
  cur=j.id; window._lastSig=''; show('scanner');
  document.getElementById('live').classList.remove('hidden');
  document.getElementById('scanBtn').disabled=true;
  document.getElementById('vaptBtn').disabled=true;
  document.getElementById('stopBtn').classList.remove('hidden');
  document.getElementById('vaptStopBtn').classList.remove('hidden');
  clearInterval(timer); timer=setInterval(poll,1500); poll();
}
let _retestTimer=null;
async function retestAll(){
  if(!cur){toast('Open a scan from History first.','err'); return;}
  const out=document.getElementById('retestOut');
  out.textContent='Retesting every finding against the live target…';
  document.getElementById('retestPanel').innerHTML='';
  const r=await fetch('/api/scans/'+cur+'/retest',{method:'POST'}); const j=await r.json();
  if(j.error){out.textContent=j.error; return;}
  clearInterval(_retestTimer);
  _retestTimer=setInterval(async()=>{
    const rr=await fetch('/api/retests/'+j.run_id); const rj=await rr.json();
    if(rj.status==='running'){out.textContent='Retest running — replaying the original attacks…'; return;}
    clearInterval(_retestTimer);
    if(!rj.result||!rj.result.verdicts){out.textContent='Retest failed.'; return;}
    const c=rj.result.counts||{};
    out.innerHTML='Retest finished: '+Object.entries(c).map(([k,v])=>'<b>'+v+'</b> '+esc(k)).join(' · ');
    document.getElementById('retestPanel').innerHTML=rj.result.verdicts.map(v=>
      '<div style="padding:5px 0;border-bottom:1px solid var(--line)"><span class="sev '+(v.verdict==='Fixed'?'info':v.verdict==='Still vulnerable'?'crit':'med')+'">'+esc(v.verdict)+'</span> <b>'+esc(v.title)+'</b> <span class="muted">'+esc(v.detail||'')+'</span><br><small>'+esc(v.url)+'</small></div>').join('');
  },2000);
}
function tickSel(){return [...document.querySelectorAll('.tickchk:checked')].map(c=>c.dataset.fp)}
function toggleAllTicks(on){document.querySelectorAll('.tickchk').forEach(c=>c.checked=on)}
async function sendTicket(kind){
  const ids=tickSel(); if(!ids.length){document.getElementById('tickOut').textContent='Select at least one finding (ungrouped view).'; return;}
  const split=v=>v.split(',').map(x=>x.trim()).filter(Boolean);
  let settings={};
  if(kind==='jira') settings={base_url:document.getElementById('jiraBase').value.trim(),email:document.getElementById('jiraEmail').value.trim(),api_token:document.getElementById('jiraToken').value,project_key:document.getElementById('jiraProject').value.trim(),issue_type:document.getElementById('jiraIssueType').value.trim()||undefined,labels:split(document.getElementById('jiraLabels').value)};
  else settings={owner:document.getElementById('ghOwner').value.trim(),name:document.getElementById('ghRepo').value.trim(),token:document.getElementById('ghToken').value,labels:split(document.getElementById('ghLabels').value)};
  document.getElementById('tickOut').textContent='Sending…';
  const r=await fetch(`/api/scans/${cur}/ticket/${kind}`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({finding_ids_or_indices:ids,single_summary:document.getElementById('singleSummary').checked,settings})});
  const j=await r.json();
  if(j.error){document.getElementById('tickOut').textContent=j.error; return;}
  document.getElementById('tickOut').textContent=(j.results||[]).map(x=>x.success?('✔ '+(x.issue_key||('#'+x.issue_number))):('✘ '+x.finding_title+': '+(x.error||''))).join(' · ');
}
function _fpFinding(fp){return (window._curFindings||[]).find(f=>f.fp===fp)}
async function markFP(fp){
  const f=_fpFinding(fp); if(!f) return;
  const reason=prompt('Why is this a false positive? (required — shown in future reports)');
  if(!reason||!reason.trim()) return;
  const t=document.getElementById('resTarget').textContent;
  const r=await fetch('/api/findings/false-positive',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:t,finding:{title:f.title,url:f.url,param:f.param||''},reason:reason.trim(),marked_by:'analyst'})});
  const j=await r.json();
  toast(j.error||'Marked as false positive — it will be excluded from future reports of this target. (Re-open the scan to see it excluded.)', j.error?'err':undefined);
}
async function unmarkFP(fp){
  const f=_fpFinding(fp); if(!f) return;
  const t=document.getElementById('resTarget').textContent;
  const r=await fetch('/api/findings/false-positive/unmark',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:t,finding:{title:f.title,url:f.url,param:f.param||''},unmarked_by:'analyst'})});
  const j=await r.json();
  toast(j.error||'False-positive mark removed — the finding returns in future reports of this target.', j.error?'err':undefined);
}
async function showSuggestedFix(fp){
  const el=document.getElementById('sf-'+fp); el.textContent='Asking the local model…';
  const r=await fetch('/api/findings/suggested-fix',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({scan_id:cur,fp})});
  const j=await r.json();
  el.innerHTML=j.error?esc(j.error):`<div class="advblock"><b>Suggested fix</b> <span class="muted">(advisory only — does not change scan results or the finding's remediation)</span><pre>${esc(j.text||'')}</pre></div>`;
}
async function retestFixDesc(fp){
  const desc=document.getElementById('fx-'+fp).value.trim(); if(!desc) return;
  const el=document.getElementById('rf-'+fp), sum=document.getElementById('rfs-'+fp);
  el.textContent='Engine re-testing the original proof…'; sum.textContent='';
  const r=await fetch('/api/findings/retest-fix',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({scan_id:cur,fp,fix_description:desc})});
  const j=await r.json();
  if(j.error){el.textContent=j.error; return;}
  el.innerHTML=`<b>Engine verdict: ${esc(j.engine_verdict||j.verdict||'')}</b> — ${esc(j.detail||'')}`;
  if(j.fix_summary) sum.innerHTML=`<span class="muted">Fix summary (local model):</span> ${esc(j.fix_summary)}`;
}
async function loadLoginSessions(){
  const r=await fetch('/api/login-records'); const j=await r.json();
  const sel=document.getElementById('recordedSession');
  if(sel) sel.innerHTML='<option value="">— none (use Cookie field instead) —</option>'+(j.sessions||[]).map(x=>`<option value="${esc(x.name)}">${esc(x.name)} (${esc(x.origin||'')})</option>`).join('');
  const sel2=document.getElementById('vaptRecordedSession');
  if(sel2) sel2.innerHTML='<option value="">— none (use Cookie field instead) —</option>'+(j.sessions||[]).map(x=>`<option value="${esc(x.name)}">${esc(x.name)} (${esc(x.origin||'')}</option>`).join('');
  const box=document.getElementById('recSessions');
  if(box) box.innerHTML=(j.sessions||[]).length?('<h4>Saved sessions (names + origin only — values never shown)</h4>'+(j.sessions||[]).map(x=>`<div class="row" style="padding:5px 0;border-bottom:1px solid var(--line)"><span><b>${esc(x.name)}</b> <span class="muted">${esc(x.origin||'')} · ${esc(x.created_at||'')} · cookies: ${(x.cookie_names||[]).join(', ')||'—'} · tokens: ${(x.token_keys||[]).join(', ')||'—'}</span></span><button class="alt" onclick="checkSession('${esc(x.name)}')">Check</button><button class="alt" onclick="delSession('${esc(x.name)}')">Delete</button><span id="chk-${esc(x.name)}" class="muted"></span></div>`).join('')):'<span class="muted">No recorded sessions yet.</span>';
}
function showRecorder(open){
  document.getElementById('recorderCard').classList.toggle('hidden',!open);
  if(open){if(!document.querySelector('#recSteps .recstep')) addRecStep(); loadLoginSessions();}
}
function addRecStep(){
  const d=document.createElement('div'); d.className='recstep';
  d.innerHTML=`<select class="rs-act"><option value="goto">goto</option><option value="fill">fill</option><option value="click">click</option><option value="wait">wait</option></select><input type="text" class="rs-tgt" placeholder="URL (goto) or selector (fill/click)"><input type="text" class="rs-val" placeholder="value (fill) or ms (wait)"><button class="alt" onclick="this.parentElement.remove()">✕</button>`;
  document.getElementById('recSteps').appendChild(d);
}
function recStepsJson(){
  return [...document.querySelectorAll('#recSteps .recstep')].map(row=>{
    const a=row.querySelector('.rs-act').value, t=row.querySelector('.rs-tgt').value.trim(), v=row.querySelector('.rs-val').value;
    if(a==='goto') return {action:'goto',url:t||v};
    if(a==='fill') return {action:'fill',selector:t,value:v};
    if(a==='click') return {action:'click',selector:t};
    return {action:'wait',ms:+(v)||1000};
  }).filter(x=>x.url||x.selector||x.ms);
}
async function recordLogin(){
  const name=document.getElementById('recName').value.trim(), loginUrl=document.getElementById('recLoginUrl').value.trim();
  if(!name){document.getElementById('recOut').textContent='Session name required.'; return;}
  document.getElementById('recOut').textContent='Recording in Chromium… (this opens a browser on the server)';
  const r=await fetch('/api/login-records/record',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,login_url:loginUrl,steps:recStepsJson()})});
  const j=await r.json();
  if(j.error){document.getElementById('recOut').textContent=j.error; return;}
  document.getElementById('recOut').textContent=`Recorded: ${j.name} @ ${j.origin} — cookies: ${(j.cookie_names||[]).join(', ')||'—'} · tokens: ${(j.token_keys||[]).join(', ')||'—'} (values never shown)`;
  loadLoginSessions();
}
async function checkSession(name){
  const el=document.getElementById('chk-'+name); if(el) el.textContent='checking…';
  const r=await fetch('/api/login-records/'+encodeURIComponent(name)+'/check'); const j=await r.json();
  const chk=j.check||{};
  if(el) el.textContent=chk.needs_rerecord?'session expired, re-record':(chk.alive?'alive':(chk.reason||j.error||''));
}
async function delSession(name){
  if(!await uiConfirm('Delete session','Delete recorded session '+name+'?','Delete')) return;
  await fetch('/api/login-records/'+encodeURIComponent(name),{method:'DELETE'});
  loadLoginSessions();
}
async function nucleiUpdateCmd(){
  const r=await fetch('/api/nuclei/update-command'); const j=await r.json();
  document.getElementById('nucleiUpdOut').textContent=j.command?('Update command: '+j.command.join(' ')):(j.note||'Nuclei not installed.');
}
async function nucleiUpdate(){
  document.getElementById('nucleiUpdOut').textContent='Updating templates…';
  const r=await fetch('/api/nuclei/update',{method:'POST'}); const j=await r.json();
  document.getElementById('nucleiUpdOut').textContent=j.note||(j.ok?'Updated.':'Update failed.');
}
async function loadCustomChecks(){
  const r=await fetch('/api/custom-checks'); const j=await r.json();
  document.getElementById('ccList').innerHTML=(j.checks||[]).length?(j.checks||[]).map(c=>`<div class="row" style="padding:5px 0;border-bottom:1px solid var(--line)"><span><b>${esc(c.name)}</b> <span class="muted">${esc(c.title||'')} · ${esc(c.severity)} · ${c.enabled?'enabled':'disabled'} · ${esc(c.target.kind)}:${esc(c.target.param||c.target.field||'')}</span></span><button class="alt" onclick="document.getElementById('ccTestUrl').dataset.check='${esc(c.name)}';document.getElementById('ccTestOut').textContent='Selected: ${esc(c.name)} — enter a dry-run URL and click Dry run.'">Select for dry run</button><button class="alt" onclick="delCustomCheck('${esc(c.name)}')">Delete</button></div>`).join(''):'<span class="muted">No custom checks yet.</span>';
}
async function saveCustomCheck(){
  const t=document.getElementById('ccProofType').value, pf=document.getElementById('ccProofField').value.trim();
  let rule={type:t};
  if(t==='reflection') rule.marker=pf||'{payload}';
  else if(t==='error_string') rule.strings=pf.split(',').map(x=>x.trim()).filter(Boolean);
  else if(t==='status') rule.expected=pf.split(',').map(x=>+x.trim()).filter(x=>x);
  else if(t==='differential') rule.contains=pf;
  const kind=document.getElementById('ccKind').value;
  const target={kind,url_contains:document.getElementById('ccUrlContains').value.trim()||undefined,method:document.getElementById('ccMethod').value,payload_mode:document.getElementById('ccPayloadMode').value};
  if(kind==='url_param') target.param=document.getElementById('ccParam').value.trim();
  else target.field=document.getElementById('ccParam').value.trim();
  const defn={name:document.getElementById('ccName').value.trim(),description:document.getElementById('ccDesc').value.trim(),target,payloads:document.getElementById('ccPayloads').value.split('\n').map(x=>x.trim()).filter(Boolean),proof_rule:rule,severity:document.getElementById('ccSev').value,cwe:document.getElementById('ccCwe').value.trim(),title:document.getElementById('ccTitle').value.trim()||undefined,enabled:document.getElementById('ccEnabled').checked};
  const r=await fetch('/api/custom-checks',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(defn)});
  const j=await r.json();
  document.getElementById('ccOut').textContent=j.error||'Saved.';
  if(!j.error) loadCustomChecks();
}
async function delCustomCheck(name){
  if(!await uiConfirm('Delete custom check','Delete custom check '+name+'?','Delete')) return;
  await fetch('/api/custom-checks/'+encodeURIComponent(name),{method:'DELETE'});
  loadCustomChecks();
}
async function testCustomCheck(){
  const name=document.getElementById('ccTestUrl').dataset.check;
  const url=document.getElementById('ccTestUrl').value.trim();
  if(!name||!url){document.getElementById('ccTestOut').textContent='Pick a check from the list, then enter a dry-run URL.'; return;}
  document.getElementById('ccTestOut').textContent='Dry-running…';
  const r=await fetch('/api/custom-checks/'+encodeURIComponent(name)+'/test',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url})});
  const j=await r.json();
  document.getElementById('ccTestOut').textContent=j.error||(j.finding?('PROVEN: '+j.finding.title+' — '+j.finding.detail):('Not proven. Notes: '+(j.notes||[]).join('; ')));
}
async function clearHistory(){
  if(!await uiConfirm('Clear old results','Clear ALL old scan results? Stored scans, their findings and reports will be deleted, and the attack-surface asset inventory built from them goes too. This cannot be undone.','Clear all')) return;
  const r=await fetch('/api/scans',{method:'DELETE'}); const j=await r.json();
  cur=null; loadHistory();
  toast('Cleared '+(j.deleted??0)+' scan(s).'+(j.assets_cleared?' '+(j.assets_cleared)+' asset(s) removed from Attack Surface.':'')+(j.skipped_running?' '+j.skipped_running+' running scan(s) were kept.':''));
}
async function addProject(){
  const name=document.getElementById('newProject').value.trim(); if(!name) return;
  await fetch('/api/projects',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({name,client:document.getElementById('newClient').value.trim()})});
  loadProjects();
}
async function loadProjects(){
  const r=await fetch('/api/projects'); const j=await r.json();
  document.getElementById('project').innerHTML='<option value="">No project</option>'+
    j.projects.map(p=>`<option value="${esc(p.name)}">${esc(p.name)}${p.client?' ('+esc(p.client)+')':''}</option>`).join('');
  const pj2=document.getElementById('vaptProject');
  if(pj2) pj2.innerHTML='<option value="">No project</option>'+
    j.projects.map(p=>`<option value="${esc(p.name)}">${esc(p.name)}${p.client?' ('+esc(p.client)+')':''}</option>`).join('');
}
/* ---------------- Attack Surface ---------------- */
async function loadAssets(){
  const r=await fetch('/api/assets'); const j=await r.json();
  ALL_ASSETS=j.assets||[];
  document.getElementById('sfBadge').textContent=ALL_ASSETS.length;
  const high=ALL_ASSETS.filter(a=>a.risk>=50).length;
  const news=ALL_ASSETS.filter(a=>a.is_new).length;
  const devs=ALL_ASSETS.filter(a=>a.env).length;
  document.getElementById('sfStats').innerHTML=
    `<div class="stat"><b>${ALL_ASSETS.length}</b>Assets tracked</div>
     <div class="stat"><b>${news}</b>New (latest scan)</div>
     <div class="stat"><b>${high}</b>High-risk assets</div>
     <div class="stat"><b>${devs}</b>Dev/staging exposed</div>
     <div class="stat"><b>${new Set(ALL_ASSETS.map(a=>a.domain)).size}</b>Root domains</div>`;
  document.getElementById('dashAssets').innerHTML=ALL_ASSETS.slice(0,5).map(a=>
    `<div style="padding:4px 0;border-bottom:1px solid var(--line)"><b>${esc(a.host)}</b>
     <span class="muted">risk ${a.risk} · ${esc((a.org||[])[0]||'')}</span></div>`).join('')||'<span class="muted">None yet.</span>';
  renderSfTable();
  if(LAST_EXT) renderExtrecon(LAST_EXT);
}
function renderSfTable(){
  const q=(document.getElementById('sfSearch').value||'').toLowerCase();
  const prov=document.getElementById('sfProvider').value;
  const sort=document.getElementById('sfSort').value;
  let rows=ALL_ASSETS.filter(a=>(!q||(a.host+' '+(a.org||[]).join(' ')+' '+(a.tech||[]).join(' ')).toLowerCase().includes(q))
    &&(!prov||a.cloud_provider===prov));
  rows.sort((x,y)=>sort==='risk'?y.risk-x.risk:sort==='host'?x.host.localeCompare(y.host):(y.first_seen||'').localeCompare(x.first_seen||''));
  document.getElementById('sfTable').innerHTML=rows.map(a=>`<tr>
    <td><b>${esc(a.host)}</b> ${a.is_new?'<span class="pill new">NEW</span>':''} ${a.takeover_candidate?'<span class="pill" style="background:rgba(244,83,74,.14);color:#f4534a">TAKEOVER?</span>':''} ${a.dangling?'<span class="pill" style="background:rgba(234,179,8,.14);color:#eab308">DANGLING</span>':''}</td>
    <td>${(a.ips||[]).map(esc).join('<br>')}</td>
    <td>${(a.org||[]).map(esc).join(', ')}<br><span class="muted">${(a.asn||[]).map(esc).join(', ')}</span></td>
    <td>${(a.country||[]).map(esc).join(', ')}</td>
    <td>${esc(a.cloud_provider||'')} ${a.cdn?'<span class="pill">CDN</span>':''}</td>
    <td>${(a.ports||[]).join(', ')}</td>
    <td>${(a.tech||[]).map(esc).join(', ')}</td>
    <td>${a.env?'<span class="pill" style="background:rgba(234,179,8,.14);color:#eab308">'+esc(a.env)+'</span>':''}</td>
    <td><div class="riskbar"><i style="width:${a.risk}%;background:${a.risk>=70?'#f4534a':a.risk>=45?'#f59e0b':a.risk>=25?'#eab308':'#22c55e'}"></i></div>${a.risk}</td>
    <td class="muted">${esc(a.first_seen||'')}</td></tr>`).join('')||'<tr><td colspan="10" class="muted">No assets yet — run a Full or External Recon scan on a domain.</td></tr>';
}
function renderExtrecon(ext){
  if(!ext||!ext.root_domain) return;
  const d=ext.dns||{};
  document.getElementById('sfDns').innerHTML=
    `<b>${esc(ext.root_domain)}</b> · wildcard DNS: ${ext.wildcard_dns?'yes':'no'} · DNSSEC: ${d.dnssec?'enabled':'<b style="color:#f4534a">not detected</b>'}<br>
     SPF: ${d.spf?esc(d.spf.slice(0,90)):'<b style="color:#f4534a">missing</b>'}<br>
     DMARC: ${d.dmarc?esc(d.dmarc.slice(0,90)):'<b style="color:#f4534a">missing</b>'}<br>
     DKIM selectors found: ${(d.dkim_selectors||[]).map(esc).join(', ')||'none'}<br>
     MX: ${(d.MX||[]).map(esc).join(', ')||'—'}<br>NS: ${(d.NS||[]).map(esc).join(', ')||'—'}`;
  const certs=(ext.certificates&&ext.certificates.certificates)||[];
  document.getElementById('sfCerts').innerHTML=certs.length?
    `<div class="muted">${ext.certificates.unique_serials} unique certificates; reused across hosts: ${Object.keys(ext.certificates.reused_across_hosts||{}).length}</div>`+
    certs.slice(0,8).map(c=>`<div style="padding:4px 0;border-bottom:1px solid var(--line)">${esc((c.sans||[])[0]||'')} <span class="muted">· ${esc(c.issuer||'')} · expires ${esc(c.not_after||'')} ${c.days_left!==undefined?'('+c.days_left+'d)':''}</span></div>`).join('')
    :'No certificates collected.';
  const emails=ext.emails||[];
  document.getElementById('sfCloud').innerHTML=
    ((ext.cloud||[]).map(c=>`<div><span class="pill">${esc(c.kind)}</span> ${esc(c.endpoint)} ${c.public_listing?'<b style="color:#f4534a">PUBLIC LISTING</b>':''}</div>`).join('')||'<div class="muted">No cloud endpoints referenced.</div>')+
    (emails.length?'<h4>Public emails</h4>'+emails.slice(0,10).map(e=>esc(e.email)).join('<br>')+((ext.email_patterns||[]).length?'<br><span class="muted">Pattern: '+ext.email_patterns.map(esc).join(', ')+'</span>':''):'');
  document.getElementById('sfExposure').innerHTML=(ext.exposure||[]).length?
    ext.exposure.map(x=>`<div><span class="pill">${esc(x.label)}</span> <a href="${esc(x.url)}" target="_blank">${esc(x.url)}</a> <span class="muted">HTTP ${x.status}</span></div>`).join('')
    :'Nothing exposed from the probe list.';
}
/* ---------------- Repeater ---------------- */
async function sendRepeat(){
  const headers={}; document.getElementById('rpHeaders').value.split('\n').forEach(l=>{
    const i=l.indexOf(':'); if(i>0) headers[l.slice(0,i).trim()]=l.slice(i+1).trim();});
  const r=await fetch('/api/repeat',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({method:document.getElementById('rpMethod').value,
      url:document.getElementById('rpUrl').value,headers,body:document.getElementById('rpBody').value})});
  const j=await r.json();
  document.getElementById('rpStatus').textContent='HTTP '+j.status+' · '+j.elapsed+'s';
  document.getElementById('rpResp').textContent=j.body||j.error||'';
  window._lastRepeat=j;
}
async function saveRepeat(){
  if(!window._lastRepeat) return;
  await fetch('/api/repeat/save',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify(window._lastRepeat)}); loadRepeatHistory();
}
async function loadRepeatHistory(){
  const r=await fetch('/api/repeat/history'); const j=await r.json();
  document.getElementById('rpHistory').innerHTML=j.items.map(i=>`<div>${esc(i.created)} — ${esc(i.name)}</div>`).join('');
}
/* ---------------- Automation ---------------- */
async function addSchedule(){
  const target=document.getElementById('schTarget').value.trim(); if(!target) return;
  await fetch('/api/schedules',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({target,interval_hours:+document.getElementById('schHours').value,opts:{profile:'full'}})});
  loadSchedules();
}
async function loadSchedules(){
  const r=await fetch('/api/schedules'); const j=await r.json();
  document.getElementById('schedules').innerHTML=j.schedules.map(s=>`<tr><td>${esc(s.target)}</td>
    <td>${s.interval_hours}h</td><td>${esc(s.last_run||'never')}</td>
    <td><a onclick="delSchedule('${s.id}')">delete</a></td></tr>`).join('');
}
async function delSchedule(id){ await fetch('/api/schedules/'+id,{method:'DELETE'}); loadSchedules(); }
async function saveRule(){
  const body={name:document.getElementById('ruleName').value.trim(),
    severity:document.getElementById('ruleSev').value,
    url:document.getElementById('ruleUrl').value.trim(),
    body:document.getElementById('ruleBody').value.trim(),
    header_name:document.getElementById('ruleHdr').value.trim(),
    header_value:document.getElementById('ruleHdrVal').value.trim(),
    detail:document.getElementById('ruleDetail').value.trim()};
  if(!body.name){toast('Give the rule a name','err');return;}
  await fetch('/api/rules',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  loadRules();
}
async function loadRules(){
  const r=await fetch('/api/rules'); const j=await r.json();
  document.getElementById('ruleList').innerHTML=j.rules.map(x=>
    `<div><span class="sev info">${esc(x.severity)}</span> ${esc(x.name)} <span class="muted">(${esc(x.file)})</span> <a onclick="delRule('${esc(x.file)}')">delete</a></div>`).join('')||'No rules yet.';
}
async function delRule(f){ await fetch('/api/rules/'+f,{method:'DELETE'}); loadRules(); }
/* ---------------- Settings ---------------- */
async function saveSettings(){
  await fetch('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({webhook_url:document.getElementById('webhook').value.trim()})});
  toast('Webhook saved.');
}
async function saveToken(){
  await fetch('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({api_token:document.getElementById('apiTokenSet').value.trim()})});
  toast('API token set. Enter it in the sidebar box to keep using the UI.');
}
async function saveBranding(){
  await fetch('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({company_name:document.getElementById('companyName').value.trim(),
      logo_path:document.getElementById('logoPath').value.trim()})});
  toast('Branding saved — applies to reports of new scans.');
}
/* ---------------- 403 Access Control Tester ---------------- */
let A403_JOB=null,A403_TIMER=null,A403_RECORDS=[],A403_VIEW=[],A403_MODE='diagnostics';
function a403SetMode(m){
  A403_MODE=m;
  document.getElementById('a403ModeDiag').classList.toggle('on',m==='diagnostics');
  document.getElementById('a403ModeVal').classList.toggle('on',m==='validation');
  document.getElementById('a403ValPanel').classList.toggle('hidden',m!=='validation');
  document.getElementById('a403ModeHint').textContent=m==='validation'
    ? 'Validation: define the policy (identities, expected access, harmless-resource marker) — the engine verifies enforcement against it.'
    : 'Diagnostics: find out who is denying the request and why, and whether documented variants are treated consistently.';
}
function a403Gate(){document.getElementById('a403Start').disabled=!document.getElementById('a403Auth').checked}
async function startA403(){
  const msg=document.getElementById('a403Msg');
  if(!document.getElementById('a403Auth').checked){msg.textContent='Tick the authorization confirmation first.';return}
  const urls=document.getElementById('a403Urls').value.split('\n').map(s=>s.trim()).filter(Boolean);
  if(!urls.length){msg.textContent='Add at least one target URL.';return}
  let a403Policy={};
  const a403PolRaw=document.getElementById('a403Policy').value.trim();
  if(a403PolRaw){ try{ a403Policy=JSON.parse(a403PolRaw); }catch(e){ msg.textContent='Advanced policy JSON is invalid: '+e.message; return } }
  const body={authorized:true,urls,mode:A403_MODE,
    allow_hosts:document.getElementById('a403Allow').value.split(',').map(s=>s.trim()).filter(Boolean),
    cookie:document.getElementById('a403Cookie').value.trim(),
    origin:document.getElementById('a403Origin').value.trim(),
    concurrency:+document.getElementById('a403Conc').value||3,
    max_requests:+document.getElementById('a403MaxReq').value||1200,
    timeout:+document.getElementById('a403Timeout').value||12,
    min_interval_ms:+document.getElementById('a403Interval').value||0,
    public_control:document.getElementById('a403Public').value.trim(),
    alt_port:+document.getElementById('a403AltPort').value||null,
    f5_log:document.getElementById('a403F5Log').value,
    checks:{path:document.getElementById('a403GrpPath').checked,
      override:document.getElementById('a403GrpOverride').checked,
      host:document.getElementById('a403GrpHost').checked,
      ip:document.getElementById('a403GrpIp').checked,
      methods:document.getElementById('a403GrpMethods').checked,
      protocol:document.getElementById('a403GrpProtocol').checked,
      authctx:document.getElementById('a403GrpAuthctx').checked,
      cache:document.getElementById('a403GrpCache').checked,
      origin:document.getElementById('a403GrpOrigin').checked,
      write_methods:document.getElementById('a403ChkWrite').checked},
    validation:{role_b_cookie:document.getElementById('a403CookieB').value.trim(),
      role_a_label:document.getElementById('a403LabelA').value.trim(),
      role_b_label:document.getElementById('a403LabelB').value.trim(),
      marker:document.getElementById('a403Marker').value.trim(),
      expect:{anon:document.getElementById('a403ExpAnon').value,
        role_a:document.getElementById('a403ExpA').value,
        role_b:document.getElementById('a403ExpB').value},
      policy:a403Policy}};
  const r=await fetch('/api/a403/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const j=await r.json();
  if(!r.ok){msg.textContent=(j.details?j.error+': '+j.details.join('; '):j.error)||'Could not start.';return}
  A403_JOB=j.id; msg.textContent='';
  document.getElementById('a403Start').disabled=true;
  document.getElementById('a403Stop').classList.remove('hidden');
  document.getElementById('a403Live').classList.remove('hidden');
  document.getElementById('a403Json').disabled=true;
  document.getElementById('a403Html').disabled=true;
  clearInterval(A403_TIMER); A403_TIMER=setInterval(pollA403,1200); pollA403();
}
async function pollA403(){
  if(!A403_JOB) return;
  const r=await fetch('/api/a403/jobs/'+A403_JOB); if(!r.ok) return;
  const j=await r.json();
  const pct=j.total?Math.round(100*(j.done||0)/j.total):0;
  document.getElementById('a403Fill').style.width=pct+'%';
  document.getElementById('a403Pct').textContent=pct+'%';
  document.getElementById('a403Meta').textContent=(j.done||0)+'/'+(j.total||0)+' URLs · '+(j.requests||0)+' requests';
  const lg=document.getElementById('a403Log'); lg.innerHTML=(j.log||[]).map(esc).join('<br>'); lg.scrollTop=lg.scrollHeight;
  if(j.status!=='running'){
    clearInterval(A403_TIMER);
    a403Gate();
    document.getElementById('a403Stop').classList.add('hidden');
    document.getElementById('a403Json').disabled=false;
    document.getElementById('a403Html').disabled=false;
    if(j.result&&j.result.records) renderA403All(j.result);
    else if(j.result&&j.result.error) document.getElementById('a403Msg').textContent='Run failed: '+j.result.error;
    loadA403History();
  }
}
async function stopA403(){ if(A403_JOB) await fetch('/api/a403/jobs/'+A403_JOB+'/stop',{method:'POST'}); }
function exportA403(kind){ if(A403_JOB) window.open('/api/a403/jobs/'+A403_JOB+'/report.'+kind+'?token='+encodeURIComponent(localStorage.getItem('wscan_token')||''),'_blank'); }
function renderA403All(res){
  document.getElementById('a403Results').classList.remove('hidden');
  document.getElementById('a403ResTarget').textContent=(res.targets||[]).join(', ');
  const s=res.summary||{};
  const roll=res.rollup||{verified_bypass:0,verified_weakness:s.confirmed||0,candidates:0,suspected:s.potential||0,waf_blocked:0,auth_required:0,blocked:s.denied||0,inconclusive:s.inconclusive||0};
  document.getElementById('a403Stats').innerHTML=
    '<span class="sumchip" style="background:var(--crit)">BYPASS VERIFIED '+(roll.verified_bypass||0)+'</span>'+
    '<span class="sumchip" style="background:var(--crit)">Weakness VERIFIED '+(roll.verified_weakness||0)+'</span>'+
    '<span class="sumchip" style="background:#dc6803">Bypass candidates '+(roll.candidates||0)+'</span>'+
    '<span class="sumchip" style="background:var(--med)">Suspected '+(roll.suspected||0)+'</span>'+
    '<span class="sumchip" style="background:#7a4fd0">WAF-blocked '+(roll.waf_blocked||0)+'</span>'+
    '<span class="sumchip" style="background:var(--info)">Auth required '+(roll.auth_required||0)+'</span>'+
    '<span class="sumchip" style="background:#1f9d61">Blocked '+(roll.blocked||0)+'</span>'+
    '<span class="sumchip" style="background:#66788c">Inconclusive '+(roll.inconclusive||0)+'</span>'+
    '<span class="muted">'+(res.mode?'mode: '+esc(res.mode)+' · ':'')+(res.requests_used||0)+' requests'+(res.deduped_tests?' · '+res.deduped_tests+' duplicate tests skipped':'')+' · '+(res.started_at||'')+' → '+(res.finished_at||'')+(res.stopped?' · stopped by user':'')+'</span>';
  document.getElementById('a403Profiles').innerHTML=(res.profiles||[]).map(p=>
    '<div class="about"><b>'+esc(p.url)+'</b> — baseline HTTP '+esc(p.baseline_status??'—')+
    (p.attribution?' · denied by: <b>'+esc(p.attribution.vendor||p.attribution.layer)+'</b> ('+esc(p.attribution.layer)+', '+esc(p.attribution.confidence)+' confidence)':'')+
    (p.server?' · Server: '+esc(p.server):'')+
    (p.f5&&p.f5.support_id?' · <b>F5 support ID: '+esc(p.f5.support_id)+'</b>'+(p.f5.log_correlation&&p.f5.log_correlation.matched?' · <b>confirmed in supplied ASM log</b>':''):'')+
    (p.fingerprint?' · fingerprint: '+esc(p.fingerprint.sha256||'')+' ('+esc(p.fingerprint.size)+' B)':'')+
    (p.public_control?' · public control: HTTP '+esc(p.public_control.status):'')+
    (p.protected_baseline===false?' · <b>resource NOT protected at baseline</b>':'')+
    (p.custom_error_page?' · <b>custom/generic error page suspected</b>':'')+
    (p.auth_required?' · auth required':'')+
    ((p.likely_reasons&&p.likely_reasons.length)?'<br><i>Likely reason:</i> '+p.likely_reasons.map(esc).join('<br>'):'')+
    ((p.notes&&p.notes.length)?'<br>'+p.notes.map(esc).join('<br>'):'')+'</div>').join('');
  const mx=(res.profiles||[]).filter(p=>p.matrix&&p.matrix.length);
  document.getElementById('a403Matrix').innerHTML=mx.length?
    '<div class="secttl">Validation matrix — expected policy vs observed access</div>'+
    mx.map(p=>'<div class="about"><b>'+esc(p.url)+'</b><br>'+p.matrix.map(m=>
      esc(m.label)+': policy <b>'+esc(m.expected)+'</b> → observed <b>'+esc(m.access)+'</b> (HTTP '+esc(m.status)+', layer: '+esc(m.layer||'—')+') '+(m.match?'<span style="color:#1f9d61"><b>ok</b></span>':'<span style="color:var(--crit)"><b>MISMATCH</b></span>')).join('<br>')+'</div>').join('')
    :'';
  A403_RECORDS=res.records||[];
  document.getElementById('a403Detail').innerHTML='';
  renderA403();
}
function renderA403(){
  const fc=document.getElementById('a403FClass').value,
        fs=document.getElementById('a403FSev').value,
        ft=document.getElementById('a403FType').value,
        fq=document.getElementById('a403FQ').value.toLowerCase();
  A403_VIEW=A403_RECORDS.filter(r=>(!fc||r.classification===fc)&&(!fs||r.severity===fs)&&(!ft||r.type===ft)&&(!fq||(r.url+' '+r.technique).toLowerCase().includes(fq)));
  document.getElementById('a403Table').innerHTML=A403_VIEW.map((r,i)=>
    '<tr><td style="word-break:break-all">'+esc(r.url)+'</td><td>'+esc(r.group||'')+(r.group?'<br><small>':'')+esc(r.type)+(r.group?'</small>':'')+'</td><td>'+esc(r.technique)+'</td>'+
    '<td>'+esc(r.original.status)+' / '+esc(r.original.size)+' B</td>'+
    '<td>'+esc(r.test.status)+' / '+esc(r.test.size)+' B</td>'+
    '<td class="cls-'+esc(r.classification)+'">'+esc(r.class_label)+'</td>'+
    '<td><span class="sev '+(SEVC[r.severity]||'info')+'">'+esc(r.severity)+'</span></td>'+
    '<td>'+esc(r.confidence)+'</td>'+
    '<td><a onclick="viewA403('+i+')">compare</a></td></tr>').join('')||'<tr><td colspan="9" class="muted">No results match the filters.</td></tr>';
}
function hlReq(t){
  return esc(t||'').replace(/^([A-Z]+ \S+ HTTP\/[\d.]+)/,'<span class="hk">$1</span>')
    .replace(/\n([A-Za-z0-9-]+):/g,'\n<span class="hk">$1:</span>');
}
function hlResp(snap){
  const hdrs=Object.entries(snap.headers||{}).map(([k,v])=>'<span class="hk">'+esc(k)+':</span> '+esc(v)).join('\n');
  return '<span class="hk">HTTP '+esc(snap.status)+'</span> · '+esc(snap.size)+' bytes · '+esc(snap.content_type||'')+(hdrs?'\n'+hdrs:'');
}
function diffLines(body,otherBody,side){
  const mine=(body||'').split('\n').slice(0,400), other=new Set((otherBody||'').split('\n'));
  return mine.map(l=>{const mark=l.trim()&&!other.has(l);
    return '<span class="'+(mark?(side==='test'?'dl-add':'dl-del'):'')+'">'+esc(l)+'</span>'}).join('\n');
}
function viewA403(i){
  const r=A403_VIEW[i]; if(!r) return;
  document.getElementById('a403Detail').innerHTML=
   '<div class="card" style="margin:0"><h3 style="margin:4px 0 8px">'+esc(r.technique)+' — <span class="cls-'+esc(r.classification)+'">'+esc(r.class_label)+'</span></h3>'+
   '<div class="about">'+esc(r.about)+'</div>'+
   '<p style="margin:6px 0">'+(r.hypothesis?'<b>Hypothesis:</b> '+esc(r.hypothesis)+'<br>':'')+
   (r.expected?'<b>Expected:</b> '+esc(r.expected)+'<br>':'')+
   (r.identity?'<b>Identity:</b> '+esc(r.identity)+'<br>':'')+
   (r.group?'<b>Technique group:</b> '+esc(r.group)+'<br>':'')+
   (r.verify&&r.verify.observations?'<b>Verification:</b> reproduced on '+esc(r.verify.matches)+' of '+esc(r.verify.observations)+' observations · catch-all guard '+(r.verify.guard_ok===false?'FAILED':'passed')+' · fingerprint match: '+esc(r.fingerprint_match??'n/a')+'<br>':'')+
   (r.vendor?'<b>Responding layer:</b> '+esc(r.vendor)+' ('+esc(r.layer||'')+')<br>':'')+
   (r.f5&&r.f5.support_id?'<b>F5 support ID:</b> '+esc(r.f5.support_id)+' · <b>response time:</b> '+esc(r.f5.timestamp||'')+'<br>':'')+
   (r.request_ids&&Object.keys(r.request_ids).length?'<b>Request IDs:</b> '+esc(Object.entries(r.request_ids).map(([k,v])=>k+'='+v).join(', '))+'<br>':'')+
   '<b>Evidence:</b> '+esc(r.evidence)+'<br><b>Remediation:</b> '+esc(r.remediation)+
   '<br><span class="muted">Body similarity original vs test: '+esc(r.similarity??'—')+(r.comparison?' · status changed: '+(r.comparison.status_changed?'yes':'no')+' · size delta: '+(r.comparison.size_delta>=0?'+':'')+r.comparison.size_delta+' B · layer: '+(r.comparison.layer_original||'—')+' → '+(r.comparison.layer_test||'—'):'')+' · checked '+esc(r.checked_at)+'</span></p>'+
   '<div class="grid2"><div><h4>Original request</h4><pre>'+hlReq(r.original.request)+'</pre>'+
   '<h4>Original response</h4><pre>'+hlResp(r.original)+'</pre></div>'+
   '<div><h4>Test request</h4><pre>'+hlReq(r.test.request)+'</pre>'+
   '<h4>Test response</h4><pre>'+hlResp(r.test)+'</pre></div></div>'+
   '<div class="grid2"><div><h4>Original body (red = only here)</h4><pre>'+diffLines(r.original.body,r.test.body,'orig')+'</pre></div>'+
   '<div><h4>Test body (green = only here)</h4><pre>'+diffLines(r.test.body,r.original.body,'test')+'</pre></div></div></div>';
  document.getElementById('a403Detail').scrollIntoView({behavior:'smooth',block:'nearest'});
}
async function loadA403History(){
  try{
    const r=await fetch('/api/a403/runs'); if(!r.ok) return;
    const j=await r.json();
    document.getElementById('a403Enabled').checked=j.enabled!==false;
    document.getElementById('a403Disabled').classList.toggle('hidden',j.enabled!==false);
    const ms=document.getElementById('a403ModState'); if(ms){ms.textContent=j.enabled!==false?'Module enabled':'Module disabled'; ms.style.background=j.enabled!==false?'':'#b3261e'; ms.style.color=j.enabled!==false?'':'#fff';}
    document.getElementById('a403History').innerHTML=(j.runs||[]).map(x=>
      '<tr><td>'+esc(x.started)+'</td><td style="word-break:break-all">'+esc(x.target)+'</td><td><span class="pill">'+esc(x.status)+'</span></td><td><a onclick="openA403Run(\''+x.id+'\')">open</a></td></tr>').join('')||'<tr><td colspan="4" class="muted">No runs yet.</td></tr>';
  }catch(e){}
}
async function openA403Run(id){
  A403_JOB=id;
  const r=await fetch('/api/a403/jobs/'+id); if(!r.ok) return;
  const j=await r.json();
  document.getElementById('a403Json').disabled=false;
  document.getElementById('a403Html').disabled=false;
  if(j.result&&j.result.records) renderA403All(j.result);
}
async function saveA403Enabled(){
  await fetch('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({a403_enabled:document.getElementById('a403Enabled').checked?'1':'0'})});
  toast('Module setting saved.');
  loadA403History();
}
/* ---------------- In-app dialogs & toasts (no native pop-ups) ---------------- */
let _cfResolve=null;
function uiConfirm(title,msg,label){
  return new Promise(res=>{
    _cfResolve=res;
    document.getElementById('cfTitle').textContent=title;
    document.getElementById('cfMsg').textContent=msg;
    document.getElementById('cfOk').textContent=label||'Delete';
    document.getElementById('cfOverlay').classList.remove('hidden');
    document.getElementById('cfOk').focus();
  });
}
function _cfDone(v){
  document.getElementById('cfOverlay').classList.add('hidden');
  if(_cfResolve){const r=_cfResolve;_cfResolve=null;r(v);}
}
document.addEventListener('keydown',e=>{
  if(!_cfResolve) return;
  if(e.key==='Escape') _cfDone(false);
  else if(e.key==='Enter') _cfDone(true);
});
function toast(msg,kind){
  const box=document.getElementById('toasts');
  const t=document.createElement('div');
  t.className='toast'+(kind==='err'?' err':'');
  t.textContent=msg;
  t.title='Click to dismiss';
  t.onclick=()=>t.remove();
  box.appendChild(t);
  setTimeout(()=>{t.classList.add('out'); setTimeout(()=>t.remove(),320);},5000);
}
loadHistory(); loadProjects(); loadSchedules(); loadRepeatHistory(); loadRules(); loadAssets(); loadA403History();
</script>
<div id="cfOverlay" class="cf-overlay hidden" onclick="if(event.target===this)_cfDone(false)">
  <div class="cf-card" role="alertdialog" aria-modal="true">
    <div class="cf-title" id="cfTitle">Are you sure?</div>
    <div class="cf-msg" id="cfMsg"></div>
    <div class="cf-actions">
      <button class="alt" onclick="_cfDone(false)">Cancel</button>
      <button class="danger" id="cfOk" onclick="_cfDone(true)">Delete</button>
    </div>
  </div>
</div>
<div id="toasts"></div>
</body></html>"""


# --- Mobile app shell (Reconix 4.10) -------------------------------------
# Injected into the UI only when the request comes from the Android app
# (User-Agent contains "ReconixAndroid"). Desktop/laptop UI is untouched.
MOBILE_HEAD = r"""<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<style id="rxMobileCss">
html{-webkit-text-size-adjust:100%}
*{-webkit-tap-highlight-color:transparent;touch-action:manipulation}
html body{display:block;font-size:15px;background:#0d1117}
html body aside{position:fixed;top:0;left:0;right:0;width:auto;height:56px;display:flex;flex-direction:row;align-items:center;justify-content:space-between;border-right:0;border-bottom:1px solid #232a35;background:#0d1117;z-index:60;padding:0 14px}
aside .logo{font-size:22px;font-weight:800;letter-spacing:1px;padding:0}
aside .logo .xgrad{color:#2ee8a8}
aside .logo .ver{display:none}
aside .tagline,aside nav,aside .sidefoot{display:none}
#rxThemeBtn{background:#161b22;border:1px solid #232a35;color:#e6edf3;border-radius:10px;width:42px;height:42px;font-size:19px;padding:0;min-height:0;display:flex;align-items:center;justify-content:center;flex:none}
.wrap{margin-top:56px;padding-bottom:96px}
html body main{max-width:none;padding:16px 14px 8px}
html body .topbar{background:#0d1117;border-bottom:0;padding:12px 0 8px;position:static}
html body .topbar h2{font-size:30px;font-weight:800;letter-spacing:.2px}
#topSub{display:none}
.card{background:#161b22;border:1px solid #232a35;border-radius:16px;padding:16px;margin-bottom:14px}
.row{flex-wrap:wrap;gap:9px}
input,select,textarea{font-size:16px!important;min-height:46px;padding:10px 12px;border-radius:10px}
input[type=checkbox]{min-height:0;width:20px;height:20px;vertical-align:-4px}
button{min-height:46px;padding:10px 16px;border-radius:10px;font-size:15px}
label{font-size:14px}
.grid2,.fgrid{grid-template-columns:1fr!important}
#dashStats{display:none}
#view-dashboard .grid2{display:none}
#view-scanner #target{flex:1 1 100%;font-size:16px;padding:13px}
#view-scanner #profile,#view-scanner #project,#view-scanner #newProject{display:none}
#view-scanner label:has(>#profile),#view-scanner label:has(>#project),#view-scanner label:has(>#newProject){display:none}
#view-scanner .card>div.muted{display:none}
#view-scanner .rxLimitsEdit{display:none}
#view-scanner .rxLimitsEdit.open{display:flex}
#view-scanner details{display:none}
#view-scanner details.rxAdvOpen{display:block}
#view-scanner #scanBtn,#view-vapt #vaptBtn,#rxHomeScan{flex:1 1 100%;padding:15px;font-size:16.5px;font-weight:700;background:#2ee8a8;color:#06281d;border:0;border-radius:14px}
#rxHomeScan{width:100%;margin-top:2px}
#view-scanner #stopBtn,#view-vapt #vaptStopBtn{flex:1 1 100%}
.pbar{height:10px;border-radius:6px}
.pmeta{font-size:15px}
#phase{font-size:15px}
.log{max-height:170px;font-size:12px;line-height:1.65}
#rxRing{display:none;margin:6px auto 2px;width:168px;height:168px;position:relative}
#rxRing.on{display:block}
#rxRing svg{transform:rotate(-90deg)}
#rxRing .rc{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
#rxRing .rp{font-size:31px;font-weight:800;color:#fafafa}
#rxRing .rph{font-size:10.5px;letter-spacing:1.4px;line-height:1.45;color:var(--mut);text-transform:uppercase;max-width:130px;text-align:center;overflow-wrap:anywhere;word-break:break-word;display:-webkit-box;-webkit-line-clamp:5;-webkit-box-orient:vertical;overflow:hidden}
#rxArc{stroke:#2ee8a8}
#resultsCard h3,.finding summary small,.finding .mono{overflow-wrap:anywhere;word-break:break-word}
.finding{background:#161b22;border:1px solid #232a35;border-left-width:1px!important;border-radius:16px;padding:15px}
.finding summary{line-height:1.55}
.finding summary small,.finding summary .conf,.finding summary .tickchk{display:none}
.finding .sev.crit{background:#ef4444;color:#fff;border-color:transparent}
.finding .sev.high{background:#f97316;color:#fff;border-color:transparent}
.finding .sev.med{background:#eab308;color:#1a1a00;border-color:transparent}
.finding .sev.low{background:#3b82f6;color:#fff;border-color:transparent}
.finding .sev.info{background:#3f3f46;color:#d4d4d8;border-color:transparent}
.jrow{grid-template-columns:1fr;gap:4px;padding:11px 0}
.sev{font-size:11.5px;padding:4px 10px}
table{display:block;overflow-x:auto;-webkit-overflow-scrolling:touch;max-width:100%}
details>summary{padding:10px 0;font-size:14.5px}
h3{font-size:16.5px}
#view-vapt .pill{color:#8ff5cd!important;border-color:rgba(46,232,168,.38)!important;background:rgba(46,232,168,.12)!important}
#view-history a{color:#2ee8a8}
.rxGrp{font-size:11px;font-weight:700;letter-spacing:1.4px;color:#8b949e;text-transform:uppercase;padding:16px 4px 10px}
.rxGrp:first-child{padding-top:2px}
.rxPills{display:flex;gap:4px;margin:0 0 12px;background:#161b22;border:1px solid #232a35;border-radius:14px;padding:4px}
.rxPill{flex:1;background:transparent;border:0;color:#8b949e;border-radius:10px;padding:11px 4px;font-size:14.5px;font-weight:700;min-height:44px}
.rxPill.on{background:#2ee8a8;color:#06281d}
.rxScanDesc{color:#8b949e;font-size:14.5px;line-height:1.5;margin:0 0 14px}
#rxFeats{flex:1 1 100%;display:flex;flex-direction:column;gap:0}
#rxFeats .rxFeat{flex:none}
#rxFeats .rxFeat:last-child{margin-bottom:0}
.rxFeat{display:flex;align-items:center;gap:12px;background:#161b22;border:1px solid #232a35;border-radius:12px;padding:13px 14px;margin-bottom:10px;font-size:15.5px;font-weight:600;flex:1 1 100%}
.rxFeat .rxTick{width:24px;height:24px;border-radius:6px;background:#22c55e;color:#06281d;display:flex;align-items:center;justify-content:center;font-size:16px;font-weight:800;flex:none}
.rxSumRow{display:flex;align-items:center;justify-content:space-between;gap:10px;background:#161b22;border:1px solid #232a35;border-radius:12px;padding:14px;margin-bottom:10px;font-size:15.5px;font-weight:600;flex:1 1 100%;text-align:left;color:#e6edf3}
.rxSumRow .rxSumVal{color:#8b949e;font-weight:500;font-size:14px;text-align:right}
.rxGaugeCard{display:flex;gap:16px;align-items:center}
.rxGauge{position:relative;width:118px;height:118px;flex:none}
.rxGauge svg{transform:rotate(-90deg)}
.rxGaugeC{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.rxGaugeNum{font-size:34px;font-weight:800;line-height:1}
.rxGaugeBand{font-size:11px;letter-spacing:1.2px;text-transform:uppercase;color:var(--mut);margin-top:4px}
.rxGaugeSide{flex:1;min-width:0}
.rxGaugeLbl{font-size:11px;letter-spacing:1.4px;text-transform:uppercase;color:#8b949e}
.rxGaugeLine{font-size:21px;font-weight:800;margin:3px 0}
.rxSevHead{display:flex;justify-content:space-between;align-items:baseline;gap:10px}
.rxSevLbl{font-size:11px;font-weight:700;letter-spacing:1.4px;text-transform:uppercase;color:#8b949e}
.rxSevTot{font-size:13.5px;color:#8b949e}
.rxSegBar{display:flex;height:12px;border-radius:6px;overflow:hidden;gap:2px;margin:12px 0 10px}
.rxSegBar span{display:block;height:100%;border-radius:3px}
.rxSegRow{display:flex;flex-wrap:wrap;gap:6px 14px;font-size:13px;color:#8b949e}
.rxSegRow b{color:#e6edf3}
.rxRecentHead{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:10px}
.rxDone{background:#14532d;color:#4ade80;border-radius:999px;padding:4px 12px;font-size:12.5px;font-weight:700;flex:none}
.rxRecentTgt{color:#2ee8a8;font-size:16px;font-weight:700;overflow-wrap:anywhere;word-break:break-word}
.rxRecentSub{color:#8b949e;font-size:13.5px;margin-top:4px}
.rxFindHead{color:#8b949e;font-size:14.5px;margin:0 0 12px;overflow-wrap:anywhere;word-break:break-word}
.rxFindHead b{color:#e6edf3}
.rxFiltPills{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 14px}
.rxFiltPill{background:#161b22;border:1px solid #232a35;color:#8b949e;border-radius:999px;padding:9px 15px;font-size:13.5px;font-weight:700;min-height:38px}
.rxFiltPill.on{background:#1c4a32;color:#2ee8a8;border-color:#2ee8a8}
.rxPath{float:right;font-family:Consolas,monospace;font-size:12px;color:#8b949e;margin-top:3px}
.rxDesc{color:#8b949e;font-size:13.5px;line-height:1.5;margin-top:6px}
#view-findings #resultsCard>:not(#rxFindHead):not(#rxFiltPills):not(#findings){display:none}
#rxFindActions{display:flex;gap:12px;margin:16px 0 4px}
#rxFindActions button{flex:1;background:#161b22;border:1px solid #232a35;color:#e6edf3;border-radius:12px;padding:14px;font-size:15px;font-weight:700}
.rxToolGrid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:6px}
.rxToolCard{background:#161b22;border:1px solid #232a35;border-radius:16px;padding:16px;text-align:left;min-height:0}
.rxToolIc{color:#2ee8a8;font-size:24px;line-height:1}
.rxToolTt{display:block;font-size:16.5px;font-weight:700;color:#fff;margin-top:10px}
.rxToolSb{display:block;font-size:13px;color:#8b949e;margin-top:4px;line-height:1.45}
.rxSetRow{display:flex;justify-content:space-between;align-items:center;gap:10px;width:100%;background:#161b22;border:1px solid #232a35;border-radius:12px;padding:15px;font-size:15.5px;font-weight:600;text-align:left;margin-top:8px;color:#e6edf3}
.rxSetRow span:last-child{color:#8b949e;font-weight:500;flex:none}
#rxTabs{position:fixed;left:0;right:0;bottom:0;z-index:70;display:flex;background:#0d1117;border-top:1px solid #232a35;padding:8px 4px calc(10px + env(safe-area-inset-bottom))}
#rxTabs button{flex:1;background:none;border:0;color:#8b949e;font-size:11px;font-weight:600;min-height:52px;padding:4px 0;display:flex;flex-direction:column;align-items:center;gap:3px;border-radius:0}
#rxTabs button .ic{font-size:22px;line-height:1}
#rxTabs button.on{color:#2ee8a8}
html.rx-light{--txt:#0d1117;--mut:#5a6472;--line:#dde3e8;--panel:#ffffff;--panel2:#eef1f4}
html.rx-light body{background:#f2f4f7}
html.rx-light aside,html.rx-light .topbar,html.rx-light #rxTabs{background:#ffffff;border-color:#dde3e8}
html.rx-light .card,html.rx-light .rxPills,html.rx-light .rxFeat,html.rx-light .rxSumRow,html.rx-light .rxFiltPill,html.rx-light .finding,html.rx-light .rxToolCard,html.rx-light .rxSetRow,html.rx-light #rxFindActions button,html.rx-light #rxThemeBtn{background:#ffffff;border-color:#dde3e8}
html.rx-light #rxTabs button{color:#5a6472}
html.rx-light #rxTabs button.on{color:#0a9d6b}
html.rx-light .rxPill{color:#5a6472}
html.rx-light .rxPill.on{background:#2ee8a8;color:#06281d}
</style>
"""

MOBILE_BODY = r"""<section class="view" id="view-rxtools">
  <div class="rxGrp">Assess</div>
  <div class="rxToolGrid">
    <button class="rxToolCard" onclick="rxGo('vapt')"><span class="rxToolIc">&#9889;</span><span class="rxToolTt">VAPT</span><span class="rxToolSb">Assessment with proof and PDF</span></button>
    <button class="rxToolCard" onclick="rxGo('surface')"><span class="rxToolIc">&#9673;</span><span class="rxToolTt">Attack surface</span><span class="rxToolSb">Assets, DNS and email</span></button>
    <button class="rxToolCard" onclick="rxGo('a403')"><span class="rxToolIc">&#9940;</span><span class="rxToolTt">403 assessment</span><span class="rxToolSb">Access-control checks</span></button>
    <button class="rxToolCard" onclick="rxGo('repeater')"><span class="rxToolIc">&#8635;</span><span class="rxToolTt">HTTP repeater</span><span class="rxToolSb">Replay and tweak requests</span></button>
  </div>
  <div class="rxGrp">Automate</div>
  <div class="rxToolGrid">
    <button class="rxToolCard" onclick="rxGo('automation')"><span class="rxToolIc">&#128337;</span><span class="rxToolTt">Schedules</span><span class="rxToolSb">Recurring scans</span></button>
    <button class="rxToolCard" onclick="rxGoCustom()"><span class="rxToolIc">&#9763;</span><span class="rxToolTt">Custom rules</span><span class="rxToolSb">Regex rule builder</span></button>
  </div>
  <button class="rxSetRow" onclick="rxGo('settings')"><span>Webhooks, API token, branding</span><span>Settings</span></button>
</section>
<nav id="rxTabs">
  <button data-rx="dashboard" class="on" onclick="rxGo('dashboard')"><span class="ic">&#8962;</span>Overview</button>
  <button data-rx="scanner" onclick="rxGo('scanner')"><span class="ic">&#8982;</span>Scan</button>
  <button data-rx="findings" onclick="rxGo('findings')"><span class="ic">&#9888;</span>Findings</button>
  <button data-rx="rxtools" onclick="rxGo('rxtools')"><span class="ic">&#9638;</span>Tools</button>
</nav>
<script>
(function(){
  var MAIN={dashboard:1,scanner:1,findings:1,rxtools:1};
  var TOOLVIEWS={vapt:1,surface:1,a403:1,repeater:1,automation:1,settings:1,history:1};
  var TITLES_RX={dashboard:'Overview',rxtools:'Tools'};
  var E=(typeof esc!=='undefined'?esc:function(s){var d=document.createElement('div');d.textContent=s==null?'':s;return d.innerHTML;});
  var toolsEl=document.getElementById('view-rxtools');
  var mainEl=document.querySelector('main');
  if(toolsEl&&mainEl) mainEl.appendChild(toolsEl);
  function rxApplyTheme(){
    var light=localStorage.getItem('rxTheme')==='light';
    document.documentElement.classList.toggle('rx-light',light);
    var b=document.getElementById('rxThemeBtn');
    if(b) b.textContent=light?'\u263E':'\u2600';
  }
  var asideEl=document.querySelector('aside');
  if(asideEl&&!document.getElementById('rxThemeBtn')){
    var tb=document.createElement('button'); tb.id='rxThemeBtn'; tb.type='button'; tb.title='Theme';
    tb.onclick=function(){try{localStorage.setItem('rxTheme',document.documentElement.classList.contains('rx-light')?'dark':'light');}catch(e){}rxApplyTheme();};
    asideEl.appendChild(tb);
  }
  try{rxApplyTheme();}catch(e){}
  window.rxGo=function(v){show(v);rxSync(v);window.scrollTo(0,0);
    if(window._lastRx!==v){try{history.pushState({rx:v},'','#'+v);}catch(e){}window._lastRx=v;}};
  window.rxGoCustom=function(){rxGo('automation');setTimeout(function(){var el=document.getElementById('ccList');if(el)el.scrollIntoView();},500);};
  window.addEventListener('popstate',function(e){
    var v=(e.state&&e.state.rx)||''; if(!v){show('dashboard');rxSync('dashboard');window._lastRx='dashboard';return;}
    show(v);rxSync(v);window._lastRx=v;});
  function rxSync(v){
    window._rxView=v;
    document.querySelectorAll('#rxTabs button').forEach(function(b){
      b.classList.toggle('on', b.dataset.rx===v || (b.dataset.rx==='rxtools' && !!TOOLVIEWS[v]));
    });
    rxTopbar();
  }
  function rxTopbar(){
    var v=window._rxView||'dashboard';
    var t=document.getElementById('viewTitle');
    if(t) t.textContent=(v==='scanner')?'New scan':(TITLES_RX[v]||(((typeof TITLES!=='undefined'?TITLES:{})[v])||v));
  }
  var _show=window.show;
  window.show=function(v){_show(v);rxSync(v);};
  var MODES=[
    {label:'Standard',value:'quick',desc:'Quick crawl of the target, with proof before reporting.',feats:['Proof before reporting','PDF report'],btn:'Start scan'},
    {label:'Full + recon',value:'full',desc:'Crawl plus external recon, with proof before reporting.',feats:['External recon','Proof before reporting','PDF report'],btn:'Start full scan'}
  ];
  function rxScanPills(){
    var sel=document.getElementById('profile'); if(!sel||document.getElementById('rxPills')) return;
    var card=sel.closest('.card'); if(!card) return;
    var row=sel.closest('.row'); if(!row) return;
    var pills=document.createElement('div'); pills.id='rxPills'; pills.className='rxPills';
    MODES.forEach(function(m){
      var p=document.createElement('button'); p.type='button'; p.className='rxPill'; p.dataset.p=m.value; p.textContent=m.label;
      p.onclick=function(){sel.value=m.value; rxSyncPills();};
      pills.appendChild(p);
    });
    var vp=document.createElement('button'); vp.type='button'; vp.className='rxPill'; vp.textContent='VAPT';
    vp.onclick=function(){rxGo('vapt');};
    pills.appendChild(vp);
    var desc=document.createElement('div'); desc.id='rxScanDesc'; desc.className='rxScanDesc';
    var feats=document.createElement('div'); feats.id='rxFeats';
    var tgt=document.getElementById('target'); if(tgt) tgt.placeholder='https://example.com or http://127.0.0.1:8080';
    var scanBtn=document.getElementById('scanBtn');
    var limRow=document.createElement('button'); limRow.type='button'; limRow.id='rxLimitsRow'; limRow.className='rxSumRow';
    limRow.innerHTML='<span>Crawl limits</span><span class="rxSumVal" id="rxLimitsVal"></span>';
    var advRow=document.createElement('button'); advRow.type='button'; advRow.id='rxAdvRow'; advRow.className='rxSumRow';
    advRow.innerHTML='<span>Advanced</span><span class="rxSumVal">Proxy, IDOR, auth, API spec</span>';
    card.insertBefore(pills,row); card.insertBefore(desc,row);
    if(scanBtn){row.insertBefore(feats,scanBtn); row.insertBefore(limRow,scanBtn); row.insertBefore(advRow,scanBtn);}
    else{card.appendChild(feats); card.appendChild(limRow); card.appendChild(advRow);}
    var mp=document.getElementById('maxPages');
    var limEdit=mp?mp.closest('.row'):null;
    if(limEdit) limEdit.classList.add('rxLimitsEdit');
    function rxLimitsText(){
      var gv=function(id,d){var e=document.getElementById(id); return e?e.value:d;};
      var v=document.getElementById('rxLimitsVal');
      if(v) v.textContent=gv('maxPages','60')+' pages \u00B7 depth '+gv('maxDepth','3')+' \u00B7 '+gv('threads','6')+' threads';
    }
    limRow.onclick=function(){if(limEdit) limEdit.classList.toggle('open');};
    ['maxPages','maxDepth','threads'].forEach(function(id){var e=document.getElementById(id); if(e) e.addEventListener('input',rxLimitsText);});
    rxLimitsText();
    var dets=document.querySelectorAll('#view-scanner details');
    advRow.onclick=function(){if(!dets.length) return; var open=!dets[0].classList.contains('rxAdvOpen'); dets.forEach(function(d){d.classList.toggle('rxAdvOpen',open);}); if(open) dets[0].scrollIntoView();};
    sel.addEventListener('change',rxSyncPills);
    rxSyncPills();
  }
  function rxSyncPills(){
    var sel=document.getElementById('profile'); if(!sel) return;
    var mode=null; MODES.forEach(function(m){if(m.value===sel.value) mode=m;});
    document.querySelectorAll('#rxPills .rxPill').forEach(function(p){p.classList.toggle('on',!!mode&&p.dataset.p===sel.value);});
    var desc=document.getElementById('rxScanDesc');
    if(desc) desc.textContent=mode?mode.desc:'Pick a scan mode.';
    var feats=document.getElementById('rxFeats');
    if(feats) feats.innerHTML=mode?mode.feats.map(function(f){return '<div class="rxFeat"><span class="rxTick">\u2713</span><span>'+f+'</span></div>';}).join(''):'';
    var btn=document.getElementById('scanBtn');
    if(btn) btn.textContent=mode?mode.btn:'Start scan';
  }
  var SEVORDER=['Critical','High','Medium','Low','Info'];
  var SEVCOL={Critical:'#ef4444',High:'#f97316',Medium:'#eab308',Low:'#3b82f6',Info:'#6b7280'};
  function rxBand(r){return r>=70?'Critical':r>=45?'High':r>=25?'Medium':'Low';}
  function rxHomeBuild(){
    var view=document.getElementById('view-dashboard'); if(!view||document.getElementById('rxGaugeCard')) return;
    var stats=document.getElementById('dashStats'); if(!stats) return;
    var g=document.createElement('div'); g.id='rxGaugeCard'; g.className='card rxGaugeCard';
    g.innerHTML='<div class="rxGauge"><svg width="118" height="118" viewBox="0 0 118 118"><circle cx="59" cy="59" r="52" fill="none" stroke="#1c1c1f" stroke-width="11"/><circle id="rxGaugeArc" cx="59" cy="59" r="52" fill="none" stroke="#2ee8a8" stroke-width="11" stroke-linecap="round" stroke-dasharray="327" stroke-dashoffset="327"/></svg><div class="rxGaugeC"><div class="rxGaugeNum" id="rxGaugeNum">\u2014</div><div class="rxGaugeBand" id="rxGaugeBand">no scans</div></div></div><div class="rxGaugeSide"><div class="rxGaugeLbl">Latest risk</div><div class="rxGaugeLine" id="rxGaugeLine">\u2014 / 100</div><div class="muted" id="rxGaugeSub">No scans yet.</div></div>';
    view.insertBefore(g,stats);
    var sev=document.createElement('div'); sev.id='rxSevCard'; sev.className='card';
    sev.innerHTML='<div class="rxSevHead"><span class="rxSevLbl">Findings by severity</span><span class="rxSevTot" id="rxSevTot"></span></div><div class="rxSegBar" id="rxSegBar"></div><div class="rxSegRow" id="rxSegRow"><span class="muted">No scans yet.</span></div>';
    view.insertBefore(sev,stats.nextSibling);
    var rec=document.createElement('div'); rec.id='rxRecentCard'; rec.className='card';
    rec.innerHTML='<div class="rxRecentHead"><span class="rxSevLbl">Recent scans</span><span class="rxDone" id="rxRecentBadge" style="display:none">Done</span></div><div id="rxRecentBody"><span class="muted">No scans yet.</span></div>';
    view.insertBefore(rec,sev.nextSibling);
    var btn=document.createElement('button'); btn.id='rxHomeScan'; btn.type='button';
    btn.textContent='New scan'; btn.onclick=function(){rxGo('scanner');};
    view.appendChild(btn);
  }
  var _rxSevCache=null;
  function rxSevCountsFor(id){
    if(_rxSevCache&&_rxSevCache.id===id) return Promise.resolve(_rxSevCache.counts);
    return fetch('/api/scans/'+id).then(function(r){return r.json();}).then(function(d){
      var counts=(d.result&&d.result.counts)||null;
      if(!counts){
        var fs=(d.result&&d.result.findings)||d.findings||[];
        counts={}; fs.forEach(function(f){counts[f.severity]=(counts[f.severity]||0)+1;});
      }
      _rxSevCache={id:id,counts:counts};
      return counts;
    });
  }
  function rxHomeUpdate(){
    var stats=document.getElementById('dashStats'); if(!stats) return;
    var cells=stats.querySelectorAll('.stat b');
    var risk=cells.length>2?parseInt(cells[2].textContent,10):NaN;
    var num=document.getElementById('rxGaugeNum'),band=document.getElementById('rxGaugeBand'),
        line=document.getElementById('rxGaugeLine'),arc=document.getElementById('rxGaugeArc'),
        sub=document.getElementById('rxGaugeSub');
    if(!num) return;
    if(isNaN(risk)){num.textContent='\u2014';band.textContent='no scans';line.textContent='\u2014 / 100';if(sub)sub.textContent='No scans yet.';return;}
    num.textContent=risk; var b=rxBand(risk); band.textContent=b;
    line.textContent=b+' \u00B7 '+risk+' / 100';
    if(arc) arc.style.strokeDashoffset=327-(327*risk/100);
    fetch('/api/scans').then(function(r){return r.json();}).then(function(j){
      var scans=j.scans||[];
      var done=scans.filter(function(s){return s.status==='done';});
      if(sub) sub.textContent=scans.length+' scan'+(scans.length===1?'':'s')+' \u00B7 '+done.length+' completed';
      var latest=done[0];
      var body=document.getElementById('rxRecentBody'); var badge=document.getElementById('rxRecentBadge');
      if(latest&&body){
        if(badge) badge.style.display='inline-block';
        var st=(latest.started||'').slice(0,16);
        body.innerHTML='<div class="rxRecentTgt" onclick="rxGo(\'history\')">'+E(latest.target)+'</div><div class="rxRecentSub">'+E(st)+' \u00B7 Risk '+(latest.risk==null?'\u2014':latest.risk)+'</div>';
      }
      if(!latest) return null;
      return rxSevCountsFor(latest.id);
    }).then(function(c){
      if(!c) return;
      var total=SEVORDER.reduce(function(a,s){return a+(c[s]||0);},0);
      var tot=document.getElementById('rxSevTot'); if(tot) tot.textContent=total+' total';
      var bar=document.getElementById('rxSegBar');
      if(bar) bar.innerHTML=SEVORDER.map(function(s){var n=c[s]||0; return n?'<span style="flex:'+n+';background:'+SEVCOL[s]+'"></span>':'';}).join('')||'<span style="flex:1;background:#232a35"></span>';
      var rowEl=document.getElementById('rxSegRow');
      if(rowEl) rowEl.innerHTML=SEVORDER.map(function(s){return '<span>'+s+' <b>'+(c[s]||0)+'</b></span>';}).join('');
    }).catch(function(){});
  }
  function rxFindingsChrome(){
    var rc=document.getElementById('resultsCard'); if(!rc) return;
    var f=document.getElementById('findings'); if(!f) return;
    var old=document.getElementById('rxFiltPills'); if(old) old.remove();
    var head=document.getElementById('rxFindHead'); if(head) head.remove();
    var cur=window._curFindings||[];
    var counts={}; cur.forEach(function(x){counts[x.severity]=(counts[x.severity]||0)+1;});
    if(window._rxLastTarget){
      var h=document.createElement('div'); h.id='rxFindHead'; h.className='rxFindHead';
      h.innerHTML='<b>'+E(window._rxLastTarget)+'</b>'+(window._rxLastRisk==null?'':' \u00B7 Risk '+window._rxLastRisk+'/100');
      f.parentNode.insertBefore(h,f);
    }
    var bar=document.createElement('div'); bar.id='rxFiltPills'; bar.className='rxFiltPills';
    var mk=function(name,n){
      var p=document.createElement('button'); p.type='button';
      p.className='rxFiltPill'+(((name==='All'&&!window._rxSevFilter)||window._rxSevFilter===name)?' on':'');
      p.textContent=name+' '+n;
      p.onclick=function(){window._rxSevFilter=(name==='All'?null:name); rxFindingsChrome(); rxEnhanceFindings();};
      return p;
    };
    bar.appendChild(mk('All',cur.length));
    SEVORDER.forEach(function(s){bar.appendChild(mk(s,counts[s]||0));});
    f.parentNode.insertBefore(bar,f);
    var acts=document.getElementById('rxFindActions');
    if(!acts){
      acts=document.createElement('div'); acts.id='rxFindActions';
      var rb=document.createElement('button'); rb.type='button'; rb.textContent='Retest all'; rb.onclick=function(){retestAll();};
      var eb=document.createElement('button'); eb.type='button'; eb.textContent='Export'; eb.onclick=function(){var a=document.getElementById('dlPdf'); if(a) a.click();};
      acts.appendChild(rb); acts.appendChild(eb);
      var v=document.getElementById('view-findings'); if(v) v.appendChild(acts);
    }
    acts.style.display=rc.classList.contains('hidden')?'none':'flex';
  }
  function rxEnhanceFindings(){
    var cards=document.querySelectorAll('#findings details.finding');
    var byFp={}; (window._curFindings||[]).forEach(function(x){byFp[x.fp||x.id]=x;});
    var filt=window._rxSevFilter||null;
    cards.forEach(function(d){
      var sum=d.querySelector('summary'); if(!sum) return;
      var sevEl=sum.querySelector('.sev'); var sev=sevEl?sevEl.textContent.trim():null;
      d.style.display=(!filt||sev===filt)?'':'none';
      if(!d.dataset.rxPath){
        var sm=sum.querySelector('small'); var path='/';
        if(sm){try{path=new URL(sm.textContent.trim()).pathname||'/';}catch(e){path='/';}}
        var chip=document.createElement('span'); chip.className='rxPath'; chip.textContent=path;
        var bt=sum.querySelector('b');
        sum.insertBefore(chip,bt?bt.nextSibling:null);
        d.dataset.rxPath='1';
      }
      if(!d.dataset.rxDesc && d.dataset.fid && byFp[d.dataset.fid]){
        var x=byFp[d.dataset.fid]; var txt=x.about||x.detail||'';
        if(txt){
          var div=document.createElement('div'); div.className='rxDesc';
          div.textContent=txt.length>120?txt.slice(0,117)+'\u2026':txt;
          sum.appendChild(div);
        }
        d.dataset.rxDesc='1';
      }
    });
  }
  if(window.loadHistory){
    var _lh=window.loadHistory;
    window.loadHistory=function(){var p; try{p=_lh.apply(this,arguments);}catch(e){p=null;}
      if(p&&p.then){p.then(function(){try{rxHomeUpdate();}catch(e){}}).catch(function(){});}
      else{try{rxHomeUpdate();}catch(e){}}
      return p;};
  }
  if(window.renderResults){
    var _rr=window.renderResults;
    window.renderResults=function(target,findings,counts,result){
      window._rxLastTarget=target;
      window._rxLastRisk=(result&&result.risk_score!=null)?result.risk_score:null;
      var r=_rr.apply(this,arguments); try{rxFindingsChrome();}catch(e){} return r;};
  }
  if(window.renderFindings){
    var _rf=window.renderFindings;
    window.renderFindings=function(){var r=_rf.apply(this,arguments); try{rxEnhanceFindings();}catch(e){} return r;};
  }
  var live=document.getElementById('live');
  if(live){
    var wrap=document.createElement('div'); wrap.id='rxRing';
    wrap.innerHTML='<svg width="168" height="168"><circle cx="84" cy="84" r="74" fill="none" stroke="#1c1c1f" stroke-width="11"/>'
      +'<circle id="rxArc" cx="84" cy="84" r="74" fill="none" stroke="#2ee8a8" stroke-width="11" stroke-linecap="round" stroke-dasharray="465" stroke-dashoffset="465"/></svg>'
      +'<div class="rc"><div class="rp" id="rxPct">0%</div><div class="rph" id="rxPhase">starting</div></div>';
    live.insertBefore(wrap, live.firstChild);
    var C=465;
    setInterval(function(){
      var on=!live.classList.contains('hidden');
      wrap.classList.toggle('on', on);
      if(!on) return;
      var pct=parseInt((document.getElementById('ppct')||{}).textContent||'0',10)||0;
      document.getElementById('rxPct').textContent=pct+'%';
      document.getElementById('rxArc').style.strokeDashoffset=C-(C*pct/100);
      var ph=(document.getElementById('phase')||{}).textContent||'';
      if(ph.indexOf('Target ')===0){var hm=ph.match(/Target https?:\/\/([^\/\s]+)/);ph=hm?hm[1]:'Starting scan';}
      document.getElementById('rxPhase').textContent=ph;
    },600);
  }
  try{rxScanPills();}catch(e){}
  try{rxHomeBuild();rxHomeUpdate();
    var ds=document.getElementById('dashStats');
    if(ds&&window.MutationObserver){new MutationObserver(function(){try{rxHomeUpdate();}catch(e){}}).observe(ds,{childList:true,subtree:true});}
  }catch(e){}
  try{rxTopbar();}catch(e){}
})();
</script>
"""



def _scan_view(scan_id):
    with LIVE_LOCK:
        st = LIVE.get(scan_id)
        if st:
            out = dict(st)
            out["findings"] = list(st.get("findings") or [])
            out["log"] = list(st.get("log") or [])
            out.pop("stop_event", None)
            out.pop("scan_key", None)
            return out
    conn = db()
    row = conn.execute(
        "SELECT target, started, status, result, project FROM scans WHERE id=?",
        (scan_id,)).fetchone()
    conn.close()
    if not row:
        return None
    result = json.loads(row[3]) if row[3] else None
    return {"id": scan_id, "target": row[0], "started": row[1],
            "status": row[2], "result": result,
            "findings": result["findings"] if result else [],
            "project": row[4]}


def attach_meta(view):
    """Merge analyst status/notes into findings, then apply the
    report-time false-positive exclusions for this target (4.0):
    marked findings leave the findings list and appear in
    ``excluded_false_positives`` with their reason. Input result is
    never mutated (apply_exclusions_to_result copies). Live scans
    (no stored result yet) are untouched."""
    if not view:
        return view
    result = view.get("result")
    if result and _fp_mod is not None:
        try:
            result = _fp_mod.apply_exclusions_to_result(DB, result)
            view = dict(view)
            view["result"] = result
            view["findings"] = result["findings"]
        except Exception:
            pass
    findings = result["findings"] if result else view.get("findings") or []
    if not findings:
        return view
    conn = db()
    rows = conn.execute("SELECT fp, status, notes FROM finding_meta "
                        "WHERE target=?", (view["target"],)).fetchall()
    conn.close()
    meta = {fp: (s, n) for fp, s, n in rows}
    for f in findings:
        fp = f.get("fp") or fingerprint_of(f)
        f["fp"] = fp
        if "attacks" not in f:
            f["attacks"] = attacks_for(f)
        if fp in meta:
            f["status"], f["notes"] = meta[fp]
    return view


def run_a403_thread(job_id, urls, opts):
    """Background runner for the standalone 403 Access Control Tester."""
    started = time.strftime("%Y-%m-%d %H:%M:%S")
    stop_event = threading.Event()
    with A403_LOCK:
        A403[job_id] = {"id": job_id, "status": "running",
                        "started": started, "targets": urls, "done": 0,
                        "total": len(urls), "requests": 0, "log": [],
                        "stop_event": stop_event, "result": None}

    def progress(**kw):
        with A403_LOCK:
            st = A403.get(job_id)
            if not st:
                return
            for k in ("done", "total", "requests"):
                if k in kw:
                    st[k] = kw[k]
            if kw.get("log"):
                st["log"].append(kw["log"])

    try:
        result = _a403.analyze(urls, opts, stop=stop_event,
                               progress=progress)
        status = "stopped" if stop_event.is_set() else "done"
    except Exception as exc:  # module errors must not kill the server
        result = {"error": f"{type(exc).__name__}: {exc}"}
        status = "error"
    finished = time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        conn = db()
        conn.execute("INSERT OR REPLACE INTO a403_runs VALUES (?,?,?,?,?,?)",
                     (job_id, urls[0] if urls else "", started, finished,
                      status, json.dumps(result)))
        conn.commit()
        conn.close()
    except Exception:
        pass
    with A403_LOCK:
        st = A403.get(job_id)
        if st:
            st["status"] = status
            st["result"] = result
            st["finished"] = finished


def _a403_view(job_id):
    with A403_LOCK:
        st = A403.get(job_id)
    if st:
        return {k: v for k, v in st.items() if k != "stop_event"}
    conn = db()
    row = conn.execute(
        "SELECT id, target, started, finished, status, result FROM "
        "a403_runs WHERE id=?", (job_id,)).fetchone()
    conn.close()
    if not row:
        return None
    return {"id": row[0], "targets": [row[1]], "started": row[2],
            "finished": row[3], "status": row[4],
            "result": json.loads(row[5]) if row[5] else None, "log": []}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _authed(self):
        token = get_setting("api_token")
        if not token:
            return True
        return self.headers.get("X-Api-Key") == token

    _DOWNLOAD_SUFFIXES = ("report.html", "report.json", "report.csv",
                          "report.pdf", "report.docx", "report.har",
                          "report.xlsx", "report.export.json")

    def _is_download_path(self, path):
        """True only for file-download routes. A plain browser
        navigation (link click, pasted URL, window.open) cannot send
        the X-Api-Key header, so downloads may also carry the token
        as ?token=. Every other route stays header-only."""
        if path.startswith("/api/scans/"):
            parts = path.split("/")
            if len(parts) == 5 and (parts[4] in self._DOWNLOAD_SUFFIXES
                                    or parts[4] == "pdf"):
                return True
        if path.startswith("/api/a403/jobs/"):
            parts = path.split("/")
            if len(parts) == 6 and parts[5] in ("report.json",
                                                "report.html"):
                return True
        return False

    def _download_authed(self):
        """Download-only auth: the same per-install token, read from
        the ?token= query value and compared in constant time.
        Never used for JSON API routes or POSTs (see do_GET/do_POST)."""
        token = get_setting("api_token")
        if not token:
            return True
        query = urllib.parse.urlparse(self.path).query
        vals = urllib.parse.parse_qs(query).get("token") or []
        return any(hmac.compare_digest(v, token) for v in vals)

    def _body(self):
        length = int(self.headers.get("Content-Length", 0))
        if length > 10_000_000:
            return {}  # absurd for this API — refuse to allocate it
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return {}

    # ------------------------------------------------------------ GET
    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            html = UI.replace("%%MARK%%", MARK_URI).replace(
                "%%LOCKUP%%", LOCKUP_URI)
            # Loopback token delivery: the page's own fetch wrapper
            # reads localStorage 'wscan_token' on every request, so the
            # browser always sends the current server token without the
            # user ever typing one. Injected into the HTML head only —
            # no endpoint hands the token out.
            _tok = ensure_api_token()
            _script = ("<script>try{localStorage.setItem('wscan_token',%s)}"
                       "catch(e){}</script>" % json.dumps(_tok))
            html = html.replace('<meta charset="utf-8">',
                                '<meta charset="utf-8">' + _script, 1)
            if "ReconixAndroid" in (self.headers.get("User-Agent") or ""):
                html = html.replace('<meta charset="utf-8">',
                                    '<meta charset="utf-8">' + MOBILE_HEAD, 1)
                html = html.replace("</body>", MOBILE_BODY + "</body>", 1)
            data = html.encode()
            self.send_response(200)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if not self._authed() and not (self._is_download_path(path)
                                       and self._download_authed()):
            return self._json({"error": "API token required"}, 401)
        if path == "/api/rules":
            rules = []
            if os.path.isdir(RULES_DIR):
                import glob as _glob
                for fp_ in sorted(_glob.glob(os.path.join(RULES_DIR, "*.json"))):
                    try:
                        with open(fp_, encoding="utf-8") as fh:
                            data = json.load(fh)
                        for rule in data if isinstance(data, list) else [data]:
                            rules.append({"file": os.path.basename(fp_),
                                          "name": rule.get("name", ""),
                                          "severity": rule.get("severity", "")})
                    except Exception:
                        pass
            return self._json({"rules": rules})
        if path == "/api/assets":
            conn = db()
            rows = conn.execute(
                "SELECT domain, host, data FROM assets").fetchall()
            conn.close()
            assets = []
            for domain, host, data in rows:
                try:
                    a = json.loads(data)
                    a["domain"] = domain
                    assets.append(a)
                except Exception:
                    pass
            assets.sort(key=lambda a: -a.get("risk", 0))
            return self._json({"assets": assets})
        if path == "/api/projects":
            conn = db()
            rows = conn.execute("SELECT name, client FROM projects").fetchall()
            conn.close()
            return self._json({"projects": [{"name": n, "client": c}
                                            for n, c in rows]})
        if path == "/api/schedules":
            conn = db()
            rows = conn.execute(
                "SELECT id, target, interval_hours, last_run FROM schedules "
                "WHERE enabled=1").fetchall()
            conn.close()
            return self._json({"schedules": [
                {"id": i, "target": t, "interval_hours": h, "last_run": lr}
                for i, t, h, lr in rows]})
        if path == "/api/repeat/history":
            conn = db()
            rows = conn.execute(
                "SELECT id, created, name FROM repeater_log ORDER BY created "
                "DESC LIMIT 30").fetchall()
            conn.close()
            return self._json({"items": [
                {"id": i, "created": c, "name": n} for i, c, n in rows]})
        if path == "/api/scans":
            conn = db()
            rows = conn.execute(
                "SELECT id, target, started, status, result, project FROM "
                "scans ORDER BY started DESC LIMIT 50").fetchall()
            conn.close()
            scans = []
            for sid, target, started, status, result, project in rows:
                total, risk = None, None
                if result:
                    try:
                        rj = json.loads(result)
                        total = len(rj.get("findings", []))
                        risk = rj.get("risk_score")
                    except Exception:
                        pass
                scans.append({"id": sid, "target": target, "started": started,
                              "status": status, "total": total, "risk": risk,
                              "project": project or ""})
            with LIVE_LOCK:
                for sid, st in LIVE.items():
                    if st["status"] == "running" and not any(
                            s["id"] == sid for s in scans):
                        scans.insert(0, {"id": sid, "target": st["target"],
                                         "started": st["started"],
                                         "status": "running", "total":
                                         len(st["findings"]), "risk": None,
                                         "project": st.get("project", "")})
            return self._json({"scans": scans})
        if path.startswith("/api/retests/"):
            run_id = path.split("/")[3]
            conn = db()
            row = conn.execute(
                "SELECT scan_id, target, started, status, result FROM "
                "retest_runs WHERE id=?", (run_id,)).fetchone()
            conn.close()
            if not row:
                return self._json({"error": "not found"}, 404)
            return self._json({
                "id": run_id, "scan_id": row[0], "target": row[1],
                "started": row[2], "status": row[3],
                "result": json.loads(row[4]) if row[4] else None})
        if path == "/api/false-positives":
            if _fp_mod is None:
                return self._json({"error": "false-positive module unavailable"}, 503)
            from urllib.parse import parse_qs as _pqs
            _q = _pqs(self.path.split("?", 1)[1] if "?" in self.path else "")
            _target = (_q.get("target") or [""])[0]
            _inc = (_q.get("include_removed") or [""])[0] in ("1", "true")
            try:
                _items = _fp_mod.list_false_positives(DB, _target, include_removed=_inc)
            except Exception as e:
                return self._json({"error": str(e)}, 400)
            return self._json({"target": _target, "items": _items})
        if path == "/api/custom-checks":
            if _cc_mod is None:
                return self._json({"error": "custom-check module unavailable"}, 503)
            try:
                return self._json({"checks": _cc_mod.list_custom_checks(DB)})
            except Exception as e:
                return self._json({"error": str(e)}, 400)
        if path == "/api/login-records":
            if _loginrec is None:
                return self._json({"error": "login-recorder module unavailable"}, 503)
            _out = []
            for _name in _loginrec.list_sessions():
                # Names + origin + created_at ONLY — never values.
                try:
                    _sess = _loginrec.load_session(_name)
                    _out.append({"name": _name, "origin": _sess.get("origin", ""),
                                 "created_at": _sess.get("created_at", ""),
                                 "cookie_names": [c.get("name", "") for c in _sess.get("cookies") or []],
                                 "token_keys": sorted((_sess.get("tokens") or {}).keys())})
                except Exception:
                    _out.append({"name": _name, "origin": "", "created_at": ""})
            return self._json({"sessions": _out})
        if path.startswith("/api/login-records/") and path.endswith("/check"):
            if _loginrec is None:
                return self._json({"error": "login-recorder module unavailable"}, 503)
            from urllib.parse import unquote as _unq
            _name = _unq(path.split("/")[3])
            try:
                _sess = _loginrec.load_session(_name)
                _chk = _loginrec.check_session(_sess)
            except Exception as e:
                return self._json({"error": str(e)}, 404)
            return self._json({"name": _name, "check": _chk})
        if path == "/api/nuclei/update-command":
            if _nuclei_mod is None:
                return self._json({"command": None, "note": "Nuclei module unavailable"})
            _cmd = _nuclei_mod.update_templates_command()
            return self._json({"command": _cmd,
                               "note": None if _cmd else _nuclei_mod.NOT_INSTALLED_NOTE})
        if path.startswith("/api/scans/"):
            parts = path.split("/")
            scan_id = parts[3]
            if len(parts) == 5 and parts[4] == "retests":
                conn = db()
                rows = conn.execute(
                    "SELECT id, started, status, result FROM retest_runs "
                    "WHERE scan_id=? ORDER BY started DESC LIMIT 10",
                    (scan_id,)).fetchall()
                conn.close()
                out = []
                for rid, rstarted, rstatus, rresult in rows:
                    counts = {}
                    if rresult:
                        try:
                            counts = json.loads(rresult).get("counts", {})
                        except Exception:
                            pass
                    out.append({"id": rid, "started": rstarted,
                                "status": rstatus, "counts": counts})
                return self._json({"retests": out})
            if len(parts) == 6 and parts[4] == "diff":
                if _scandiff is not None:
                    def _loader(sid):
                        try:
                            return _scandiff.load_scan_from_db(DB, sid)
                        except Exception:
                            return None
                    try:
                        d = _scandiff.diff_scans_by_id(parts[5], scan_id, _loader)
                        sec = _scandiff.diff_to_report_section(d)
                        return self._json({"warning": sec.get("warning"),
                                           "summary": sec.get("summary"),
                                           "sections": sec.get("sections"),
                                           "new": d.get("new", []),
                                           "changed": d.get("changed", []),
                                           "fixed": d.get("fixed", []),
                                           "unchanged": d.get("unchanged", []),
                                           "still_open": d.get("unchanged", [])})
                    except ValueError as e:
                        return self._json({"error": str(e)}, 404)
                    except Exception as e:
                        return self._json({"error": str(e)}, 400)
                a, b = _scan_view(scan_id), _scan_view(parts[5])
                if not a or not b or not a.get("result") or not b.get("result"):
                    return self._json({"error": "both scans need results"}, 404)
                d = diff_scans(b["result"], a["result"])
                return self._json({k: [{"title": f["title"],
                                         "severity": f["severity"],
                                         "url": f["url"]} for f in v]
                                   for k, v in d.items()})
            if len(parts) == 5 and parts[4] == "report.xlsx":
                if _exporters is None:
                    return self._json({"error": "exporter module unavailable"}, 503)
                conn = db()
                row = conn.execute("SELECT result FROM scans WHERE id=?",
                                   (scan_id,)).fetchone()
                conn.close()
                if not row or not row[0]:
                    return self._json({"error": "not found"}, 404)
                result = attach_meta({"target": json.loads(row[0]).get("target", ""),
                                      "result": json.loads(row[0])})["result"]
                data = _exporters.to_xlsx(result)
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
                self.send_header("Content-Disposition", f"attachment; filename=webscan-{scan_id[:8]}.xlsx")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if len(parts) == 5 and parts[4] == "report.export.json":
                if _exporters is None:
                    return self._json({"error": "exporter module unavailable"}, 503)
                conn = db()
                row = conn.execute("SELECT result FROM scans WHERE id=?",
                                   (scan_id,)).fetchone()
                conn.close()
                if not row or not row[0]:
                    return self._json({"error": "not found"}, 404)
                result = attach_meta({"target": json.loads(row[0]).get("target", ""),
                                      "result": json.loads(row[0])})["result"]
                data = _exporters.to_json(result).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Disposition", f"attachment; filename=webscan-{scan_id[:8]}.export.json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if len(parts) == 5 and parts[4].startswith("report."):
                conn = db()
                row = conn.execute("SELECT result FROM scans WHERE id=?",
                                   (scan_id,)).fetchone()
                conn.close()
                if not row or not row[0]:
                    return self._json({"error": "not found"}, 404)
                result = json.loads(row[0])
                kind = parts[4].split(".", 1)[1]
                if kind == "json":
                    return self._json(result)
                result = attach_meta({"target": result.get("target", ""),
                                      "result": result})["result"]
                if kind == "csv":
                    data = to_csv(result["findings"]).encode()
                    ctype, ext = "text/csv", "csv"
                elif kind == "docx":
                    data = to_docx(result)
                    ctype = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                    ext = "docx"
                elif kind == "har":
                    data = (result.get("har") or "{}").encode()
                    ctype, ext = "application/json", "har"
                elif kind == "pdf":
                    data = to_pdf(result)
                    ctype, ext = "application/pdf", "pdf"
                else:
                    import tempfile as _tf
                    fd, tmp = _tf.mkstemp(suffix=".html")
                    os.close(fd)
                    try:
                        write_html(result, tmp)
                        with open(tmp, "rb") as fh:
                            data = fh.read()
                    finally:
                        os.unlink(tmp)
                    ctype, ext = "text/html", "html"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Disposition",
                                 f"attachment; filename=webscan-{scan_id[:8]}.{ext}")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            view = attach_meta(_scan_view(scan_id))
            if not view:
                return self._json({"error": "not found"}, 404)
            return self._json(view)
        if path == "/api/a403/runs":
            if _a403 is None:
                return self._json(
                    {"error": "403 Tester module unavailable"}, 503)
            conn = db()
            rows = conn.execute(
                "SELECT id, target, started, status FROM a403_runs "
                "ORDER BY started DESC LIMIT 20").fetchall()
            conn.close()
            runs = [{"id": i, "target": t, "started": s, "status": st}
                    for i, t, s, st in rows]
            with A403_LOCK:
                for jid, st in A403.items():
                    if st["status"] == "running" and not any(
                            r["id"] == jid for r in runs):
                        runs.insert(0, {
                            "id": jid,
                            "target": st["targets"][0] if st["targets"]
                            else "",
                            "started": st["started"], "status": "running"})
            return self._json({
                "runs": runs,
                "enabled": get_setting("a403_enabled", "1") != "0"})
        if path.startswith("/api/a403/jobs/"):
            if _a403 is None:
                return self._json(
                    {"error": "403 Tester module unavailable"}, 503)
            parts = path.split("/")
            job_id = parts[4] if len(parts) > 4 else ""
            view = _a403_view(job_id)
            if not view:
                return self._json({"error": "not found"}, 404)
            if len(parts) == 6 and parts[5] in ("report.json",
                                                "report.html"):
                result = view.get("result")
                if not result:
                    return self._json({"error": "run not finished"}, 409)
                if parts[5] == "report.json":
                    data = json.dumps(result, indent=1).encode()
                    ctype, ext = "application/json", "json"
                else:
                    data = _a403.to_html(result).encode()
                    ctype, ext = "text/html", "html"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header(
                    "Content-Disposition",
                    f"attachment; filename=reconix-403tester-"
                    f"{job_id[:8]}.{ext}")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            return self._json(view)
        return self._json({"error": "not found"}, 404)

    # ------------------------------------------------------------ POST
    def do_POST(self):
        path = self.path.split("?")[0]
        if path.startswith("/api/") and not self._authed():
            return self._json({"error": "API token required"}, 403)
        if path == "/api/projects":
            body = self._body()
            conn = db()
            conn.execute("INSERT OR REPLACE INTO projects VALUES (?,?,?)",
                         (uuid.uuid4().hex[:8], body.get("name", ""),
                          body.get("client", "")))
            conn.commit()
            conn.close()
            return self._json({"ok": True})
        if path == "/api/rules":
            body = self._body()
            import re as _re
            name = (body.get("name") or "custom rule").strip()
            slug = _re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "rule"
            match = {}
            if body.get("url"):
                match["url"] = body["url"]
            if body.get("body"):
                match["body"] = body["body"]
            if body.get("header_name"):
                match["header"] = {body["header_name"]: body.get("header_value", ".*")}
            if body.get("status"):
                match["status"] = int(body["status"])
            rule = {"name": name, "severity": body.get("severity", "Medium"),
                    "detail": body.get("detail", "Custom rule matched."),
                    "match": match}
            os.makedirs(RULES_DIR, exist_ok=True)
            with open(os.path.join(RULES_DIR, f"ui-{slug}.json"), "w",
                      encoding="utf-8") as fh:
                json.dump([rule], fh, indent=1)
            return self._json({"ok": True, "file": f"ui-{slug}.json"})
        if path == "/api/findings/retest":
            body = self._body()
            view = _scan_view(body.get("scan_id", ""))
            if not view or not view.get("result"):
                return self._json({"error": "scan not found"}, 404)
            finding = next((f for f in view["result"]["findings"]
                            if (f.get("fp") or fingerprint_of(f))
                            == body.get("fp")), None)
            if not finding:
                return self._json({"error": "finding not found"}, 404)
            verdict = retest_finding(Client(), finding)
            if verdict["verdict"] == "Fixed":
                conn = db()
                conn.execute(
                    "INSERT OR REPLACE INTO finding_meta VALUES (?,?,?,?)",
                    (view["target"], body.get("fp"), "fixed",
                     "Verify-Fix: " + verdict["detail"]))
                conn.commit()
                conn.close()
            return self._json(verdict)
        if path == "/api/settings":
            body = self._body()
            for k in ("webhook_url", "api_token", "company_name",
                      "logo_path", "a403_enabled"):
                if k in body:
                    # A blank api_token would silently reopen the API
                    # (empty token means "no auth" in _authed), so a
                    # blank value is ignored and the current token kept.
                    if k == "api_token" and not str(body[k]).strip():
                        continue
                    set_setting(k, body[k])
            return self._json({"ok": True})
        if path == "/api/a403/run":
            if _a403 is None:
                return self._json(
                    {"error": "403 Tester module unavailable"}, 503)
            if get_setting("a403_enabled", "1") == "0":
                return self._json(
                    {"error": "403 Tester module is disabled in "
                              "Settings"}, 403)
            body = self._body()
            if body.get("authorized") is not True:
                return self._json(
                    {"error": "authorization confirmation required"}, 400)
            raw_urls = body.get("urls") or []
            if isinstance(raw_urls, str):
                raw_urls = [u for u in raw_urls.splitlines() if u.strip()]
            urls, errors = [], []
            for u in list(raw_urls)[:_a403.MAX_URLS]:
                clean, err = _a403.validate_url(u)
                if err:
                    errors.append(f"{u}: {err}")
                elif clean not in urls:
                    urls.append(clean)
            if errors:
                return self._json({"error": "invalid target URL(s)",
                                   "details": errors}, 400)
            if not urls:
                return self._json(
                    {"error": "at least one target URL required"}, 400)
            opts = {
                "mode": body.get("mode") or "diagnostics",
                "cookie": body.get("cookie") or "",
                "origin": body.get("origin") or "",
                "allow_hosts": body.get("allow_hosts") or [],
                "concurrency": body.get("concurrency") or 3,
                "timeout": body.get("timeout") or 12,
                "max_requests": body.get("max_requests") or 1200,
                "min_interval_ms": body.get("min_interval_ms"),
                "public_control": body.get("public_control") or "",
                "alt_port": body.get("alt_port"),
                "f5_log": body.get("f5_log") or "",
                "checks": body.get("checks") or {},
                "validation": body.get("validation") or {},
            }
            job_id = uuid.uuid4().hex[:12]
            threading.Thread(target=run_a403_thread,
                             args=(job_id, urls, opts),
                             daemon=True).start()
            return self._json({"id": job_id})
        if path.startswith("/api/a403/jobs/") and \
                path.endswith("/stop"):
            job_id = path.split("/")[4]
            with A403_LOCK:
                st = A403.get(job_id)
            if st and st.get("status") == "running" \
                    and st.get("stop_event"):
                st["stop_event"].set()
                return self._json({"ok": True})
            return self._json({"error": "not running"}, 404)
        if path == "/api/findings/meta":
            body = self._body()
            conn = db()
            conn.execute("INSERT OR REPLACE INTO finding_meta VALUES (?,?,?,?)",
                         (body.get("target", ""), body.get("fp", ""),
                          body.get("status", "open"), body.get("notes", "")))
            conn.commit()
            conn.close()
            return self._json({"ok": True})
        if path == "/api/schedules":
            body = self._body()
            conn = db()
            conn.execute("INSERT INTO schedules VALUES (?,?,?,?,?,1)",
                         (uuid.uuid4().hex[:12],
                          ensure_url_scheme(body.get("target", "")),
                          float(body.get("interval_hours", 24)),
                          json.dumps(body.get("opts", {})), None))
            conn.commit()
            conn.close()
            return self._json({"ok": True})
        if path == "/api/repeat":
            body = self._body()
            client = Client()
            url = ensure_url_scheme(body.get("url", ""))
            if not url:
                return self._json({"status": 0, "elapsed": 0, "body": "",
                                   "error": "URL required",
                                   "request": "", "name": ""}, 400)
            headers = body.get("headers") or {}
            raw = (body.get("body") or "").encode() or None
            try:
                r = client.fetch(url, method=body.get("method", "GET"),
                                 headers=headers, raw_body=raw)
            except Exception as e:
                return self._json({
                    "status": 0, "elapsed": 0, "body": "",
                    "error": f"Request failed: {e}", "request": "",
                    "name": f"{body.get('method','GET')} {url}"})
            if r.status is None:
                return self._json({
                    "status": 0, "elapsed": round(r.elapsed, 2),
                    "body": "",
                    "error": "No response — host unreachable, DNS "
                             "failed, or the connection was refused "
                             "or timed out.",
                    "request": r.request_text,
                    "name": f"{body.get('method','GET')} {url}"})
            return self._json({
                "status": r.status, "elapsed": round(r.elapsed, 2),
                "body": (r.body or "")[:60000],
                "request": r.request_text,
                "name": f"{body.get('method','GET')} {url}"})
        if path == "/api/repeat/save":
            body = self._body()
            conn = db()
            conn.execute("INSERT INTO repeater_log VALUES (?,?,?,?,?)",
                         (uuid.uuid4().hex[:12],
                          time.strftime("%Y-%m-%d %H:%M:%S"),
                          body.get("name", ""), body.get("request", ""),
                          (body.get("body") or "")[:20000]))
            conn.commit()
            conn.close()
            return self._json({"ok": True})
        if path == "/api/scans":
            body = self._body()
            target = (body.get("target") or "").strip()
            if not target:
                return self._json({"error": "target required"}, 400)
            # scheme is resolved in launch_scan (https probed first)
            opts = {k: body.get(k) for k in
                    ("max_pages", "max_depth", "threads", "cookie", "profile",
                     "proxy", "cookie_b", "idor_anon", "auth_test", "openapi",
                     "cookie_admin", "nuclei", "nuclei_file", "zap_url",
                     "har_file", "har_text", "client_name", "ai",
                     "nuclei_templates", "nuclei_templates_dir",
                     "nuclei_severities", "nuclei_tags", "nuclei_timeout",
                     "cve_cache_path", "nvd_api_key")
                    if body.get(k) not in (None, "", False)}
            # Recorded session (4.0): resolve server-side by NAME only.
            # apply_to_opts fills cookie/cookie_b from the stored
            # session; _redact_opts keeps recorded_session as a name
            # and the derived cookie as __stored__, so no session
            # value is ever written into the scans table.
            if body.get("recorded_session"):
                if _loginrec is None:
                    return self._json({"error": "login-recorder module unavailable"}, 503)
                try:
                    _sess = _loginrec.load_session(body["recorded_session"])
                    opts = _loginrec.apply_to_opts(
                        opts, _sess,
                        role=body.get("recorded_role") or "primary")
                    opts["recorded_session"] = body["recorded_session"]
                except Exception as e:
                    return self._json({"error": str(e)}, 400)
            if "waf_adaptive" in body:
                opts["waf_adaptive"] = bool(body["waf_adaptive"])
            if "bizlogic" in body:
                opts["bizlogic"] = bool(body["bizlogic"])
            if body.get("auth"):
                a = body["auth"]
                opts["auth"] = {"username": a.get("username", ""),
                                "password": a.get("password", ""),
                                "login_url": a.get("login_url") or
                                target.rstrip("/") + "/login"}
            scan_id, state = launch_scan(target, opts,
                                         body.get("project", ""))
            return self._json({"id": scan_id, "state": state})
        if path.startswith("/api/scans/") and path.endswith("/retest"):
            scan_id = path.split("/")[3]
            conn = db()
            row = conn.execute("SELECT target FROM scans WHERE id=? "
                               "AND result IS NOT NULL",
                               (scan_id,)).fetchone()
            conn.close()
            if not row:
                return self._json({"error": "scan has no results"}, 404)
            run_id = uuid.uuid4().hex[:12]
            _save_retest(run_id, scan_id, row[0],
                         time.strftime("%Y-%m-%d %H:%M:%S"), "running",
                         None)
            threading.Thread(target=run_retest_thread,
                             args=(run_id, scan_id), daemon=True).start()
            return self._json({"run_id": run_id})
        if path.startswith("/api/scans/") and path.endswith("/resume"):
            scan_id = path.split("/")[3]
            conn = db()
            row = conn.execute(
                "SELECT target, status, opts, project FROM scans "
                "WHERE id=?", (scan_id,)).fetchone()
            conn.close()
            if not row:
                return self._json({"error": "not found"}, 404)
            target, status, opts_json, project = row
            if status not in ("interrupted", "stopped", "error"):
                return self._json(
                    {"error": f"a {status} scan cannot be resumed"}, 400)
            try:
                opts = json.loads(opts_json) if opts_json else {}
            except Exception:
                opts = {}
            note = ""
            opts = {k: v for k, v in opts.items() if v != "__stored__"}
            if isinstance(opts.get("auth"), dict) and \
                    opts["auth"].get("password") == "__stored__":
                opts.pop("auth", None)
                note = ("login credentials are not stored, so the "
                        "resumed scan runs unauthenticated")
            conn = db()
            prev = conn.execute(
                "SELECT result FROM scans WHERE target=? AND "
                "status='done' ORDER BY started DESC LIMIT 1",
                (target,)).fetchone()
            conn.close()
            if prev and prev[0]:
                try:
                    smap = json.loads(prev[0]).get("sitemap") or {}
                    if smap:
                        opts["seed_urls"] = list(smap.keys())[:60]
                except Exception:
                    pass
            new_id, state = launch_scan(target, opts, project or "")
            return self._json({"id": new_id, "state": state,
                               "resumed_from": scan_id, "note": note})
        if path.startswith("/api/scans/") and path.endswith("/ticket/jira"):
            if _ticket_mod is None:
                return self._json({"error": "ticketing module unavailable"}, 503)
            scan_id = path.split("/")[3]
            view = _scan_view(scan_id)
            if not view or not view.get("result"):
                return self._json({"error": "scan not found"}, 404)
            body = self._body()
            findings = view["result"].get("findings") or []
            sel = body.get("finding_ids_or_indices") or []
            picked = []
            for item in sel:
                if isinstance(item, int):
                    if 0 <= item < len(findings):
                        picked.append(findings[item])
                elif isinstance(item, str) and item.isdigit() and int(item) < len(findings):
                    picked.append(findings[int(item)])
                else:
                    hit = next((f for f in findings if (f.get("fp") or fingerprint_of(f)) == item), None)
                    if hit:
                        picked.append(hit)
            if not picked:
                return self._json({"error": "no findings selected"}, 400)
            # Settings are per-request ONLY: never stored, never logged.
            settings = dict(body.get("settings") or {})
            try:
                results = _ticket_mod.send_to_jira(
                    picked, settings,
                    single_summary=bool(body.get("single_summary")),
                    target=view["result"].get("target", ""))
            except Exception as e:
                return self._json({"error": str(e)}, 400)
            return self._json({"results": results})
        if path.startswith("/api/scans/") and path.endswith("/ticket/github"):
            if _ticket_mod is None:
                return self._json({"error": "ticketing module unavailable"}, 503)
            scan_id = path.split("/")[3]
            view = _scan_view(scan_id)
            if not view or not view.get("result"):
                return self._json({"error": "scan not found"}, 404)
            body = self._body()
            findings = view["result"].get("findings") or []
            sel = body.get("finding_ids_or_indices") or []
            picked = []
            for item in sel:
                if isinstance(item, int):
                    if 0 <= item < len(findings):
                        picked.append(findings[item])
                elif isinstance(item, str) and item.isdigit() and int(item) < len(findings):
                    picked.append(findings[int(item)])
                else:
                    hit = next((f for f in findings if (f.get("fp") or fingerprint_of(f)) == item), None)
                    if hit:
                        picked.append(hit)
            if not picked:
                return self._json({"error": "no findings selected"}, 400)
            settings = dict(body.get("settings") or {})
            if not settings.get("repo") and settings.get("owner") and settings.get("name"):
                settings["repo"] = f"{settings['owner']}/{settings['name']}"
            try:
                results = _ticket_mod.send_to_github(
                    picked, settings,
                    single_summary=bool(body.get("single_summary")),
                    target=view["result"].get("target", ""))
            except Exception as e:
                return self._json({"error": str(e)}, 400)
            return self._json({"results": results})
        if path == "/api/findings/false-positive":
            if _fp_mod is None:
                return self._json({"error": "false-positive module unavailable"}, 503)
            body = self._body()
            try:
                rec = _fp_mod.mark_false_positive(
                    DB, body.get("target", ""), body.get("finding") or body.get("identity") or "",
                    body.get("reason", ""), marked_by=body.get("marked_by", ""))
            except Exception as e:
                return self._json({"error": str(e)}, 400)
            return self._json({"ok": True, "record": rec})
        if path == "/api/findings/false-positive/unmark":
            if _fp_mod is None:
                return self._json({"error": "false-positive module unavailable"}, 503)
            body = self._body()
            try:
                rec = _fp_mod.unmark_false_positive(
                    DB, body.get("target", ""), body.get("finding") or body.get("identity") or "",
                    unmarked_by=body.get("unmarked_by", ""))
            except Exception as e:
                return self._json({"error": str(e)}, 400)
            return self._json({"ok": True, "record": rec})
        if path == "/api/findings/suggested-fix":
            if _ai_mod is None:
                return self._json({"error": "AI module unavailable"}, 503)
            body = self._body()
            view = _scan_view(body.get("scan_id", ""))
            if not view or not view.get("result"):
                return self._json({"error": "scan not found"}, 404)
            finding = next((f for f in view["result"]["findings"]
                            if (f.get("fp") or fingerprint_of(f)) == body.get("fp")), None)
            if not finding:
                return self._json({"error": "finding not found"}, 404)
            snippet = _ai_mod.fix_snippet(finding, _ai_mod.AIBudget())
            if not snippet:
                return self._json({"available": False,
                                   "text": "Local model unavailable — no suggested fix could be generated.",
                                   "advisory": True})
            # Display text only; finding["remediation"] is never touched.
            return self._json({"available": True,
                               "text": _ai_mod.format_suggested_fix(snippet),
                               "advisory": True})
        if path == "/api/findings/retest-fix":
            if _ai_mod is None:
                return self._json({"error": "AI module unavailable"}, 503)
            body = self._body()
            view = _scan_view(body.get("scan_id", ""))
            if not view or not view.get("result"):
                return self._json({"error": "scan not found"}, 404)
            finding = next((f for f in view["result"]["findings"]
                            if (f.get("fp") or fingerprint_of(f)) == body.get("fp")), None)
            if not finding:
                return self._json({"error": "finding not found"}, 404)
            out = _ai_mod.retest_with_fix(
                finding, body.get("fix_description", ""), _ai_mod.AIBudget(),
                client=Client())
            return self._json({"verdict": out.get("verdict"),
                               "engine_verdict": out.get("engine_verdict"),
                               "detail": out.get("detail"),
                               "fix_summary": out.get("fix_summary"),
                               "ai_available": out.get("ai_available")})
        if path == "/api/custom-checks":
            if _cc_mod is None:
                return self._json({"error": "custom-check module unavailable"}, 503)
            body = self._body()
            try:
                _cc_mod.create_custom_check(DB, body)
            except Exception as e:
                # CustomCheckError text verbatim — the builder shows it.
                return self._json({"error": str(e)}, 400)
            return self._json({"ok": True})
        if path.startswith("/api/custom-checks/") and path.endswith("/test"):
            if _cc_mod is None:
                return self._json({"error": "custom-check module unavailable"}, 503)
            from urllib.parse import unquote as _unq
            name = _unq(path.split("/")[3])
            body = self._body()
            try:
                defn = _cc_mod.get_custom_check(DB, name)
                if not defn:
                    return self._json({"error": "custom check not found"}, 404)
                out = _cc_mod.run_custom_check(defn, Client(), body.get("url", ""))
            except Exception as e:
                return self._json({"error": str(e)}, 400)
            return self._json(out)
        if path == "/api/nuclei/update":
            if _nuclei_mod is None:
                return self._json({"error": "Nuclei module unavailable"}, 503)
            # Explicit click only — never called during a scan.
            ok, note = _nuclei_mod.run_template_update()
            return self._json({"ok": ok, "note": note})
        if path == "/api/login-records/record":
            if _loginrec is None:
                return self._json({"error": "login-recorder module unavailable"}, 503)
            body = self._body()
            name = (body.get("name") or "").strip()
            if not name:
                return self._json({"error": "session name required"}, 400)
            steps = body.get("steps") or []
            login_url = body.get("login_url") or body.get("target") or ""
            try:
                session = _loginrec.record_with_browser(
                    steps, base_url=login_url,
                    headless=body.get("headless", True))
                session["name"] = name
                if login_url:
                    session["probe_url"] = login_url
                _loginrec.save_session(session, name=name)
            except Exception as e:
                return self._json({"error": str(e)}, 503)
            # Sanitized summary ONLY: name, origin, cookie names,
            # token keys — never a password or session value.
            return self._json({"ok": True, "name": name,
                               "origin": session.get("origin", ""),
                               "created_at": session.get("created_at", ""),
                               "cookie_names": [c.get("name", "") for c in session.get("cookies") or []],
                               "token_keys": sorted((session.get("tokens") or {}).keys())})
        if path.startswith("/api/scans/") and path.endswith("/stop"):
            scan_id = path.split("/")[3]
            with QUEUE_LOCK:
                for i, job in enumerate(SCAN_QUEUE):
                    if job["scan_id"] == scan_id:
                        SCAN_QUEUE.pop(i)
                        with LIVE_LOCK:
                            st = LIVE.pop(scan_id, None)
                        save_scan(scan_id, job["target"],
                                  (st or {}).get("started", ""),
                                  "stopped", project=job["project"])
                        return self._json({"ok": True,
                                           "note": "removed from queue"})
            with LIVE_LOCK:
                st = LIVE.get(scan_id)
            if st and st.get("stop_event"):
                st["stop_event"].set()
                return self._json({"ok": True, "note": "stops at next phase"})
            return self._json({"error": "not running"}, 404)
        return self._json({"error": "not found"}, 404)

    def do_DELETE(self):
        path = self.path.split("?")[0]
        if path.startswith("/api/") and not self._authed():
            return self._json({"error": "API token required"}, 403)
        if path.startswith("/api/rules/"):
            fname = os.path.basename(path.split("/")[3])
            fpath = os.path.join(RULES_DIR, fname)
            if os.path.isfile(fpath):
                os.unlink(fpath)
            return self._json({"ok": True})
        if path.startswith("/api/schedules/"):
            conn = db()
            conn.execute("UPDATE schedules SET enabled=0 WHERE id=?",
                         (path.split("/")[3],))
            conn.commit()
            conn.close()
            return self._json({"ok": True})
        if path == "/api/scans":
            # Clear old results: every stored scan except ones still
            # running (their rows are rewritten as the scan progresses).
            with LIVE_LOCK:
                running = {sid for sid, st in LIVE.items()
                           if st.get("status") == "running"}
            conn = db()
            rows = conn.execute("SELECT id, target FROM scans").fetchall()
            doomed = [(i, t) for i, t in rows if i not in running]
            conn.executemany("DELETE FROM scans WHERE id=?",
                             [(i,) for i, _t in doomed])
            assets_cleared = _asset_cleanup(conn, [t for _i, t in doomed])
            conn.commit()
            conn.close()
            return self._json({"ok": True, "deleted": len(doomed),
                               "assets_cleared": assets_cleared,
                               "skipped_running": len(rows) - len(doomed)})
        if path.startswith("/api/custom-checks/"):
            if _cc_mod is None:
                return self._json({"error": "custom-check module unavailable"}, 503)
            from urllib.parse import unquote as _unq
            name = _unq(path.split("/")[3])
            try:
                ok = _cc_mod.delete_custom_check(DB, name)
            except Exception as e:
                return self._json({"error": str(e)}, 400)
            return self._json({"ok": bool(ok)})
        if path.startswith("/api/login-records/"):
            if _loginrec is None:
                return self._json({"error": "login-recorder module unavailable"}, 503)
            from urllib.parse import unquote as _unq
            name = _unq(path.split("/")[3])
            try:
                _loginrec.delete_session(name)
            except Exception as e:
                return self._json({"error": str(e)}, 404)
            return self._json({"ok": True})
        if path.startswith("/api/scans/"):
            sid = path.split("/")[3]
            with LIVE_LOCK:
                st = LIVE.get(sid)
            if st and st.get("status") == "running":
                return self._json({"error": "scan is running"}, 409)
            conn = db()
            row = conn.execute("SELECT target FROM scans WHERE id=?",
                               (sid,)).fetchone()
            conn.execute("DELETE FROM scans WHERE id=?", (sid,))
            assets_cleared = _asset_cleanup(conn, [row[0]] if row else [])
            conn.commit()
            conn.close()
            return self._json({"ok": True, "assets_cleared": assets_cleared})
        return self._json({"error": "not found"}, 404)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8777)
    args = ap.parse_args()
    db().close()
    # crash/restart recovery: nothing is legitimately running at
    # process start, so any scan still marked running/queued was cut
    # off mid-flight — mark it interrupted so it can be resumed.
    _c = db()
    _c.execute("UPDATE scans SET status='interrupted' WHERE status IN "
               "('running','queued')")
    _c.commit()
    _c.close()
    # First run: mint the loopback API token so the API is never
    # open by default (see ensure_api_token).
    ensure_api_token()
    threading.Thread(target=scheduler_loop, daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Reconix 4.10 UI -> http://127.0.0.1:{args.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
