"""Tests for the 4.4 weekly-improvement checks: React2Shell
(CVE-2025-55182) in wscan/checks5.py and HTTP Parameter Pollution
(CWE-235) in wscan/checks.py.

No live external scans: both checks run against localhost stub servers,
exactly like the existing tests. Run:  python3 -m unittest discover -s tests -v
"""
import html
import json
import os
import re
import sys
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                ".."))
from wscan import checks as checks_mod  # noqa: E402
from wscan import checks5 as checks5_mod  # noqa: E402
from wscan.client import Client  # noqa: E402
from wscan.core import Findings  # noqa: E402
from wscan.engine import Ctx  # noqa: E402


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _send(h, code, body, ctype="text/html", extra=None):
    data = body.encode()
    h.send_response(code)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Length", str(len(data)))
    for k, v in (extra or {}).items():
        h.send_header(k, v)
    h.end_headers()
    if h.command != "HEAD":
        h.wfile.write(data)


def _ctx(base):
    F = Findings()
    return Ctx(Client(), F, None, base, {}, lambda m: None), F


# =============================================================== React2Shell

class _RscHandler(BaseHTTPRequestHandler):
    """Simulated Next.js app with Server Actions.

    mode = "vulnerable": a POST carrying the Flight exploit markers
        runs the benign arithmetic in _prefix and returns the product
        in the x-action-redirect header — the vulnerable behaviour.
    mode = "patched":   same Next.js markers, but every Flight POST
        is rejected with an error and no redirect header.
    mode = "plain":     no Next.js markers at all (a non-RSC app);
        the check must never send the probe — POSTs are counted.
    """
    mode = "vulnerable"
    posts_seen = 0

    def _next_page(self):
        return ("<html><head><script id=\"__NEXT_DATA__\" "
                "type=\"application/json\">{}</script></head><body>"
                "<script src=\"/_next/static/chunks/app.js\"></script>"
                "<h1>Shop</h1></body></html>")

    def do_GET(self):
        if self.mode == "plain":
            _send(self, 200, "<html><body><h1>Plain site</h1></body></html>")
        else:
            _send(self, 200, self._next_page(),
                  extra={"X-Powered-By": "Next.js"})

    def do_POST(self):
        type(self).posts_seen += 1
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        body = raw.decode(errors="replace")
        if self.mode == "vulnerable" and \
                "resolved_model" in body and "__proto__" in body:
            m = re.search(r"echo \$\(\((\d+)\*(\d+)\)\)", body)
            if not m:
                m = re.search(r'powershell -c "(\d+)\*(\d+)"', body)
            if m:
                product = int(m.group(1)) * int(m.group(2))
                _send(self, 200, "<html><body>ok</body></html>",
                      extra={"x-action-redirect":
                             f"/login?a={product};push"})
                return
        _send(self, 400, json.dumps(
            {"error": "Invalid Flight payload"}), "application/json")

    def log_message(self, *a):
        pass


class TestReact2Shell(unittest.TestCase):
    def setUp(self):
        _RscHandler.posts_seen = 0
        self.srv, self.base = _serve(_RscHandler)

    def tearDown(self):
        self.srv.shutdown()

    def _run(self):
        ctx, F = _ctx(self.base)
        checks5_mod.react2shell_check(ctx, self.base + "/")
        return F

    def test_vulnerable_reports_critical_rce(self):
        _RscHandler.mode = "vulnerable"
        F = self._run()
        hits = [f for f in F.items
                if f["title"] == "React Server Components RCE (React2Shell)"]
        self.assertEqual(len(hits), 1)
        f = hits[0]
        self.assertEqual(f["severity"], "Critical")
        self.assertEqual(f["cwe"], "CWE-502")
        m = re.search(r"echo \$\(\((\d+)\*(\d+)\)\)", f["proof"])
        self.assertIsNotNone(m, f["proof"])
        product = int(m.group(1)) * int(m.group(2))
        self.assertIn(str(product), f["proof"])
        self.assertIn("resolved_model", f["payload"])
        self.assertIn("__proto__", f["payload"])

    def test_patched_server_no_finding(self):
        _RscHandler.mode = "patched"
        F = self._run()
        self.assertEqual(
            [f for f in F.items if "React2Shell" in f["title"]], [])

    def test_non_nextjs_app_never_probed(self):
        _RscHandler.mode = "plain"
        F = self._run()
        self.assertEqual(
            [f for f in F.items if "React2Shell" in f["title"]], [])
        # The gate is the fingerprint: no Next.js markers, no POST at all.
        self.assertEqual(_RscHandler.posts_seen, 0)

    def test_flight_body_structure(self):
        body = checks5_mod._rsc_flight_body(12345, 6789)
        text = body.decode()
        self.assertIn('"then": "$1:__proto__:then"', text)
        self.assertIn('"status": "resolved_model"', text)
        self.assertIn('"$@0"', text)
        self.assertIn("[]", text)
        self.assertIn("echo $((12345*6789))", text)
        part0 = text.split('name="0"\r\n\r\n', 1)[1].split("\r\n--", 1)[0]
        obj = json.loads(part0)
        self.assertEqual(obj["_response"]["_formData"]["get"],
                         "$1:constructor:constructor")
        self.assertIn("_prefix", obj["_response"])
        win = checks5_mod._rsc_flight_body(12345, 6789, windows=True).decode()
        win0 = win.split('name="0"\r\n\r\n', 1)[1].split("\r\n--", 1)[0]
        self.assertIn('powershell -c "12345*6789"',
                      json.loads(win0)["_response"]["_prefix"])


# =============================================================== HTTP Parameter Pollution

class _HppHandler(BaseHTTPRequestHandler):
    """/echo reflects q HTML-encoded, except when q is sent twice —
    then the SECOND copy is reflected raw (the validation bypass).
    /echo-safe always encodes (first value wins, consistently).
    /echo-raw always reflects raw (plain reflected XSS, not HPP)."""

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        vals = [v for k, v in pairs if k == "q"]
        if not vals:
            _send(self, 200, "<html><body>no q</body></html>")
            return
        if parts.path == "/echo" and len(vals) > 1:
            out = vals[1]  # raw: the bypass
        elif parts.path == "/echo-raw":
            out = vals[0]  # raw even alone: XSS territory
        else:
            out = html.escape(vals[0])
        _send(self, 200, f"<html><body><p>Echo: {out}</p></body></html>")

    def log_message(self, *a):
        pass


class TestHpp(unittest.TestCase):
    def setUp(self):
        self.srv, self.base = _serve(_HppHandler)

    def tearDown(self):
        self.srv.shutdown()

    def _run(self, path):
        ctx, F = _ctx(self.base)
        checks_mod.hpp_url(ctx, self.base + path)
        return F

    def test_duplicate_changes_encoding_reports(self):
        F = self._run("/echo?q=hello")
        hits = [f for f in F.items
                if f["title"] == "HTTP Parameter Pollution — validation bypass"]
        self.assertEqual(len(hits), 1)
        f = hits[0]
        self.assertEqual(f["severity"], "Medium")
        self.assertEqual(f["cwe"], "CWE-235")
        self.assertEqual(f["param"], "q")
        self.assertIn("RX-HPP-", f["proof"])

    def test_consistent_encoding_no_finding(self):
        F = self._run("/echo-safe?q=hello")
        self.assertEqual(
            [f for f in F.items if "Parameter Pollution" in f["title"]], [])

    def test_always_raw_is_xss_not_hpp(self):
        # The marker is already raw in the single-value request, so
        # there is no duplicate-only differential to report.
        F = self._run("/echo-raw?q=hello")
        self.assertEqual(
            [f for f in F.items if "Parameter Pollution" in f["title"]], [])

    def test_dup_param_helper(self):
        url = checks_mod._with_dup_param(
            "http://x/echo?q=1&r=2", "q", "A", "B")
        pairs = urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query)
        self.assertEqual(pairs, [("q", "A"), ("q", "B"), ("r", "2")])


if __name__ == "__main__":
    unittest.main()
