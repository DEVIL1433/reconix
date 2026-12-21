"""Tests for the 4.9 weekly-improvement checks: Next.js middleware
authorization bypass (CVE-2025-29927, differential proof) in
wscan/checks5.py and Drupal JSON:API access-bypass exposure
(CVE-2026-154269, affected version + reachable JSON:API) in
wscan/cms.py.

Localhost stub servers only. Run: python3 -m unittest discover -s tests -v
"""
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                ".."))
from wscan import checks5, cms as cms_mod  # noqa: E402
from wscan.client import Client  # noqa: E402
from wscan.core import Findings, remediation_for  # noqa: E402
from wscan.engine import PROFILES, Ctx  # noqa: E402
from wscan.explain import explain as explain_plain  # noqa: E402
from wscan.report3 import ATTACKS, explain as report_explain  # noqa: E402


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _ctx(base):
    F = Findings()
    return Ctx(Client(), F, None, base, {}, lambda m: None), F


NEXT_HOME = (b"<html><head><script src='/_next/static/chunks/main.js'>"
             b"</script></head><body>home"
             b"<script id='__NEXT_DATA__'>{}</script></body></html>")
ADMIN_BODY = (b"<html><body><h1>Admin dashboard</h1>"
              b"<p>Secret admin content for signed-in users only, "
              b"with enough text to be a real page.</p></body></html>")
LOGIN_BODY = (b"<html><body><form><input type='password'>"
              b"</form>please sign in to continue to your account"
              b"</body></html>")


def _next_handler(mode="vuln", home=NEXT_HOME, open_value="middleware"):
    """mode: vuln (header opens /admin), patched (never opens),
    anyheader (any header value opens), public (admin always open),
    login200 (bypass returns a login form), flaky (gate stops after
    first probe)."""
    state = {"admin_hits": 0}

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, code, body, extra=""):
            self.wfile.write(
                f"HTTP/1.1 {code} X\r\nContent-Type: text/html\r\n"
                f"Content-Length: {len(body)}\r\n{extra}\r\n".encode()
                + body)

        def do_GET(self):
            if self.path == "/":
                return self._send(200, home)
            if self.path in ("/admin", "/dashboard"):
                state["admin_hits"] += 1
                hdr = self.headers.get("x-middleware-subrequest", "")
                if mode == "public":
                    return self._send(200, ADMIN_BODY)
                if mode == "anyheader" and hdr:
                    return self._send(200, ADMIN_BODY)
                if mode == "flaky" and state["admin_hits"] > 2:
                    return self._send(200, ADMIN_BODY)
                if hdr == open_value:
                    if mode == "login200":
                        return self._send(200, LOGIN_BODY)
                    if mode == "vuln":
                        return self._send(200, ADMIN_BODY)
                if self.path == "/dashboard":
                    return self._send(403, b"forbidden - sign in first")
                return self._send(307, b"", "Location: /login?next=/admin\r\n")
            return self._send(404, b"not found here, sorry about that")
    return H


def _next_check(mode="vuln", home=NEXT_HOME, open_value="middleware",
                page_urls=None):
    srv, base = _serve(_next_handler(mode, home, open_value))
    try:
        ctx, F = _ctx(base)
        checks5.nextjs_middleware_bypass_check(ctx, base,
                                               page_urls=page_urls)
        return F.items
    finally:
        srv.shutdown()


class TestNextjsMiddleware(unittest.TestCase):
    def test_bypass_proven(self):
        items = _next_check()
        self.assertEqual(len(items), 1)
        self.assertIn("CVE-2025-29927", items[0]["title"])
        self.assertEqual(items[0]["severity"], "Critical")
        self.assertEqual(items[0]["cwe"], "CWE-862")
        self.assertIn("/admin", items[0]["url"])
        self.assertIn("control", items[0]["detail"])

    def test_five_times_repeat_value(self):
        items = _next_check(open_value=":".join(["middleware"] * 5))
        self.assertEqual(len(items), 1)
        self.assertIn("middleware:middleware", items[0]["proof"])

    def test_src_middleware_value(self):
        self.assertEqual(len(_next_check(open_value="src/middleware")), 1)

    def test_patched_no_finding(self):
        self.assertEqual(_next_check("patched"), [])

    def test_any_header_opens_no_finding(self):
        # Control value opens it too -> not attributable to the CVE.
        self.assertEqual(_next_check("anyheader"), [])

    def test_public_admin_no_finding(self):
        self.assertEqual(_next_check("public"), [])

    def test_login_form_200_no_finding(self):
        self.assertEqual(_next_check("login200"), [])

    def test_gate_stops_working_no_finding(self):
        self.assertEqual(_next_check("flaky"), [])

    def test_non_nextjs_no_finding(self):
        items = _next_check(home=b"<html><body>plain site, no "
                                 b"framework markers here at all</body>"
                                 b"</html>")
        self.assertEqual(items, [])

    def test_crawled_protected_path_first(self):
        srv, base = _serve(_next_handler())
        try:
            ctx, F = _ctx(base)
            checks5.nextjs_middleware_bypass_check(
                ctx, base, page_urls=[base + "/dashboard"])
            self.assertEqual(len(F.items), 1)
            self.assertIn("/dashboard", F.items[0]["url"])
        finally:
            srv.shutdown()

    def test_profiles_include_check(self):
        self.assertIn("nextjsmw", PROFILES["quick"])
        self.assertIn("nextjsmw", PROFILES["full"])


JSONAPI_DOC = (b'{"jsonapi":{"version":"1.0"},"data":[],'
               b'"links":{"self":{"href":"/jsonapi"}}}')


def _drupal_handler(jsonapi_status=200, jsonapi_body=JSONAPI_DOC,
                    catch_all=False, ctype="application/vnd.api+json"):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/jsonapi" or catch_all:
                body = jsonapi_body
                self.wfile.write(
                    f"HTTP/1.1 {jsonapi_status} X\r\n"
                    f"Content-Type: {ctype}\r\n"
                    f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
                return
            body = b"<html><body>drupal site</body></html>"
            self.wfile.write(
                f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
    return H


def _drupal_check(version="11.4.14", cms="drupal", **kw):
    srv, base = _serve(_drupal_handler(**kw))
    try:
        ctx, F = _ctx(base)
        ver = {"version": version} if version else None
        cms_mod.drupal_jsonapi_check(ctx, base, cms, ver)
        return F.items
    finally:
        srv.shutdown()


class TestDrupalJsonapi(unittest.TestCase):
    def test_affected_version_and_reachable_flags(self):
        items = _drupal_check()
        self.assertEqual(len(items), 1)
        self.assertIn("CVE-2026-154269", items[0]["title"])
        self.assertEqual(items[0]["severity"], "High")
        self.assertEqual(items[0]["cwe"], "CWE-862")
        self.assertIn("not read", items[0]["detail"])

    def test_version_ranges(self):
        aff = cms_mod._drupal_jsonapi_affected
        for v in ("8.9.20", "9.5.11", "10.6.23", "11.3.23", "11.4.14",
                  "11.5.0", "12.0.0"):
            self.assertTrue(aff(cms_mod._parse_drupal_version(v)), v)
        for v in ("10.6.24", "11.4.15", "11.5.1", "11.6.0", "12.0.1",
                  "7.103"):
            self.assertFalse(aff(cms_mod._parse_drupal_version(v)), v)
        self.assertFalse(aff(None))

    def test_fixed_version_no_finding(self):
        self.assertEqual(_drupal_check("11.4.15"), [])
        self.assertEqual(_drupal_check("12.0.1"), [])

    def test_unknown_version_never_claimed(self):
        self.assertEqual(_drupal_check(None), [])

    def test_jsonapi_disabled_no_finding(self):
        self.assertEqual(_drupal_check(jsonapi_status=404), [])

    def test_not_jsonapi_document_no_finding(self):
        self.assertEqual(
            _drupal_check(jsonapi_body=b'{"hello":"world"}',
                          ctype="application/json"), [])

    def test_catch_all_no_finding(self):
        self.assertEqual(_drupal_check(catch_all=True), [])

    def test_non_drupal_no_finding(self):
        self.assertEqual(_drupal_check(cms="wordpress"), [])


class TestWiring(unittest.TestCase):
    def test_explain_and_attacks(self):
        self.assertIn("middleware", explain_plain(
            "Next.js Middleware Authorization Bypass (CVE-2025-29927)"))
        self.assertIn("JSON:API", explain_plain(
            "Drupal JSON:API Access Bypass Exposure (CVE-2026-154269)"))
        self.assertIn("middleware authorization bypass", ATTACKS)
        self.assertIn("drupal json:api", ATTACKS)
        self.assertIn("switch off the login check", report_explain(
            "Next.js Middleware Authorization Bypass (CVE-2025-29927)"))
        self.assertIn("CVE-2026-154269", report_explain(
            "Drupal JSON:API Access Bypass Exposure (CVE-2026-154269)"))

    def test_remediation(self):
        self.assertIn("15.2.3", remediation_for(
            "Next.js Middleware Authorization Bypass (CVE-2025-29927)"))
        self.assertIn("11.4.15", remediation_for(
            "Drupal JSON:API Access Bypass Exposure (CVE-2026-154269)"))
        self.assertIn("11.4.15", remediation_for(
            "Drupal Installer Exposed — Site Takeover (CVE-2026-136716)"))


if __name__ == "__main__":
    unittest.main()
