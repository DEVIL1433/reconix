"""Tests for the 4.10 weekly-improvement checks: Adminer pre-auth
RCE exposure (GHSA-ppcf-545x-q33p, affected version + PostgreSQL
driver on a reachable login page) and authentik nginx forward-auth
bypass (CVE-2026-160086, differential proof), both in
wscan/checks5.py.

Localhost stub servers only. Run: python3 -m unittest discover -s tests -v
"""
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                ".."))
from wscan import checks5  # noqa: E402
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


def _adminer_body(version="6.3.3", pgsql=True, version_span=True):
    ver = (f'<span class="version">{version}</span>'
           if version_span else "")
    opts = '<option value="server">MySQL</option>'
    if pgsql:
        opts += '<option value="pgsql">PostgreSQL</option>'
    return (f"<html><body><h1><a href='https://www.adminer.org/'>"
            f"Adminer</a> {ver}</h1>"
            f"<form method='post'><select name='auth[driver]'>"
            f"{opts}</select>"
            f"<input name='auth[server]'><input name='auth[username]'>"
            f"<input type='password' name='auth[password]'>"
            f"<input name='auth[db]'></form></body></html>").encode()


def _adminer_handler(mode="vuln", body=None):
    """mode: vuln (adminer at /adminer.php), catchall (adminer
    everywhere), mention (page mentions Adminer, no login form)."""
    page = body if body is not None else _adminer_body()

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, code, data):
            self.wfile.write(
                f"HTTP/1.1 {code} X\r\nContent-Type: text/html\r\n"
                f"Content-Length: {len(data)}\r\n\r\n".encode() + data)

        def do_GET(self):
            if mode == "catchall":
                return self._send(200, page)
            if mode == "mention":
                return self._send(
                    200, b"<html><body>We use Adminer 6.3.3 for "
                         b"database work, ask IT for access to the "
                         b"tool and its PostgreSQL databases."
                         b"</body></html>")
            if self.path in ("/adminer.php", "/adminer/",
                             "/adminer/adminer.php", "/db/adminer.php"):
                return self._send(200, page)
            if self.path == "/":
                return self._send(200, b"<html><body>home page with "
                                       b"enough ordinary text here"
                                       b"</body></html>")
            return self._send(404, b"not found here, sorry about that")
    return H


def _adminer_check(mode="vuln", body=None, page_urls=None):
    srv, base = _serve(_adminer_handler(mode, body))
    try:
        ctx, F = _ctx(base)
        checks5.adminer_rce_check(ctx, base + "/", page_urls=page_urls)
        return F.items
    finally:
        srv.shutdown()


class AdminerTests(unittest.TestCase):
    def test_affected_version_with_pgsql_flagged(self):
        items = _adminer_check()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["severity"], "Critical")
        self.assertIn("GHSA-ppcf-545x-q33p", items[0]["title"])
        self.assertIn("6.3.3", items[0]["proof"])

    def test_old_5x_flagged(self):
        items = _adminer_check(body=_adminer_body("5.4.2"))
        self.assertEqual(len(items), 1)

    def test_fixed_version_not_flagged(self):
        self.assertEqual(
            _adminer_check(body=_adminer_body("6.3.4")), [])
        self.assertEqual(
            _adminer_check(body=_adminer_body("6.4.0")), [])

    def test_no_pgsql_driver_not_flagged(self):
        self.assertEqual(
            _adminer_check(body=_adminer_body(pgsql=False)), [])

    def test_undisclosed_version_not_flagged(self):
        self.assertEqual(
            _adminer_check(body=_adminer_body(version_span=False)), [])

    def test_catchall_not_flagged(self):
        self.assertEqual(_adminer_check(mode="catchall"), [])

    def test_mention_only_not_flagged(self):
        self.assertEqual(_adminer_check(mode="mention"), [])

    def test_crawled_adminer_path_found(self):
        # Adminer under a non-standard crawled path is still checked.
        srv, base = _serve(_adminer_handler(
            body=_adminer_body("6.3.2")))
        try:
            ctx, F = _ctx(base)
            checks5.adminer_rce_check(
                ctx, base + "/", page_urls=[base + "/db/adminer.php"])
            self.assertEqual(len(F.items), 1)
            self.assertTrue(F.items[0]["url"].endswith("/db/adminer.php"))
        finally:
            srv.shutdown()


ADMIN_BODY = (b"<html><body><h1>Protected application</h1>"
              b"<p>Secret content for signed-in users only, with "
              b"enough text to be a real page.</p></body></html>")
LOGIN_BODY = (b"<html><body><form><input type='password'>"
              b"</form>sign in with authentik to continue"
              b"</body></html>")


def _authentik_handler(mode="vuln"):
    """mode: vuln (outpost traversal opens /admin), patched (never
    opens), anyprefix (any traversal prefix opens), public (admin
    always open), login200 (bypass returns a login form), flaky
    (gate stops after the probe), nomarker (gate has no authentik
    marker anywhere)."""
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
            path = self.path
            if path == "/":
                if mode == "nomarker":
                    return self._send(200, b"<html><body>plain home "
                                           b"page, nothing special "
                                           b"here at all</body></html>")
                return self._send(
                    302, b"", "Location: /outpost.goauthentik.io/"
                              "start?rd=/\r\n")
            if path == "/admin":
                state["admin_hits"] += 1
                if mode == "public":
                    return self._send(200, ADMIN_BODY)
                if mode == "flaky" and state["admin_hits"] > 1:
                    return self._send(200, ADMIN_BODY)
                if mode == "nomarker":
                    return self._send(403, b"forbidden - sign in first")
                return self._send(
                    302, b"", "Location: https://sso.example/if/flow/"
                              "default-authentication-flow/?next=/admin"
                              "\r\n")
            if path.endswith("..%2fadmin") or path.endswith("/../admin"):
                if mode == "anyprefix":
                    return self._send(200, ADMIN_BODY)
                if mode in ("vuln", "login200", "flaky", "nomarker") and \
                        path.startswith("/outpost.goauthentik.io/"):
                    if mode == "login200":
                        return self._send(200, LOGIN_BODY)
                    return self._send(200, ADMIN_BODY)
                return self._send(403, b"forbidden - sign in first")
            return self._send(404, b"not found here, sorry about that")
    return H


def _authentik_check(mode="vuln"):
    srv, base = _serve(_authentik_handler(mode))
    try:
        ctx, F = _ctx(base)
        checks5.authentik_forward_auth_check(
            ctx, base + "/", page_urls=[base + "/admin"])
        return F.items
    finally:
        srv.shutdown()


class AuthentikTests(unittest.TestCase):
    def test_bypass_proven(self):
        items = _authentik_check()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["severity"], "Critical")
        self.assertIn("CVE-2026-160086", items[0]["title"])
        self.assertIn("outpost.goauthentik.io", items[0]["proof"])

    def test_patched_not_flagged(self):
        self.assertEqual(_authentik_check("patched"), [])

    def test_any_prefix_control_not_flagged(self):
        self.assertEqual(_authentik_check("anyprefix"), [])

    def test_public_admin_not_flagged(self):
        self.assertEqual(_authentik_check("public"), [])

    def test_login_form_200_not_flagged(self):
        self.assertEqual(_authentik_check("login200"), [])

    def test_flaky_gate_not_flagged(self):
        self.assertEqual(_authentik_check("flaky"), [])

    def test_no_authentik_marker_not_flagged(self):
        # Traversal opens, but nothing says authentik is the gate:
        # never name this CVE for another product.
        self.assertEqual(_authentik_check("nomarker"), [])


class WiringTests(unittest.TestCase):
    def test_profiles_include_checks(self):
        for profile in ("quick", "full"):
            self.assertIn("adminer", PROFILES[profile])
            self.assertIn("authentik", PROFILES[profile])

    def test_explain_attacks_remediation(self):
        for title, needle in (
                ("Adminer Pre-Auth RCE (GHSA-ppcf-545x-q33p)",
                 "6.3.4"),
                ("authentik Forward-Auth Bypass (CVE-2026-160086)",
                 "2026.8.7")):
            self.assertIn(needle, remediation_for(title))
            self.assertNotIn("reviewed and fixed",
                             explain_plain(title))
            self.assertNotIn("should be reviewed",
                             report_explain(title))
        self.assertIn("adminer", ATTACKS)
        self.assertIn("authentik", ATTACKS)


if __name__ == "__main__":
    unittest.main()
