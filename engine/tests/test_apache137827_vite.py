"""Tests for the 4.8 weekly-improvement checks: Apache mod_http2
CVE-2026-137827 (2.4.17-2.4.71, fixed 2.4.72) and exposed Vite dev
server (CVE-2026-140097), both in wscan/recon.py.

Localhost stub servers only. Run: python3 -m unittest discover -s tests -v
"""
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                ".."))
from wscan import recon as recon_mod  # noqa: E402
from wscan.client import Client  # noqa: E402
from wscan.core import Findings, remediation_for  # noqa: E402
from wscan.engine import Ctx  # noqa: E402
from wscan.explain import explain as explain_plain  # noqa: E402
from wscan.report3 import ATTACKS, explain as report_explain  # noqa: E402


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _ctx(base):
    F = Findings()
    return Ctx(Client(), F, None, base, {}, lambda m: None), F


def _apache_handler(server_header, offer_h2c):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_GET(self):
            if (offer_h2c and
                    self.headers.get("Upgrade", "").lower() == "h2c"):
                self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\n"
                                 b"Upgrade: h2c\r\n"
                                 b"Connection: Upgrade\r\n\r\n")
                return
            body = b"<html><body>ok</body></html>"
            self.wfile.write(
                f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Server: {server_header}\r\n\r\n".encode() + body)
    return H


def _apache_check(server_header, offer_h2c=True):
    srv, base = _serve(_apache_handler(server_header, offer_h2c))
    try:
        ctx, F = _ctx(base)
        resp = Client().fetch(base)
        fp = recon_mod.fingerprint(resp, [(base, resp)])
        recon_mod.apache_http2_rce_check(ctx, base, fp)
        return F.items
    finally:
        srv.shutdown()


class TestApache137827(unittest.TestCase):
    def test_2471_now_flags_second_cve_only(self):
        # 2.4.71 fixed CVE-2026-119618 but is inside 137827's range.
        items = _apache_check("Apache/2.4.71")
        self.assertEqual(len(items), 1)
        self.assertIn("CVE-2026-137827", items[0]["title"])
        self.assertEqual(items[0]["cwe"], "CWE-820")
        self.assertIn("Require host", items[0]["detail"])
        self.assertIn("CANNOT be confirmed", items[0]["detail"])
        self.assertIn("2.4.72", items[0]["detail"])

    def test_2463_flags_both_cves(self):
        titles = [f["title"] for f in _apache_check("Apache/2.4.63")]
        self.assertEqual(len(titles), 2)
        self.assertTrue(any("119618" in t for t in titles))
        self.assertTrue(any("137827" in t for t in titles))

    def test_old_version_below_first_range_flags_second_only(self):
        items = _apache_check("Apache/2.4.40")
        self.assertEqual(len(items), 1)
        self.assertIn("137827", items[0]["title"])

    def test_patched_2472_no_finding(self):
        self.assertEqual(_apache_check("Apache/2.4.72"), [])

    def test_before_http2_no_finding(self):
        self.assertEqual(_apache_check("Apache/2.4.16"), [])

    def test_http2_off_no_finding(self):
        self.assertEqual(_apache_check("Apache/2.4.71", False), [])

    def test_range_constants(self):
        self.assertEqual(recon_mod._APACHE_HTTP2_RANGE2,
                         ((2, 4, 17), (2, 4, 71)))


VITE_CLIENT = (
    "import { createHotContext } from '/@vite/client';\n"
    "const hot = createHotContext('/src/main.js');\n"
    "if (import.meta.hot) { import.meta.hot.accept(); }\n"
    "window.__vite__ = true;\n")


def _vite_handler(client_body=VITE_CLIENT, catch_all=False,
                  client_status=200):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/@vite/client" or catch_all:
                body, code = client_body.encode(), client_status
                ctype = "application/javascript"
            else:
                body, code, ctype = b"not found", 404, "text/plain"
            self.wfile.write(
                f"HTTP/1.1 {code} X\r\nContent-Type: {ctype}\r\n"
                f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
    return H


def _vite_check(handler):
    srv, base = _serve(handler)
    try:
        ctx, F = _ctx(base)
        recon_mod.vite_dev_server_check(ctx, base)
        return F.items
    finally:
        srv.shutdown()


class TestViteVersionRanges(unittest.TestCase):
    def test_affected(self):
        for v in [(4, 0, 0), (5, 4, 21), (6, 4, 5), (7, 3, 7),
                  (8, 1, 6), (8, 2, 4), (8, 3, 6)]:
            self.assertTrue(recon_mod.vite_version_affected(v), v)

    def test_fixed(self):
        for v in [(3, 2, 0), (6, 4, 6), (7, 3, 8), (8, 1, 7),
                  (8, 2, 5), (8, 3, 7), (8, 4, 0), None]:
            self.assertFalse(recon_mod.vite_version_affected(v), v)


class TestViteDevServerCheck(unittest.TestCase):
    def test_exposed_unknown_version_high(self):
        items = _vite_check(_vite_handler())
        self.assertEqual(len(items), 1)
        f = items[0]
        self.assertEqual(f["severity"], "High")
        self.assertIn("Vite Dev Server", f["title"])
        self.assertIn("CVE-2026-140097", f["detail"])
        self.assertIn("version is not disclosed", f["detail"])
        self.assertEqual(f["cwe"], "CWE-489")

    def test_affected_version_critical(self):
        items = _vite_check(_vite_handler(
            VITE_CLIENT + "// vite/7.3.7\n"))
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["severity"], "Critical")
        self.assertIn("CVE-2026-140097", items[0]["title"])

    def test_fixed_version_still_high_not_critical(self):
        items = _vite_check(_vite_handler(
            VITE_CLIENT + "// vite/7.3.8\n"))
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["severity"], "High")
        self.assertIn("outside the", items[0]["detail"])

    def test_production_404_no_finding(self):
        self.assertEqual(_vite_check(_vite_handler(client_status=404)),
                         [])

    def test_single_marker_no_finding(self):
        self.assertEqual(
            _vite_check(_vite_handler("createHotContext only\n")), [])

    def test_catch_all_no_finding(self):
        # SPA fallback serving the same markers on every path.
        self.assertEqual(_vite_check(_vite_handler(catch_all=True)), [])


class TestWiringText(unittest.TestCase):
    def test_explain_and_attacks_and_remediation(self):
        self.assertIn("development server",
                      explain_plain("Exposed Vite Dev Server"))
        self.assertIn("CVE-2026-140097",
                      report_explain("Exposed Vite Dev Server"))
        self.assertTrue(ATTACKS["vite"])
        self.assertIn("6.4.6", remediation_for("Exposed Vite Dev Server"))
        self.assertIn("2.4.72",
                      remediation_for("Apache HTTP/2 RCE Exposure"))


if __name__ == "__main__":
    unittest.main()
