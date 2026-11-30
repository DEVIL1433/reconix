"""Tests for the 4.6 weekly-improvement checks: NGINX HTTP/2 RCE
exposure ("nginx2root", CVE-2026-123007) and PHP session RCE exposure
("phpAfterShell", CVE-2026-126714) in wscan/recon.py, plus the Drupal
installer exposure (CVE-2026-136716) in wscan/cms.py.

No live external scans: every check runs against localhost stub
servers, exactly like the existing tests. Run:
python3 -m unittest discover -s tests -v
"""
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                ".."))
from wscan import cms as cms_mod  # noqa: E402
from wscan import recon as recon_mod  # noqa: E402
from wscan.client import Client  # noqa: E402
from wscan.core import Findings  # noqa: E402
from wscan.engine import Ctx  # noqa: E402


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _raw(h, code, body, extra=None, status_text="OK"):
    """Write a fully hand-built response (exact Server header control)."""
    data = body.encode()
    lines = [f"HTTP/1.1 {code} {status_text}",
             "Content-Type: text/html",
             f"Content-Length: {len(data)}"]
    for k, v in (extra or {}).items():
        lines.append(f"{k}: {v}")
    h.wfile.write(("\r\n".join(lines) + "\r\n\r\n").encode() + data)


def _ctx(base):
    F = Findings()
    return Ctx(Client(), F, None, base, {}, lambda m: None), F


def _make_server_handler(server_header, offer_h2c, extra=None):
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
            headers = {"Server": server_header}
            headers.update(extra or {})
            _raw(self, 200, "<html><body>ok</body></html>",
                 extra=headers)
    return H


def _fingerprint_for(base):
    resp = Client().fetch(base)
    assert resp.status == 200, f"fixture fetch failed: {resp.status}"
    return recon_mod.fingerprint(resp, [(base, resp)])


# ======================================================== NGINX HTTP/2 RCE

class TestNginxVersionParsing(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(
            recon_mod.parse_nginx_version("nginx/1.26.3"), (1, 26, 3))
        self.assertEqual(
            recon_mod.parse_nginx_version("nginx/1.30.7 (Ubuntu)"),
            (1, 30, 7))
        self.assertIsNone(recon_mod.parse_nginx_version("Apache/2.4.63"))
        self.assertIsNone(recon_mod.parse_nginx_version(""))
        self.assertIsNone(recon_mod.parse_nginx_version("nginx"))

    def test_range_boundaries(self):
        v = recon_mod._nginx_http2_vulnerable
        # CVE-2026-123007 range starts at 1.9.5.
        self.assertTrue(v((1, 9, 5)))
        self.assertFalse(v((1, 9, 4)))
        self.assertFalse(v((1, 8, 1)))
        self.assertTrue(v((1, 26, 3)))
        # Stable branch: 1.30.6 vulnerable, 1.30.7 fixed (fix sits
        # INSIDE the naive span — a plain low<=v<=high test would
        # wrongly flag the patched release).
        self.assertTrue(v((1, 30, 6)))
        self.assertFalse(v((1, 30, 7)))
        self.assertFalse(v((1, 30, 8)))
        # Mainline branch: 1.31.8 vulnerable, 1.31.9 fixed.
        self.assertTrue(v((1, 31, 0)))
        self.assertTrue(v((1, 31, 8)))
        self.assertFalse(v((1, 31, 9)))
        self.assertFalse(v((1, 32, 0)))
        self.assertFalse(v(None))


class TestNginxHttp2Check(unittest.TestCase):
    def test_vulnerable_http(self):
        srv, base = _serve(_make_server_handler("nginx/1.26.3", True))
        try:
            ctx, F = _ctx(base)
            fp = _fingerprint_for(base)
            self.assertIn("nginx/1.26.3", fp["tech"])
            recon_mod.nginx_http2_rce_check(ctx, base, fp)
            self.assertEqual(len(F.items), 1)
            f = F.items[0]
            self.assertEqual(f["severity"], "Critical")
            self.assertIn("CVE-2026-123007", f["title"])
            self.assertEqual(f["cwe"], "CWE-362")
            self.assertEqual(f["confidence"], "Possible (banner-based)")
            self.assertIn("1.26.3", f["proof"])
            self.assertIn("101", f["proof"])
        finally:
            srv.shutdown()

    def test_second_cve_mentioned_when_in_range(self):
        # 1.26.3 is also in the CVE-2026-123633 range (>= 1.19.7).
        srv, base = _serve(_make_server_handler("nginx/1.26.3", True))
        try:
            ctx, F = _ctx(base)
            recon_mod.nginx_http2_rce_check(
                ctx, base, _fingerprint_for(base))
            self.assertIn("CVE-2026-123633", F.items[0]["detail"])
        finally:
            srv.shutdown()

    def test_below_123633_range_no_second_cve(self):
        srv, base = _serve(_make_server_handler("nginx/1.18.0", True))
        try:
            ctx, F = _ctx(base)
            recon_mod.nginx_http2_rce_check(
                ctx, base, _fingerprint_for(base))
            self.assertEqual(len(F.items), 1)
            self.assertNotIn("CVE-2026-123633", F.items[0]["detail"])
        finally:
            srv.shutdown()

    def test_patched_version_no_finding(self):
        srv, base = _serve(_make_server_handler("nginx/1.30.7", True))
        try:
            ctx, F = _ctx(base)
            recon_mod.nginx_http2_rce_check(
                ctx, base, _fingerprint_for(base))
            self.assertEqual(len(F.items), 0)
        finally:
            srv.shutdown()

    def test_http2_off_no_finding(self):
        srv, base = _serve(_make_server_handler("nginx/1.26.3", False))
        try:
            ctx, F = _ctx(base)
            recon_mod.nginx_http2_rce_check(
                ctx, base, _fingerprint_for(base))
            self.assertEqual(len(F.items), 0)
        finally:
            srv.shutdown()

    def test_no_version_no_finding(self):
        srv, base = _serve(_make_server_handler("Apache/2.4.63", True))
        try:
            ctx, F = _ctx(base)
            recon_mod.nginx_http2_rce_check(
                ctx, base, _fingerprint_for(base))
            self.assertEqual(len(F.items), 0)
        finally:
            srv.shutdown()


def _make_tls_server(alpn_protocols, server_header):
    """Local TLS server offering `alpn_protocols`; None if openssl or
    the cert build is unavailable (test skips then)."""
    if not shutil.which("openssl"):
        return None
    tmp = tempfile.mkdtemp(prefix="reconix-tls-")
    key, cert = os.path.join(tmp, "key.pem"), os.path.join(tmp, "cert.pem")
    r = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", key, "-out", cert, "-days", "2", "-nodes",
         "-subj", "/CN=127.0.0.1"],
        capture_output=True, timeout=30)
    if r.returncode != 0:
        return None
    srv = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        _make_server_handler(server_header, False))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols(list(alpn_protocols))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class TestNginxHttp2Tls(unittest.TestCase):
    def test_alpn_h2_and_full_check_over_https(self):
        srv = _make_tls_server(["h2"], "nginx/1.26.3")
        if srv is None:
            self.skipTest("openssl unavailable — cannot build TLS fixture")
        try:
            port = srv.server_address[1]
            self.assertEqual(
                recon_mod.negotiated_alpn("127.0.0.1", port), "h2")
            base = f"https://127.0.0.1:{port}/"
            ctx, F = _ctx(base)
            recon_mod.nginx_http2_rce_check(
                ctx, base, _fingerprint_for(base))
            self.assertEqual(len(F.items), 1)
            self.assertIn("CVE-2026-123007", F.items[0]["title"])
            self.assertIn("h2", F.items[0]["proof"])
        finally:
            srv.shutdown()

    def test_alpn_http11_only_no_finding(self):
        srv = _make_tls_server(["http/1.1"], "nginx/1.26.3")
        if srv is None:
            self.skipTest("openssl unavailable — cannot build TLS fixture")
        try:
            port = srv.server_address[1]
            self.assertEqual(
                recon_mod.negotiated_alpn("127.0.0.1", port), "http/1.1")
            base = f"https://127.0.0.1:{port}/"
            ctx, F = _ctx(base)
            recon_mod.nginx_http2_rce_check(
                ctx, base, _fingerprint_for(base))
            self.assertEqual(len(F.items), 0)
        finally:
            srv.shutdown()


# ===================================================== PHP session RCE

class TestPhpVersionParsing(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(
            recon_mod.parse_php_version("PHP/8.3.10"),
            (8, 3, 10, ""))
        self.assertEqual(
            recon_mod.parse_php_version("X-Powered-By: PHP/8.6.0RC1"),
            (8, 6, 0, "RC1"))
        self.assertEqual(
            recon_mod.parse_php_version("Apache/2.4.63 (Unix) PHP/8.2.35"),
            (8, 2, 35, ""))
        self.assertIsNone(recon_mod.parse_php_version("nginx/1.26.3"))
        self.assertIsNone(recon_mod.parse_php_version(""))
        self.assertIsNone(recon_mod.parse_php_version("PHP"))

    def test_affected_ranges(self):
        aff = recon_mod._php_session_affected
        self.assertEqual(aff((8, 2, 35, "")), "8.2.36")
        self.assertIsNone(aff((8, 2, 36, "")))
        self.assertEqual(aff((8, 3, 36, "")), "8.3.37")
        self.assertIsNone(aff((8, 3, 37, "")))
        self.assertEqual(aff((8, 4, 27, "")), "8.4.28")
        self.assertIsNone(aff((8, 4, 28, "")))
        self.assertEqual(aff((8, 5, 12, "")), "8.5.13")
        self.assertIsNone(aff((8, 5, 13, "")))
        # 8.6.0 release candidates are affected; the final is fixed.
        self.assertEqual(aff((8, 6, 0, "RC1")), "8.6.0")
        self.assertIsNone(aff((8, 6, 0, "")))
        self.assertIsNone(aff((8, 6, 1, "")))
        # 8.1 is affected with no fix (EOL branch).
        self.assertEqual(aff((8, 1, 27, "")), "no fix — upgrade branch")
        # 7.x / 5.x stay with the CVE_MAP EOL entries, not this check.
        self.assertIsNone(aff((7, 4, 33, "")))
        self.assertIsNone(aff((8, 0, 30, "")))
        self.assertIsNone(aff(None))


class TestPhpSessionCheck(unittest.TestCase):
    def _check(self, php_version):
        extra = {"X-Powered-By": f"PHP/{php_version}"} if php_version \
            else {}
        srv, base = _serve(_make_server_handler(
            "nginx/1.26.3", False, extra=extra))
        try:
            ctx, F = _ctx(base)
            recon_mod.php_session_rce_check(
                ctx, base, _fingerprint_for(base))
            return list(F.items)
        finally:
            srv.shutdown()

    def test_vulnerable(self):
        items = self._check("8.3.10")
        self.assertEqual(len(items), 1)
        f = items[0]
        self.assertEqual(f["severity"], "Critical")
        self.assertIn("CVE-2026-126714", f["title"])
        self.assertIn("phpAfterShell", f["title"])
        self.assertEqual(f["cwe"], "CWE-502")
        self.assertEqual(f["confidence"], "Possible (banner-based)")
        self.assertIn("8.3.10", f["proof"])
        self.assertIn("8.3.37", f["detail"])

    def test_patched_no_finding(self):
        self.assertEqual(self._check("8.3.37"), [])

    def test_no_php_no_finding(self):
        self.assertEqual(self._check(None), [])

    def test_eol_81_flagged_no_fix(self):
        items = self._check("8.1.27")
        self.assertEqual(len(items), 1)
        self.assertIn("no fix", items[0]["detail"])


# ================================================ Drupal installer (4.6)

_DRUPAL_HOME = ("<html><head>"
                "<meta name=\"generator\" content=\"Drupal 11.4.13\" />"
                "</head><body><h1>Drupal site</h1>"
                "<a href=\"/sites/default/files/doc.pdf\">doc</a>"
                "</body></html>")
_DRUPAL_CHANGELOG = "Drupal 11.4.13, 2026-11-18\n\n- Bug fixes.\n"
_DRUPAL_INSTALLER = ("<html><body><h1>Drupal installation</h1>"
                     "<h2>Select an installation profile</h2>"
                     "<p>Choose a profile to install.</p>"
                     "<form action=\"install.php\">"
                     "<input type=\"submit\" value=\"Save and continue\">"
                     "</form></body></html>")
_DRUPAL_INSTALLED = ("<html><body><h1>Drupal is already installed</h1>"
                     "<p>Your site is ready.</p></body></html>")


def _make_drupal_handler(installer_body=_DRUPAL_INSTALLER,
                         changelog=_DRUPAL_CHANGELOG):
    routes = {
        "/": (_DRUPAL_HOME, "text/html"),
        "/core/CHANGELOG.txt": (changelog, "text/plain"),
        "/core/install.php": (installer_body, "text/html"),
    }

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            if path in routes:
                body, ctype = routes[path]
                data = body.encode()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "9")
                self.end_headers()
                self.wfile.write(b"not found")
    return H


class TestDrupalVersionGate(unittest.TestCase):
    def test_fixed_boundaries(self):
        fixed = cms_mod._drupal_installer_fixed
        self.assertFalse(fixed(cms_mod._parse_drupal_version("10.6.22")))
        self.assertTrue(fixed(cms_mod._parse_drupal_version("10.6.23")))
        self.assertFalse(fixed(cms_mod._parse_drupal_version("10.5.0")))
        self.assertFalse(fixed(cms_mod._parse_drupal_version("11.3.22")))
        self.assertTrue(fixed(cms_mod._parse_drupal_version("11.3.23")))
        self.assertFalse(fixed(cms_mod._parse_drupal_version("11.4.13")))
        self.assertTrue(fixed(cms_mod._parse_drupal_version("11.4.14")))
        self.assertTrue(fixed(cms_mod._parse_drupal_version("11.5.0")))
        self.assertFalse(fixed(None))  # unknown: installer UI decides
        self.assertIsNone(cms_mod._parse_drupal_version(""))
        self.assertIsNone(cms_mod._parse_drupal_version("nonsense"))


class TestDrupalInstallerCheck(unittest.TestCase):
    def _check(self, handler, version):
        srv, base = _serve(handler)
        try:
            ctx, F = _ctx(base)
            cms_mod.drupal_installer_check(ctx, base, "drupal", version)
            return list(F.items)
        finally:
            srv.shutdown()

    def test_vulnerable_installer(self):
        items = self._check(_make_drupal_handler(),
                            {"version": "11.4.13"})
        self.assertEqual(len(items), 1)
        f = items[0]
        self.assertEqual(f["severity"], "Critical")
        self.assertIn("CVE-2026-136716", f["title"])
        self.assertEqual(f["cwe"], "CWE-754")
        self.assertEqual(f["confidence"], "Confirmed")
        self.assertIn("install.php", f["url"])
        self.assertIn("select an installation profile", f["proof"])

    def test_unknown_version_still_flags(self):
        items = self._check(_make_drupal_handler(), None)
        self.assertEqual(len(items), 1)

    def test_patched_version_no_finding(self):
        items = self._check(_make_drupal_handler(),
                            {"version": "11.4.14"})
        self.assertEqual(items, [])

    def test_already_installed_no_finding(self):
        items = self._check(
            _make_drupal_handler(installer_body=_DRUPAL_INSTALLED),
            {"version": "11.4.13"})
        self.assertEqual(items, [])

    def test_no_installer_no_finding(self):
        srv, base = _serve(_make_drupal_handler(
            installer_body=_DRUPAL_HOME))
        try:
            ctx, F = _ctx(base)
            cms_mod.drupal_installer_check(ctx, base, "drupal",
                                           {"version": "11.4.13"})
            self.assertEqual(list(F.items), [])
        finally:
            srv.shutdown()

    def test_non_drupal_never_probed(self):
        srv, base = _serve(_make_drupal_handler())
        try:
            ctx, F = _ctx(base)
            cms_mod.drupal_installer_check(ctx, base, "wordpress",
                                           {"version": "6.0"})
            self.assertEqual(list(F.items), [])
        finally:
            srv.shutdown()

    def test_installer_404_no_finding(self):
        routes = {"/": (_DRUPAL_HOME, "text/html")}

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_GET(self):
                path = urllib.parse.urlsplit(self.path).path
                if path in routes:
                    body, ctype = routes[path]
                    data = body.encode()
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "9")
                    self.end_headers()
                    self.wfile.write(b"not found")
        srv, base = _serve(H)
        try:
            ctx, F = _ctx(base)
            cms_mod.drupal_installer_check(ctx, base, "drupal",
                                           {"version": "11.4.13"})
            self.assertEqual(list(F.items), [])
        finally:
            srv.shutdown()

    def test_full_cms_scan_wires_it(self):
        # End-to-end through cms_scan: homepage detection + version
        # from the generator tag + the installer probe.
        srv, base = _serve(_make_drupal_handler())
        try:
            ctx, F = _ctx(base)
            summary = cms_mod.cms_scan(ctx, base)
            self.assertEqual(summary["cms"], "drupal")
            self.assertEqual(summary["version"]["version"], "11.4.13")
            hits = [f for f in F.items
                    if "CVE-2026-136716" in f["title"]]
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["severity"], "Critical")
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
