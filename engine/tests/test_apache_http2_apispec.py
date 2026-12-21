"""Tests for the 4.5 weekly-improvement checks: Apache HTTP/2 RCE
exposure (CVE-2026-119618) in wscan/recon.py and secrets in public
OpenAPI/Swagger specs in wscan/checks5.py.

No live external scans: both checks run against localhost stub servers,
exactly like the existing tests. Run:  python3 -m unittest discover -s tests -v
"""
import json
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
from wscan import checks5 as checks5_mod  # noqa: E402
from wscan import recon as recon_mod  # noqa: E402
from wscan.client import Client  # noqa: E402
from wscan.core import Findings  # noqa: E402
from wscan.engine import Ctx  # noqa: E402

# A fake-but-well-formed AWS key id for fixtures. ZZZZ/1111/2222/3333
# is not a real credential; it only exercises the AKIA pattern.
FAKE_AKIA = "AKIAZZZZ111122223333"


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


def _make_apache_handler(server_header, offer_h2c):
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
            _raw(self, 200, "<html><body>ok</body></html>",
                 extra={"Server": server_header})
    return H


def _fingerprint_for(base):
    resp = Client().fetch(base)
    assert resp.status == 200, f"fixture fetch failed: {resp.status}"
    return recon_mod.fingerprint(resp, [(base, resp)])


# ======================================================= Apache HTTP/2 RCE

class TestApacheVersionParsing(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(
            recon_mod.parse_apache_version("Apache/2.4.63"),
            (2, 4, 63))
        self.assertEqual(
            recon_mod.parse_apache_version("Apache/2.4.63 (Debian)"),
            (2, 4, 63))
        self.assertEqual(
            recon_mod.parse_apache_version(
                "Apache/2.4.70 OpenSSL/1.1.1k"), (2, 4, 70))
        self.assertIsNone(recon_mod.parse_apache_version("nginx/1.18.0"))
        self.assertIsNone(recon_mod.parse_apache_version(""))
        self.assertIsNone(recon_mod.parse_apache_version("Apache"))

    def test_range_boundaries(self):
        low, high = recon_mod._APACHE_HTTP2_RANGE
        self.assertTrue(recon_mod._version_in_range((2, 4, 55), low, high))
        self.assertTrue(recon_mod._version_in_range((2, 4, 70), low, high))
        self.assertTrue(recon_mod._version_in_range((2, 4, 63), low, high))
        self.assertFalse(recon_mod._version_in_range((2, 4, 54), low, high))
        self.assertFalse(recon_mod._version_in_range((2, 4, 71), low, high))
        self.assertFalse(recon_mod._version_in_range((2, 5, 0), low, high))
        self.assertFalse(recon_mod._version_in_range(None, low, high))


class TestApacheHttp2Check(unittest.TestCase):
    def test_vulnerable_http(self):
        srv, base = _serve(_make_apache_handler("Apache/2.4.63", True))
        try:
            ctx, F = _ctx(base)
            fp = _fingerprint_for(base)
            self.assertIn("Apache/2.4.63", fp["tech"])
            recon_mod.apache_http2_rce_check(ctx, base, fp)
            # 2.4.63 is inside BOTH mod_http2 ranges (119618 + 137827)
            self.assertEqual(len(F.items), 2)
            f = F.items[0]
            self.assertEqual(f["severity"], "Critical")
            self.assertIn("CVE-2026-119618", f["title"])
            self.assertEqual(f["cwe"], "CWE-362")
            self.assertIn("2.4.63", f["proof"])
            self.assertIn("101", f["proof"])
        finally:
            srv.shutdown()

    def test_patched_version_no_finding(self):
        srv, base = _serve(_make_apache_handler("Apache/2.4.72", True))
        try:
            ctx, F = _ctx(base)
            recon_mod.apache_http2_rce_check(
                ctx, base, _fingerprint_for(base))
            self.assertEqual(len(F.items), 0)
        finally:
            srv.shutdown()

    def test_http2_off_no_finding(self):
        srv, base = _serve(_make_apache_handler("Apache/2.4.63", False))
        try:
            ctx, F = _ctx(base)
            recon_mod.apache_http2_rce_check(
                ctx, base, _fingerprint_for(base))
            self.assertEqual(len(F.items), 0)
        finally:
            srv.shutdown()

    def test_no_version_no_finding(self):
        srv, base = _serve(_make_apache_handler("nginx/1.18.0", True))
        try:
            ctx, F = _ctx(base)
            recon_mod.apache_http2_rce_check(
                ctx, base, _fingerprint_for(base))
            self.assertEqual(len(F.items), 0)
        finally:
            srv.shutdown()

    def test_h2c_probe(self):
        srv1, base1 = _serve(_make_apache_handler("Apache/2.4.63", True))
        srv2, base2 = _serve(_make_apache_handler("Apache/2.4.63", False))
        try:
            port1 = urllib.parse.urlsplit(base1).port
            port2 = urllib.parse.urlsplit(base2).port
            self.assertTrue(recon_mod.h2c_supported("127.0.0.1", port1))
            self.assertFalse(recon_mod.h2c_supported("127.0.0.1", port2))
        finally:
            srv1.shutdown()
            srv2.shutdown()

    def test_negotiated_alpn_plain_http_is_none(self):
        srv, base = _serve(_make_apache_handler("Apache/2.4.63", False))
        try:
            port = urllib.parse.urlsplit(base).port
            self.assertIsNone(recon_mod.negotiated_alpn("127.0.0.1", port))
        finally:
            srv.shutdown()


def _make_tls_server(alpn_protocols):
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
        ("127.0.0.1", 0), _make_apache_handler("Apache/2.4.63", False))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols(list(alpn_protocols))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class TestApacheHttp2Tls(unittest.TestCase):
    def test_alpn_h2_and_full_check_over_https(self):
        srv = _make_tls_server(["h2"])
        if srv is None:
            self.skipTest("openssl unavailable — cannot build TLS fixture")
        try:
            port = srv.server_address[1]
            self.assertEqual(
                recon_mod.negotiated_alpn("127.0.0.1", port), "h2")
            base = f"https://127.0.0.1:{port}/"
            ctx, F = _ctx(base)
            recon_mod.apache_http2_rce_check(
                ctx, base, _fingerprint_for(base))
            self.assertEqual(len(F.items), 2)
            self.assertIn("CVE-2026-119618", F.items[0]["title"])
            self.assertIn("h2", F.items[0]["proof"])
        finally:
            srv.shutdown()

    def test_alpn_http11_only_no_finding(self):
        srv = _make_tls_server(["http/1.1"])
        if srv is None:
            self.skipTest("openssl unavailable — cannot build TLS fixture")
        try:
            port = srv.server_address[1]
            self.assertEqual(
                recon_mod.negotiated_alpn("127.0.0.1", port), "http/1.1")
            base = f"https://127.0.0.1:{port}/"
            ctx, F = _ctx(base)
            recon_mod.apache_http2_rce_check(
                ctx, base, _fingerprint_for(base))
            self.assertEqual(len(F.items), 0)
        finally:
            srv.shutdown()


# ===================================================== API spec secret scan

_SPEC_WITH_KEY = json.dumps({
    "openapi": "3.0.1",
    "info": {"title": "Shop API", "version": "1.0.0"},
    "servers": [{"url": "https://api.example.com/v1?api_key=" + FAKE_AKIA}],
    "paths": {},
})
_SPEC_CLEAN = json.dumps({
    "swagger": "2.0",
    "info": {"title": "Clean API", "version": "1.0.0"},
    "paths": {},
})
_SPEC_PLACEHOLDER = json.dumps({
    "openapi": "3.0.1",
    "info": {"title": "Docs API", "version": "1.0.0"},
    "paths": {"/x": {"get": {"parameters": [{
        "name": "key", "in": "query",
        "example": "AKIAIOSFODNN7EXAMPLE"}]}}},
})


def _make_spec_handler(routes):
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


class TestApiSpecSecrets(unittest.TestCase):
    def test_secret_in_openapi_spec(self):
        routes = {"/openapi.json": (_SPEC_WITH_KEY, "application/json")}
        srv, base = _serve(_make_spec_handler(routes))
        try:
            ctx, F = _ctx(base)
            checks5_mod.apispec_check(ctx, base)
            self.assertEqual(len(F.items), 1)
            f = F.items[0]
            self.assertIn("API Spec", f["title"])
            self.assertIn("AWS access key ID", f["title"])
            self.assertEqual(f["cwe"], "CWE-798")
            # Masked everywhere: the full key must not appear anywhere
            # in the finding, including proof and param.
            self.assertNotIn(FAKE_AKIA, json.dumps(f))
            self.assertIn("AKIA", f["proof"])
            self.assertIn("3333", f["proof"])
        finally:
            srv.shutdown()

    def test_clean_spec_no_finding(self):
        routes = {"/swagger.json": (_SPEC_CLEAN, "application/json")}
        srv, base = _serve(_make_spec_handler(routes))
        try:
            ctx, F = _ctx(base)
            checks5_mod.apispec_check(ctx, base)
            self.assertEqual(len(F.items), 0)
        finally:
            srv.shutdown()

    def test_non_spec_json_no_finding(self):
        routes = {"/api-docs": ('{"status": "ok"}', "application/json")}
        srv, base = _serve(_make_spec_handler(routes))
        try:
            ctx, F = _ctx(base)
            checks5_mod.apispec_check(ctx, base)
            self.assertEqual(len(F.items), 0)
        finally:
            srv.shutdown()

    def test_placeholder_secret_no_finding(self):
        routes = {"/v3/api-docs": (_SPEC_PLACEHOLDER, "application/json")}
        srv, base = _serve(_make_spec_handler(routes))
        try:
            ctx, F = _ctx(base)
            checks5_mod.apispec_check(ctx, base)
            self.assertEqual(len(F.items), 0)
        finally:
            srv.shutdown()

    def test_same_secret_in_two_specs_reported_once(self):
        routes = {
            "/openapi.json": (_SPEC_WITH_KEY, "application/json"),
            "/swagger.json": (_SPEC_WITH_KEY, "application/json"),
        }
        srv, base = _serve(_make_spec_handler(routes))
        try:
            ctx, F = _ctx(base)
            checks5_mod.apispec_check(ctx, base)
            self.assertEqual(len(F.items), 1)
        finally:
            srv.shutdown()

    def test_no_spec_paths_no_finding(self):
        srv, base = _serve(_make_spec_handler({}))
        try:
            ctx, F = _ctx(base)
            checks5_mod.apispec_check(ctx, base)
            self.assertEqual(len(F.items), 0)
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
