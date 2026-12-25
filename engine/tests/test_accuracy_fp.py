"""Accuracy / false-positive regression tests.

Each test pins a false positive that the engine used to report as a
Confirmed finding (measured on the local test target + bait server):
strangers' cloud buckets derived from an IP host, the AWS docs example
key, deserialization by mere reflection, SQL/NoSQL errors already in
the baseline, XSS reflected into JSON/textarea, stored XSS by marker
text, open-redirect/host-header substring matches, ignored-parameter
NoSQL, welcome-everyone default credentials, and more.

Run:  PYTHONNOUSERSITE= python3 -m unittest tests.test_accuracy_fp -v
"""
import base64
import json
import os
import sys
import threading
import types
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                ".."))
from wscan import (api_scan, checks, checks2, checks5, cloud, cms, matrix,  # noqa
                   passive)
from wscan.client import Client  # noqa: E402
from wscan.core import Findings  # noqa: E402
from wscan.engine import Ctx, _verify_findings  # noqa: E402


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _send(h, code, body, ctype="text/html", extra=None):
    data = body.encode() if isinstance(body, str) else body
    h.send_response(code)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Length", str(len(data)))
    for k, v in (extra or {}).items():
        h.send_header(k, v)
    h.end_headers()
    if h.command != "HEAD":
        h.wfile.write(data)


def _ctx(base, opts=None):
    F = Findings()
    return Ctx(Client(), F, None, base, opts or {}, lambda m: None), F


def _handler(fn):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            fn(self, urllib.parse.urlsplit(self.path),
               dict(urllib.parse.parse_qsl(
                   urllib.parse.urlsplit(self.path).query)))

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            self._raw = self.rfile.read(n)
            fn(self, urllib.parse.urlsplit(self.path),
               dict(urllib.parse.parse_qsl(self._raw.decode(
                   errors="replace"))))

        def log_message(self, *a):
            pass
    return H


class TestCloudGuessing(unittest.TestCase):
    def test_ip_and_localhost_derive_no_buckets(self):
        self.assertEqual(cloud.candidate_bucket_names("127.0.0.1"), [])
        self.assertEqual(cloud.candidate_bucket_names("10.0.0.5"), [])
        self.assertEqual(cloud.candidate_bucket_names("localhost"), [])
        self.assertIn("example",
                      cloud.candidate_bucket_names("app.example.com"))

    def test_guessed_bucket_is_a_lead_referenced_is_confirmed(self):
        listing = ("<ListBucketResult><Contents><Key>a</Key></Contents>"
                   "</ListBucketResult>")
        ctx, F = _ctx("http://example.com/")
        cloud.check_cloud_buckets(ctx, ["acme"],
                                  fetcher=lambda u: (200, listing))
        self.assertEqual(len(F.items), 1)
        self.assertEqual(F.items[0]["confidence"],
                         "Needs manual confirmation")
        ctx2, F2 = _ctx("http://example.com/")
        cloud.check_cloud_references(
            ctx2, ["https://acme.s3.amazonaws.com/"],
            fetcher=lambda u: (200, listing))
        self.assertEqual(F2.items[0]["confidence"], "Confirmed")


class TestPassiveSecrets(unittest.TestCase):
    def _scan(self, body):
        ctx, F = _ctx("http://t/")
        passive.secrets_scan(
            ctx, [("http://t/app.js", types.SimpleNamespace(body=body))],
            [])
        return F.items

    def test_aws_docs_example_key_is_not_a_finding(self):
        self.assertEqual(
            self._scan("var API_KEY = 'AKIAIOSFODNN7EXAMPLE';"), [])

    def test_real_looking_key_masked_and_not_double_counted(self):
        items = self._scan("var API_KEY = 'AKIAZZZZ111122223333';")
        self.assertEqual(len(items), 1)
        self.assertNotIn("AKIAZZZZ111122223333", items[0]["proof"])

    def test_placeholder_credential_is_not_a_finding(self):
        self.assertEqual(
            self._scan("password = 'your-password-here-123'"), [])


class TestApiScanScopeAndControls(unittest.TestCase):
    def test_external_spec_server_stays_on_target(self):
        def fn(h, parts, qs):
            _send(h, 200, json.dumps({
                "openapi": "3.0.0",
                "servers": [{"url": "https://api.example.com/v1?k=1"}],
                "paths": {"/api/items": {"get": {"parameters": []}}}}),
                "application/json")
        _srv, base = _serve(_handler(fn))
        ctx, _F = _ctx(base)
        eps = api_scan.load_openapi(ctx, base + "/openapi.json")
        self.assertEqual(eps[0]["url"], base + "/api/items")

    def test_json_nosql_type_error_is_not_injection(self):
        def fn(h, parts, qs):
            try:
                obj = json.loads(h._raw or b"{}")
            except Exception:
                obj = {}
            if isinstance(obj.get("name"), dict):
                _send(h, 200, json.dumps(
                    {"error": "name must be a string, got object, "
                              "validation failed for field name"}),
                    "application/json")
            elif obj.get("name") == "wscan-no-match-7391":
                _send(h, 200, json.dumps({"rows": []}),
                      "application/json")
            else:
                _send(h, 200, json.dumps({"rows": ["Widget", "Gadget"]}),
                      "application/json")
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        api_scan.fuzz_endpoints(ctx, [{
            "method": "POST", "url": base + "/api/items", "params": [],
            "param_schemas": {}, "json_fields": ["name"],
            "field_schemas": {"name": {"type": "string"}}}])
        self.assertEqual([f for f in F.items
                          if "NoSQL" in f["title"]], [])

    def test_json_sqli_error_in_baseline_is_not_injection(self):
        def fn(h, parts, qs):
            _send(h, 200, json.dumps(
                {"error": "sqlite3.OperationalError: always broken"}),
                "application/json")
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        api_scan.fuzz_endpoints(ctx, [{
            "method": "POST", "url": base + "/api/items", "params": [],
            "param_schemas": {}, "json_fields": ["name"],
            "field_schemas": {"name": {"type": "string"}}}])
        self.assertEqual(F.items, [])


class TestSqliBaseline(unittest.TestCase):
    def test_error_already_in_baseline_is_not_sqli(self):
        def fn(h, parts, qs):
            _send(h, 200, "<html><body>Database error: "
                          "sqlite3.OperationalError (docs page)"
                          "</body></html>")
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        checks.sqli_url(ctx, base + "/search?q=test")
        self.assertEqual([f for f in F.items
                          if "error-based" in f["title"]], [])

    def test_different_error_than_baseline_is_sqli(self):
        # Numeric field: clean baseline errors too ("no such column"),
        # injection errors differently ("unrecognized token"). Same
        # pattern text, different context = real SQLi (admin/users).
        def fn(h, parts, qs):
            q = qs.get("id", "")
            if "'" in q:
                _send(h, 200, "<html><body>Error: "
                              "sqlite3.OperationalError: unrecognized "
                              "token: \"'\"</body></html>")
            elif q.isdigit():
                _send(h, 200, "<html><body><h1>Widget</h1></body></html>")
            else:
                _send(h, 200, "<html><body>Error: "
                              "sqlite3.OperationalError: no such "
                              f"column: {q}</body></html>")
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        checks.sqli_url(ctx, base + "/admin/users?id=1")
        self.assertTrue(any("error-based" in f["title"]
                            for f in F.items))

    def test_boolean_second_pair_must_agree(self):
        def fn(h, parts, qs):
            q = qs.get("id", "")
            if q == "1" or "'1'='1" in q:
                _send(h, 200, "<html><body><h1>Widget</h1>"
                              "<p>Boolean product viewer page</p>"
                              "</body></html>")
            else:
                _send(h, 200, "<html><body><h1>not found</h1>"
                              "<p>Boolean product viewer page</p>"
                              "</body></html>")
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        checks.sqli_url(ctx, base + "/blindbool?id=1")
        hits = [f for f in F.items if "boolean" in f["title"]]
        self.assertEqual(len(hits), 1)
        # 2=2 did not behave like 1=1: a wobble, not proof.
        self.assertEqual(hits[0]["confidence"],
                         "Needs manual confirmation")


class TestXssContexts(unittest.TestCase):
    def test_json_and_textarea_reflection_are_not_xss(self):
        def fn(h, parts, qs):
            q = qs.get("q", "")
            if parts.path == "/json":
                _send(h, 200, json.dumps({"q": q}), "application/json")
            elif parts.path == "/ta":
                _send(h, 200, f"<html><body><textarea>{q}</textarea>"
                              "</body></html>")
            else:
                _send(h, 200, f"<html><body><p>{q}</p></body></html>")
        _srv, base = _serve(_handler(fn))
        for path, want in (("/json", 0), ("/ta", 0), ("/html", 1)):
            ctx, F = _ctx(base)
            checks.xss_url(ctx, base + path + "?q=hello")
            self.assertEqual(len(F.items), want, path)
            if want:
                self.assertEqual(F.items[0]["confidence"], "Confirmed")

    def test_stored_encoded_comment_is_not_stored_xss(self):
        import html as _html
        stored = []

        def fn(h, parts, qs):
            if h.command == "POST":
                stored.append(qs.get("text", ""))
                _send(h, 200, "<html><body>posted</body></html>")
            else:
                items = "".join(f"<div>{_html.escape(c)}</div>"
                                for c in stored)
                _send(h, 200, "<html><body><script src='/app.js'>"
                              f"</script>{items}</body></html>")
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        ctx.oob = types.SimpleNamespace(
            new_token=lambda: "tok123",
            url=lambda tok: f"http://127.0.0.1:9/{tok}")
        form = {"action": "/comment", "method": "POST", "enctype": "",
                "inputs": [{"name": "text", "type": "text", "value": ""}]}
        checks.forms_check(ctx, base + "/comment", form,
                           [base + "/comment"])
        self.assertEqual([f for f in F.items
                          if "stored" in f["title"]], [])


class TestRedirectHostCors(unittest.TestCase):
    def test_redirect_substring_is_not_open_redirect(self):
        def fn(h, parts, qs):
            if parts.path == "/safe":
                _send(h, 302, "", extra={
                    "Location": "/login?next=https://example.org/x"})
            else:
                _send(h, 302, "", extra={
                    "Location": qs.get("next", "/")})
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        checks.redirect_url(ctx, base + "/safe?next=/home")
        self.assertEqual(F.items, [])
        ctx2, F2 = _ctx(base)
        checks.redirect_url(ctx2, base + "/go?next=/home")
        self.assertEqual(len(F2.items), 1)

    def test_host_header_text_only_is_a_lead(self):
        def fn(h, parts, qs):
            host = h.headers.get("Host", "")
            if parts.path == "/link":
                _send(h, 200, f'<html><body><a href="http://{host}/reset">'
                              "reset</a></body></html>")
            else:
                _send(h, 200, f"<html><body>you asked for {host}"
                              "</body></html>")
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        checks.host_header_check(ctx, base + "/text")
        self.assertEqual(F.items[0]["confidence"],
                         "Needs manual confirmation")
        ctx2, F2 = _ctx(base)
        checks.host_header_check(ctx2, base + "/link")
        self.assertEqual(F2.items[0]["confidence"], "Confirmed")
        self.assertEqual(F2.items[0]["severity"], "Medium")

    def test_cors_wildcard_credentials_is_low(self):
        def fn(h, parts, qs):
            _send(h, 200, "ok", extra={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true"})
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        checks.cors_check(ctx, base + "/")
        self.assertEqual(F.items[0]["severity"], "Low")


class TestSstiNosqlCredsDeser(unittest.TestCase):
    def test_ssti_needs_second_multiplication(self):
        def fn(h, parts, qs):
            q = qs.get("name", "")
            if "7331*7" in q:
                _send(h, 200, "<html><body>Hello 51317</body></html>")
            else:
                _send(h, 200, f"<html><body>Hello {q}</body></html>")
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        checks.ssti_url(ctx, base + "/render?name=guest")
        self.assertEqual(F.items[0]["confidence"],
                         "Needs manual confirmation")

    def test_nosql_ignored_parameter_is_not_a_finding(self):
        body = "<html><body>" + "product listing " * 30 + "</body></html>"

        def fn(h, parts, qs):
            _send(h, 200, body)
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        checks2.nosql_url(ctx, base + "/search?q=widget")
        self.assertEqual(F.items, [])

    def test_default_creds_welcome_everyone_is_not_a_finding(self):
        def fn(h, parts, qs):
            _send(h, 200, f"<html><body>Welcome {qs.get('user', '')}"
                          "</body></html>")
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        form = {"action": "/login", "method": "POST", "enctype": "",
                "inputs": [{"name": "user", "type": "text", "value": ""},
                           {"name": "pass", "type": "password",
                            "value": ""}]}
        checks2.default_creds_check(ctx, base + "/login", form)
        self.assertEqual(F.items, [])

    def test_deser_mere_reflection_is_not_deserialization(self):
        def fn(h, parts, qs):
            _send(h, 200, f"<html><body>nope: {qs.get('data', '')}"
                          "</body></html>")
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        checks5.deser_url(ctx, base + "/view?data=hello")
        self.assertEqual(F.items, [])


class TestValidatorsJwtVerify(unittest.TestCase):
    def test_sensitive_file_validators_reject_spa_shell(self):
        shell = types.SimpleNamespace(
            body="<html><body><div id=app></div></body></html>",
            header=lambda k, d="": "text/html")
        for path in ("/.git/config", "/web.config", "/Dockerfile",
                     "/actuator/env", "/composer.json"):
            self.assertFalse(checks.CONTENT_VALIDATORS[path](shell), path)
        real = types.SimpleNamespace(
            body="[core]\n\trepositoryformatversion = 0\n",
            header=lambda k, d="": "text/plain")
        self.assertTrue(checks.CONTENT_VALIDATORS["/.git/config"](real))

    def test_jwt_alg_none_is_a_lead(self):
        def b64(o):
            return base64.urlsafe_b64encode(
                json.dumps(o).encode()).rstrip(b"=").decode()
        tok = f"{b64({'alg': 'none', 'typ': 'JWT'})}." \
              f"{b64({'sub': '1'})}."
        ctx, F = _ctx("http://t/")
        resp = types.SimpleNamespace(
            body=f"token {tok}", raw_headers=[], status=200,
            request_text="GET / HTTP/1.1\r\nHost: t\r\n\r\n")
        checks.jwt_check(ctx, [("http://t/", resp)])
        self.assertEqual(F.items[0]["confidence"],
                         "Needs manual confirmation")

    def test_replay_failure_downgrades_confidence(self):
        def fn(h, parts, qs):
            _send(h, 404, "gone")
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        item = {"title": "SQL Injection (error-based)",
                "url": base + "/x?id=1", "confidence": "Confirmed",
                "status_code": 200, "proof": "DB error sqlite3error",
                "response_snippet": "sqlite3error happened",
                "request": "GET /x?id=1 HTTP/1.1\r\nHost: t\r\n\r\n"}
        _verify_findings(ctx, [item])
        self.assertTrue(item["fp_suspect"])
        self.assertNotEqual(item["confidence"], "Confirmed")


class TestCmsSoft404(unittest.TestCase):
    def test_soft404_site_has_no_cms_findings(self):
        def fn(h, parts, qs):
            _send(h, 200, "<html><body><h1>Oops! Page not found</h1>"
                          "</body></html>")
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        out = cms.cms_scan(ctx, base)
        self.assertEqual(out["cms"], "")
        self.assertEqual(F.items, [])


class TestMatrixSoft404(unittest.TestCase):
    def test_admin_path_soft404_is_not_restricted_content(self):
        def fn(h, parts, qs):
            _send(h, 200, "<html><body><h1>Oops! Page not found</h1>"
                          "<p>The page you requested does not exist "
                          "on this server.</p><nav>Home | Products | "
                          "About | Contact</nav></body></html>")
        _srv, base = _serve(_handler(fn))
        ctx, F = _ctx(base)
        primary = ctx.client.fetch(base + "/admin")
        matrix.build(ctx, [(base + "/admin", primary)])
        self.assertEqual(F.items, [])


if __name__ == "__main__":
    unittest.main()
