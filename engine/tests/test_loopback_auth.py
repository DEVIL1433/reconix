"""Automated tests for the 3.21 loopback API token auth (Android v1.5
fix, shared by desktop + Android since both serve the same app.py):

  * a token is minted on first run and kept in the app's private data
    directory (the settings table — never in the repo, never in git);
  * the token reaches the browser only by injection into the served
    HTML page — no API endpoint hands it out;
  * state-changing calls without (or with a wrong) token get 403,
    with the right token they get 200.

4.7.1 adds the download-token rule: a plain browser navigation
(link click, pasted URL, window.open) cannot send the X-Api-Key
header, so file-download routes also accept the same token as
?token=. The query token must NOT open JSON API routes or POSTs.

The tests run the real Handler against a throwaway database file by
pointing app.DB at a temp path; the real scans.db is never touched.
Run:  python3 -m unittest discover -s tests -v
"""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                ".."))
import app as app_mod  # noqa: E402


def _seed_result():
    """Minimal result the HTML report builder accepts (one finding,
    counts, target). Mirrors tests/test_integration_40.py helpers."""
    finding = {"severity": "High", "confidence": "Confirmed",
               "title": "SQL Injection", "cwe": "", "url": "http://example.test/?q=1",
               "param": "q", "detail": "d", "proof": "p",
               "remediation": "r", "payload": ""}
    return {"target": "http://example.test", "profile": "full",
            "pages": 1, "forms": 0, "findings": [finding],
            "counts": {"Critical": 0, "High": 1, "Medium": 0, "Low": 0,
                       "Info": 0},
            "recon": {}, "sitemap": {}, "extrecon": {},
            "permission_matrix": [], "browser": {}, "screenshots": [],
            "report_meta": {}, "risk_score": 15, "risk_grade": "Low risk",
            "groups": [], "coverage": {}, "ai": {"enabled": False},
            "ai_narrative": "", "suppressed_findings": [],
            "duration_s": 1.0, "stopped": False,
            "finished_at": "2026-11-02 00:00:00",
            "cms": {"cms": "", "confidence": "", "advisories": []},
            "nuclei": {"available": False, "note": None, "matches": [],
                       "command": []},
            "cve_advisories": {"advisories": []}}


def _req(base, path, method="GET", body=None, token=None):
    req = urllib.request.Request(base + path, method=method,
                                 data=(json.dumps(body).encode()
                                       if body is not None else None))
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if token is not None:
        req.add_header("X-Api-Key", token)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


class TestLoopbackAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_db = app_mod.DB
        fd, cls._tmp = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        app_mod.DB = cls._tmp
        # First run: mint the token, exactly like main() does.
        cls.token = app_mod.ensure_api_token()
        # Seed one done scan so the report-download routes have a
        # real row to render.
        res = _seed_result()
        conn = sqlite3.connect(cls._tmp)
        conn.execute("INSERT INTO scans VALUES (?,?,?,?,?,?,?,?)",
                     ("scan00000001", res["target"], "2026-11-02 00:00:00",
                      res["finished_at"], "done", json.dumps(res), "",
                      "{}"))
        conn.commit()
        conn.close()
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), app_mod.Handler)
        threading.Thread(target=cls.srv.serve_forever,
                         daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        app_mod.DB = cls._orig_db
        os.unlink(cls._tmp)

    def test_token_minted_and_stable(self):
        self.assertTrue(len(self.token) >= 32)
        self.assertEqual(app_mod.ensure_api_token(), self.token)
        self.assertEqual(app_mod.get_setting("api_token"), self.token)

    def test_post_without_token_403(self):
        code, _ = _req(self.base, "/api/projects", "POST",
                       {"name": "x", "client": "y"})
        self.assertEqual(code, 403)

    def test_post_wrong_token_403(self):
        code, _ = _req(self.base, "/api/projects", "POST",
                       {"name": "x", "client": "y"}, token="wrong-token")
        self.assertEqual(code, 403)

    def test_post_with_token_200(self):
        code, body = _req(self.base, "/api/projects", "POST",
                          {"name": "auth-test", "client": "t"},
                          token=self.token)
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(body).get("ok"))

    def test_delete_without_token_403(self):
        code, _ = _req(self.base, "/api/scans", "DELETE",
                       token=None)
        self.assertEqual(code, 403)

    def test_get_without_token_401(self):
        code, _ = _req(self.base, "/api/scans")
        self.assertEqual(code, 401)

    def test_get_with_token_200(self):
        code, _ = _req(self.base, "/api/scans", token=self.token)
        self.assertEqual(code, 200)

    def test_token_injected_into_html_only(self):
        code, body = _req(self.base, "/")
        self.assertEqual(code, 200)
        self.assertIn("localStorage.setItem('wscan_token'", body)
        self.assertIn(self.token, body)
        # No endpoint hands the token out: settings has no GET route.
        code, _ = _req(self.base, "/api/settings", token=self.token)
        self.assertEqual(code, 404)

    def test_blank_token_setting_ignored(self):
        code, _ = _req(self.base, "/api/settings", "POST",
                       {"api_token": "   "}, token=self.token)
        self.assertEqual(code, 200)
        self.assertEqual(app_mod.get_setting("api_token"), self.token)
        # Still locked: a no-token POST must stay 403.
        code, _ = _req(self.base, "/api/projects", "POST",
                       {"name": "x", "client": "y"})
        self.assertEqual(code, 403)

    # ------------------------------------------------ 4.7.1 download token
    def test_report_html_query_token_200(self):
        code, body = _req(
            self.base,
            "/api/scans/scan00000001/report.html?token=" + self.token)
        self.assertEqual(code, 200)
        self.assertIn("SQL Injection", body)

    def test_report_html_wrong_query_token_401(self):
        code, _ = _req(
            self.base,
            "/api/scans/scan00000001/report.html?token=wrong-token")
        self.assertEqual(code, 401)

    def test_report_html_no_token_401(self):
        code, body = _req(self.base, "/api/scans/scan00000001/report.html")
        self.assertEqual(code, 401)
        self.assertIn("API token required", body)

    def test_report_html_header_token_200(self):
        code, body = _req(self.base, "/api/scans/scan00000001/report.html",
                          token=self.token)
        self.assertEqual(code, 200)
        self.assertIn("SQL Injection", body)

    def test_query_token_does_not_open_json_api(self):
        code, _ = _req(self.base, "/api/scans?token=" + self.token)
        self.assertEqual(code, 401)

    def test_query_token_does_not_authorize_post(self):
        code, _ = _req(self.base, "/api/projects?token=" + self.token,
                       "POST", {"name": "x", "client": "y"})
        self.assertEqual(code, 403)

    def test_download_hrefs_carry_token(self):
        code, body = _req(self.base, "/")
        self.assertEqual(code, 200)
        self.assertIn("?token='+encodeURIComponent(localStorage.getItem("
                      "'wscan_token')", body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
