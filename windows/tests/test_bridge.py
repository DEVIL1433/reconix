#!/usr/bin/env python3
"""Bridge protocol tests: ping, bad input, and a real quick scan of the
local vulnerable test target (webscan/test_target.py on 127.0.0.1:8899).

Run:  python3 tests/test_bridge.py
"""
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BRIDGE = os.path.join(ROOT, "engine", "bridge.py")
ENGINE = os.path.join(ROOT, "..", "webscan")


def run_bridge(payload, timeout=240):
    proc = subprocess.run(
        [sys.executable, BRIDGE], input=payload + "\n",
        capture_output=True, text=True, timeout=timeout)
    events = [json.loads(line) for line in proc.stdout.splitlines()
              if line.strip()]
    return proc.returncode, events


def test_ping():
    rc, events = run_bridge('{"cmd": "ping"}')
    assert rc == 0, events
    assert events[0]["type"] == "ready"
    assert events[1]["type"] == "pong"
    assert "quick" in events[1]["profiles"]
    print("ping OK", events[1]["profiles"])


def test_bad_input():
    rc, events = run_bridge("not json")
    assert events[-1]["type"] == "error", events
    rc, events = run_bridge('{"cmd": "scan", "target": "", "profile": "quick"}')
    assert events[-1]["type"] == "error", events
    rc, events = run_bridge(
        '{"cmd": "scan", "target": "http://127.0.0.1:9", "profile": "nope"}')
    assert events[-1]["type"] == "error", events
    print("bad input OK")


def test_scan_local_target():
    target = subprocess.Popen(
        [sys.executable, os.path.join(ENGINE, "test_target.py")],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        rc, events = run_bridge(json.dumps({
            "cmd": "scan", "target": "http://127.0.0.1:8899",
            "profile": "quick",
            "options": {"max_pages": 5, "max_depth": 1, "threads": 4}}))
    finally:
        target.terminate()
    types = [e["type"] for e in events]
    assert rc == 0, events[-3:]
    assert "finding" in types and "progress" in types, types
    done = events[-1]
    assert done["type"] == "done", done
    assert done["result"]["findings_total"] > 0, done
    pcts = [e["pct"] for e in events if e["type"] == "progress"]
    assert pcts == sorted(pcts) and pcts[-1] == 100, pcts
    print("scan OK:", done["result"])


def test_feature_commands():
    import tempfile
    data_dir = tempfile.mkdtemp(prefix="reconix-bridge-test-")
    result = {"target": "http://127.0.0.1:8899", "profile": "quick",
              "counts": {"High": 1}, "risk_score": 40,
              "findings": [{"severity": "High", "title": "SQL Injection",
                            "url": "http://127.0.0.1:8899/?id=1",
                            "detail": "d", "remediation": "fix",
                            "request": "GET /?id=1 HTTP/1.1\r\n"
                                       "Cookie: secret123\r\n\r\n"}]}
    for fmt in ("pdf", "docx", "xlsx", "har"):
        out = os.path.join(data_dir, "report." + fmt)
        rc, events = run_bridge(json.dumps(
            {"cmd": "export", "format": fmt, "result": result,
             "out_path": out, "data_dir": data_dir}))
        assert rc == 0 and events[-1]["type"] == "result", events
        blob = open(out, "rb").read()
        assert len(blob) > 100 and b"secret123" not in blob, fmt
    rc, events = run_bridge(json.dumps(
        {"cmd": "diff", "old": result,
         "new": {"target": result["target"], "findings": []},
         "data_dir": data_dir}))
    assert events[-1]["data"]["summary"]["fixed"] == 1, events
    rc, events = run_bridge(json.dumps(
        {"cmd": "rules", "action": "create", "data_dir": data_dir,
         "name": "Test Rule", "severity": "Low", "body": "debug",
         "detail": "x"}))
    assert events[-1]["data"]["ok"], events
    rc, events = run_bridge(json.dumps(
        {"cmd": "custom_checks", "action": "create",
         "data_dir": data_dir,
         "definition": {"name": "Marker",
                        "target": {"kind": "url_param", "param": "q"},
                        "payloads": ["<M123>"],
                        "proof_rule": {"type": "reflection"},
                        "severity": "Medium"}}))
    assert events[-1]["data"]["ok"], events
    rc, events = run_bridge(json.dumps(
        {"cmd": "login_sessions", "action": "list",
         "data_dir": data_dir}))
    assert events[-1]["data"]["sessions"] == [], events
    rc, events = run_bridge(json.dumps(
        {"cmd": "nuclei", "action": "status", "data_dir": data_dir}))
    assert "installed" in events[-1]["data"], events
    rc, events = run_bridge(json.dumps(
        {"cmd": "ticket", "provider": "github",
         "findings": result["findings"], "settings": {},
         "data_dir": data_dir}))
    assert events[-1]["type"] == "error", events  # missing repo/token
    print("feature commands OK")


def test_repeat_and_retest_local():
    target = subprocess.Popen(
        [sys.executable, os.path.join(ENGINE, "test_target.py")],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        rc, events = run_bridge(json.dumps(
            {"cmd": "repeat", "method": "GET",
             "url": "http://127.0.0.1:8899/"}))
        assert events[-1]["data"]["status"] == 200, events
        rc, events = run_bridge(json.dumps(
            {"cmd": "retest", "finding": {
                "title": "Sensitive File", "url": "http://127.0.0.1:8899/.env",
                "request": "GET /.env HTTP/1.1\r\nHost: x\r\n\r\n",
                "response_snippet": ""}}))
        assert events[-1]["data"]["verdict"], events
        print("repeat/retest OK", events[-1]["data"])
    finally:
        target.terminate()


if __name__ == "__main__":
    test_ping()
    test_bad_input()
    test_feature_commands()
    test_repeat_and_retest_local()
    test_scan_local_target()
    print("ALL BRIDGE TESTS PASS")
