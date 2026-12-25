# Reconix Windows v1.0 — native desktop app

Actual native Windows app (C# · WPF · .NET 8, native XAML UI).
**No browser, no localhost, no network port** — the Python engine
(4.9, accuracy round included) runs inside the app as a child
process over a stdin/stdout JSON pipe. No AI.

## Download

`Reconix-Setup.exe` — **61,275,737 bytes** (~58 MB), SHA-256:

```
cc85c715bef8774db29bb06ff96d82789ef884a727a3b461f3a4c1b912c8378f
```

Self-contained: .NET runtime + embedded Python + engine are inside,
nothing else to install. The setup is unsigned, so Windows
SmartScreen warns on first run (More info -> Run anyway).

## What's inside

- Exact dashboard: ring severity cards, five stat cards, Target
  Information, Top Vulnerabilities — real data only.
- History per domain: click a domain to see its latest-scan
  dashboard; click a scan to see that scan's dashboard, full result
  and report export.
- Android-parity features: login/auth scan, session cookies, proxy,
  custom headers, exports (HTML/PDF/DOCX/Excel/HAR/JSON/CSV), login
  recorder, domain scan, VAPT mode, retest (Verify Fix), scan diff,
  Jira/GitHub ticketing (token per-send, never saved), Nuclei/ZAP,
  settings, custom checks, rules, 403 tester, repeater.
- Live scan log with pause/resume, finding detail panel, purple
  radar-ring logo everywhere.
- Engine accuracy round: proof/negative-control false-positive fixes
  (measured: planted classes 27/27, proven false positives 8 -> 0).

Built by xdynamo25. Authorized security testing only.
