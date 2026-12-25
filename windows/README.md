# Reconix — Windows Native App

Actual native Windows desktop app for Reconix. **No browser, no localhost,
no network port.** Design B "OpenHack Dark".

## Architecture (approved by Devil, 2026-12-26)

```
Reconix Desktop — C# · WPF · .NET 8 · Native XAML UI
  Dashboard · New Scan · Findings · Reports · History · Tools · Settings
        |
C# Application Controller
  Process Manager · JSON Parser · Scan Manager
        |
STDIN / STDOUT — JSON lines
  No HTTP · No localhost · No network port
        |
Reconix Python Engine 4.9   (existing webscan engine, unchanged)
        |
SQLite (scan history)        Embedded Python (bundled runtime)
```

No AI integration — Devil's order: "ai to nahi lagega to usko bhool jao."

## How it works

- The WPF app spawns `engine/bridge.py` as a child process per scan.
- It writes one JSON command to the child's stdin:
  `{"cmd":"scan","target":"https://…","profile":"full","options":{…}}`
- The bridge runs the real engine (`wscan.engine.run_scan`) and streams
  JSON lines back on stdout: `phase`, `progress` (pct), `finding`, `done`,
  `error`. Engine `print()` chatter is redirected to stderr so the pipe
  stays pure JSON.
- Stop = kill the child process. History is saved to SQLite at
  `%LOCALAPPDATA%\Reconix\reconix.db`.

## Build (on the Windows laptop — one command)

Needs .NET 8 SDK (`winget install Microsoft.DotNet.SDK.8`) and the webscan
engine folder next to this repo (or pass `-EngineDir`).

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

With bundled Python (recommended, so target machines need no Python):
download the official embeddable zip from python.org, then:

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1 -PythonEmbedZip C:\Downloads\python-3.12.x-embed-amd64.zip
```

Output: `dist\Reconix\Reconix.exe` with `engine\` (bridge + webscan) and
optional `python\` beside it. Double-click to run.

> Why not built on the VM: the VM is Linux and has no dotnet SDK; WPF
> Windows-target builds need Windows (or a Windows-targeting SDK setup).
> Source + bridge are tested on the VM; the exe build is the laptop step.

## Folder structure

```
reconix-windows-native/
  build.ps1                  one-command laptop build + packaging
  engine/bridge.py           stdin/stdout JSON bridge to the engine
  src/Reconix.Desktop/
    Reconix.Desktop.csproj   .NET 8 WPF project
    App.xaml                 Design B dark theme + control styles
    MainWindow.xaml          sidebar and every page
    MainWindow.xaml.cs       UI logic, scan lifecycle
    DashboardView.xaml       exact dashboard layout (ring severity
                             cards, stat cards, Target Information,
                             Top Vulnerabilities), reused in History
    EngineClient.cs          child-process manager + JSON pipe parser
    HistoryStore.cs          SQLite scan history
    Models.cs                Finding / ScanSummary / view model
  tests/test_bridge.py       bridge protocol + real local scan test
```

## Dashboard + History

- **Dashboard:** ring severity cards (Critical/High/Medium/Low), five
  stat cards (Scans Running/Waiting, Total Scans Conducted, Open
  Vulnerabilities, Total Targets), Target Information table and Top
  Vulnerabilities — all from real scan history, never demo numbers.
- **History:** one section per scanned domain. Clicking a domain shows
  the full dashboard for that domain's latest scan; clicking a scan
  shows that scan's dashboard, with its full result (findings table)
  and report export below it.

## Installer

`make-installer.ps1` builds `dist\Reconix-Setup.exe` (Inno Setup GUI
installer, self-contained .NET + embedded Python + engine — target
machine needs nothing installed). The setup exe is unsigned, so
Windows SmartScreen warns on first run (More info -> Run anyway).

## Features (Android parity round, 2026-12-26)

- **Exports:** HTML, PDF, DOCX, Excel (.xlsx), HAR, JSON, CSV. PDF/DOCX/
  Excel/HAR are produced by the engine exporters through the bridge.
  HAR holds finding requests only (page captures are not kept by the
  desktop app); credential headers are redacted in every export.
- **Scan modes:** VAPT (full profile, PDF report prompt on finish) and
  Domain scan (recon/extrecon profile).
- **Integrations on New Scan:** Nuclei (templates/severities/tags),
  OWASP ZAP API, HAR seed file, recorded login session + role,
  client/company names for reports.
- **Retest (Verify Fix)** on the Findings page; **scan diff** vs the
  previous scan of the same target and **load saved findings** on
  Reports (findings are now stored with each history row).
- **Tools page:** Repeater, 403 Access-Control Tester (authorization
  tick required), Nuclei status/template update.
- **Settings page:** non-secret defaults (company/client/proxy),
  login recorder (Chromium steps; password stripped, session values
  never shown), Jira/GitHub ticketing (token per-send only, never
  saved), custom checks editor, detection rules editor.
- Bridge commands: `scan`, `export`, `retest`, `diff`, `ticket`,
  `repeat`, `a403`, `custom_checks`, `rules`, `login_sessions`,
  `nuclei`, `ping`. One command per child process, JSON lines only.
- Known limits: login recording needs Playwright/Chromium on the
  machine; Nuclei/ZAP need those tools installed/running; ticketing
  needs Devil's own token at send time. No AI (Devil's order).

## Tests

```bash
python3 tests/test_bridge.py
```

Covers ping, bad input, export/diff/rules/custom-checks/login-session/nuclei/ticketing-error commands, repeater + retest against the local target, and a real quick scan of the local vulnerable
test target (`webscan/test_target.py`): findings, monotonic progress to
100%, and a `done` result must all arrive as JSON lines.

Built by xdynamo25.
