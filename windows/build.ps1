# Reconix Windows native app — one-command build (run on the Windows laptop).
#
#   powershell -ExecutionPolicy Bypass -File build.ps1
#
# Needs: .NET 8 SDK (https://dotnet.microsoft.com/download) and this repo
# checked out next to the webscan engine folder, OR pass -EngineDir.
# Output: dist\Reconix\Reconix.exe (+ engine\ + python\ if embed present)
param(
    [string]$EngineDir = "",
    [string]$PythonEmbedZip = ""
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Dist = Join-Path $Root "dist\Reconix"

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    Write-Host "dotnet SDK not found. Install .NET 8 SDK first:" -ForegroundColor Red
    Write-Host "  winget install Microsoft.DotNet.SDK.8"
    exit 1
}

if (-not $EngineDir) {
    $candidates = @(
        (Join-Path $Root "..\webscan"),
        (Join-Path $Root "engine\webscan")
    )
    $EngineDir = $candidates | Where-Object {
        Test-Path (Join-Path $_ "webscan.py")
    } | Select-Object -First 1
}
if (-not $EngineDir -or -not (Test-Path (Join-Path $EngineDir "webscan.py"))) {
    Write-Host "Reconix engine (webscan.py) not found. Pass -EngineDir <path>." -ForegroundColor Red
    exit 1
}
$EngineDir = (Resolve-Path $EngineDir).Path
Write-Host "Engine: $EngineDir"

Write-Host "Publishing WPF app (Release, win-x64)..."
dotnet publish (Join-Path $Root "src\Reconix.Desktop\Reconix.Desktop.csproj") `
    -c Release -r win-x64 --self-contained false -o $Dist
if ($LASTEXITCODE -ne 0) { Write-Host "dotnet publish FAILED" -ForegroundColor Red; exit 1 }

# Engine payload: bridge + webscan engine, no server, no localhost.
$EngineOut = Join-Path $Dist "engine"
New-Item -ItemType Directory -Force -Path $EngineOut | Out-Null
Copy-Item (Join-Path $Root "engine\bridge.py") $EngineOut -Force
$WebscanOut = Join-Path $EngineOut "webscan"
New-Item -ItemType Directory -Force -Path $WebscanOut | Out-Null
Copy-Item (Join-Path $EngineDir "webscan.py") $WebscanOut -Force
Copy-Item (Join-Path $EngineDir "wscan") $WebscanOut -Recurse -Force
if (Test-Path (Join-Path $EngineDir "rules")) {
    Copy-Item (Join-Path $EngineDir "rules") $WebscanOut -Recurse -Force
}
# Drop caches that should not ship.
Get-ChildItem $WebscanOut -Recurse -Directory -Filter "__pycache__" |
    Remove-Item -Recurse -Force

# Embedded Python (optional but recommended): pass the official embeddable
# zip, e.g. -PythonEmbedZip C:\Downloads\python-3.12.x-embed-amd64.zip
# Without it the app falls back to a system "python" on PATH.
if ($PythonEmbedZip) {
    $PyOut = Join-Path $Dist "python"
    New-Item -ItemType Directory -Force -Path $PyOut | Out-Null
    Expand-Archive -Path $PythonEmbedZip -DestinationPath $PyOut -Force
    Write-Host "Embedded Python installed to $PyOut"
} else {
    Write-Host "No -PythonEmbedZip given: app will use system python on PATH." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "DONE: $Dist\Reconix.exe" -ForegroundColor Green
Write-Host "Double-click it. No browser, no localhost, no port."
