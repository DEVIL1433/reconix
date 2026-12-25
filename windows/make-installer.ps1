# Reconix installer builder — run on the Windows laptop.
#
#   powershell -ExecutionPolicy Bypass -File make-installer.ps1
#
# Produces dist\Reconix-Setup.exe: a clean GUI installer (Inno Setup,
# no console window) carrying a self-contained app + embedded Python
# + engine, so the target machine needs no .NET runtime and no
# Python install. The setup exe is unsigned: SmartScreen will warn.
param(
    [string]$EngineDir = "",
    [string]$PythonVersion = "3.12.7"
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Dist = Join-Path $Root "dist\Reconix"

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    Write-Host "dotnet SDK not found: winget install Microsoft.DotNet.SDK.8" -ForegroundColor Red
    exit 1
}
if (-not $EngineDir) {
    $candidates = @((Join-Path $Root "..\webscan"),
                    (Join-Path $Root "engine\webscan"))
    $EngineDir = $candidates | Where-Object {
        Test-Path (Join-Path $_ "webscan.py") } | Select-Object -First 1
}
if (-not $EngineDir) {
    Write-Host "Engine not found. Pass -EngineDir <path>." -ForegroundColor Red
    exit 1
}
$EngineDir = (Resolve-Path $EngineDir).Path

# 1) Self-contained publish: .NET runtime travels with the app.
Write-Host "Publishing self-contained app..."
if (Test-Path $Dist) { Remove-Item $Dist -Recurse -Force }
dotnet publish (Join-Path $Root "src\Reconix.Desktop\Reconix.Desktop.csproj") `
    -c Release -r win-x64 --self-contained true -o $Dist
if ($LASTEXITCODE -ne 0) { Write-Host "publish FAILED" -ForegroundColor Red; exit 1 }

# 2) Engine payload.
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
Get-ChildItem $WebscanOut -Recurse -Directory -Filter "__pycache__" |
    Remove-Item -Recurse -Force

# 3) Embedded Python (official embeddable zip from python.org).
$ZipName = "python-$PythonVersion-embed-amd64.zip"
$ZipPath = Join-Path $Root "dist\$ZipName"
New-Item -ItemType Directory -Force -Path (Join-Path $Root "dist") | Out-Null
if (-not (Test-Path $ZipPath)) {
    $Url = "https://www.python.org/ftp/python/$PythonVersion/$ZipName"
    Write-Host "Downloading embedded Python: $Url"
    Invoke-WebRequest -Uri $Url -OutFile $ZipPath
}
$PyOut = Join-Path $Dist "python"
New-Item -ItemType Directory -Force -Path $PyOut | Out-Null
Expand-Archive -Path $ZipPath -DestinationPath $PyOut -Force
# Let the embedded interpreter see the engine folder next to it.
$Pth = Get-ChildItem $PyOut -Filter "python*._pth" | Select-Object -First 1
if ($Pth) {
    $lines = Get-Content $Pth.FullName
    if ($lines -notcontains "..\engine") {
        Add-Content $Pth.FullName "`n..\engine"
    }
}
Write-Host "Embedded Python $PythonVersion installed to $PyOut"

# 4) Inno Setup compiler (install if missing).
$Iscc = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $Iscc) {
    Write-Host "Installing Inno Setup via winget..."
    winget install --id JRSoftware.InnoSetup -e --silent `
        --accept-package-agreements --accept-source-agreements
    $Iscc = @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $Iscc) {
    Write-Host "ISCC.exe not found after install attempt." -ForegroundColor Red
    exit 1
}

# 5) Compile the installer.
& $Iscc (Join-Path $Root "installer\Reconix.iss")
if ($LASTEXITCODE -ne 0) { Write-Host "ISCC FAILED" -ForegroundColor Red; exit 1 }

$Setup = Join-Path $Root "dist\Reconix-Setup.exe"
$Size = [math]::Round((Get-Item $Setup).Length / 1MB, 1)
Write-Host ""
Write-Host "DONE: $Setup ($Size MB)" -ForegroundColor Green
Write-Host "Unsigned: SmartScreen will warn on other machines (More info -> Run anyway)."
