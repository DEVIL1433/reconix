; Reconix Windows native app — Inno Setup script.
; Clean GUI installer: no console/PowerShell window at any point.
; Build via make-installer.ps1 (publishes self-contained app +
; embedded Python + engine into dist\Reconix, then compiles this).
; NOTE: the setup exe is unsigned, so Windows SmartScreen will warn
; on first run ("More info" -> "Run anyway"). Code signing needs a
; paid certificate.

#define MyAppName "Reconix"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "xdynamo25"
#define MyAppExeName "Reconix.exe"

[Setup]
AppId={{8F3A2C41-6B7D-4E1A-9C55-5245434F4E49}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputDir=..\dist
OutputBaseFilename=Reconix-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#MyAppExeName}
SetupIconFile=..\assets\reconix.ico

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"

[Files]
; Self-contained publish output: Reconix.exe + .NET runtime +
; engine\ (bridge + webscan) + python\ (embedded Python).
; No separate .NET or Python install needed on the target machine.
Source: "..\dist\Reconix\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
; No IconFilename set: shortcuts (Start menu + desktop) automatically
; use Reconix.exe's embedded icon (assets\reconix.ico via csproj).
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch Reconix"; Flags: nowait postinstall skipifsilent
