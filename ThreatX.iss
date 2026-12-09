; ThreatX installer - build with Inno Setup 6 (https://jrsoftware.org/isinfo.php)
; Normally run via scripts\build.ps1, which publishes the app first.

#define MyAppName "ThreatX"
#define MyAppVersion "1.1.1"
#define MyAppExe "ThreatX.exe"

[Setup]
AppId={{8F3C2A1E-5B7D-4C9A-9E21-7A4D3B2C1F00}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher=ThreatX
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputDir=Output
OutputBaseFilename=ThreatX-Setup-{#MyAppVersion}
SetupIconFile=..\src\ThreatX\Assets\threatx.ico
UninstallDisplayIcon={app}\{#MyAppExe}
UninstallDisplayName={#MyAppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
CloseApplications=force
RestartApplications=no

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
Source: "..\publish\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\extension\*"; DestDir: "{app}\BrowserExtension"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"
Name: "{autoprograms}\ThreatX browser extension folder"; Filename: "{app}\BrowserExtension"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"; Tasks: desktopicon

[Run]
; ThreatX registers its own sign-in task (Task Scheduler, highest privileges) the first time it runs.
Filename: "{app}\{#MyAppExe}"; Description: "Start ThreatX now"; Flags: nowait postinstall skipifsilent shellexec

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM {#MyAppExe}"; Flags: runhidden; RunOnceId: "KillThreatX"
Filename: "{app}\{#MyAppExe}"; Parameters: "--uninstall-cleanup"; Flags: runhidden waituntilterminated; RunOnceId: "ThreatXCleanup"

[UninstallDelete]
; Threat logs and backups in C:\ProgramData\ThreatX are kept on purpose. Delete that folder manually if you want them gone.
Type: filesandordirs; Name: "{app}"
