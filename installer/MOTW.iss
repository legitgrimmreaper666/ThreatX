; Inno Setup script for MOTW. Compile with make-installer.cmd (or open in Inno Setup and press F9).
#define AppName "MOTW"
; AppVersion is normally passed in by make-installer.cmd (from msix\package-identity.json).
#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
#define AppExe "MOTW.exe"

[Setup]
AppId={{6F3C2A51-9B7E-4D2A-8C1F-0E5D7A4B9C21}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=MOTW
VersionInfoVersion={#AppVersion}
VersionInfoDescription=MOTW - Mark of the Web viewer setup
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
; Installs for the current user only, so it never needs or mentions administrator rights.
PrivilegesRequired=lowest
OutputDir=..\Output
OutputBaseFilename=MOTW-Setup-{#AppVersion}
SetupIconFile=..\src\MOTW.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName} - Mark of the Web viewer
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
ChangesAssociations=yes
CloseApplications=yes

[Tasks]
Name: "contextmenu"; Description: "Add ""Display MOTW Info"" to the Explorer right-click menu"; GroupDescription: "Integration:"
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
Source: "..\MOTW.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"; Comment: "Mark-of-the-Web viewer"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
; Right-click entry on files
Root: HKA; Subkey: "Software\Classes\*\shell\MOTW"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Display MOTW Info"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\*\shell\MOTW"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#AppExe}"",0"; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\MOTW\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" ""%1"""; Tasks: contextmenu
; Right-click entry on folders
Root: HKA; Subkey: "Software\Classes\Directory\shell\MOTW"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Display MOTW Info"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Directory\shell\MOTW"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#AppExe}"",0"; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\MOTW\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" ""%1"""; Tasks: contextmenu

[Run]
Filename: "{app}\{#AppExe}"; Description: "Launch MOTW"; Flags: nowait postinstall skipifsilent
