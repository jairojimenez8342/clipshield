; ClipShield Windows 11 Per-User Installer (Inno Setup 6+)
; Build after running scripts\package_release.ps1 so dist\ contains static-CRT binaries.

#define MyAppName "ClipShield"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "ClipShield Project"
#define MyAppURL "https://github.com/jairojimenez8342/clipshield"
#define MyAppExeName "clipshield_daemon.exe"

[Setup]
AppId={{8E9B7D1A-4B2C-4E12-A3E9-8F9D4F51B201}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
SetupIconFile=..\daemon\resources\clipshield.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
OutputDir=..\dist
OutputBaseFilename=ClipShield-{#MyAppVersion}-win-x64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "startup"; Description: "Start ClipShield automatically when signing in to Windows"; Flags: unchecked

[Files]
Source: "..\dist\clipshield_daemon.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\clipshield.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "ClipShield"; ValueData: """{app}\{#MyAppExeName}"""; Tasks: startup; Flags: uninsdeletevalue

[UninstallDelete]
Type: filesandordirs; Name: "{localappdata}\ClipShield\WebView2"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName} in the system tray"; Flags: nowait postinstall skipifsilent
