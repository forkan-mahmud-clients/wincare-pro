; WinCare Pro installer (Inno Setup 6)
; Free for everyone — no license/activation. Upgrade-in-place:
; user data lives in %LOCALAPPDATA%\WinCarePro and is NEVER touched
; by install, upgrade or uninstall.

#define AppName "WinCare Pro"
#define AppVersion "0.2.1"
#define AppPublisher "Forkan Mahmud"
#define AppExe "WinCare Pro.exe"

[Setup]
AppId={{8F3A2C41-6B7D-4E19-9A52-1C0FFEE00001}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL=https://www.forkanmahmud.com/
DefaultDirName={autopf}\WinCare Pro
DefaultGroupName=WinCare Pro
DisableProgramGroupPage=yes
OutputDir=..\release
OutputBaseFilename=WinCare Pro {#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
; Same AppId every release = upgrade-in-place, settings/data preserved.
UsePreviousAppDir=yes
UsePreviousTasks=yes
CloseApplications=yes
; Restart WinCare after an update closes it, so Mobile Control
; (remote_was_on) comes back and the phone reconnects by itself.
RestartApplications=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "firewall"; Description: "Allow Mobile Control on home Wi-Fi (Private network only)"; GroupDescription: "Mobile Control:"

[Files]
Source: "..\dist\WinCare Pro\{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\WinCare Pro\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\WinCare Pro"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\WinCare Pro"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
; Firewall: Private profile + LocalSubnet only, for the paired-phone server.
Filename: "netsh"; Parameters: "advfirewall firewall add rule name=""WinCare Pro Mobile Control"" dir=in action=allow protocol=TCP localport=8765 profile=private remoteip=localsubnet program=""{app}\{#AppExe}"""; Flags: runhidden; Tasks: firewall; StatusMsg: "Setting up Mobile Control firewall rule..."
Filename: "{app}\{#AppExe}"; Parameters: "--register-remote-task-if-wanted"; Flags: runhidden waituntilterminated; StatusMsg: "Setting up Mobile Control Administrator mode (phone touch in installer windows)..."
Filename: "{app}\{#AppExe}"; Parameters: "--remote-watchdog"; Flags: nowait runhidden; StatusMsg: "Restoring Mobile Control background service..."
Filename: "{app}\{#AppExe}"; Description: "Launch WinCare Pro"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=""WinCare Pro Mobile Control"""; Flags: runhidden; RunOnceId: "RemoveFirewallRule"
Filename: "reg"; Parameters: "delete ""HKCU\Software\Microsoft\Windows\CurrentVersion\Run"" /v ""WinCare Pro Mobile Control"" /f"; Flags: runhidden; RunOnceId: "RemoveMobileControlAutostart"
Filename: "schtasks"; Parameters: "/delete /tn ""WinCare Pro Mobile Control (Admin)"" /f"; Flags: runhidden; RunOnceId: "RemoveMobileControlAdminTask"

; NOTE: No [UninstallDelete] for %LOCALAPPDATA%\WinCarePro on purpose —
; settings, pairing, quarantine and logs survive uninstall/reinstall.
