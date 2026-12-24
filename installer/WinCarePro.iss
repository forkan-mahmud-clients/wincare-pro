; WinCare Pro installer (Inno Setup 6)
; Free for everyone — no license/activation. Upgrade-in-place:
; user data lives in %LOCALAPPDATA%\WinCarePro and is NEVER touched
; by install, upgrade or uninstall.

#define AppName "WinCare Pro"
#define AppVersion "0.3.5"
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
; Firewall (0.2.2): refresh rules for the CURRENT exe path every
; install (delete + add, so no stale-path duplicates). TCP = remote,
; UDP = broadcast discovery (phone finds PC with no IP). Private AND
; Public profiles, LocalSubnet only: home Wi-Fi is often classified
; Public by Windows, and a Private-only rule silently blocked the
; phone while Mobile Control looked ON.
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=""WinCare Pro Mobile Control"""; Flags: runhidden waituntilterminated; Tasks: firewall; StatusMsg: "Refreshing Mobile Control firewall rules..."
Filename: "netsh"; Parameters: "advfirewall firewall add rule name=""WinCare Pro Mobile Control"" dir=in action=allow protocol=TCP localport=8765 profile=private,public remoteip=localsubnet program=""{app}\{#AppExe}"""; Flags: runhidden waituntilterminated; Tasks: firewall; StatusMsg: "Setting up Mobile Control firewall rule..."
Filename: "netsh"; Parameters: "advfirewall firewall add rule name=""WinCare Pro Mobile Control"" dir=in action=allow protocol=UDP localport=8765 profile=private,public remoteip=localsubnet program=""{app}\{#AppExe}"""; Flags: runhidden waituntilterminated; Tasks: firewall; StatusMsg: "Setting up Mobile Control discovery rule..."
; Administrator mode: highest-privileges scheduled task, so the
; phone can tap inside installer windows and Install app launches
; installers already elevated (no UAC approve screen). Installer
; is already elevated, so no extra prompt. Respects a previous
; Turn OFF (if-wanted). No SYSTEM service is ever installed; a
; pre-release test service is only stopped + deleted (below).
Filename: "{app}\{#AppExe}"; Parameters: "--register-remote-task-if-wanted"; Flags: runhidden waituntilterminated; StatusMsg: "Setting up Mobile Control Administrator mode..."
; 0.2.2: if Mobile Control was ON, restore a VERIFIED listening
; server (task first, immediate fallback spawn) before finishing —
; the 0.2.1 update killed the old server and left the phone with
; "PC unreachable / Reconnecting" because nothing checked this.
Filename: "{app}\{#AppExe}"; Parameters: "--ensure-remote-running"; Flags: runhidden waituntilterminated; StatusMsg: "Restoring Mobile Control and verifying the phone can reach this PC..."
Filename: "{app}\{#AppExe}"; Description: "Launch WinCare Pro"; Flags: nowait postinstall skipifsilent

[Code]
{ 0.2.2 upgrade hygiene: end the scheduled-task instance and stop
  every old WinCare process (GUI + background server + watchdog)
  before replacing files, so no old-version zombie keeps the exe
  locked or holds port 8765 after the update. User data and the
  desired_on state in %LOCALAPPDATA%\WinCarePro are untouched;
  --ensure-remote-running above restores the server if it was ON. }
procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssInstall then
  begin
    { 0.3.0: DISABLE the task first. Its RestartOnFailure could
      respawn the OLD watchdog/server mid-install (real log:
      server_started v0.2.7 after upgrading), locking files and
      leaving the old version serving the phone. The post-install
      --register-remote-task-if-wanted re-creates/enables it with
      the current exe path. }
    { Cleanup only: a pre-release 0.3.1 test build briefly
      installed a SYSTEM service. Stop + DELETE it here so it
      cannot respawn an old agent or lock the exe. This
      installer never creates or starts a service. }
    Exec('sc.exe', 'stop WinCareProMobileControl',
         '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(700);
    Exec('sc.exe', 'delete WinCareProMobileControl',
         '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec('schtasks.exe', '/change /tn "WinCare Pro Mobile Control (Admin)" /disable',
         '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec('schtasks.exe', '/end /tn "WinCare Pro Mobile Control (Admin)"',
         '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec('taskkill.exe', '/IM "WinCare Pro.exe" /F',
         '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(700);
    { Second pass: anything respawned between end and kill. }
    Exec('taskkill.exe', '/IM "WinCare Pro.exe" /F',
         '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(500);
  end;
end;

[UninstallRun]
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=""WinCare Pro Mobile Control"""; Flags: runhidden; RunOnceId: "RemoveFirewallRule"
Filename: "reg"; Parameters: "delete ""HKCU\Software\Microsoft\Windows\CurrentVersion\Run"" /v ""WinCare Pro Mobile Control"" /f"; Flags: runhidden; RunOnceId: "RemoveMobileControlAutostart"
Filename: "schtasks"; Parameters: "/delete /tn ""WinCare Pro Mobile Control (Admin)"" /f"; Flags: runhidden; RunOnceId: "RemoveMobileControlAdminTask"
; Cleanup only: stop + delete the dropped pre-release test
; service if present, before files are removed.
Filename: "sc"; Parameters: "stop WinCareProMobileControl"; Flags: runhidden; RunOnceId: "StopMobileControlService"
Filename: "sc"; Parameters: "delete WinCareProMobileControl"; Flags: runhidden; RunOnceId: "RemoveMobileControlService"

; NOTE: No [UninstallDelete] for %LOCALAPPDATA%\WinCarePro on purpose —
; settings, pairing, quarantine and logs survive uninstall/reinstall.
