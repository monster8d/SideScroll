; SideScroll Windows Installer Script (Inno Setup 6)
; Developed by Nilangshu Majhi | ISOAH Data Securities Pvt. Ltd.

#define AppName "SideScroll"
#define AppVersion "4.0.0"
#define AppPublisher "ISOAH Data Securities Pvt. Ltd."
#define AppDeveloper "Nilangshu Majhi"
#define AppExeName "SideScroll.exe"

[Setup]
AppId={{8F54A3E1-9D2B-4C7A-B18E-5E29C4D07A42}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} v{#AppVersion}
AppPublisher={#AppPublisher}
AppComments=Developed by {#AppDeveloper} — {#AppPublisher}
AppCopyright=Copyright (C) 2026 {#AppPublisher}. Developed by {#AppDeveloper}.
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\dist
OutputBaseFilename=SideScroll-Setup-v{#AppVersion}
SetupIconFile=..\assets\sidescroll.ico
UninstallDisplayIcon={app}\{#AppExeName}
UninstallDisplayName={#AppName} (by {#AppDeveloper})
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=force
RestartApplications=no
VersionInfoVersion={#AppVersion}.0
VersionInfoCompany={#AppPublisher}
VersionInfoDescription={#AppName} Installer — Developed by {#AppDeveloper}
VersionInfoProductName={#AppName}
VersionInfoProductVersion={#AppVersion}.0
VersionInfoCopyright=Copyright (C) 2026 {#AppPublisher} — Developed by {#AppDeveloper}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
WelcomeLabel1=Welcome to {#AppName} Setup
WelcomeLabel2=This will install {#AppName} v{#AppVersion} on your computer.%n%nDeveloped By: {#AppDeveloper}%nCompany: {#AppPublisher}%n%nSideScroll is an ultra-smooth, lightweight radial network & system HUD docked to the edge of your screen with live telemetry, graphs, alerts, and offline utilities.
FinishedLabelNoIcons=Setup has finished installing {#AppName} on your computer.%n%nDeveloped By: {#AppDeveloper}%nCompany: {#AppPublisher}
FinishedLabel=Setup has finished installing {#AppName} on your computer. The application may be launched via the installed shortcuts.%n%nDeveloped By: {#AppDeveloper}%nCompany: {#AppPublisher}

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Start {#AppName} automatically when I sign in (survives reboot)"; GroupDescription: "Startup Options:"
Name: "watchdog"; Description: "Enable crash auto-restart watchdog (Scheduled Task)"; GroupDescription: "Startup Options:"

[Files]
Source: "..\target\release\netdial-hud.exe"; DestDir: "{app}"; DestName: "{#AppExeName}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Comment: "{#AppName} — Developed by {#AppDeveloper} ({#AppPublisher})"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon; Comment: "{#AppName} — Developed by {#AppDeveloper} ({#AppPublisher})"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "SideScroll"; ValueData: """{app}\{#AppExeName}"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
; Remove legacy NetDialHUD autostart entries gracefully if upgrading from earlier build
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'NetDialHUD' -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName 'NetDialHUD_Watchdog' -Confirm:$false -ErrorAction SilentlyContinue"""; Flags: runhidden waituntilterminated
; Register clean SideScroll watchdog Scheduled Task (AtLogOn + auto-restart on failure)
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""$a = New-ScheduledTaskAction -Execute '{app}\{#AppExeName}' -WorkingDirectory '{app}'; $t = New-ScheduledTaskTrigger -AtLogOn; $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew; Register-ScheduledTask -TaskName 'SideScroll_Watchdog' -Action $a -Trigger $t -Settings $s -Force | Out-Null"""; Flags: runhidden waituntilterminated; Tasks: watchdog
; Launch SideScroll immediately after install
Filename: "{app}\{#AppExeName}"; Description: "Launch {#AppName} now"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Get-Process -Name 'SideScroll','netdial-hud' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName 'SideScroll_Watchdog' -Confirm:$false -ErrorAction SilentlyContinue"""; Flags: runhidden waituntilterminated; RunOnceId: "StopSideScroll"

[Code]
function InitializeSetup(): Boolean;
var
  ResultCode: Integer;
begin
  // Stop any running instance cleanly before upgrading/installing
  Exec('powershell.exe',
    '-NoProfile -Command "Get-Process -Name ''SideScroll'',''netdial-hud'' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := True;
end;

procedure InitializeWizard();
begin
  WizardForm.Caption := '{#AppName} v{#AppVersion} Setup — {#AppPublisher}';
end;
