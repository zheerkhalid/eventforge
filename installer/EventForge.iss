; EventForge installer (Inno Setup 6). Per-user: no administrator rights needed.

#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

[Setup]
AppId={{B3E6A2D4-91C7-4F58-8E1A-6D2F0C47A9E3}
AppName=EventForge
AppVersion={#AppVersion}
AppVerName=EventForge {#AppVersion}
AppPublisher=Zheer Khalid
AppPublisherURL=https://zheer.dev
AppSupportURL=https://github.com/zheerkhalid/eventforge
AppUpdatesURL=https://github.com/zheerkhalid/eventforge/releases
DefaultDirName={autopf}\EventForge
DefaultGroupName=EventForge
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=EventForge-Setup
SetupIconFile=..\target\eventforge.ico
UninstallDisplayIcon={app}\EventForge.exe
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=no
LicenseFile=..\LICENSE
VersionInfoVersion={#AppVersion}
VersionInfoCompany=Zheer Khalid (zheer.dev)
VersionInfoDescription=EventForge Setup

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\target\release\EventForge.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{group}\EventForge"; Filename: "{app}\EventForge.exe"
Name: "{group}\Uninstall EventForge"; Filename: "{uninstallexe}"
Name: "{autodesktop}\EventForge"; Filename: "{app}\EventForge.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\EventForge.exe"; Description: "{cm:LaunchProgram,EventForge}"; Flags: nowait postinstall skipifsilent
; An update stops the background watcher: start it again if it is turned on.
Filename: "{app}\EventForge.exe"; Parameters: "--watch"; Flags: nowait; Check: WatcherIsOn

[UninstallRun]
; Stop the optional background watcher (it only reads the logs).
Filename: "{app}\EventForge.exe"; Parameters: "--stop-watch"; Flags: runhidden waituntilterminated; RunOnceId: "StopEventForgeWatch"

[UninstallDelete]
Type: files; Name: "{app}\LICENSE.txt"

[Code]
// The watcher's own start-with-Windows entry says whether the user wants it.
function WatcherIsOn: Boolean;
begin
  Result := RegValueExists(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'EventForge');
end;

// Before files are replaced on an upgrade: stop the background watcher.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  Exe: String;
begin
  Result := '';
  Exe := ExpandConstant('{app}\EventForge.exe');
  if FileExists(Exe) then
  begin
    Exec(Exe, '--stop-watch', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(1000);
  end;
end;

// EventForge keeps only its settings in %LOCALAPPDATA%\EventForge. The
// start-with-Windows entry of the watcher is always removed.
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    RegDeleteValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'EventForge');
    DataDir := ExpandConstant('{localappdata}\EventForge');
    if DirExists(DataDir) then
      DelTree(DataDir, True, True, True);
  end;
end;
