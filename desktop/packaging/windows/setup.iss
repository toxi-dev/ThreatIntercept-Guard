; The complete, already-qualified frozen ZIP payload is bundled offline.
; Guard data remain in the user's profile, outside the application directory.
#ifndef GuardVersion
#error GuardVersion must be supplied
#endif
#ifndef PayloadDir
#error PayloadDir must be supplied
#endif
#ifndef GuardIcon
#error GuardIcon must be supplied
#endif

[Setup]
AppId={{7525B4C0-61DD-4F86-8658-C5D5854E80BA}
AppName=ThreatIntercept Guard
AppVersion={#GuardVersion}
AppPublisher=ToxiTech Network
AppPublisherURL=https://github.com/toxi-dev/ThreatIntercept-Guard
AppSupportURL=https://github.com/toxi-dev/ThreatIntercept-Guard/issues
AppUpdatesURL=https://github.com/toxi-dev/ThreatIntercept-Guard/releases
DefaultDirName={localappdata}\Programs\ThreatIntercept Guard
DefaultGroupName=ThreatIntercept Guard
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Uninstallable=yes
UninstallDisplayName=ThreatIntercept Guard
UninstallDisplayIcon={app}\ThreatInterceptGuard.exe
SetupIconFile={#GuardIcon}
WizardStyle=modern
Compression=lzma2/normal
SolidCompression=yes
OutputBaseFilename=ThreatIntercept-Guard-{#GuardVersion}-Windows-x64-Setup
AppMutex=ThreatInterceptGuardBackground_v1,Global\ThreatInterceptGuardBackground_v1
SetupMutex=ThreatInterceptGuardSetup_v1,Global\ThreatInterceptGuardSetup_v1
CloseApplications=no
RestartApplications=no
CreateUninstallRegKey=yes

[Files]
Source: "{#PayloadDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\ThreatIntercept Guard"; Filename: "{app}\ThreatInterceptGuard.exe"; WorkingDir: "{app}"
Name: "{group}\Uninstall ThreatIntercept Guard"; Filename: "{uninstallexe}"

[Run]
Filename: "{app}\ThreatInterceptGuard.exe"; WorkingDir: "{app}"; Flags: nowait; Check: IsGuardUpdate
Filename: "{app}\ThreatInterceptGuard.exe"; WorkingDir: "{app}"; Description: "Launch ThreatIntercept Guard"; Flags: nowait postinstall skipifsilent unchecked; Check: IsManualInstall

[Messages]
SetupAppRunningError=ThreatIntercept Guard background protection is running. Reopen Guard, select Live protection, stop monitoring, then close Guard before retrying setup.
UninstallAppRunningError=ThreatIntercept Guard background protection is running. Reopen Guard, stop monitoring, then close Guard before retrying uninstall.

[Code]
function InitializeUninstall(): Boolean;
begin
  { Prevent a new worker from starting during removal; AppMutex also refuses
    a worker already holding its lifetime marker. }
  CreateMutex('ThreatInterceptGuardSetup_v1');
  CreateMutex('Global\ThreatInterceptGuardSetup_v1');
  Result := not CheckForMutexes('ThreatInterceptGuardBackground_v1,Global\ThreatInterceptGuardBackground_v1');
  if not Result then
    SuppressibleMsgBox('ThreatIntercept Guard background protection is running. Reopen Guard and stop it before uninstalling.', mbError, MB_OK, IDOK);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Value: String;
begin
  if CurUninstallStep = usUninstall then begin
    { Only remove Guard's exact default-installed Run entry, never a changed
      command and never another user's or a system-wide registration. }
    if RegQueryStringValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'ThreatInterceptGuard', Value) then
      if Value = '"' + ExpandConstant('{app}\ThreatInterceptGuard.exe') + '" --login-protection' then
        RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'ThreatInterceptGuard');
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if CheckForMutexes('ThreatInterceptGuardBackground_v1,Global\ThreatInterceptGuardBackground_v1') then
    Result := 'Stop ThreatIntercept Guard background protection and close Guard before installing.';
end;

function IsGuardUpdate(): Boolean;
begin
  Result := ExpandConstant('{param:GUARDUPDATE|0}') = '1';
end;

function IsManualInstall(): Boolean;
begin
  Result := not IsGuardUpdate();
end;
