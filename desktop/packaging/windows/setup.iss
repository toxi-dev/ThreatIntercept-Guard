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
CloseApplications=yes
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

[Code]
function IsGuardUpdate(): Boolean;
begin
  Result := ExpandConstant('{param:GUARDUPDATE|0}') = '1';
end;

function IsManualInstall(): Boolean;
begin
  Result := not IsGuardUpdate();
end;
