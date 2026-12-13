; Inno Setup script for the NetSafe installer. Run through build.ps1, which passes AppVersion.
#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif

[Setup]
AppId={{6B0C6E0E-6C0B-4E0B-9B57-3F2D6B1A7C51}
AppName=NetSafe
AppVersion={#AppVersion}
AppVerName=NetSafe {#AppVersion}
DefaultDirName={autopf}\NetSafe
DefaultGroupName=NetSafe
DisableProgramGroupPage=yes
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=commandline
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=dist
OutputBaseFilename=NetSafe-Setup-{#AppVersion}
SetupIconFile=build\netsafe.ico
UninstallDisplayIcon={app}\NetSafe.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes

[Tasks]
Name: desktopicon; Description: "Create a desktop shortcut"; Flags: unchecked

[InstallDelete]
; an upgrade must not mix old and new libraries
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "dist\NetSafe\*"; DestDir: "{app}"; Excludes: "WinDivert64.sys"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "dist\NetSafe\_internal\pydivert\windivert_dll\WinDivert64.sys"; DestDir: "{app}\_internal\pydivert\windivert_dll"; Flags: ignoreversion restartreplace uninsrestartdelete

[Icons]
Name: "{autoprograms}\NetSafe"; Filename: "{app}\NetSafe.exe"
Name: "{autodesktop}\NetSafe"; Filename: "{app}\NetSafe.exe"; Tasks: desktopicon

[Run]
Filename: "https://npcap.com/#download"; Description: "Open the Npcap download page (needed for live capture)"; Flags: postinstall shellexec skipifsilent nowait; Check: NpcapMissing
Filename: "{app}\NetSafe.exe"; Description: "Start NetSafe"; Flags: postinstall shellexec skipifsilent nowait unchecked

[Code]
function NpcapMissing: Boolean;
begin
  Result := not (RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\npcap')
                 or FileExists(ExpandConstant('{sys}\Npcap\wpcap.dll')));
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo, MemoComponentsInfo,
  MemoGroupInfo, MemoTasksInfo: String): String;
begin
  Result := MemoDirInfo;
  if MemoTasksInfo <> '' then
    Result := Result + NewLine + NewLine + MemoTasksInfo;
  Result := Result + NewLine + NewLine + 'Npcap (packet capture driver):' + NewLine + Space;
  if NpcapMissing then
    Result := Result + 'NOT FOUND. NetSafe cannot capture live traffic without it.' + NewLine + Space +
      'It is free from npcap.com. The last page of this setup can open the download.'
  else
    Result := Result + 'found';
end;

procedure InitializeWizard;
begin
  if NpcapMissing and not WizardSilent then
    MsgBox('NetSafe needs Npcap to capture live traffic, and it is not installed on this PC.' + #13#10#13#10 +
           'You can continue now and install Npcap afterwards from npcap.com.', mbInformation, MB_OK);
end;
