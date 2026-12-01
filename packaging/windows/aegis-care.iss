; ============================================================================
;  AegisCare 1.0.0 - Inno Setup 6 installer
;
;  Product:   AegisCare (Clean - Optimize - Protect)
;  Payload:   packaging/windows/build.ps1 -> dist/payload
;  Install:   %ProgramFiles%\AegisCare
;  Data:      %APPDATA%\AegisCare (never installed or deleted by setup)
;
;  Compile normally through build.ps1. Manual use:
;    set AEGIS_VERSION=1.0.0
;    set AEGIS_VERSION_QUAD=1.0.0.0
;    set AEGIS_PAYLOAD_DIR=%CD%\dist\payload
;    set AEGIS_OUTPUT_DIR=%CD%\dist
;    set AEGIS_ICO=%CD%\resources\branding\aegis.ico
;    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" packaging\windows\aegis-care.iss
;
;  This installer contains only AegisCare binaries and AegisCare-authored
;  resources. It has no licence, activation, trial or upsell pages.
; ============================================================================

#define MyAppName "AegisCare"
#define MyAppShortName "Aegis"
#define MyAppPublisher "AegisCare contributors"
#define MyAppURL "https://github.com/vivekjaiswal-ai/aegiscare"
#define MyAppExeName "aegis-gui.exe"
#define MyCliExeName "aegis.exe"
#define MyServiceExeName "AegisService.exe"
#define MyTrayExeName "AegisTray.exe"
#define MyServiceName "AegisCareService"
#define MyAppGuid "D18D87B6-7A5E-4B61-B97C-5F3BBF5C856A"
#define MyAppId "{{D18D87B6-7A5E-4B61-B97C-5F3BBF5C856A}"

#ifndef MyAppVersion
  #define MyAppVersion GetEnv("AEGIS_VERSION")
#endif
#if MyAppVersion == ""
  #define MyAppVersion "1.0.0"
#endif

#ifndef MyAppVersionQuad
  #define MyAppVersionQuad GetEnv("AEGIS_VERSION_QUAD")
#endif
#if MyAppVersionQuad == ""
  #define MyAppVersionQuad "1.0.0.0"
#endif

#ifndef PayloadDir
  #define PayloadDir GetEnv("AEGIS_PAYLOAD_DIR")
#endif
#if PayloadDir == ""
  #define PayloadDir "..\..\dist\payload"
#endif

#ifndef OutputDir
  #define OutputDir GetEnv("AEGIS_OUTPUT_DIR")
#endif
#if OutputDir == ""
  #define OutputDir "..\..\dist"
#endif

#ifndef OutputBase
  #define OutputBase GetEnv("AEGIS_OUTPUT_BASE")
#endif
#if OutputBase == ""
  #define OutputBase "aegis-care-" + MyAppVersion + "-win64-setup"
#endif

#ifndef BrandingIcon
  #define BrandingIcon GetEnv("AEGIS_ICO")
#endif
#if BrandingIcon == ""
  #define BrandingIcon "..\..\resources\branding\aegis.ico"
#endif
#if FileExists(BrandingIcon)
  #define HaveBrandingIcon
#endif

#ifdef HaveBrandingIcon
  #define MyShortcutIcon "{app}\aegis.ico"
#else
  #define MyShortcutIcon "{app}\aegis-gui.exe"
#endif

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
AppCopyright=Copyright (C) AegisCare contributors. MIT licensed.
VersionInfoVersion={#MyAppVersionQuad}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} {#MyAppVersion} Setup
VersionInfoProductName={#MyAppName}
DefaultDirName={autopf}\AegisCare
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
AllowNoIcons=yes
UsePreviousAppDir=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
MinVersion=10.0.17763
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBase}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
UninstallDisplayIcon={#MyShortcutIcon}
UninstallDisplayName={#MyAppName} {#MyAppVersion}
Uninstallable=yes
ChangesAssociations=no
CloseApplications=yes
RestartApplications=no
RestartIfNeededByRun=no
ShowLanguageDialog=no
#ifdef HaveBrandingIcon
SetupIconFile={#BrandingIcon}
#endif

; Optional Authenticode signing placeholders. build.ps1 signs the payload and
; the outer setup executable. To let Inno also sign the uninstaller, define:
;
; SignTool=aegissign
; SignedUninstaller=yes
;
; [SignTools]
; Name: aegissign; Command: "signtool.exe" sign /fd sha256 /td sha256 /tr "http://timestamp.digicert.com" /sha1 "REPLACE_WITH_CERT_THUMBPRINT" $f

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "quicklaunchicon"; Description: "{cm:CreateQuickLaunchIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autostart"; Description: "Start {#MyAppShortName} when I sign in"; GroupDescription: "Startup:"; Flags: checkedonce
Name: "servicestart"; Description: "Start the AegisCare background service automatically"; GroupDescription: "Service:"; Flags: checkedonce

[Files]
Source: "{#PayloadDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "*.pdb,*.lib,*.exp,*.ilk,*.zip,*.msi"
#ifdef HaveBrandingIcon
Source: "{#BrandingIcon}"; DestDir: "{app}"; DestName: "aegis.ico"; Flags: ignoreversion
#endif

[Dirs]
; User overrides and local rescue data live beside the installed resources but
; are never part of the payload and are preserved by uninstall.
Name: "{app}\resources\local"; Permissions: users-modify; Flags: uninsneveruninstall

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{#MyShortcutIcon}"; Comment: "Open {#MyAppName}"
Name: "{group}\{#MyAppName} Command Line"; Filename: "{app}\{#MyCliExeName}"; WorkingDir: "{app}"; Comment: "AegisCare command line"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{#MyShortcutIcon}"; Tasks: desktopicon
Name: "{userappdata}\Microsoft\Internet Explorer\Quick Launch\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{#MyShortcutIcon}"; Tasks: quicklaunchicon

[Registry]
Root: HKLM; Subkey: "Software\AegisCare"; ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "Software\AegisCare"; ValueType: string; ValueName: "ProductName"; ValueData: "{#MyAppName}"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "Software\AegisCare"; ValueType: string; ValueName: "Version"; ValueData: "{#MyAppVersion}"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "Software\AegisCare"; ValueType: string; ValueName: "ServiceName"; ValueData: "{#MyServiceName}"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "Software\AegisCare"; ValueType: string; ValueName: "ConfigDir"; ValueData: "%APPDATA%\AegisCare"; Flags: uninsdeletevalue

Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\App Paths\{#MyAppExeName}"; ValueType: string; ValueName: ""; ValueData: "{app}\{#MyAppExeName}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\App Paths\{#MyAppExeName}"; ValueType: string; ValueName: "Path"; ValueData: "{app}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\App Paths\{#MyCliExeName}"; ValueType: string; ValueName: ""; ValueData: "{app}\{#MyCliExeName}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\App Paths\{#MyCliExeName}"; ValueType: string; ValueName: "Path"; ValueData: "{app}"; Flags: uninsdeletekey

; Optional per-user auto-start for the tray. Machine-wide background work is
; owned by the AegisCare service.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "AegisCare"; ValueData: """{app}\{#MyTrayExeName}"" /autorun"; Tasks: autostart; Flags: uninsdeletevalue

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM {#MyTrayExeName} /IM {#MyAppExeName} /IM {#MyCliExeName}"; Flags: runhidden waituntilterminated; RunOnceId: "StopAegisProcesses"

; User data is out-of-tree and is deliberately untouched:
;   %APPDATA%\AegisCare               settings, exclusions, logs, backups
;   %LOCALAPPDATA%\AegisCare          caches and crash reports
;   %USERPROFILE%\Documents\AegisCare user rescue exports
; No [UninstallDelete] entry points at any of them.

[Code]
const
  ServiceName = 'AegisCareService';
  ServiceDisplayName = 'AegisCare Service';
  ServiceDescription = 'Background scheduler, maintenance and local IPC for AegisCare.';

function ServiceExists: Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\sc.exe'), 'query ' + ServiceName, '',
    SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

procedure StopService;
var
  ResultCode: Integer;
begin
  if not ServiceExists then
    Exit;
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop ' + ServiceName, '',
    SW_HIDE, ewWaitUntilTerminated, ResultCode);
  { sc stop returns before the service reaches STOPPED. }
  Sleep(1500);
end;

procedure RemoveService;
var
  ResultCode: Integer;
begin
  if not ServiceExists then
    Exit;
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop ' + ServiceName, '',
    SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1500);
  if not Exec(ExpandConstant('{sys}\sc.exe'), 'delete ' + ServiceName, '',
      SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Log('Could not launch sc.exe to delete ' + ServiceName)
  else if ResultCode <> 0 then
    Log(Format('sc delete %s returned %d', [ServiceName, ResultCode]));
end;

procedure ConfigureService;
var
  ResultCode: Integer;
  StartType: String;
  ExePath: String;
  Params: String;
begin
  ExePath := ExpandConstant('{app}\{#MyServiceExeName}');
  if not FileExists(ExePath) then
  begin
    Log('Service executable missing: ' + ExePath);
    Exit;
  end;

  if WizardIsTaskSelected('servicestart') then
    StartType := 'auto'
  else
    StartType := 'demand';

  if ServiceExists then
  begin
    Exec(ExpandConstant('{sys}\sc.exe'), 'stop ' + ServiceName, '',
      SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(1200);
    Params := Format('config %s binPath= "%s" start= %s DisplayName= "%s"',
      [ServiceName, ExePath, StartType, ServiceDisplayName]);
    if (not Exec(ExpandConstant('{sys}\sc.exe'), Params, '',
        SW_HIDE, ewWaitUntilTerminated, ResultCode)) or (ResultCode <> 0) then
    begin
      Log(Format('sc config %s failed with %d', [ServiceName, ResultCode]));
      if not WizardSilent then
        MsgBox('The existing AegisCare service could not be updated.' + Chr(13) + Chr(10) +
          Chr(13) + Chr(10) + 'Command: sc.exe ' + Params, mbError, MB_OK);
      Exit;
    end;
  end
  else
  begin
    Params := Format('create %s binPath= "%s" start= %s DisplayName= "%s"',
      [ServiceName, ExePath, StartType, ServiceDisplayName]);
    if (not Exec(ExpandConstant('{sys}\sc.exe'), Params, '',
        SW_HIDE, ewWaitUntilTerminated, ResultCode)) or (ResultCode <> 0) then
    begin
      Log(Format('sc create %s failed with %d', [ServiceName, ResultCode]));
      if not WizardSilent then
        MsgBox('The AegisCare background service could not be registered.' +
          Chr(13) + Chr(10) + Chr(13) + Chr(10) + 'Command: sc.exe ' + Params, mbError, MB_OK);
      Exit;
    end;
  end;

  Exec(ExpandConstant('{sys}\sc.exe'),
    Format('description %s "%s"', [ServiceName, ServiceDescription]), '',
    SW_HIDE, ewWaitUntilTerminated, ResultCode);

  if WizardIsTaskSelected('servicestart') then
  begin
    if not Exec(ExpandConstant('{sys}\sc.exe'), 'start ' + ServiceName, '',
        SW_HIDE, ewWaitUntilTerminated, ResultCode) then
      Log('Could not launch sc.exe to start ' + ServiceName)
    else if (ResultCode <> 0) and (ResultCode <> 1056) then
    begin
      Log(Format('sc start %s returned %d', [ServiceName, ResultCode]));
      if not WizardSilent then
        MsgBox('The service was registered but did not start. Start it from ' +
          'Services or with: sc.exe start ' + ServiceName, mbInformation, MB_OK);
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  StopService;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    ConfigureService;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    RemoveService;
end;
