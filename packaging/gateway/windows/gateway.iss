#ifndef AppVersion
  #error AppVersion must be supplied by the release build
#endif
#ifndef BuildDir
  #define BuildDir "..\..\..\dist\gateway\x86_64-pc-windows-msvc"
#endif

[Setup]
AppId={{C56DC14F-B910-47E2-ACB3-908566548C46}
AppName=Iroh Link Gateway
AppVersion={#AppVersion}
AppPublisher=n0-computer
AppPublisherURL=https://github.com/n0-computer/iroh-content-discovery
DefaultDirName={localappdata}\Programs\Iroh Link Gateway
DefaultGroupName=Iroh Link Gateway
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\..\..\dist
OutputBaseFilename=iroh-link-gateway-{#AppVersion}-windows-x64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=iroh-link-gateway.ico
UninstallDisplayIcon={app}\iroh-link-gateway.ico
CloseApplications=yes
RestartApplications=no
SetupLogging=yes

[Files]
Source: "{#BuildDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "iroh-link-gateway.ico"; DestDir: "{app}"; Flags: ignoreversion

[InstallDelete]
; Older versions bundled unpacked extension files and a local instructions page.
Type: filesandordirs; Name: "{app}\extensions"
Type: files; Name: "{group}\Install browser extensions.lnk"
; Versions before n0-daemon ran the gateway through a launcher with its own lifecycle files.
Type: files; Name: "{app}\iroh-link-gateway-background.exe"
Type: files; Name: "{localappdata}\iroh-link-gateway\gateway.lock"
Type: files; Name: "{localappdata}\iroh-link-gateway\launcher.lock"
Type: files; Name: "{localappdata}\iroh-link-gateway\ready"
Type: files; Name: "{localappdata}\iroh-link-gateway\stop"

[Registry]
; Versions before n0-daemon started the launcher at sign-in under this name.
; The gateway now registers itself as "iroh-link-gateway".
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "Iroh Link Gateway"; Flags: deletevalue

[Icons]
Name: "{group}\Install browser extension"; Filename: "https://chromewebstore.google.com/detail/iroh-link/aajlbmaphckgbinhnifpiggcmdfnofcd"
Name: "{group}\Start gateway"; Filename: "{app}\iroh-link-gateway.exe"; Parameters: "daemon start --user"; WorkingDir: "{app}"; IconFilename: "{app}\iroh-link-gateway.ico"; Flags: runminimized
Name: "{group}\Stop gateway"; Filename: "{app}\iroh-link-gateway.exe"; Parameters: "daemon stop --user"; WorkingDir: "{app}"; IconFilename: "{app}\iroh-link-gateway.ico"; Flags: runminimized
Name: "{group}\Uninstall Iroh Link Gateway"; Filename: "{uninstallexe}"

[Run]
Filename: "https://chromewebstore.google.com/detail/iroh-link/aajlbmaphckgbinhnifpiggcmdfnofcd"; Description: "Install the browser extension from the Chrome Web Store"; Flags: shellexec nowait postinstall skipifsilent
Filename: "https://github.com/n0-computer/iroh-content-discovery/tree/main/iroh-link-extension#install-in-firefox"; Description: "Show Firefox extension instructions"; Flags: shellexec nowait postinstall skipifsilent unchecked

[Code]
// Runs the installed gateway hidden, and returns its exit code, or -1 if it did not run.
function Gateway(Parameters: String): Integer;
var
  Code: Integer;
  Binary: String;
begin
  Result := -1;
  Binary := ExpandConstant('{app}\iroh-link-gateway.exe');
  if FileExists(Binary) and Exec(Binary, Parameters, '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Result := Code;
end;

// `daemon status` exits with 0 while the gateway runs, 3 while it is stopped, and 4 if it is not installed.
function StopGateway(): Boolean;
var
  Code: Integer;
  Helper: String;
begin
  Result := True;
  // Versions before n0-daemon ran the gateway through a launcher.
  Helper := ExpandConstant('{app}\iroh-link-gateway-background.exe');
  if FileExists(Helper) then
    Result := Exec(Helper, 'stop', '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
  if Result and (Gateway('daemon status --user') = 0) then
    Result := Gateway('daemon stop --user') = 0;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if not StopGateway() then
    Result := 'The gateway could not be stopped. Close it and retry. Details are in %LOCALAPPDATA%\iroh-link-gateway\iroh-link-gateway.log.';
end;

function InitializeUninstall(): Boolean;
var
  Code: Integer;
begin
  Result := StopGateway();
  Code := Gateway('daemon status --user');
  if Result and ((Code = 0) or (Code = 3)) then
    Result := Gateway('daemon uninstall --user --yes') = 0;
  if not Result then
    SuppressibleMsgBox('The gateway could not be stopped. Close it and retry uninstalling. Your data has not been removed.', mbError, MB_OK, IDOK);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    if Gateway('daemon install --user --yes --inplace') <> 0 then
      SuppressibleMsgBox('Iroh Link Gateway is installed, but gateway startup failed (port 45475 may already be in use). See %LOCALAPPDATA%\iroh-link-gateway\iroh-link-gateway.log, then use Start gateway in the Start menu to retry.', mbError, MB_OK, IDOK);
  end;
end;
