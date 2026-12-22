; The gateway's own part of its installer. n0-daemon's packaging includes this
; file after [Setup], and before n0-daemon.iss.
#define N0DaemonOwnEvents

[InstallDelete]
; Older versions bundled unpacked extension files and a local instructions page.
Type: filesandordirs; Name: "{app}\extensions"
Type: files; Name: "{group}\Install browser extensions.lnk"
; Versions 0.2.1 and older ran the gateway through a launcher with its own
; lifecycle files, and named the Start menu entries differently.
Type: files; Name: "{app}\iroh-link-gateway-background.exe"
Type: files; Name: "{localappdata}\iroh-link-gateway\gateway.lock"
Type: files; Name: "{localappdata}\iroh-link-gateway\launcher.lock"
Type: files; Name: "{localappdata}\iroh-link-gateway\ready"
Type: files; Name: "{localappdata}\iroh-link-gateway\stop"
Type: files; Name: "{group}\Start gateway.lnk"
Type: files; Name: "{group}\Stop gateway.lnk"

[Icons]
Name: "{group}\Install browser extension"; Filename: "https://chromewebstore.google.com/detail/iroh-link/aajlbmaphckgbinhnifpiggcmdfnofcd"

[Run]
Filename: "https://chromewebstore.google.com/detail/iroh-link/aajlbmaphckgbinhnifpiggcmdfnofcd"; Description: "Install the browser extension from the Chrome Web Store"; Flags: shellexec nowait postinstall skipifsilent
Filename: "https://github.com/n0-computer/iroh-content-discovery/tree/main/iroh-link-extension#install-in-firefox"; Description: "Show Firefox extension instructions"; Flags: shellexec nowait postinstall skipifsilent unchecked

[Code]
// n0-daemon.iss defines these after this file.
function N0DaemonPrepareToInstall(): String; forward;
function N0DaemonInstall(): Boolean; forward;
function N0DaemonUninstall(): Boolean; forward;

// The binary of 0.2.1 and older has no daemon commands, so its launcher stops it.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
  Launcher: String;
begin
  Launcher := ExpandConstant('{app}\iroh-link-gateway-background.exe');
  if not FileExists(Launcher) then
    Result := N0DaemonPrepareToInstall()
  else if Exec(Launcher, 'stop', '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0) then
    Result := ''
  else
    Result := 'Setup cannot stop the running Iroh Link Gateway. Close it and run Setup again.';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and not N0DaemonInstall() then
    Log('The service did not start.');
end;

function InitializeUninstall(): Boolean;
begin
  Result := N0DaemonUninstall();
end;
