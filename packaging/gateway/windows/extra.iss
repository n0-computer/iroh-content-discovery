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
// Until n0-daemon's Inno code can stop an older launcher first, the gateway runs
// its daemon commands here, and n0-daemon.iss leaves these events alone.
function Gateway(const Params: String): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{app}\iroh-link-gateway.exe'), Params, '', SW_HIDE,
    ewWaitUntilTerminated, Code) and (Code = 0);
end;

// The binary of 0.2.1 and older has no daemon commands, so its launcher stops it.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
  Launcher: String;
begin
  Result := '';
  Launcher := ExpandConstant('{app}\iroh-link-gateway-background.exe');
  if FileExists(Launcher) then
  begin
    if not (Exec(Launcher, 'stop', '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0)) then
      Result := 'Setup cannot stop the running Iroh Link Gateway. Close it and run Setup again.';
  end
  else if FileExists(ExpandConstant('{app}\iroh-link-gateway.exe')) and
    not Gateway('daemon stop --user --if-installed') then
    Result := 'Setup cannot stop Iroh Link Gateway. Close it and run Setup again.';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and not Gateway('daemon install --user --yes --inplace') then
    SuppressibleMsgBox('Iroh Link Gateway is installed, but its service did not start. ' +
      'To see why, run: iroh-link-gateway.exe daemon logs --user', mbError, MB_OK, IDOK);
end;

function InitializeUninstall(): Boolean;
begin
  Result := Gateway('daemon uninstall --user --yes --if-installed');
  if not Result then
    Result := SuppressibleMsgBox('Iroh Link Gateway cannot remove its service. ' +
      'Remove the files anyway?', mbConfirmation, MB_YESNO, IDYES) = IDYES;
end;
