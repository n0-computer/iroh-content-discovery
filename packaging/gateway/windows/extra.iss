; The gateway's own part of its installer. n0-daemon's packaging includes this
; file before n0-daemon.iss. That file starts with ; comments, which [Code]
; does not allow, so [Code] comes first here.
#define N0DaemonBeforeStop

[Code]
// The binary of 0.2.1 and older has no daemon commands, so its launcher stops it.
function N0DaemonBeforeStop(): String;
var
  Code: Integer;
  Launcher: String;
begin
  Result := '';
  Launcher := ExpandConstant('{app}\iroh-link-gateway-background.exe');
  if FileExists(Launcher) and
    not (Exec(Launcher, 'stop', '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0)) then
    Result := 'Setup cannot stop the running Iroh Link Gateway. Close it and run Setup again.';
end;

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

[Run]
Filename: "https://chromewebstore.google.com/detail/iroh-link/aajlbmaphckgbinhnifpiggcmdfnofcd"; Description: "Install the browser extension from the Chrome Web Store"; Flags: shellexec nowait postinstall skipifsilent
Filename: "https://github.com/n0-computer/iroh-content-discovery/tree/main/iroh-link-extension#install-in-firefox"; Description: "Show Firefox extension instructions"; Flags: shellexec nowait postinstall skipifsilent unchecked
