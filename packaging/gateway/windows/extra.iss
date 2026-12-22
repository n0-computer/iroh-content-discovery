; The gateway's own part of its installer. n0-daemon's packaging includes it
; before n0-daemon.iss.
#define N0DaemonBeforeStop

[InstallDelete]
; Versions 0.2.0 and older bundled unpacked extension files and a local
; instructions page. Remove these lines a few releases after the switch to n0-daemon.
Type: filesandordirs; Name: "{app}\extensions"
Type: files; Name: "{group}\Install browser extensions.lnk"
; Versions 0.2.1 and older ran the gateway through a launcher with its own
; lifecycle files, and named the Start menu entries differently. Remove these
; lines a few releases after the switch to n0-daemon.
Type: files; Name: "{app}\iroh-link-gateway-background.exe"
Type: files; Name: "{localappdata}\iroh-link-gateway\gateway.lock"
Type: files; Name: "{localappdata}\iroh-link-gateway\launcher.lock"
Type: files; Name: "{localappdata}\iroh-link-gateway\ready"
Type: files; Name: "{localappdata}\iroh-link-gateway\stop"
Type: files; Name: "{group}\Start gateway.lnk"
Type: files; Name: "{group}\Stop gateway.lnk"

[Code]
// The binary of 0.2.1 and older has no daemon commands, so its launcher stops it.
// Remove this function and its define a few releases after the switch to n0-daemon.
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
