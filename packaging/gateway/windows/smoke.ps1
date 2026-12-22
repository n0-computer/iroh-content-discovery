$ErrorActionPreference = 'Stop'
if ($env:CI -ne 'true') { throw 'Run this installation test only on an ephemeral CI runner' }
$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$installer = (Get-ChildItem "$root/dist/*-windows-x64-setup.exe" | Select-Object -First 1).FullName
$app = "$env:LOCALAPPDATA\Programs\Iroh Link Gateway"
$state = "$env:LOCALAPPDATA\iroh-link-gateway"
$logs = "$root/installer-test-logs"
if (Test-Path $app) { throw 'Refusing to replace an existing installation' }
New-Item -ItemType Directory -Force $logs, $state | Out-Null
# Avoid public discovery dependencies in the installation test.
$settings = '["--listen","127.0.0.1:18080","--index-server","127.0.0.1:9"]'
Set-Content "$state/arguments.json" $settings -Encoding ascii
function Install($label) {
    $process = Start-Process $installer -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$logs/$label.log`"") -PassThru
    if (!$process.WaitForExit(120000)) { throw 'Installer timed out' }
    if ($process.ExitCode -ne 0) { throw "Installer failed: $($process.ExitCode)" }
}
function Listening($port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try { $client.Connect('127.0.0.1', $port); return $true } catch { return $false } finally { $client.Dispose() }
}
function Status {
    $process = Start-Process "$app/iroh-link-gateway.exe" -ArgumentList @('daemon', 'status', '--user') -PassThru -Wait -WindowStyle Hidden
    if ($process.ExitCode -ne 0) { throw 'Gateway is not running' }
    for ($i = 0; !(Listening 18080); $i++) {
        if ($i -ge 300) { throw 'Gateway is not listening' }
        Start-Sleep -Milliseconds 100
    }
}
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
try {
    Install 'install'
    Status
    if (!(Test-Path "$app/iroh-link-gateway.exe")) { throw 'Missing iroh-link-gateway.exe' }
    if (Test-Path "$app/iroh-link-gateway-background.exe") { throw 'The old launcher remains' }
    $startup = (Get-ItemProperty $run).'iroh-link-gateway'
    if ($startup -ne "`"$app\iroh-link-gateway.exe`"") { throw "Wrong login command: $startup" }
    if (Get-ItemProperty $run -Name 'Iroh Link Gateway' -ErrorAction SilentlyContinue) { throw 'The old login entry remains' }
    Install 'upgrade'
    Status
    if ((Get-Content "$state/arguments.json" -Raw).Trim() -ne $settings) { throw 'Upgrade changed arguments' }
    $process = Start-Process "$app/unins000.exe" -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=`"$logs/uninstall.log`"") -PassThru
    if (!$process.WaitForExit(120000)) { throw 'Uninstall timed out' }
    if ($process.ExitCode -ne 0) { throw 'Uninstall failed' }
    if ((Test-Path "$app/iroh-link-gateway.exe") -or (Listening 18080)) { throw 'Uninstall left gateway running or installed' }
    if (Get-ItemProperty $run -Name 'iroh-link-gateway' -ErrorAction SilentlyContinue) { throw 'Login entry remains' }
    if ((Get-Content "$state/arguments.json" -Raw).Trim() -ne $settings) { throw 'Uninstall removed settings' }
    Write-Host 'PASS: install, login registration, upgrade, stop, uninstall, settings retention'
} finally {
    foreach ($name in @('iroh-link-gateway.log','iroh-link-gateway.previous.log')) {
        if (Test-Path "$state/$name") { Copy-Item "$state/$name" $logs }
    }
}
