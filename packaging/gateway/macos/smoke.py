"""Install, upgrade, and uninstall only on an ephemeral macOS CI runner."""
import os
from pathlib import Path
import socket
import subprocess
import time

if os.environ.get('CI') != 'true':
    raise SystemExit('Run this installation test only on an ephemeral CI runner')
root = Path(__file__).resolve().parents[3]
home = Path.home()
app = home / 'Applications/Iroh Link Gateway.app'
gateway = app / 'Contents/MacOS/iroh-link-gateway'
# Versions 0.2.0 and older installed this. Remove its checks a few releases after
# the switch to n0-daemon.
extensions = home / 'Applications/Iroh Link Gateway Extensions'
state = home / 'Library/Application Support/iroh-link-gateway'
agent = home / 'Library/LaunchAgents/computer.n0.iroh-link-gateway.plist'
if app.exists() or agent.exists():
    raise SystemExit('Refusing to replace an existing installation')
logs = root / 'installer-test-logs'
logs.mkdir(exist_ok=True)
state.mkdir(parents=True, exist_ok=True)
settings = '["--listen","127.0.0.1:18080","--index-server","127.0.0.1:9"]'
(state / 'arguments.json').write_text(settings)
package = next((root / 'dist').glob('*-macos-arm64.pkg'))

def install(label):
    result = subprocess.run(['/usr/sbin/installer', '-pkg', str(package), '-target', 'CurrentUserHomeDirectory'],
                            capture_output=True, text=True, timeout=180)
    (logs / f'{label}.log').write_text(result.stdout + result.stderr)
    assert result.returncode == 0, result.stdout + result.stderr

def listening(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=5):
            return True
    except OSError:
        return False

def wait(condition, message):
    for _ in range(300):
        if condition():
            return
        time.sleep(0.1)
    raise AssertionError(message)

def status():
    subprocess.run([str(gateway), 'daemon', 'status', '--user'], check=True, timeout=30)
    wait(lambda: listening(18080), 'gateway is not listening')

def command(name):
    result = subprocess.run(['/bin/sh', str(home / f'Applications/{name} Iroh Link Gateway.command')],
                            capture_output=True, text=True, timeout=90)
    (logs / f'{name.lower()}.log').write_text(result.stdout + result.stderr)
    assert result.returncode == 0, result.stdout + result.stderr

try:
    install('install')
    status()
    assert agent.is_file()
    assert app.stat().st_uid == os.getuid()
    assert not extensions.exists()
    # The launcher of 0.2.1 and older. Remove this check a few releases after the switch to n0-daemon.
    assert not (gateway.parent / 'iroh-link-gateway-background').exists()
    install('upgrade')
    status()
    assert (state / 'arguments.json').read_text() == settings
    # Stop removes the LaunchAgent, and opening the app installs and starts it again.
    command('Stop')
    assert not agent.exists()
    wait(lambda: not listening(18080), 'gateway still listens after Stop')
    subprocess.run(['/usr/bin/open', str(app)], check=True, timeout=30)
    wait(lambda: agent.exists() and listening(18080), 'opening the app did not start the gateway')
    status()
    result = subprocess.run(['/bin/sh', str(home / 'Applications/Uninstall Iroh Link Gateway.command'), '--yes'],
                            capture_output=True, text=True, timeout=90)
    (logs / 'uninstall.log').write_text(result.stdout + result.stderr)
    assert result.returncode == 0, result.stdout + result.stderr
    assert not app.exists() and not agent.exists() and not extensions.exists()
    assert not listening(18080)
    assert (state / 'arguments.json').read_text() == settings
    print('PASS: per-user package, LaunchAgent, upgrade, Stop, app launch, uninstall, settings retention')
finally:
    for name in ['iroh-link-gateway.log', 'iroh-link-gateway.previous.log']:
        path = home / 'Library/Logs' / name
        if path.exists():
            (logs / name).write_bytes(path.read_bytes())
