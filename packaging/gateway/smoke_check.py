"""Checks the gateway after n0-daemon's packaging installs, upgrades or uninstalls it.

After the install, the service listens on its default port, and the check saves
arguments that move it to another port. After the upgrade, the service listens
there, so it read the saved arguments, and the upgrade kept them.
"""
import json
import os
import pathlib
import socket
import subprocess
import sys
import time

SAVED = ['--listen', '127.0.0.1:18080', '--index-server', '127.0.0.1:9']
LABEL = 'computer.n0.iroh-link-gateway'

phase = os.environ['N0_PACKAGE_PHASE']
binary = pathlib.Path(os.environ['N0_PACKAGE_BINARY'])
home = pathlib.Path.home()
if sys.platform == 'darwin':
    data = home / 'Library/Application Support/iroh-link-gateway'
elif sys.platform == 'win32':
    data = pathlib.Path(os.environ['LOCALAPPDATA']) / 'iroh-link-gateway'
else:
    # On Linux, the check runs for the package's system service.
    data = pathlib.Path('/var/lib/iroh-link-gateway')
arguments = data / 'arguments.json'
sudo = ['sudo'] if sys.platform == 'linux' else []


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
    sys.exit(f'failed: {message}')


def saved():
    text = subprocess.run([*sudo, 'cat', str(arguments)], capture_output=True, text=True, check=True).stdout \
        if sudo else arguments.read_text()
    return json.loads(text)


if phase == 'install':
    wait(lambda: listening(45475), 'the service does not listen on its default port')
    if sudo:
        subprocess.run([*sudo, 'tee', str(arguments)], input=json.dumps(SAVED), text=True, check=True,
                       stdout=subprocess.DEVNULL)
    else:
        arguments.write_text(json.dumps(SAVED))
    if sys.platform == 'darwin':
        assert binary.stat().st_uid == os.getuid(), 'the app must belong to the installing user'
    if sys.platform == 'win32':
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Run') as run:
            startup, _ = winreg.QueryValueEx(run, 'Iroh Link Gateway')
        assert startup == f'"{binary}"', f'wrong startup command: {startup}'
elif phase == 'upgrade':
    wait(lambda: listening(18080), 'the upgraded service did not take the saved arguments')
    assert saved() == SAVED, 'the upgrade changed arguments.json'
    if sys.platform == 'darwin':
        # Stop removes the LaunchAgent, and opening the app installs and starts it again.
        agent = home / f'Library/LaunchAgents/{LABEL}.plist'
        subprocess.run(['/bin/sh', str(home / 'Applications/Stop Iroh Link Gateway.command')], check=True)
        wait(lambda: not agent.exists() and not listening(18080), 'Stop did not remove the service')
        subprocess.run(['/usr/bin/open', str(binary.parents[2])], check=True)
        wait(lambda: agent.exists() and listening(18080), 'opening the app did not start the service')
elif phase == 'uninstall' and not sudo:
    # The uninstallers of macOS and Windows keep the data. On Linux, the check
    # runs after a purge, which removes it.
    assert saved() == SAVED, 'the uninstall removed arguments.json'
print(f'ok: the gateway after the {phase}')
