"""Run the unpacked Linux archive in a temporary directory; on an ephemeral CI runner, also install it."""
import os
from pathlib import Path
import signal
import socket
import subprocess
import tarfile
import tempfile
import time

root = Path(__file__).resolve().parents[3]
logs = root / 'installer-test-logs'
logs.mkdir(exist_ok=True)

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

def user_manager():
    """Start the CI runner's systemd user manager, which needs a login session or lingering."""
    runtime = Path(f'/run/user/{os.getuid()}')
    os.environ['XDG_RUNTIME_DIR'] = str(runtime)
    subprocess.run(['sudo', 'loginctl', 'enable-linger', str(os.getuid())], check=True)
    wait(lambda: (runtime / 'bus').exists(), 'systemd user manager did not start')

def portable(app, work):
    state = work / 'state'
    state.mkdir()
    gateway = app / 'iroh-link-gateway'
    # Commands here leave stderr to the log, so a failure shows its reason.
    # The binary must run on any distribution, so nothing may be linked dynamically.
    linkage = subprocess.run(['file', str(gateway)], stdout=subprocess.PIPE, text=True, check=True).stdout
    assert 'dynamically linked' not in linkage and 'interpreter' not in linkage, linkage
    for name in ['README.md', 'LICENSE-APACHE', 'LICENSE-MIT']:
        assert (app / name).is_file(), name
    # A system unit needs a binary place only root can change, which a CI runner may lack.
    unit = subprocess.run([str(gateway), 'daemon', 'definition', '--user'], stdout=subprocess.PIPE, text=True,
                          check=True).stdout
    assert 'ExecStart=' in unit, unit
    # Run the gateway as its service does. Avoid public discovery dependencies in the test.
    with (logs / 'gateway.log').open('w') as log:
        process = subprocess.Popen([str(gateway), '--state-dir', str(state), '--listen', '127.0.0.1:18080',
                                    '--index-server', '127.0.0.1:9'], stdout=log, stderr=log)
        try:
            wait(lambda: listening(18080), 'gateway did not listen')
            process.send_signal(signal.SIGTERM)
            assert process.wait(timeout=30) == 0
        finally:
            if process.poll() is None:
                process.kill()

def installed(app, label, prefix, systemctl, unit):
    """Install, upgrade, and uninstall with the gateway's daemon commands, checking the systemd service."""
    service = 'iroh-link-gateway.service'
    scope = f'--{label}'

    def run(step, command, *extra):
        result = subprocess.run([*prefix, str(app / 'iroh-link-gateway'), 'daemon', command, scope, *extra],
                                capture_output=True, text=True, timeout=120)
        (logs / f'{label}-{step}.log').write_text(result.stdout + result.stderr)
        assert result.returncode == 0, result.stdout + result.stderr
        return result.stdout

    if unit.exists():
        raise SystemExit('Refusing to replace an existing installation')
    try:
        for step in ['install', 'upgrade']:
            run(step, 'install', '--yes')
            wait(lambda: listening(45475), f'{label} service is not listening after {step}')
            subprocess.run([*systemctl, 'is-active', '--quiet', service], check=True)
            subprocess.run([*systemctl, 'is-enabled', '--quiet', service], check=True)
        status = run('status', 'status')
        binary = Path(next(line.split(':', 1)[1].strip() for line in status.splitlines()
                           if line.strip().startswith('Binary:')))
        for path in [binary, unit]:
            assert path.is_file(), path
        run('uninstall', 'uninstall', '--yes')
        assert not binary.exists() and not unit.exists()
        assert subprocess.run([*systemctl, 'is-active', '--quiet', service]).returncode != 0
        wait(lambda: not listening(45475), f'{label} service still listens after uninstall')
    finally:
        journal = ['journalctl', '--no-pager', '--unit', service] if label == 'system' else \
            ['journalctl', '--no-pager', '--user', '--unit', service]
        result = subprocess.run([*prefix, *journal], capture_output=True, text=True)
        (logs / f'{label}-journal.log').write_text(result.stdout + result.stderr)

if __name__ == '__main__':
    archive = next((root / 'dist').glob('*-linux-*.tar.gz'))
    with tempfile.TemporaryDirectory(prefix='iroh-link-gateway-smoke-') as temporary:
        work = Path(temporary)
        with tarfile.open(archive) as tar:
            tar.extractall(work, filter='data')
        app = work / archive.name.removesuffix('.tar.gz')
        portable(app, work)
        passed = 'static binary, start, stop'
        # Installing changes the machine, so it runs only on an ephemeral CI runner.
        if os.environ.get('CI') == 'true':
            # The Ubuntu runner image lets every user change /opt and /usr/local/bin.
            # A system install needs a directory only root can change.
            subprocess.run(['sudo', 'chmod', '755', '/opt'], check=True)
            installed(app, 'system', ['sudo'], ['systemctl'],
                      Path('/etc/systemd/system/iroh-link-gateway.service'))
            user_manager()
            installed(app, 'user', [], ['systemctl', '--user'],
                      Path.home() / '.config/systemd/user/iroh-link-gateway.service')
            passed += ', system and user install, upgrade, uninstall'
        print('PASS: ' + passed)
