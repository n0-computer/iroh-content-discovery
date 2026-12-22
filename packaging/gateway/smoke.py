"""Checks the gateway after each step of n0-daemon's smoke test.

The service listens on its default port. On macOS, opening the app starts the
service again after Stop removed it.
"""
import os
import pathlib
import socket
import subprocess
import sys
import time

PORT = 45475


def listening():
    try:
        with socket.create_connection(('127.0.0.1', PORT), timeout=5):
            return True
    except OSError:
        return False


def wait(condition, message):
    for _ in range(300):
        if condition():
            return
        time.sleep(0.1)
    sys.exit(f'failed: {message}')


phase = os.environ['N0_PACKAGE_PHASE']
if phase in ('install', 'upgrade'):
    wait(listening, f'the service does not listen on port {PORT}')
if phase == 'stop':
    binary = pathlib.Path(os.environ['N0_PACKAGE_BINARY'])
    subprocess.run(['/usr/bin/open', str(binary.parents[2])], check=True)
    wait(listening, 'opening the app did not start the service')
print(f'ok: the gateway after the {phase}')
