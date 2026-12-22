"""Move the packages n0-daemon's packaging built into dist/, with the release's names and checksums."""
import pathlib
import shutil
import sys

from stage import ROOT, checksum, version

ARCHITECTURES = {'x86_64': 'x64', 'aarch64': 'arm64'}
LINUX = ['.deb', '.rpm', '.pkg.tar.zst']


def collect(packages):
    dist = ROOT / 'dist'
    moved = []
    for path in sorted(packages.rglob('*')):
        if not path.is_file():
            continue
        name = path.name
        suffix = next((suffix for suffix in LINUX if name.endswith(suffix)), None)
        if suffix:
            # One directory per Rust target, such as x86_64-unknown-linux-musl.
            arch = ARCHITECTURES[path.parent.name.split('-')[0]]
            name = f'iroh-link-gateway-{version()}-linux-{arch}{suffix}'
        moved.append(pathlib.Path(shutil.move(path, dist / name)))
    for path in moved:
        checksum(path)
        print(path)


if __name__ == '__main__':
    collect(pathlib.Path(sys.argv[1]))
