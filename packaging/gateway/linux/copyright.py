"""Write the Debian copyright file of the packages to dist/copyright.

n0-daemon's packaging ships it, as package.toml says.
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from stage import ROOT

MAINTAINER = 'n0 team <hello@n0.computer>'

def copyright():
    """Debian's machine-readable copyright file, with the MIT text from LICENSE-MIT."""
    holder, _, mit = (ROOT / 'LICENSE-MIT').read_text().partition('\n')
    # Debian marks blank lines in field text with a lone period.
    text = '\n'.join(f' {line}' if line.strip() else ' .' for line in mit.strip().splitlines())
    return f"""Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: iroh-link-gateway
Upstream-Contact: {MAINTAINER}
Source: https://github.com/n0-computer/iroh-content-discovery
Comment: The gateway is statically linked with Rust crates under their own
 licenses, mostly MIT or Apache-2.0, and also BSD, ISC, MPL-2.0, Unicode-3.0,
 and Zlib. Cargo.lock in the source repository lists them.

Files: *
Copyright: {holder.removeprefix('Copyright ')}
License: Expat or Apache-2.0

License: Expat
{text}

License: Apache-2.0
 On Debian systems, the full text of the Apache License, Version 2.0 can be
 found in /usr/share/common-licenses/Apache-2.0.
"""


if __name__ == '__main__':
    path = ROOT / 'dist' / 'copyright'
    path.parent.mkdir(exist_ok=True)
    path.write_text(copyright())
    print(path)
