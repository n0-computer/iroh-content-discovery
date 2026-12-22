# iroh-link-gateway

A localhost HTTP gateway for content-addressed files, including video. This is
workspace project four, adapted from the streaming approach in
[`iroh-examples/iroh-gateway`](https://github.com/n0-computer/iroh-examples/tree/main/iroh-gateway).

The gateway is a command as much as a library, so its `cli` feature is on by
default. Depend on it with `default-features = false` to embed `Gateway` in
another program without pulling in `clap` and `tracing-subscriber`.

## Try the full workflow

With the browser extension installed and enabled on port 45475:

```sh
cargo run -p iroh-link-gateway --example demo -- /path/to/video.mp4
```

Open the printed `https://<public-key>.pkarr.net/` URL and leave the command
running. By default this uses the **public Mainline DHT**, discovers public
address index servers, and starts the file provider, Pkarr publisher and HTTP
gateway in one process. The provider and gateway use normal iroh discovery and
relays. The full browser flow is:

```text
https://<public-key>.pkarr.net/
  -> http://<public-key>.pkarr.localhost:45475/   (serves the named content)
```

The gateway resolves the signed HTTPS record on Mainline; when it names
content, it serves it directly. The content then travels through real
iroh connections and server discovery. Public mode needs working outbound UDP
and a reachable address index server. Pass `--index-server IP:PORT` (or set
`IROH_ADDR_INDEX`) to select one explicitly if discovery fails. Startup can
take a minute. The Pkarr packet is republished every ten minutes, and the blob
provider must stay running. Files are imported into a
temporary disk-backed store cleaned up on normal shutdown. The example may use
additional disk space roughly equal to the file size.

Omit the file argument for a quick text greeting. Use `--port 8081` if needed,
and set the same port in the extension. The printed localhost blob URL also
works without the extension; following the Pkarr route's redirect needs the
extension to intercept `blake3.net`. Stop any other gateway on that port first.
Ctrl-C stops the demo.

For an isolated run without public DHT or relay services, opt in explicitly:

```sh
cargo run -p iroh-link-gateway --example demo -- --local-testnet
```

This starts a local DHT and index server, and uses in-memory iroh address discovery.
Links from this mode work only through this demo's gateway.

## Standalone gateway

```sh
cargo run -p iroh-link-gateway -- --listen 127.0.0.1:45475 --index-server 127.0.0.1:60125
```

Open:

```text
http://127.0.0.1:45475/blake3/<z32>
```

For a sendme/swarmie collection root, `/blake3/<z32>` automatically shows a
directory listing. If the collection has a top-level `index.html`, it redirects
to `/blake3/<z32>/` and serves that page instead; see
[Collections](#collections). Raw blobs continue to
stream directly from the same bare URL. Automatic collection detection is
limited to roots of at most 1 MiB; larger roots are served as raw blobs.

The same content is also served on per-hash and per-key subdomains of
`localhost`, which browsers and curl resolve to the loopback address:

```text
http://<z32>.blake3.localhost:45475/
http://<z32>.blake3.localhost:45475/<dir>/<name>
http://<public-key>.pkarr.localhost:45475/
```

Each hash and each key then has its own browser origin, and root-relative
links inside a collection, such as `/style.css` in an HTML page, resolve
within it. Listings served this way link to `/<path>` instead of
`/blake3/<z32>/<path>`.

The `/blake3` and `/pkarr` paths share one origin for all content, so their
responses carry `Content-Security-Policy: sandbox allow-downloads`: pages
there render without scripts, forms or storage. They stay useful for
downloads and for tools such as wget, which cannot resolve subdomains of
`localhost` on every system. Pages that need scripts work on the subdomains,
which the browser extension uses.

`<z32>` is the canonical lowercase **z-base-32 encoding of the 32-byte BLAKE3
hash** (52 characters), not hex or RFC 4648 base32. In Rust:

```rust,ignore
let path = format!("/blake3/{}", z32::encode(hash.as_bytes()));
```

Only loopback HTTP listeners are accepted, including `127.0.0.1` and `::1`.
There is no TLS configuration. The iroh connection to the content peer remains
encrypted and authenticated.

## Named providers

Content does not have to be announced on Mainline. A URL can name an endpoint
that serves it with `provider`, which may repeat up to four times:

```text
https://<z32>.blake3.net/<path>?provider=<endpoint-id>
```

The endpoint ID is accepted in z-base-32 or in hex. The extension forwards the
query unchanged. The gateway remembers the providers for the hash, at most eight
and most recently named first, so requests without the query, such as a page's
subresources, use them too. The URL and its origin are the same with or
without the hint.

Named providers are probed first and get a one-second head start. If one passes
its probe in that time, Mainline is not asked at all; otherwise the lookup
continues as usual, so a stale hint does not break announced content. A
provider is only reachable if the gateway can look up its address from its ID,
for example through the n0 DNS service where iroh-share daemons publish.

Hints are for the pages of one visit, not storage. They are kept in memory,
and each expires ten minutes after a URL last named it or it last passed a
probe for the hash; a failed probe does not renew it. After that, or after a
gateway restart, a URL that still carries `?provider=` teaches the gateway
again; one without it falls back to Mainline.

This suits content you are comfortable sharing with whoever has the link: the
link contains the provider's endpoint ID, and if no named provider answers, the
gateway asks Mainline for the hash's infohash. It is not a mechanism for
private content.

## Pkarr names

Publish a test redirect and keep it alive with the included example:

```sh
cargo run -p iroh-link-gateway --example pkarr-publish -- example.com
```

Leave it running alongside your gateway. After publication succeeds, open the
printed `https://<public-key>.pkarr.net/` URL with the extension enabled, or
use the printed localhost URL directly. This publishes to the public Mainline
DHT; the target is a hostname, without `https://` or a path. The example does
not start the gateway. For a content-addressed target, replace `example.com`
with `<hash>.blake3.net` and keep the content provider running too.

By default each run generates a temporary identity. To reuse a public key:

```sh
cargo run -p iroh-link-gateway --example pkarr-publish -- example.com --key-file /tmp/pkarr-test.key
```

The example creates the file if missing (mode `0600` on Unix), or reads its
32-byte secret key. Restart with the same key file and a different hostname to
update the destination. Stop the old publisher before changing the target.
It republishes every ten minutes, retries transient failures after thirty
seconds, and exits on Ctrl-C or a sequence conflict. Stopping does not delete
the record immediately; the DHT eventually expires it without republication.

`/pkarr/<public-key>` and `/pkarr/<public-key>/path?query` resolve a Pkarr
public key (canonical lowercase z-base-32) through the same Mainline node.
On a cache miss, the gateway uses the first verified BEP44 item returned by
Mainline; it does not wait for the full lookup to finish. `n0-mainline` verifies
the signature, and `simple-dns` decodes the value's apex `HTTPS` records; no
`pkarr` client or additional DHT implementation is used. It selects the supported
target with the lowest priority. A target of the form `<hash>.blake3.net`
names content this gateway can serve, so it is served inline, under the key's
own URL. Any other target redirects to `https://<target>/path?query`.
Paths and queries retain their original percent encoding; the bare key uses `/`.
Service-mode port parameters are supported. Targets must be conventional DNS
hostnames; root targets, bare public keys, and records requiring mandatory SVCB
parameters or no-default-alpn are not supported. A/AAAA records alone do not
define a redirect target.

Responses use `307 Temporary Redirect` and `Cache-Control: no-store`, so a new
signed record can change the destination. The gateway caches successful signed packets
in memory by public key (up to 1024 entries), for the minimum answer TTL capped at
30 seconds. Cache hits do not extend expiry; zero-TTL records and errors are not
cached. Paths and queries are applied separately on each request. Cache misses
perform a DHT lookup with a 60-second timeout. The first response can be an older
signed version. This favors latency over a search for the newest version.

An empty lookup can mean two things. Either no node has a packet for the
key, or no node answered at all. The second case happens when outbound UDP is
blocked, on an IPv6-only network, or just after a sleep or a network change,
when the routing table still holds nodes that went away. The gateway repeats
an empty lookup twice, after 1 and 2 seconds. Then it answers `503` "not
connected to the network yet" if no node answered any of the lookups, and
`404` otherwise.

Invalid keys return `400`, missing packets `404`, no answer from Mainline `503`,
packets without a supported HTTPS target `422`, invalid packets or a stopped
Mainline node `502`, and lookup timeouts `504`. Only failures that pass by
themselves carry `Retry-After`: no answer from Mainline, a hash without a
provider, timeouts and failed transfers. A `404` does not, because the key may
be mistyped. A browser (a request that accepts `text/html`) gets a page that
says what failed. For a failure with `Retry-After`, the page reloads itself
after that delay, which doubles with each reload. It stops after five reloads.
Other clients get the plain text reason. A `?download` request gets a failure
that carries `Retry-After` as `503`, the only status download managers retry.

Content targets are served inline, so the key stays in the address bar, the
bytes stay verified against the hash, and collections are served in place with
the same query flags as `/blake3`. A collection with a top-level `index.html`
redirects from `/pkarr/<key>` to `/pkarr/<key>/` (`302`, revalidated like the
content) and serves the page. The key keeps one origin as its content
changes, which a per-hash URL cannot. This route can be used directly on
localhost; the extension also routes
`https://<public-key>.pkarr.net/path?query` to
`http://<public-key>.pkarr.localhost:<port>/path?query`.

## Discovery

The gateway computes `SHA-1(blake3_hash_bytes)`, queries Mainline for content
providers, and resolves signed endpoint records through the address index. The
optional `filter_verified_providers(endpoint, hash, stream)` stage validates
each distinct candidate with an iroh-blobs size request backed by a Bao proof.
The gateway uses this filter with three concurrent probes and a ten-second
deadline per probe, skipping failed candidates. A lookup that finds no verified
provider is repeated after a pause of 2 seconds, then 4 seconds, while the next
lookup starts within ten seconds of the first. This helps when a publisher that
just restarted has not announced itself yet. If Mainline names no provider in
the first lookup, the gateway also asks Mainline which nodes answer for the
infohash. It answers `503` "not connected to the network yet" if none did and
no lookup named a provider. Otherwise it answers `503` with `Retry-After: 10`
and a message that names the hash, since the publisher is most likely offline
or restarting. The gateway reconnects to the first validated endpoint to stream
the blob. The provider must have published its signed endpoint record and
announced the content infohash, as in the workspace's `Publisher` and blobs
example.

Server configuration follows one priority order:

1. `--index-server IP:PORT` (`IROH_ADDR_INDEX`) skips discovery.
2. `--index-list-key KEY` (`IROH_ADDR_INDEX_LIST_KEY`) selects a curated Pkarr list
   of apex TXT `IPv4:port` records, publishable with iroh-share. It defaults to
   the list maintained by n0,
   `z6rb8uoy1pwuckhw8qx8i4qseczujxw4qakpe7xng3yi68wpyrqo`. See
   [publishing a list](../iroh-mainline-endpoint-discovery/README.md#curated-server-list-pkarr).
3. `--rendezvous-hash HEX` (`IROH_ADDR_INDEX_RENDEZVOUS`) enables the untrusted
   rendezvous fallback, for example with the protocol hash
   `b86c3d910e1a67ec9ba8a69a95bd7f8b08be923b`. It is off by default.

Rendezvous is used only if the curated list yields no addresses. The service,
and a gateway run with `--state-dir`, keep the last resolved list in
`index-list.pkarr` in the state directory, and use it when the record does not
resolve. Public keys are z-base-32 or 64 hex digits. Infohashes are 40 hex
digits. `--dht-port` controls the local Mainline UDP port (default: an available
port).

## Streaming and HTTP

The gateway retrieves a bounded prefix for MIME detection and the final Bao
chunk to verify the size. It then requests the Bao chunks covering the desired
byte range and trims them to exact HTTP byte boundaries. Every returned data
chunk is verified against the requested BLAKE3 hash. No complete-file download
or persistent blob store is required. HTTP consumption drives the peer stream;
dropping the HTTP body drops the upstream request.

- `GET` returns `200` and streams the file.
- Single closed (`bytes=10-99`), open-ended (`bytes=10-`), and suffix
  (`bytes=-100`) ranges return `206`, `Content-Range`, and exact `Content-Length`.
- Unsatisfiable byte ranges return `416` with `Content-Range: bytes */SIZE`.
- Multiple ranges return streamed `multipart/byteranges` responses with a
  per-part MIME type and Content-Range, and an exact overall Content-Length.
  Unsatisfiable parts are skipped when other parts are satisfiable.
- Malformed, unknown-unit, and excessive range sets (more than 16 parts) are
  ignored, returning the full representation with `200`.
- `HEAD` returns full metadata without a response body and ignores `Range`.
- Responses include `Accept-Ranges: bytes`, a hash-derived ETag and immutable
  caching headers. `If-None-Match` and strong ETag `If-Range` are supported.
  Content reached through a Pkarr key is sent with `public, no-cache` instead,
  since the key names content that changes; the ETag still makes revalidation
  cheap.
- MIME detection uses the verified prefix with the same `mime_classifier`
  library as the example gateway. Unknown binary data uses
  `application/octet-stream`; no filename extension is necessary.
- CORS permits GET/HEAD from browser pages and exposes range metadata.

## Collections

iroh-blobs collections are browsed under the root hash:

```text
http://127.0.0.1:45475/blake3/<z32>
http://127.0.0.1:45475/blake3/<z32>/<dir>/
http://127.0.0.1:45475/blake3/<z32>/<dir>/<name>
```

Collection names are treated as `/`-separated paths. A path that matches a
file name serves the file like a blob, with ranges, and a MIME type from the
file extension where known. Any other path is a directory. A directory that
contains an `index.html` serves that file, so a collection can be a website;
its URL first redirects to the same URL with a trailing slash, so relative links
in the page resolve inside the directory. Other directories are listed: an HTML
page with their subdirectories, their files, and a link to the parent. The bare
`/blake3/<z32>` serves the top level if the blob is detected as a collection;
`/blake3/<z32>/` always treats it as one.

All collection reads cap the root HashSeq at 1 MiB (at most 32,767 files).
The separate name-list limit allows 256 bytes per file in that HashSeq
(excluding its metadata hash), plus serialization overhead. This is a total
name-list budget, so individual paths
can be longer. These limits apply to automatic detection, explicit collection
paths, and `?tree`; they do not limit the sizes of the files being streamed.

Query flags:

- `?tree` on a root URL states that the blob is a collection. The gateway
  reads it directly, skipping automatic detection, and returns `422` if it is
  not a collection or exceeds either collection limit.
- `?download` saves the response instead of showing it, under the file's name
  in the collection, as `index.html` for a directory that serves one, or under
  the hash for a bare blob. On a root URL it saves
  the underlying hash sequence instead of a listing, and takes precedence over
  `?tree`. Listings link to it in a `Download` column.
- `?listing` on a directory shows its listing even if it has an `index.html`.
  Links in the listing keep the flag.
- `?sizes` on a listing shows file sizes. The gateway fetches the last chunk
  of each listed file, which verifies its size, up to 16 at a time.
- `?debug` on any URL of a hash shows a diagnostic page instead of the
  content: every peer Mainline returns for the root hash (IP and port), the
  endpoint the address index has for it or why there is none, and how long a
  probe of that endpoint took or why it failed. On a Pkarr URL it shows every
  answer for the key, the newest record in the zone format the iroh-share GUI
  uses, and a link to the debug page of the content it points to. It bypasses all caches
  and takes up to about half a minute. Providers that links named for the hash
  are listed and probed first.

The gateway discovers the provider
using the **root hash** and fetches files from that same provider, so child
hashes do not need separate Mainline announcements. `/blake3/<z32>/` on a blob
that is not a collection returns `422`, and a path that is neither a file nor
a directory returns `404`.

Malformed hashes return `400`; no verified provider returns `503`, with
`Retry-After: 5` when no Mainline node answered and `10` otherwise; failed
upstream operations return `502`; setup timeouts return `504`. Once HTTP headers
have been sent, transfer failures terminate the body rather than changing its
status. Discovery, connection establishment, and MIME/size probing share a
60-second budget; body reads have a 30-second inactivity timeout.

A bounded 128-entry cache reuses peer connections and MIME/size metadata for
successive video seeks. A second bounded cache retains collection manifests
and their provider connections. After selecting a validated provider, this
version does not retry a failed transfer with another peer or perform parallel
downloads.

## Tests

```sh
cargo test -p iroh-link-gateway
```

The integration test uses a local Mainline testnet, a real index server, an iroh-blobs
provider, and a TCP HTTP listener. It checks full streaming, video MIME detection,
byte-exact unaligned ranges, suffixes, multipart responses, HEAD, conditional requests, empty blobs,
invalid/missing content, and CORS without relying on public DHT or relay services.

## Debugging

Both the gateway and the demo honor `RUST_LOG`. To trace the full lookup and
transfer path while keeping dependency logs quiet:

```sh
RUST_LOG=info,iroh_link_gateway=debug,iroh_mainline_endpoint_discovery=debug,demo=debug \
  cargo run -p iroh-link-gateway --example demo -- --port 8081
```

Set the extension's port to the same value. Use the same `RUST_LOG` filter with
`cargo run -p iroh-link-gateway -- ...` for a standalone gateway.
Debug output includes request paths and response status/timing, Pkarr packet
sequences and redirect destinations, server addresses and lookup results,
selected endpoint IDs, connection timing/errors, cache hits, blob metadata,
and body transfer completion/errors. It does not log secret keys or blob data.
Add `iroh=debug` to investigate address discovery and transport internals.

## License

This project is licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  https://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  https://opensource.org/licenses/MIT)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.

## Installers and the service

The installers start the gateway at login, and it listens on `127.0.0.1:45475`.
Windows x64 uses an Inno Setup `.exe`, and macOS Apple Silicon uses a `.pkg` for
the current user. Neither needs administrator access. Stop any other gateway
that uses port 45475 before you install. If the port is in use, the gateway
fails to start and leaves the other application running.

- Windows installs in `%LOCALAPPDATA%\Programs\Iroh Link Gateway`, with Start,
  Stop, browser extension, and Uninstall entries in the Start menu. On Windows 11
  24H2 and later, the gateway opens no console window outside a terminal.
- macOS installs `Iroh Link Gateway.app`, Start and Stop commands, and an
  uninstaller in `~/Applications`. A LaunchAgent for your user runs the gateway.
  Start registers it, and Stop removes it. Opening the app also starts the
  gateway. Install for your account, without `sudo`.

The gateway installs and controls its own service with [n0-daemon], on Linux,
macOS, and Windows:

```sh
iroh-link-gateway daemon install            # a user service that starts at login
iroh-link-gateway daemon install --system   # a system service that starts at boot
iroh-link-gateway daemon status             # whether it is installed and running
iroh-link-gateway daemon logs               # the service's log
iroh-link-gateway daemon stop               # stop it until the next login or boot
iroh-link-gateway daemon uninstall          # remove the service, and keep the settings
```

An install shows its plan and asks first. It copies the binary to `~/.local/bin`,
or to `/usr/local/bin` for a system service. If a user other than root can change
`/usr/local/bin`, a system install uses `/opt/iroh-link-gateway/bin` instead. With
`--inplace`, the service runs the binary where it is, as the installers do. To update the service, run
`daemon install` again from the newer binary. The Linux system service runs as a
temporary unprivileged user in a systemd sandbox. An install also replaces the
launcher and the `install.sh` services of earlier versions.

Linux x64 and arm64 get a `.tar.gz` with a statically linked `iroh-link-gateway`.
Unpack it, and install the service with `./iroh-link-gateway daemon install`.
Without systemd, run the gateway with the service manager you use. It also runs
straight from the unpacked archive as `./iroh-link-gateway`.

The same binary also comes as Debian/Ubuntu (`.deb`), Fedora (`.rpm`), and Arch
Linux (`.pkg.tar.zst`) packages for x64 and arm64. They install the gateway in
`/usr/bin` and both systemd units. The system unit runs the gateway as a dynamic
unprivileged user. As with other Debian services, installing the `.deb` enables
and starts the system service. Following Fedora and Arch Linux practice, the
`.rpm` and Arch packages enable nothing, so choose a service after installing:

```sh
sudo systemctl enable --now iroh-link-gateway   # system service, starts at boot
systemctl --user enable --now iroh-link-gateway # user service, runs while you are logged in
```

To use the user service on Debian or Ubuntu instead, first run
`sudo systemctl disable --now iroh-link-gateway`. Upgrades leave it disabled.
Upgrading the package restarts a running system service. Restart a user service
yourself with `systemctl --user restart iroh-link-gateway`. Removing the package
stops and disables the system service and keeps its state, unless you purge the
Debian package. The package cannot reach user services, so run
`systemctl --user disable --now iroh-link-gateway` as each user who enabled one
before you remove it.

The installers do not include the browser extension and do not change browser
profiles. Install it for Chrome or Brave from the [Chrome Web Store][chrome-store].
The Windows installer offers to open that page when it finishes. For Firefox, see
the [extension README](../iroh-link-extension/README.md#install-in-firefox).
Upgrading removes the unpacked extension files that older installers included.

### Settings and logs

The service keeps its state and settings in its data directory. Uninstalling
keeps this directory.

| Service | Data directory |
| --- | --- |
| Windows | `%LOCALAPPDATA%\iroh-link-gateway` |
| macOS | `~/Library/Application Support/iroh-link-gateway` |
| Linux, user | `~/.local/state/iroh-link-gateway`, or `$XDG_STATE_HOME/iroh-link-gateway` |
| Linux, system | `/var/lib/iroh-link-gateway` |

`arguments.json` in the data directory is a JSON array of extra gateway
arguments, initially `[]`. For example, `["--listen", "127.0.0.1:8081"]` selects
another port. Edit the file, then run `iroh-link-gateway daemon restart`. Use the
same port in the browser extension. On Linux, a systemd drop-in can also pass
arguments. Run `systemctl edit iroh-link-gateway` (with `--user` for the user
service), add the lines below, and restart the service:

```ini
[Service]
Environment="IROH_GATEWAY_ARGS=--listen 127.0.0.1:8081"
```

On macOS the log is `~/Library/Logs/iroh-link-gateway.log`. On Windows it is
`iroh-link-gateway.log` in the data directory. A log larger than 5 MiB moves to
`iroh-link-gateway.previous.log`. On Linux the gateway logs to the journal.
`iroh-link-gateway daemon logs` prints the log on every platform.

The service retries index discovery while offline, and it can stop while it
waits. It binds its local listener first, and discovery must succeed before it
can serve content. No HTTP administration endpoint is exposed.
`--state-dir` gives a gateway a state directory of its own, for isolated
instances and testing.

### Building installers

[n0-daemon]'s packaging builds the deb, rpm, and Arch Linux packages, the macOS
pkg, the Windows installer, and the Linux archive from the gateway's binary.
`packaging/gateway/package.toml` describes them, with the gateway's own installer
steps and its own checks. Build the `iroh-link-gateway` package's binaries for
`x86_64-pc-windows-msvc`, `aarch64-apple-darwin`, `x86_64-unknown-linux-musl`, or
`aarch64-unknown-linux-musl` in release mode, then run:

```sh
# One directory per Rust target with the binary, as n0-daemon's packaging reads it:
mkdir -p dist/binaries/<target>
cp target/<target>/release/iroh-link-gateway dist/binaries/<target>/
# On Linux, the Debian copyright file of the packages:
python packaging/gateway/linux/copyright.py
# The packages, the installer, or the Linux archive for this system, with a
# checkout of n0-daemon, and nfpm on Linux or Inno Setup on Windows:
python <n0-daemon>/.github/actions/package/build.py --config packaging/gateway/package.toml \
    --binaries dist/binaries --version <version> --out dist/packages
```

The files go into `dist/packages`, with the names of the releases. The release
job writes one `SHA256SUMS` over them. The macOS app is ad-hoc signed. The
installer is not Developer ID signed or notarized, and Windows installers are
unsigned. On CI, n0-daemon's packaging installs, upgrades, and removes each
package, and `packaging/gateway/smoke_check.py` checks the gateway after each
step. The Linux smoke test also starts and stops the gateway from the unpacked
archive in a temporary directory, and that part also runs outside CI. The
`Gateway installers` workflow builds PR artifacts and supports manual runs. Only
`gateway-v*` tags publish GitHub release assets. The Linux packages are release
assets only: there is no APT, DNF, or pacman repository. No Intel macOS binary is
built.

[chrome-store]: https://chromewebstore.google.com/detail/iroh-link/aajlbmaphckgbinhnifpiggcmdfnofcd
[n0-daemon]: https://github.com/n0-computer/n0-daemon
