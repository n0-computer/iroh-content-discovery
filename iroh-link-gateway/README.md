# iroh-link-gateway

A localhost HTTP gateway for content-addressed files, including video. This is
workspace project four, adapted from the streaming approach in
[`iroh-examples/iroh-gateway`](https://github.com/n0-computer/iroh-examples/tree/main/iroh-gateway).

The gateway is a command as much as a library, so its `cli` feature is on by
default. Depend on it with `default-features = false` to embed `Gateway` in
another program without pulling in `clap` and `tracing-subscriber`.
The `cache` feature, off by default, adds a store behind the gateway and sites
available offline, see [Store](#store).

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
On a cache miss, the gateway reads the verified BEP44 items from Mainline for
300 ms after the first one arrives, and uses the one with the highest sequence
number. It does not wait for the full lookup to finish. `n0-mainline` verifies
the signature, and `simple-dns` decodes the value's `HTTPS` records. No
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
perform a DHT lookup with a 60-second timeout. A newer signed version that
arrives after those 300 ms is missed. This favors latency over a search for the
newest version.
Requests for the same key share one lookup. It goes on in the background after
the request ends, so a later request finds its result in the cache. At most 64
lookups run in the background. A request beyond that looks up on its own.
`Gateway::shutdown` stops the lookups in the background.
With a store, the stored `pkarr/<key>` record is served when the lookup fails
or takes more than 3 seconds. With a store and no resolver yet, a miss first
waits up to 45 seconds for one.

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

A page loaded before its name moved still gets the files that only its own
version has, such as lazily loaded chunks with hashed names. The gateway
remembers in memory the last three contents each name served before the
current one. A file that the current content does not have comes from the
most recently served of them that has it. The fallback applies only to a
request that meets all of these conditions:

- It asks for a file. A directory of a previous content gives no listing and
  no redirect.
- Its `Sec-Fetch-Site`, if it has one, is `same-origin`. Browsers always
  send it, so other sites cannot read files the name no longer points at.
- Its `Sec-Fetch-Dest`, if it has one, is `script`, `style`, `font`, `image`
  or `worker`, and it is no navigation. A page or a frame gets no old file,
  so a link to a path that only an old version has gives `404`.
- A request without fetch metadata, as from `curl` or the Android app's
  WebView, falls back.
- In a browser, it comes in on the subdomain of the key or one of its apps,
  `<public-key>.pkarr.localhost` or `<app>-<public-key>.pkarr.localhost`.
  Pages on the `/pkarr/<public-key>/` and `/pkarr/<app>-<public-key>/` routes
  are sandboxed, so their requests are `cross-site`.

The gateway reads previous contents from memory or its store, so a miss does
not wait for the network. If the latest previous content is not there, the
gateway fetches it in the background, at most once every 2 minutes.
`Gateway::shutdown` stops these fetches. A response from a previous content
has the header `iroh-link-version: <hash>`. The name's `?debug` page lists the
previous contents when the user opens it directly.

### Apps of a key

One key can publish several apps besides its apex. Each app has its own
origin, and its link puts the app before the key in one DNS label:

| | Apex | App `chat` |
| --- | --- | --- |
| Link | `https://<key>.pkarr.net/` | `https://chat-<key>.pkarr.net/` |
| Local origin | `http://<key>.pkarr.localhost:45475/` | `http://chat-<key>.pkarr.localhost:45475/` |
| Path | `/pkarr/<key>/` | `/pkarr/chat-<key>/` |
| Record in the packet | `<key>` | `chat.<key>` |

One label keeps the link under the `*.pkarr.net` certificate, which does not
cover a deeper name such as `chat.<key>.pkarr.net`. A label has at most 63
bytes and the key takes 52, so an app name has 1 to 10 lowercase letters and
digits, in groups joined by single hyphens. z-base-32 has no `-`, so the key
is always the last 52 characters.

All apps of a key share its one signed packet, so one lookup serves them all.
A packet has at most 1000 bytes, enough for the apex and about nine apps
that point at content. A record that does not fit makes `set_https` or
`set_app` fail, and the packet stays as it was.

Each app is a site of its own: it has its own cache group, its own previous
contents, and is kept offline on its own. Publish an app with
`PkarrPublisher::set_app`, or with the example. It publishes the apex and
each `--app <app>=<target>` in one packet:

```sh
cargo run -p iroh-link-gateway --example pkarr-publish -- <hash>.blake3.net --app chat=<hash>.blake3.net
```

One publisher process holds all names of a key. A second process that
publishes the same key replaces the packet, with the names of the first one
gone, at its next round.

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

Rendezvous is used only if the curated list yields no addresses. With
`--state-dir`, the last resolved list is kept in `index-list.pkarr` and used
when the record does not resolve. Public keys are z-base-32 or 64 hex digits;
infohashes are 40 hex digits. `--dht-port` controls the local Mainline UDP port
(default: an available port).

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
  cheap. A root of a hash sequence's size gets `public, no-cache` too when the
  gateway cannot tell within 5 seconds whether it is a collection, so a later
  load can still find the collection.
- MIME detection uses the verified prefix with the same `mime_classifier`
  library as the example gateway. Unknown binary data uses
  `application/octet-stream`; no filename extension is necessary.
- CORS permits GET/HEAD from browser pages and exposes range metadata.

## Store

Without a cache, the gateway stores no content: every request asks a
provider. The `cache` feature adds `Gateway::with_cache`, and `--store <DIR>`
and `--store-max-mib` (default 1024) on the command line. They put an
iroh-blobs store behind the gateway, bounded by
[`iroh-blobs-cache`](https://github.com/n0-computer/iroh-blobs-cache).
The flags exist only in a binary built with the feature:

```sh
cargo run -p iroh-link-gateway --features cache -- --store /path/to/store
```

With a store:

- Requests are served from the store. Chunks it lacks are fetched from a
  provider, Bao-verified into the store, then served, in steps that grow
  from 256 KiB to 4 MiB. A provider is dialed only when something is
  missing, so content that is fully in the store works offline.
- The store is keyed by hash, so the same file under two names is stored
  once, and a transfer that broke off continues where it stopped.
- The newest verified Pkarr record of each key is stored under
  `pkarr/<key>`, and used when a lookup fails, takes more than 3 seconds,
  or finds an older one. `forget` keeps it while another name of the key
  has cached content or is available offline.
- Every blob served for a site is cached in the site's group, its host
  label (`<z32>.blake3`, `<z32>.pkarr` or `<app>-<z32>.pkarr`). Some are
  not cached. They come from the store if it has them, and else stream from
  a provider without being written:
  - `?download` responses.
  - Navigations that the browser saves: `Sec-Fetch-Mode: navigate` with
    `Sec-Fetch-Dest: empty` (a link with a `download` attribute), or with
    `Sec-Fetch-Dest: document` and a type that browsers do not show, such
    as an archive or `application/octet-stream`.
  - Blobs larger than an eighth of the limit, and every blob while the
    disk is nearly full (`BlobCache::admits`), unless the site is
    available offline.
- A cached read fetches the chunks it lacks in windows of up to 4 MiB. The
  first window is in the store before the response starts, so a failure
  gets a status. Later windows go out while their chunks arrive.
- `http://localhost:<port>/debug/cache` shows the cache's usage, counters,
  and sites. It answers only when opened directly, not to a page.

A `Site` is content named by its hash, or a Pkarr name. `site`, `sites`,
`set_offline`, `watch_site`, `forget`, `clear`, `storage`, and
`set_auto_update` cover what an app shows for one. `shutdown` stops the
saves, lookups and fetches of previous contents that run in the background.
An app calls it before it shuts the cache down.

### Sites available offline

A site available offline has its content under named tags. The cache never
counts or evicts tagged content.

| Tag | Content |
| --- | --- |
| `offline/<label>` | what the site is served from offline, set once it is complete |
| `offline-next/<label>` | what a save fetches, the first time or for an update |
| `offline-record/<name>` | for a name, `<key>` or `<app>-<key>`, the record that points at `offline/<label>` |

`set_offline(&site, true)` finds the root, and for a name its record, tags
it `offline-next/`, and returns. A background task fetches the rest, then
renames the tag to `offline/` in one step. A save that fails or stops keeps
what it fetched, and continues on the next start. Tagged content does not
count against the limit, so a save does not start while the disk is nearly
full, and stops when it gets there: below half of the cache's
`min_free_bytes`, 512 MiB by default.

Online, a name serves its newest record. Offline, or when the lookup takes
more than 3 seconds, it serves the newest of `pkarr/<key>` and
`offline-record/<name>` whose content is complete. With automatic updates on,
a lookup that finds a newer record saves the new content of every name of
the key that is available offline. The old version stays tagged until the
new one is complete.

Not done yet: each missing step of a read is a separate request to the
provider. One request for the whole missing range would save a round trip
per step.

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
cargo test -p iroh-link-gateway --features cache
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

## Per-user installers

The gateway installers start the gateway at login and listen on `127.0.0.1:45475`.
Windows x64 uses an Inno Setup `.exe`; macOS Apple Silicon uses a current-user
`.pkg`. Installation does not require administrator access. Stop any other gateway
using port 45475 before installation.
An occupied port fails startup without stopping the other application.

- Windows installs in `%LOCALAPPDATA%\Programs\Iroh Link Gateway` with Start, Stop,
  browser extension, and Uninstall entries in the Start menu.
- macOS installs `Iroh Link Gateway.app`, Start/Stop commands, and an uninstaller
  under `~/Applications`. A per-user LaunchAgent runs
  the gateway; Start registers it and Stop unregisters it. The app also starts
  the gateway when opened. Install for your account without `sudo`.

Linux x64 and arm64 get a `.tar.gz` with a statically linked `iroh-link-gateway`,
an `install.sh` script, and systemd units. systemd starts, stops, and restarts
the gateway, so the Linux archive has no `iroh-link-gateway-background` launcher.

- `sudo ./install.sh` installs the gateway in `/usr/local/bin`, then enables and
  starts the system service `iroh-link-gateway.service`. The service runs as a
  dynamic unprivileged user and starts at boot.
- `./install.sh --user` installs the gateway in `~/.local/bin`, then enables and
  starts a systemd user service of the same name, which runs while you are
  logged in. Run it without `sudo`.
- Add `--uninstall` to either command to stop the service and remove those files.

Running `install.sh` again upgrades the installation and restarts the service.
Without systemd the files are installed and nothing is started. The gateway also
runs straight from the unpacked archive as `./iroh-link-gateway`.

The same files also come as Debian/Ubuntu (`.deb`), Fedora (`.rpm`), and Arch
Linux (`.pkg.tar.zst`) packages for x64 and arm64. They install the gateway in
`/usr/bin` and both systemd units. As with other Debian services, installing the `.deb`
enables and starts the system service. Following Fedora and Arch Linux practice,
the `.rpm` and Arch packages enable nothing, so choose a service after
installing:

```sh
sudo systemctl enable --now iroh-link-gateway   # system service, starts at boot
systemctl --user enable --now iroh-link-gateway # user service, runs while you are logged in
```

To use the user service on Debian or Ubuntu instead, first run
`sudo systemctl disable --now iroh-link-gateway`; upgrades leave it disabled.
Upgrading the package restarts a running system service; restart a user service
yourself with `systemctl --user restart iroh-link-gateway`. Removing the package
stops and disables the system service and keeps its state, unless you purge the
Debian package. The package cannot reach user services, so run
`systemctl --user disable --now iroh-link-gateway` as each user who enabled one
before removing it.

The installers do not include the browser extension and do not modify browser
profiles. Install it for Chrome or Brave from the [Chrome Web Store][chrome-store];
the Windows installer offers to open that page when it finishes. For Firefox, see
the [extension README](../iroh-link-extension/README.md#install-in-firefox).
Upgrading removes the unpacked extension files that older installers included.

Settings and logs live in `%LOCALAPPDATA%\iroh-link-gateway` on Windows and
`~/Library/Application Support/iroh-link-gateway` on macOS. `gateway.log` contains
runtime logs; on gateway startup, logs larger than 5 MiB replace
`gateway.previous.log` and `gateway.log` starts empty. Logs are not rotated while
the gateway is running. `launcher.log` contains startup failures. Uninstall
preserves this directory.

`arguments.json` is a JSON array of gateway CLI arguments, initially `[]`.
For example, `["--listen", "127.0.0.1:8081"]` selects another port. Stop the gateway,
edit the file, and start it again; use the same port in the browser extension.
On macOS, use the Start command to update the LaunchAgent's arguments.
On Linux, the systemd services keep their state in `/var/lib/iroh-link-gateway`
for the system service and `~/.local/state/iroh-link-gateway` (or
`$XDG_STATE_HOME/iroh-link-gateway`) for the user service. They do not read
`arguments.json` and log to the journal instead of `gateway.log`. Run `systemctl edit iroh-link-gateway` (with `--user` for the
user service), add the lines below, and restart the service:

```ini
[Service]
Environment="IROH_GATEWAY_ARGS=--listen 127.0.0.1:8081"
```

The background gateway retries index discovery while offline and can be stopped
while waiting. Startup readiness means the local listener is bound; discovery
must succeed before content requests can be served.

The local lifecycle files are separate from the HTTP content server. No HTTP
administration endpoint is exposed. `iroh-link-gateway-background` starts the gateway;
its `stop` and `status` commands operate on the current user's instance. An optional
`--state-dir` is available for isolated instances and testing.

### Building installers

Build the `iroh-link-gateway` package's binaries for
`x86_64-pc-windows-msvc`, `aarch64-apple-darwin`, `x86_64-unknown-linux-musl`, or
`aarch64-unknown-linux-musl` in release mode, then run:

```sh
python packaging/gateway/stage.py <target>
# On Windows (PowerShell):
./packaging/gateway/windows/build.ps1
# On macOS:
python packaging/gateway/macos/build.py
# On Linux, with nfpm (https://nfpm.goreleaser.com) for the packages:
python packaging/gateway/linux/build.py <target>
python packaging/gateway/linux/packages.py <target>
```

Installers, Linux archives and packages, and SHA-256 files are written to
`dist/`. The macOS app is ad-hoc signed; the installer is not Developer ID signed
or notarized. Windows installers are unsigned. Native install/upgrade/uninstall smoke tests run on ephemeral CI runners;
the Linux smoke test also starts and stops the gateway from the unpacked archive
in a temporary directory, and the package smoke test installs, upgrades, and
removes each package in a Debian, Fedora, and Arch Linux container. Those parts
also run outside CI.
The `Gateway installers` workflow builds PR artifacts and supports manual runs;
only `gateway-v*` tags publish GitHub release assets. The Linux packages are
release assets only; there is no APT, DNF, or pacman repository. No Intel macOS
binary is built.

[chrome-store]: https://chromewebstore.google.com/detail/iroh-link/aajlbmaphckgbinhnifpiggcmdfnofcd
