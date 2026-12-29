# iroh-link-publisher

Publishes folders and local servers as sites at `https://<key>.pkarr.net/`,
from one config file. It runs as a service through n0-daemon.

```toml
# publisher.toml; relative paths start at this file's folder.
state = "state"                                # endpoint key, blobs of static sites
pkarr_relays = ["https://relay.pkarr.org"]     # optional: relays get each record too

[sites.docs]
dir = "/srv/docs"
keyfile = "keys/docs.key"                      # 32 secret bytes, mode 0600

[sites.downloads]
dir = "/srv/downloads"
keyfile = "keys/downloads.key"
mode = "static"

[sites.app]
origin = "localhost:8080"
keyfile = "keys/app.key"
```

A site has one of three sources:

- `dir` with `mode = "live"`, the default: visitors' requests come over iroh
  and are answered from the folder as it is now. The key names this machine's
  endpoint with an SVCB record (`iroh-link-proxy`).
- `dir` with `mode = "static"`: the folder is published as a collection of
  blobs, and the key names its hash. After a change, once the folder has been
  quiet for two seconds, it is imported again and the key names the new hash.
  This machine provides the blobs and keeps the previous collection too.
- `origin`: a server on this machine, served live as with `dir`. It gets the
  site's public name, `<key>.pkarr.net`, as `Host`.

Files and folders whose name starts with a dot are left out, except
`.well-known`, and so are links and files ending in `.log`, `.pid`, `.key`,
`.endpoint`, `.pem` and `.jks`. A key file must not be readable by others: the
publisher refuses to start otherwise. Each site needs its own key, since one
record names one site.

```sh
iroh-link-publisher key keys/docs.key        # makes the key, prints the link
iroh-link-publisher check --config publisher.toml
iroh-link-publisher run --config publisher.toml
iroh-link-publisher daemon install --config publisher.toml
iroh-link-publisher daemon status
iroh-link-publisher daemon logs -f
iroh-link-publisher daemon restart
```

Without `--config`, the service reads `publisher.toml` in its config
directory, `~/.config/iroh-link-publisher/` on Linux. Keep it running: this
machine is the only provider of its sites.

## License

Licensed under either of [Apache License, Version 2.0](../LICENSE-APACHE) or
[MIT license](../LICENSE-MIT) at your option.
