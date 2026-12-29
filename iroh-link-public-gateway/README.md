# iroh-link-public-gateway

Serves chosen [Pkarr](https://pkarr.org)-named iroh sites to ordinary browsers,
at `https://<name>.<your domain>`. It serves both kinds of sites that
`iroh-link-gateway` knows: static ones, and ones forwarded to an iroh endpoint.
Nothing else is reachable through it.

```sh
cp gateway.example.toml gateway.toml   # and edit it
iroh-link-public-gateway --setup       # asks for the missing passwords
sudo iroh-link-public-gateway          # serves; root is for ports 80 and 443
```

[`gateway.example.toml`](gateway.example.toml) shows every setting. Paths are
relative to the file.

## Certificates

By default each site gets its own certificate from Let's Encrypt, over port 443
(TLS-ALPN-01). A record for `<name>.<domain>` or for `*.<domain>` has to point at
the server; no access to the DNS server is needed. The names of the sites then
appear in the public certificate logs. If the name has an IPv6 address too,
that one has to reach the server as well.

Let's Encrypt gives wildcard certificates only over DNS, which this program does
not do. With `wildcard = true` it uses the files `cert` and `key` instead, read
once at the start.

## Behind a reverse proxy

With `tls = false` the gateway serves plain HTTP, at `127.0.0.1:8080` unless
`http` names another address, and needs no certificates. The proxy in front has
to pass on the `Host` header and WebSocket upgrades, for example with Caddy:

```text
docs.example.org, team.example.org {
    reverse_proxy 127.0.0.1:8080
}
```

## Cache

Content of static sites is kept on disk in `state/cache`, at most `cache_mib` in
all (4096 by default), and what was not used for longest goes first. `cache_mib`
in a site bounds that site too. Files larger than an eighth of a limit are passed
on without being kept. Forwarded sites are not cached.

## Passwords

A site with `auth` asks for a user and a password (HTTP Basic). The file is in
the format of `htpasswd -B`, so `htpasswd` can add more users; restart
afterwards. The password is not passed on to the site.

## As a service

The service runs without root, and keeps everything in one folder:

```sh
sudo mkdir -p /var/lib/iroh-link-public-gateway
sudo cp gateway.toml *.htpasswd /var/lib/iroh-link-public-gateway/
sudo iroh-link-public-gateway daemon install
sudo iroh-link-public-gateway daemon logs -f
```

A service cannot ask for passwords. After adding a site to that file, run
`sudo iroh-link-public-gateway --setup --config <the file>` and
`sudo iroh-link-public-gateway daemon restart`.
