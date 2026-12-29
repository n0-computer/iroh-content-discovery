# iroh-link-public-gateway

Serves chosen [Pkarr](https://pkarr.org)-named iroh sites to ordinary browsers,
at `https://<name>.<your domain>`. It serves both kinds of sites that
`iroh-link-gateway` knows: static ones, and ones forwarded to an iroh endpoint.
Nothing else is reachable through it.

```sh
cp gateway.example.toml gateway.toml          # and edit it
iroh-link-public-gateway --setup              # asks for the missing passwords
iroh-link-public-gateway gateway.toml         # asks too, if one is missing
```

[`gateway.example.toml`](gateway.example.toml) shows every setting. Paths are
relative to the file.

## Certificates

By default each site gets its own certificate from Let's Encrypt, over port 443
(TLS-ALPN-01). A record for `<name>.<domain>` or for `*.<domain>` has to point at
the server; no access to the DNS server is needed. The names of the sites then
appear in the public certificate logs.

Let's Encrypt gives wildcard certificates only over DNS, which this program does
not do. With `wildcard = true` it uses the files `cert` and `key` instead, read
once at the start.

## Passwords

A site with `auth` asks for a user and a password (HTTP Basic). The file is in
the format of `htpasswd -B`, so `htpasswd` can add more users; restart
afterwards. The password is not passed on to the site.

## As a service

```ini
[Service]
WorkingDirectory=/var/lib/iroh-gateway
ExecStart=/usr/local/bin/iroh-link-public-gateway gateway.toml
DynamicUser=yes
StateDirectory=iroh-gateway
AmbientCapabilities=CAP_NET_BIND_SERVICE
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Run `--setup` in a terminal first: a service cannot ask for passwords.
