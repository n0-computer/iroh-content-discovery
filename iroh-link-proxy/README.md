# iroh-link-proxy

Serve a website over [iroh] and give it a `https://<key>.pkarr.net/` name. The
site's host needs no public address, no open port and no TLS certificate. A
browser with the [iroh link extension][extension] and the [gateway] opens the
name like any other website.

It builds on [`iroh-proxy-utils`][proxy-utils]: the site's host runs its
upstream proxy, and the gateway sends requests to it with a downstream proxy.
The `upstream` and `downstream` features select the side, and both are on by
default.

## Proxy records

A Pkarr key publishes a site with an SVCB record naming the endpoint that
serves it:

```text
_http._tcp  SVCB  1 <endpoint>. alpn=iroh-http-proxy/1 mandatory=alpn
```

`<endpoint>` is the iroh endpoint id in z-base-32. The record holds no origin.
The gateway sends each request to the endpoint as `http://<key>/<path>`. The
endpoint keeps a private map from keys to local origins, so one endpoint can
serve many sites, and refuses CONNECT tunnels and any key it does not know with
`403`. It sends the origin its public URL, `https://<key>.pkarr.net`, in
`X-Forwarded-Host`, `X-Forwarded-Proto` and `Forwarded`, with a pseudonym of the
gateway's endpoint in `X-Forwarded-For` and `Forwarded`. Redirects to the
origin or its public URL become paths. A site is always served from the
origin's root.

The record can sit beside an `HTTPS` record, and gateways that forward sites
use the SVCB record first. Older gateways skip it, since it marks `alpn` as
mandatory.

## Publishing a site

```sh
cargo run -p iroh-link-proxy --example publish -- 3000
```

This serves `http://localhost:3000/` and publishes it on the public Mainline
DHT until Ctrl-C. The origin can also be `host:port`.
Open the printed `https://<key>.pkarr.net/` URL with the extension enabled, or
the printed `<key>.pkarr.localhost` URL directly. Pass `--key-file <path>` to keep
the same name across runs. The endpoint's key is derived from that file, so
the published record stays valid after a restart.
Pass `--no-record` to publish nothing and serve the site under the endpoint
id, at the printed `iroh-<endpoint id>.localhost` URL. The gateway of this branch
does not serve these addresses yet.

The origin sees its own authority, such as `localhost:3000`, as `Host`, as
behind nginx or Apache. Redirects to that authority are mapped back to the
site. Pass `--public-host` to send `<key>.pkarr.net` instead, for an app that
builds absolute URLs from `Host`. A development server checking its host, such
as Vite, then needs that name in its allowed hosts.

## Frameworks and development servers

The origin sees the public URL in `Origin` and `X-Forwarded-Host`. Some
frameworks refuse it until it is trusted:

- Django: `https://<key>.pkarr.net` in `CSRF_TRUSTED_ORIGINS`, and
  `.pkarr.net` in `ALLOWED_HOSTS` with `--public-host`.
- Rails: `.pkarr.net` in `config.hosts`.
- Grafana: `<key>.pkarr.net` in `csrf_trusted_origins`.

Never publish a development server with a debugger or debug toolbar enabled.
Every visitor connects from the publisher's own machine, so tools shown only
to local users show to everyone. django-debug-toolbar does so when
`INTERNAL_IPS` holds `127.0.0.1`. Werkzeug's debugger trusts the `localhost`
Host sent by default, leaving its PIN as the only barrier.

Visitors carry the reverse risk. The gateway serves every site on a subdomain
of `localhost`. Vite's default CORS and the default dev origins of Next.js
16.3 and later trust any `*.localhost` origin. A published site can then read
such a server running on the visitor's machine.

[iroh]: https://github.com/n0-computer/iroh
[proxy-utils]: https://github.com/n0-computer/iroh-proxy-utils
[extension]: ../iroh-link-extension/README.md
[gateway]: ../iroh-link-gateway/README.md
