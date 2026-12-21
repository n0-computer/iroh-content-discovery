# iroh-link-proxy

Serve a website over [iroh] and give it a `https://<key>.pkarr.net/` name. The
site's host needs no public address, no open port and no TLS certificate. A
browser with the [iroh link extension][extension] and the [gateway] opens the
name like any other website.

It builds on [`iroh-proxy-utils`][proxy-utils]: the site's host runs its
upstream proxy, and the gateway sends requests to it with a downstream proxy.

## Proxy records

A Pkarr key publishes a site with an SVCB record naming the endpoint that
serves it:

```text
_http._tcp  SVCB  1 <endpoint>. alpn=iroh-http-proxy/1 mandatory=alpn
```

`<endpoint>` is the iroh endpoint id in z-base-32. The record holds no origin.
The gateway sends each request to the endpoint as `http://<key>/<path>`. The
endpoint replaces the request's forwarded headers with
`X-Forwarded-Host: <key>.pkarr.net`, `X-Forwarded-Proto: https`, and a
pseudonym of the gateway's endpoint in `X-Forwarded-For` and `Forwarded`. The
endpoint keeps a private map from keys to local origins, so one endpoint can
serve many sites, and refuses CONNECT tunnels and any key it does not know with
`403`. A site is always served from the origin's root.

`ProxyRecord::to_packet` builds the packet and `ProxyRecord::from_packet` reads
it. The record can sit beside an `HTTPS` record, and gateways that forward
sites use the SVCB record first. Older gateways skip it, since it marks `alpn`
as mandatory. A record making any other key mandatory is skipped, as RFC 9460
requires.

## Publishing a site

```sh
cargo run -p iroh-link-proxy --example publish -- 3000
```

This serves `http://localhost:3000/` and publishes it on the public Mainline
DHT until Ctrl-C. The origin can also be `host:port`.
Open the printed `https://<key>.pkarr.net/` URL with the extension enabled, or
the printed `pkarr.localhost` URL directly. Pass `--key-file <path>` to keep
the same name across runs. The endpoint's key is derived from that file, so
the published record stays valid after a restart.
Pass `--no-record` to publish nothing and serve the site under the endpoint
id, at the printed `iroh-<endpoint id>.localhost` URL.

The origin sees its own authority, such as `localhost:3000`, as `Host`, as
behind nginx or Apache. Redirects to that authority are mapped back to the
site. Pass `--public-host` to send `<key>.pkarr.net` instead, for an app that
builds absolute URLs from `Host`. A development server checking its host, such
as Vite, then needs that name in its allowed hosts.

## The library

- `ProxyRecord` is a Pkarr public key and the endpoint serving it, with its record
  encoding. `ProxyRecord::endpoint_authority` is the destination for
  `DownstreamProxy::send_request`.
- `Origins` maps the keys an `UpstreamProxy` serves to their local origins.
  `OriginHost` picks the `Host` the origins receive.
  `Origins::with_endpoint_site` adds `[<site>.]<endpoint id>`, which has no
  public name, so its origin always receives its own `Host` and no
  `X-Forwarded-Host` or `X-Forwarded-Proto`.

`DownstreamProxy`, `UpstreamProxy` and their errors are re-exported from
`iroh-proxy-utils`, so the gateway and publishers use one version.

Two features select the side, and both are on by default:

- `downstream` sends requests to sites, with `DownstreamProxy`. The gateway
  uses only this one.
- `upstream` serves sites from local origins, with `UpstreamProxy` and
  `Origins`. It brings `reqwest` with rustls for the requests to origins.

`ProxyRecord` and its record encoding need neither.

[iroh]: https://github.com/n0-computer/iroh
[proxy-utils]: https://github.com/n0-computer/iroh-proxy-utils
[extension]: ../iroh-link-extension/README.md
[gateway]: ../iroh-link-gateway/README.md
