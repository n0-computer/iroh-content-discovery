//! Forwarding of requests to websites served over iroh.

use axum::{
    Extension,
    body::Body,
    extract::{OriginalUri, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use iroh::EndpointId;
use iroh_link_proxy::{EndpointAuthority, site_authority};
use throttled_tracing::warn_every;
use tracing::debug;

use crate::{Gateway, HttpError, Subdomain, mainline::WARN_INTERVAL};

/// Names the upstream proxy in `Proxy-Status`.
// iroh-proxy-utils exports this as `upstream::PROXY_NAME` only with its upstream feature.
const UPSTREAM_PROXY: &str = "iroh-proxy-upstream";

/// Marks a response as a site's own, so the gateway leaves its CORS to the site.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SiteResponse;

/// Serves `[<site>.]iroh-<endpoint id>.localhost`, a site at the endpoint the host names.
///
/// No Pkarr record is involved. The endpoint receives `[<site>.]<endpoint id>`
/// as the authority, as it would a Pkarr key.
pub(crate) async fn endpoint_site(
    State(gateway): State<Gateway>,
    OriginalUri(uri): OriginalUri,
    subdomain: Option<Extension<Subdomain>>,
    request: Request,
) -> Result<Response, HttpError> {
    // The route only serves the subdomain rewrite. A site needs an origin of
    // its own, so `/iroh/...` on the bare host is an unknown path.
    if subdomain.is_none() {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    let rest = uri.path().strip_prefix("/iroh/").unwrap_or_default();
    let (name, path) = rest.split_once('/').unwrap_or((rest, ""));
    let target = match uri.query() {
        Some(query) => format!("/{path}?{query}"),
        None => format!("/{path}"),
    };
    let (site, endpoint) = match name.rsplit_once('.') {
        Some((site, endpoint)) => (Some(site), endpoint),
        None => (None, name),
    };
    let is_label = |site: &str| site.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if site.is_some_and(|site| site.is_empty() || !is_label(site)) {
        return Err(HttpError::new(StatusCode::BAD_REQUEST, "invalid site name"));
    }
    let endpoint = EndpointId::from_z32(endpoint)
        .map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, "invalid z-base-32 endpoint id"))?;
    let authority = site_authority(endpoint.as_bytes(), site);
    let destination = EndpointAuthority::new(endpoint, authority);
    forward(&gateway, &destination, None, &target, request).await
}

/// Forwards `request` to `site`, at `target` relative to the site's root.
///
/// `public_host` is the site's public name, if it has one.
pub(crate) async fn forward(
    gateway: &Gateway,
    site: &EndpointAuthority,
    public_host: Option<&str>,
    target: &str,
    request: Request,
) -> Result<Response, HttpError> {
    let (mut parts, body) = request.into_parts();
    parts.uri = target
        .parse()
        .map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, "invalid request target"))?;
    // An endpoint site has no public name, so it sees the gateway's origin.
    let own_origin = parts
        .headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .map(|host| format!("http://{host}"));
    if let (Some(own_origin), Some(public_host)) = (own_origin, public_host) {
        let public_origin = format!("https://{public_host}");
        rewrite_own_origin(&mut parts.headers, &own_origin, &public_origin);
    }
    // Without `Host`, the proxy sends no `X-Forwarded-Host` carrying this gateway's host.
    parts.headers.remove(header::HOST);
    let (endpoint, authority) = (site.endpoint_id, &site.authority);
    debug!(%endpoint, %authority, target, "forwarding to a site over iroh");
    let response = gateway
        .0
        .proxy
        .send_request(site, Request::from_parts(parts, body))
        .await
        .map_err(|error| {
            warn_every!(WARN_INTERVAL, %endpoint, %authority, %error, "forwarding to a site failed");
            let status = error.response_status().unwrap_or(StatusCode::BAD_GATEWAY);
            let message = match status {
                StatusCode::GATEWAY_TIMEOUT => {
                    "the endpoint of this site did not answer in time".to_owned()
                }
                _ => format!("could not load the site over iroh: {error:#}"),
            };
            HttpError::site(status, message)
        })?;
    let (mut parts, body) = response.into_parts();
    if let Some(error) = upstream_error(&parts.headers) {
        let status = parts.status;
        warn_every!(WARN_INTERVAL, %endpoint, %authority, %status, error, "the endpoint of a site failed a request");
        let message = format!("the endpoint of this site did not serve the request: {error}");
        return Err(HttpError::site(status, message));
    }
    parts.extensions.insert(SiteResponse);
    Ok(Response::from_parts(parts, Body::new(body)))
}

/// Returns the error type in the upstream proxy's `Proxy-Status` entry, if it failed the request.
fn upstream_error(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all("proxy-status")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .find_map(|entry| {
            let mut params = entry.split(';').map(str::trim);
            if params.next()? != UPSTREAM_PROXY {
                return None;
            }
            params.find_map(|param| param.strip_prefix("error="))
        })
}

/// Rewrites an `Origin` or `Referer` on `own` to the same URL on `public`.
///
/// Sites check these against their public origin, as a CSRF defense.
fn rewrite_own_origin(headers: &mut HeaderMap, own: &str, public: &str) {
    for name in [header::ORIGIN, header::REFERER] {
        let rewritten = headers
            .get(&name)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| {
                let rest = value
                    .get(..own.len())
                    .filter(|prefix| prefix.eq_ignore_ascii_case(own))
                    .and(value.get(own.len()..))?;
                let is_whole = rest.is_empty() || rest.starts_with(['/', '?', '#']);
                is_whole.then(|| format!("{public}{rest}"))
            })
            .and_then(|value| HeaderValue::try_from(value).ok());
        if let Some(rewritten) = rewritten {
            headers.insert(name, rewritten);
        }
    }
}
