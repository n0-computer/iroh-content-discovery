//! Forwarding of requests to websites served over iroh.

use axum::{
    Extension,
    body::Body,
    extract::{OriginalUri, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use iroh::EndpointId;
use iroh_link_proxy::{EndpointAuthority, rewrite_location, site_authority};
use throttled_tracing::warn_every;
use tracing::debug;

use crate::{
    Gateway, HttpError, IROH_PREFIX, Subdomain, error_page::RETRY_SOON, mainline::WARN_INTERVAL,
};

const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

/// Marks a response as a site's own, so the gateway leaves its CORS to the site.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SiteResponse;

/// Serves `/iroh/[<site>.]<endpoint id>/<path>`, a site at the endpoint the URL names.
///
/// No Pkarr record is involved. The endpoint receives `[<site>.]<endpoint id>`
/// as the authority, as it would a Pkarr key.
pub(crate) async fn endpoint_site(
    State(gateway): State<Gateway>,
    OriginalUri(uri): OriginalUri,
    subdomain: Option<Extension<Subdomain>>,
    request: Request,
) -> Result<Response, HttpError> {
    let rest = uri.path().strip_prefix("/iroh/").unwrap_or_default();
    let (name, path) = rest.split_once('/').unwrap_or((rest, ""));
    let target = match uri.query() {
        Some(query) => format!("/{path}?{query}"),
        None => format!("/{path}"),
    };
    let name = name.to_ascii_lowercase();
    let (site, endpoint) = match name.rsplit_once('.') {
        Some((site, endpoint)) => (Some(site), endpoint),
        None => (None, name.as_str()),
    };
    let is_label = |site: &str| site.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if site.is_some_and(|site| site.is_empty() || !is_label(site)) {
        return Err(HttpError::new(StatusCode::BAD_REQUEST, "invalid site name"));
    }
    let endpoint = EndpointId::from_z32(endpoint)
        .map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, "invalid z-base-32 endpoint id"))?;
    match subdomain {
        Some(_) => {
            let authority = site_authority(endpoint.as_bytes(), site);
            let destination = EndpointAuthority::new(endpoint, authority);
            forward(&gateway, &destination, None, &target, request).await
        }
        None => {
            let label = match site {
                Some(site) => format!("{site}.{IROH_PREFIX}{}", endpoint.to_z32()),
                None => format!("{IROH_PREFIX}{}", endpoint.to_z32()),
            };
            let headers = request.headers();
            Ok(redirect_to_subdomain(
                &label,
                ".localhost",
                &target,
                headers,
            ))
        }
    }
}

/// Redirects a request for a site by path to the site's subdomain.
///
/// A site needs an origin of its own, for its storage and its absolute links.
pub(crate) fn redirect_to_subdomain(
    encoded: &str,
    suffix: &str,
    target: &str,
    headers: &HeaderMap,
) -> Response {
    let port = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok()?.rsplit_once(':'))
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .map_or(String::new(), |port| format!(":{port}"));
    let label = encoded.to_ascii_lowercase();
    let location = format!("http://{label}{suffix}{port}{target}");
    let response = (
        StatusCode::TEMPORARY_REDIRECT,
        [
            (header::LOCATION, location),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
    );
    response.into_response()
}

/// Forwards `request` to `site`, at `target` relative to the site's root.
///
/// `public_host` is the site's public name, if it has one.
pub(crate) async fn forward(
    gateway: &Gateway,
    site: &EndpointAuthority,
    public_host: Option<String>,
    target: &str,
    request: Request,
) -> Result<Response, HttpError> {
    let (mut parts, body) = request.into_parts();
    parts.uri = target
        .parse()
        .map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, "invalid request target"))?;
    // The proxy moves `Host` to `X-Forwarded-Host`, so it carries the site's
    // public name, if any, and never this gateway's address.
    parts.headers.remove(header::HOST);
    if let Some(public_host) = public_host {
        let host = HeaderValue::try_from(public_host)
            .map_err(|_| HttpError::new(StatusCode::INTERNAL_SERVER_ERROR, "invalid site name"))?;
        parts.headers.insert(header::HOST, host);
        parts
            .headers
            .insert(X_FORWARDED_PROTO, HeaderValue::from_static("https"));
    }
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
            if status.is_server_error() {
                HttpError::transient(status, message, RETRY_SOON)
            } else {
                HttpError::new(status, message)
            }
        })?;
    let (mut parts, body) = response.into_parts();
    let location = parts
        .headers
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|location| rewrite_location(authority, location))
        .and_then(|location| HeaderValue::try_from(location).ok());
    if let Some(location) = location {
        parts.headers.insert(header::LOCATION, location);
    }
    parts.extensions.insert(SiteResponse);
    Ok(Response::from_parts(parts, Body::new(body)))
}
