//! Forwarding of requests to websites served over iroh.

use axum::{
    body::Body,
    extract::Request,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use iroh_link_proxy::ProxyRecord;
use throttled_tracing::warn_every;
use tracing::debug;

use crate::{Gateway, HttpError, PKARR_SUFFIX, error_page::RETRY_SOON, mainline::WARN_INTERVAL};

const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

/// Marks a response as a site's own, so the gateway leaves its CORS to the site.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SiteResponse;

/// Redirects a request for a site by path to the site's subdomain.
///
/// A site needs an origin of its own, for its storage and its absolute links.
pub(crate) fn redirect_to_subdomain(encoded: &str, target: &str, headers: &HeaderMap) -> Response {
    let port = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok()?.rsplit_once(':'))
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .map_or(String::new(), |port| format!(":{port}"));
    let label = encoded.to_ascii_lowercase();
    let location = format!("http://{label}{PKARR_SUFFIX}{port}{target}");
    let response = (
        StatusCode::TEMPORARY_REDIRECT,
        [
            (header::LOCATION, location),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
    );
    response.into_response()
}

/// Forwards `request` to the site of `record`, at `target` relative to the site's root.
pub(crate) async fn forward(
    gateway: &Gateway,
    record: &ProxyRecord,
    target: &str,
    request: Request,
) -> Result<Response, HttpError> {
    let (mut parts, body) = request.into_parts();
    parts.uri = target
        .parse()
        .map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, "invalid request target"))?;
    // The proxy moves `Host` to `X-Forwarded-Host`, so the origin sees the
    // site's public URL and not this gateway's address.
    let host = HeaderValue::try_from(record.public_host())
        .map_err(|_| HttpError::new(StatusCode::INTERNAL_SERVER_ERROR, "invalid site name"))?;
    parts.headers.insert(header::HOST, host);
    parts
        .headers
        .insert(X_FORWARDED_PROTO, HeaderValue::from_static("https"));
    debug!(%record, target, "forwarding to a site over iroh");
    let response = gateway
        .0
        .proxy
        .send_request(
            &record.endpoint_authority(),
            Request::from_parts(parts, body),
        )
        .await
        .map_err(|error| {
            warn_every!(WARN_INTERVAL, %record, %error, "forwarding to a site failed");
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
        .and_then(|location| record.rewrite_location(location))
        .and_then(|location| HeaderValue::try_from(location).ok());
    if let Some(location) = location {
        parts.headers.insert(header::LOCATION, location);
    }
    parts.extensions.insert(SiteResponse);
    Ok(Response::from_parts(parts, Body::new(body)))
}
