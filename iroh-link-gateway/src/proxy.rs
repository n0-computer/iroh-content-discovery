//! Forwarding of requests to websites served over iroh.

use axum::{
    body::Body,
    extract::Request,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use iroh_link_proxy::ProxyRecord;
use throttled_tracing::warn_every;
use tracing::debug;

use crate::{Gateway, HttpError, PKARR_SUFFIX, error_page::RETRY_SOON, mainline::WARN_INTERVAL};

const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

/// CORS headers of a forwarded response, as the origin sent them.
///
/// The gateway's CORS layer overrides them, see [`restore_origin_cors`].
#[derive(Debug, Clone)]
pub(crate) struct OriginCors(HeaderMap);

impl OriginCors {
    fn from_headers(headers: &HeaderMap) -> Self {
        let cors = headers
            .iter()
            .filter(|(name, _)| is_cors(name))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        Self(cors)
    }
}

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
    if let Some(host) = parts
        .headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
    {
        let gateway_origin = format!("http://{host}");
        let public_origin = format!("https://{}", record.public_host());
        rewrite_own_origin(&mut parts.headers, &gateway_origin, &public_origin);
    }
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
    remove_cookie_domains(&mut parts.headers);
    parts
        .extensions
        .insert(OriginCors::from_headers(&parts.headers));
    Ok(Response::from_parts(parts, Body::new(body)))
}

/// Rewrites an `Origin` or `Referer` on `gateway` to the same URL on `public`.
///
/// Sites check these against their public origin, as a CSRF defense.
fn rewrite_own_origin(headers: &mut HeaderMap, gateway: &str, public: &str) {
    for name in [header::ORIGIN, header::REFERER] {
        let rewritten = headers
            .get(&name)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| {
                let rest = value
                    .get(..gateway.len())
                    .filter(|prefix| prefix.eq_ignore_ascii_case(gateway))
                    .and(value.get(gateway.len()..))?;
                let is_whole = rest.is_empty() || rest.starts_with(['/', '?', '#']);
                is_whole.then(|| format!("{public}{rest}"))
            })
            .and_then(|value| HeaderValue::try_from(value).ok());
        if let Some(rewritten) = rewritten {
            headers.insert(name, rewritten);
        }
    }
}

/// Removes the `Domain` attribute of each `Set-Cookie`, so cookies stay on the site's subdomain.
///
/// A cookie for `pkarr.localhost` or `localhost` would reach every other site
/// and the visitor's own local servers.
fn remove_cookie_domains(headers: &mut HeaderMap) {
    let cookies: Vec<HeaderValue> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| {
            let Ok(cookie) = value.to_str() else {
                return value.clone();
            };
            let kept: Vec<&str> = cookie
                .split(';')
                .enumerate()
                .filter(|(index, attribute)| {
                    let name = attribute
                        .split_once('=')
                        .map_or(*attribute, |(name, _)| name);
                    *index == 0 || !name.trim().eq_ignore_ascii_case("domain")
                })
                .map(|(_, attribute)| attribute)
                .collect();
            HeaderValue::try_from(kept.join(";")).unwrap_or_else(|_| value.clone())
        })
        .collect();
    headers.remove(header::SET_COOKIE);
    for cookie in cookies {
        headers.append(header::SET_COOKIE, cookie);
    }
}

/// Puts back the CORS headers of forwarded responses.
///
/// The gateway's CORS layer allows every origin to read content. A site
/// decides that for itself.
pub(crate) async fn restore_origin_cors(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    if let Some(OriginCors(cors)) = response.extensions_mut().remove::<OriginCors>() {
        let headers = response.headers_mut();
        let added: Vec<HeaderName> = headers
            .keys()
            .filter(|name| is_cors(name))
            .cloned()
            .collect();
        for name in added {
            headers.remove(name);
        }
        for (name, value) in &cors {
            headers.append(name, value.clone());
        }
    }
    response
}

fn is_cors(name: &HeaderName) -> bool {
    name.as_str().starts_with("access-control-") || name == header::VARY
}
