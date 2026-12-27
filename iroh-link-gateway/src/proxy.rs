//! Forwarding of requests to websites served over iroh.

use std::{borrow::Cow, pin::pin, sync::Arc, time::Duration};

use axum::{
    body::Body,
    extract::Request,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use http_body_util::BodyExt;
use iroh_link_proxy::{DOWNSTREAM_PROXY_NAME, EndpointAuthority, ProxyError, UPSTREAM_PROXY_NAME};
use throttled_tracing::warn_every;
use tokio::{sync::Notify, time::Instant};
use tracing::debug;

use crate::{Gateway, HttpError, Private, error_page::RETRY_SOON, pkarr_redirect::WARN_INTERVAL};

const PROXY_STATUS: HeaderName = HeaderName::from_static("proxy-status");
/// How long the endpoint of a site may stay silent before the response head.
const SITE_HEAD_TIMEOUT: Duration = Duration::from_secs(60);
const TIMEOUT_MESSAGE: &str = "the endpoint of this site did not answer in time";

/// Forwards `request` to `site`, at `target` relative to the site's root.
///
/// `public_host` is the site's public name.
pub(crate) async fn forward(
    gateway: &Gateway,
    site: &EndpointAuthority,
    public_host: &str,
    target: &str,
    request: Request,
) -> Response {
    let (mut parts, body) = request.into_parts();
    let Ok(uri) = target.parse() else {
        return fail(StatusCode::BAD_REQUEST, "invalid request target");
    };
    parts.uri = uri;
    let own_origin = parts
        .headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .map(|host| format!("http://{host}"));
    if let Some(own_origin) = own_origin {
        let public_origin = format!("https://{public_host}");
        rewrite_own_origin(&mut parts.headers, &own_origin, &public_origin);
    }
    let (endpoint, authority) = (site.endpoint_id, &site.authority);
    debug!(%endpoint, %authority, target, "forwarding to a site over iroh");
    let sent = send_with_deadline(gateway, site, Request::from_parts(parts, body)).await;
    let response = match sent {
        Some(Ok(response)) => response,
        Some(Err(error)) => {
            warn_every!(WARN_INTERVAL, %endpoint, %authority, %error, "forwarding to a site failed");
            debug!(%endpoint, %authority, chain = %format_args!("{error:#}"), "forwarding to a site failed");
            let status = error.response_status().unwrap_or(StatusCode::BAD_GATEWAY);
            let message = match status {
                StatusCode::GATEWAY_TIMEOUT => TIMEOUT_MESSAGE,
                status if status.is_client_error() => {
                    "the gateway cannot forward this request to the site"
                }
                _ => "the connection to the endpoint of this site failed",
            };
            return fail(status, message);
        }
        None => {
            warn_every!(WARN_INTERVAL, %endpoint, %authority, "the endpoint of a site did not answer in time");
            let mut response = fail(StatusCode::GATEWAY_TIMEOUT, TIMEOUT_MESSAGE);
            let status = format!("{DOWNSTREAM_PROXY_NAME}; error=http_response_timeout");
            if let Ok(status) = HeaderValue::try_from(status) {
                response.headers_mut().insert(PROXY_STATUS, status);
            }
            return response;
        }
    };
    let (mut parts, body) = response.into_parts();
    if let Some(error) = upstream_error(&parts.headers) {
        let status = parts.status;
        warn_every!(WARN_INTERVAL, %endpoint, %authority, %status, error, "the endpoint of a site failed a request");
        let message = format!("the endpoint of this site did not serve the request: {error}");
        return fail(status, message);
    }
    parts.extensions.insert(Private);
    Response::from_parts(parts, body)
}

/// Sends `request` to `site`, or returns `None` if its endpoint stays silent past the timeout.
///
/// Each frame of the request body restarts the timeout, so long uploads pass.
async fn send_with_deadline(
    gateway: &Gateway,
    site: &EndpointAuthority,
    request: Request,
) -> Option<Result<Response, ProxyError>> {
    let timeout = SITE_HEAD_TIMEOUT;
    let progress = Arc::new(Notify::new());
    let request = request.map(|body| {
        let progress = progress.clone();
        body.map_frame(move |frame| {
            progress.notify_one();
            frame
        })
    });
    let mut sent = pin!(gateway.0.proxy.send_request(site, request));
    let mut deadline = pin!(tokio::time::sleep(timeout));
    loop {
        tokio::select! {
            result = &mut sent => return Some(result.map(|response| response.map(Body::new))),
            () = progress.notified() => deadline.as_mut().reset(Instant::now() + timeout),
            () = &mut deadline => return None,
        }
    }
}

/// Returns a site failure as a response that other origins cannot read.
fn fail(status: StatusCode, message: impl Into<Cow<'static, str>>) -> Response {
    let mut error = HttpError::transient(status, message, RETRY_SOON);
    if !status.is_server_error() {
        error.retry = None;
    }
    let mut response = error.into_response();
    response.extensions_mut().insert(Private);
    response
}

/// Returns the error type in the upstream proxy's `Proxy-Status` entry, if it failed the request.
fn upstream_error(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(PROXY_STATUS)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .find_map(|entry| {
            let mut params = entry.split(';').map(str::trim);
            if params.next()? != UPSTREAM_PROXY_NAME {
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
