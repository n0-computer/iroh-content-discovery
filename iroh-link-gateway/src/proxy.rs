//! Forwarding of requests to websites served over iroh.

use std::{borrow::Cow, pin::pin, sync::Arc};

use axum::{
    Extension,
    body::Body,
    extract::{OriginalUri, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use http_body_util::BodyExt;
use iroh::EndpointId;
use iroh_link_proxy::{
    DOWNSTREAM_PROXY_NAME, EndpointAuthority, ProxyError, UPSTREAM_PROXY_NAME, site_authority,
};
use throttled_tracing::warn_every;
use tokio::{sync::Notify, time::Instant};
use tracing::debug;

use crate::{Gateway, HttpError, Subdomain, mainline::WARN_INTERVAL};

const PROXY_STATUS: HeaderName = HeaderName::from_static("proxy-status");
const TIMEOUT_MESSAGE: &str = "the endpoint of this site did not answer in time";

/// Marks a response for a site, so the gateway adds no CORS headers of its own.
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
    Ok(forward(&gateway, &destination, None, &target, request).await)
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
) -> Response {
    let (mut parts, body) = request.into_parts();
    let Ok(uri) = target.parse() else {
        return fail(StatusCode::BAD_REQUEST, "invalid request target");
    };
    parts.uri = uri;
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
    parts.extensions.insert(SiteResponse);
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
    let timeout = gateway.0.site_head_timeout;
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

/// Returns a site failure as a response without CORS headers.
fn fail(status: StatusCode, message: impl Into<Cow<'static, str>>) -> Response {
    let mut response = HttpError::site(status, message).into_response();
    response.extensions_mut().insert(SiteResponse);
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

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, time::Duration};

    use iroh::{Endpoint, address_lookup::memory::MemoryLookup, endpoint::presets};
    use iroh_mainline_endpoint_discovery::{AddrIndex, Resolver, UdpClient};
    use n0_mainline::Dht;
    use tower::ServiceExt;

    use super::*;

    async fn setup_site(timeout: Duration) -> (Gateway, Endpoint, Endpoint) {
        let upstream = Endpoint::builder(presets::Minimal)
            .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .unwrap()
            .alpns(vec![iroh_link_proxy::ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let endpoint = Endpoint::builder(presets::Minimal)
            .address_lookup(MemoryLookup::from_endpoint_info([upstream.addr()]))
            .bind()
            .await
            .unwrap();
        let dht = Dht::builder().no_bootstrap().port(0).build().unwrap();
        let index = AddrIndex::from_udp(UdpClient::attach(dht.clone()).await.unwrap());
        let mut gateway = Gateway::new(endpoint.clone(), Resolver::new(dht, index));
        Arc::get_mut(&mut gateway.0).unwrap().site_head_timeout = timeout;
        (gateway, upstream, endpoint)
    }

    async fn post(gateway: &Gateway, upstream: &Endpoint, body: Body) -> Response {
        let request = Request::post(format!("http://iroh-{}.localhost/", upstream.id().to_z32()))
            .header(header::ORIGIN, "https://other.example")
            .body(body)
            .unwrap();
        let response = gateway.router().oneshot(request);
        tokio::time::timeout(Duration::from_secs(10), response)
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn a_site_failure_hides_its_cause_from_other_origins() {
        let (gateway, upstream, endpoint) = setup_site(crate::SITE_HEAD_TIMEOUT).await;
        let server = upstream.clone();
        tokio::spawn(async move {
            let connection = server.accept().await.unwrap().await.unwrap();
            let _streams = connection.accept_bi().await.unwrap();
            connection.close(1u32.into(), b"secret cause");
        });
        let response = post(&gateway, &upstream, Body::empty()).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(
            !response
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body, "the connection to the endpoint of this site failed");
        endpoint.close().await;
        upstream.close().await;
    }

    #[tokio::test]
    async fn a_silent_endpoint_times_out() {
        let timeout = Duration::from_millis(300);
        let (gateway, upstream, endpoint) = setup_site(timeout).await;
        let server = upstream.clone();
        tokio::spawn(async move {
            let connection = server.accept().await.unwrap().await.unwrap();
            let _streams = connection.accept_bi().await.unwrap();
            connection.closed().await;
        });
        let started = Instant::now();
        let response = post(&gateway, &upstream, Body::empty()).await;
        assert!(started.elapsed() >= timeout);
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(
            response.headers()[PROXY_STATUS],
            "iroh-proxy-downstream; error=http_response_timeout"
        );
        assert!(
            !response
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
        endpoint.close().await;
        upstream.close().await;
    }

    #[tokio::test]
    async fn an_upload_longer_than_the_timeout_passes() {
        let timeout = Duration::from_millis(600);
        let (gateway, upstream, endpoint) = setup_site(timeout).await;
        let server = upstream.clone();
        tokio::spawn(async move {
            let connection = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            recv.read_to_end(1 << 16).await.unwrap();
            send.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            send.finish().unwrap();
            connection.closed().await;
        });
        let chunks = async_stream::stream! {
            for _ in 0..4 {
                tokio::time::sleep(timeout / 3).await;
                yield Ok::<_, std::io::Error>(&b"chunk"[..]);
            }
        };
        let started = Instant::now();
        let response = post(&gateway, &upstream, Body::from_stream(chunks)).await;
        assert!(started.elapsed() > timeout);
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        endpoint.close().await;
        upstream.close().await;
    }
}
