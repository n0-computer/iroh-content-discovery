//! Requests of browsers, passed on to the gateway.

use std::{collections::HashMap, sync::Arc};

use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header, uri::PathAndQuery},
    response::{IntoResponse, Redirect, Response},
};
use tower::ServiceExt;
use tracing::debug;

use crate::auth::Users;

/// A site as requests need it.
#[derive(Debug)]
pub(crate) struct Site {
    /// The short name, shown with the question for the password.
    pub(crate) name: String,
    /// The host of the site at the gateway.
    pub(crate) inner_host: String,
    /// The host in the site's own links.
    pub(crate) public_host: String,
    /// Who may see the site, or everybody.
    pub(crate) users: Option<Users>,
}

/// The sites by host name.
pub(crate) type Sites = Arc<HashMap<String, Site>>;

/// Returns the service of the HTTPS address: `gateway` for the hosts of `sites` only.
pub(crate) fn router(sites: Sites, gateway: Router) -> Router {
    Router::new().fallback(serve).with_state((sites, gateway))
}

/// Returns the service of the HTTP address, which redirects to HTTPS.
pub(crate) fn redirect_router(sites: Sites) -> Router {
    let redirect = async |State(sites): State<Sites>, request: Request| {
        let host = host(&request).filter(|host| sites.contains_key(host));
        let Some(host) = host else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let path = path_and_query(request.uri());
        Redirect::permanent(&format!("https://{host}{path}")).into_response()
    };
    Router::new().fallback(redirect).with_state(sites)
}

async fn serve(State((sites, gateway)): State<(Sites, Router)>, mut request: Request) -> Response {
    let Some((host, site)) = host(&request).and_then(|host| sites.get_key_value(&host)) else {
        return (StatusCode::NOT_FOUND, "There is no site of this name.").into_response();
    };
    if let Some(users) = &site.users {
        let header = request.headers().get(header::AUTHORIZATION);
        if !users.admit(header).await {
            debug!(site = site.name, "asking for a password");
            let ask = format!("Basic realm=\"{}\", charset=\"UTF-8\"", site.name);
            let headers = [(header::WWW_AUTHENTICATE, ask)];
            return (StatusCode::UNAUTHORIZED, headers, "A password is needed.").into_response();
        }
        // The password is for this gateway, not for the site.
        request.headers_mut().remove(header::AUTHORIZATION);
    }
    // The gateway tells the site which host was asked for, so nobody else may.
    let forwarded = [
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
    ];
    for name in forwarded {
        request.headers_mut().remove(name);
    }
    // With its port, as in the browser. Behind a reverse proxy only the browser knows the scheme.
    let own = request.uri().authority().map(|own| own.to_string());
    let own = own.or_else(|| {
        let host = request.headers().get(header::HOST)?;
        Some(host.to_str().ok()?.to_owned())
    });
    let own = own.unwrap_or_else(|| host.clone());
    let inner = format!("http://{}", site.inner_host);
    for name in [header::ORIGIN, header::REFERER] {
        for scheme in ["https", "http"] {
            let own = format!("{scheme}://{own}");
            replace_origin(request.headers_mut(), name.clone(), &own, &inner);
        }
    }
    let Ok(inner_host) = HeaderValue::try_from(&site.inner_host) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    request.headers_mut().insert(header::HOST, inner_host);
    let uri = without_debug(path_and_query(request.uri()));
    let Ok(uri) = uri.parse::<Uri>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    *request.uri_mut() = uri;
    let Ok(mut response) = gateway.oneshot(request).await;
    let public = format!("https://{}", site.public_host);
    for theirs in [&inner, &public] {
        // Relative, so that it fits any port and any reverse proxy.
        replace_origin(response.headers_mut(), header::LOCATION, theirs, "");
    }
    response.map(Body::new)
}

/// Returns the host of a request in lower case, without its port.
fn host(request: &Request) -> Option<String> {
    let host = match request.uri().host() {
        Some(host) => host,
        None => request.headers().get(header::HOST)?.to_str().ok()?,
    };
    let host = host.rsplit_once(':').map_or(host, |(host, _)| host);
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

fn path_and_query(uri: &Uri) -> &str {
    uri.path_and_query().map_or("/", PathAndQuery::as_str)
}

/// Removes the `debug` flag, for which the gateway searches the network past its caches.
fn without_debug(target: &str) -> String {
    let Some((path, query)) = target.split_once('?') else {
        return target.to_owned();
    };
    let is_debug = |pair: &&str| pair.split('=').next() == Some("debug");
    let kept: Vec<_> = query.split('&').filter(|pair| !is_debug(pair)).collect();
    match kept.is_empty() {
        true => path.to_owned(),
        false => format!("{path}?{}", kept.join("&")),
    }
}

/// Replaces the origin `from` of the URL in header `name` with `to`.
fn replace_origin(headers: &mut HeaderMap, name: header::HeaderName, from: &str, to: &str) {
    let replaced = headers
        .get(&name)
        .and_then(|value| value.to_str().ok()?.strip_prefix(from))
        .filter(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#']))
        .and_then(|rest| {
            let slash = if to.is_empty() && !rest.starts_with('/') {
                "/"
            } else {
                ""
            };
            HeaderValue::try_from(format!("{to}{slash}{rest}")).ok()
        });
    if let Some(value) = replaced {
        headers.insert(name, value);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// A gateway that answers with what it was asked for.
    fn echo() -> Router {
        Router::new().fallback(async |request: Request| {
            let get = |name: &str| {
                let value = request.headers().get(name);
                value
                    .map_or("-", |value| value.to_str().unwrap())
                    .to_owned()
            };
            let names = ["host", "origin", "authorization", "x-forwarded-host"];
            let seen = names.map(get).join(" ");
            let to = "https://key.pkarr.net/next";
            (
                [(header::LOCATION, to)],
                format!("{} {seen}", request.uri()),
            )
        })
    }

    fn sites(users: Option<Users>) -> Sites {
        let site = Site {
            name: "docs".to_owned(),
            inner_host: "key.pkarr.localhost".to_owned(),
            public_host: "key.pkarr.net".to_owned(),
            users,
        };
        Arc::new([("docs.a.b".to_owned(), site)].into())
    }

    async fn ask(router: &Router, uri: &str, headers: &[(&str, &str)]) -> (Response, String) {
        let mut request = Request::builder().uri(uri);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Body::empty()).unwrap();
        let (parts, body) = router.clone().oneshot(request).await.unwrap().into_parts();
        let body = axum::body::to_bytes(body, 1 << 16).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        (Response::from_parts(parts, Body::empty()), body)
    }

    #[tokio::test]
    async fn a_request_reaches_the_gateway_as_its_own() {
        let router = router(sites(None), echo());
        let headers = [
            ("host", "Docs.a.b:443"),
            ("origin", "https://Docs.a.b:443"),
            ("authorization", "Bearer own"),
            ("x-forwarded-host", "evil"),
        ];
        let (response, body) = ask(&router, "/x?debug&y=1", &headers).await;
        let inner = "key.pkarr.localhost";
        assert_eq!(body, format!("/x?y=1 {inner} http://{inner} Bearer own -"));
        let location = &response.headers()[header::LOCATION];
        assert_eq!(location, "/next");
        // With HTTP/2 the host is in the URI.
        let (_, body) = ask(&router, "https://docs.a.b/x?debug", &[]).await;
        assert_eq!(body, format!("/x {inner} - - -"));
        for host in ["a.b", "other.a.b", "key.pkarr.localhost"] {
            let (response, _) = ask(&router, "/", &[("host", host)]).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    async fn a_password_is_asked_for_and_kept_from_the_site() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("docs.htpasswd");
        // The hash of "secret".
        let hash = bcrypt::hash("secret", 4).unwrap();
        std::fs::write(&path, format!("ada:{hash}\n")).unwrap();
        let users = Users::load_or_ask("docs", Path::new(&path)).unwrap();
        let router = router(sites(Some(users)), echo());
        let (response, body) = ask(&router, "/", &[("host", "docs.a.b")]).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().contains_key(header::WWW_AUTHENTICATE));
        assert!(!body.contains("pkarr"));
        // ada:secret
        let right = [
            ("host", "docs.a.b"),
            ("authorization", "Basic YWRhOnNlY3JldA=="),
        ];
        let (response, body) = ask(&router, "/", &right).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body, "/ key.pkarr.localhost - - -");
    }

    #[tokio::test]
    async fn plain_http_is_redirected_for_known_sites_only() {
        let router = redirect_router(sites(None));
        let (response, _) = ask(&router, "/x?y", &[("host", "docs.a.b")]).await;
        assert_eq!(response.headers()[header::LOCATION], "https://docs.a.b/x?y");
        let (response, _) = ask(&router, "/x", &[("host", "evil.example")]).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}
