//! Websites named by Pkarr keys and forwarded over iroh.

use std::{
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router as HttpRouter,
    http::{HeaderMap, HeaderName, Uri, header},
    response::IntoResponse,
    routing::{any, get},
};
use iroh::{Endpoint, address_lookup::memory::MemoryLookup, endpoint::presets, protocol::Router};
use iroh_link_gateway::Gateway;
use iroh_link_proxy::{ALPN, Authority, OriginHost, Origins, ProxyRecord, UpstreamProxy};
use iroh_mainline_endpoint_discovery::{AddrIndex, Resolver, UdpClient};
use iroh_proxy_utils::upstream::ForwardedHeaders;
use n0_mainline::{Dht, MutableItem, SigningKey};
use reqwest::{Client, Method, StatusCode};

const SITE_CORS: [(HeaderName, &str); 2] = [
    (header::ACCESS_CONTROL_ALLOW_METHODS, "PUT"),
    (header::ACCESS_CONTROL_ALLOW_ORIGIN, "https://example.com"),
];

fn client_builder() -> reqwest::ClientBuilder {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder().redirect(reqwest::redirect::Policy::none())
}

async fn spawn_origin() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = HttpRouter::new()
        .route(
            "/moved",
            get(|headers: HeaderMap| async move {
                let host = headers[header::HOST].to_str().unwrap().to_owned();
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, format!("http://{host}/app/landed"))],
                )
            }),
        )
        .route(
            "/moved-public",
            get(|headers: HeaderMap| async move {
                let host = headers["x-forwarded-host"].to_str().unwrap().to_owned();
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, format!("https://{host}/app/landed"))],
                )
            }),
        )
        .route(
            "/origin",
            get(|headers: HeaderMap| async move {
                let header = |name| {
                    headers
                        .get(name)
                        .map_or("-", |value| value.to_str().unwrap())
                        .to_owned()
                };
                format!("{} {}", header(header::ORIGIN), header(header::REFERER))
            }),
        )
        .route(
            "/cors",
            get(|| async { (SITE_CORS, "cors") }).options(|| async { SITE_CORS }),
        )
        .route(
            "/bad-gateway",
            get(|| async { (StatusCode::BAD_GATEWAY, "site failure") }),
        )
        .fallback(any(
            |uri: Uri, headers: HeaderMap, body: String| async move {
                let host = headers[header::HOST].to_str().unwrap().to_owned();
                let header = |name| {
                    headers
                        .get(name)
                        .map_or("-", |value| value.to_str().unwrap())
                };
                let forwarded = header("x-forwarded-host").to_owned();
                let proto = header("x-forwarded-proto").to_owned();
                let element = header("forwarded").to_owned();
                format!("{host} {forwarded} {proto} {element} {uri} {body}").into_response()
            },
        ));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

async fn setup_gateway(upstream: &Endpoint, dht: Dht) -> (Endpoint, SocketAddr) {
    let index = AddrIndex::from_udp(UdpClient::attach(dht.clone()).await.unwrap());
    let endpoint = Endpoint::builder(presets::Minimal)
        .address_lookup(MemoryLookup::from_endpoint_info([upstream.addr()]))
        .bind()
        .await
        .unwrap();
    let gateway = Gateway::new(endpoint.clone(), Resolver::new(dht, index));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        gateway
            .serve(listener, std::future::pending())
            .await
            .unwrap()
    });
    (endpoint, listen_addr)
}

#[tokio::test]
async fn sites_are_forwarded_over_iroh() {
    tokio::time::timeout(Duration::from_secs(60), run())
        .await
        .unwrap();
}

async fn run() {
    let network = n0_mainline::Testnet::new(3).await.unwrap();
    let node = || {
        Dht::builder()
            .bootstrap(&network.bootstrap)
            .port(0)
            .build()
            .unwrap()
    };
    let origin = spawn_origin().await;
    let upstream = Endpoint::builder(presets::Minimal)
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let key = SigningKey::from_bytes(&[43; 32]);
    let public_key = key.verifying_key().to_bytes();
    let authority = Authority::new("127.0.0.1".to_owned(), origin.port());
    let router = Router::builder(upstream.clone())
        .accept(
            ALPN,
            UpstreamProxy::new(Origins::new([(public_key, authority)])).unwrap(),
        )
        .spawn();
    let packet = ProxyRecord::new(public_key, upstream.id())
        .to_packet()
        .unwrap();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    let item = MutableItem::new(&key, &packet.build_bytes_vec().unwrap(), timestamp, None);
    node().put_mutable(item, None).await.unwrap();

    let (endpoint, listen_addr) = setup_gateway(&upstream, node()).await;

    let name = z32::encode(&public_key);
    let port = listen_addr.port();
    let host = format!("{name}.pkarr.localhost");
    let site_url = format!("http://{host}:{port}");
    let public = format!(
        "{origin} {name}.pkarr.net https for=\"_{}\";host={name}.pkarr.net;proto=https",
        endpoint.id()
    );
    let client = client_builder()
        .resolve(&host, listen_addr)
        .build()
        .unwrap();
    for (path, location) in [("", "/"), ("/a?b=1", "/a?b=1")] {
        let response = client
            .post(format!("http://{listen_addr}/pkarr/{name}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            response.headers()[header::LOCATION],
            format!("{site_url}{location}")
        );
    }

    let response = client
        .post(format!("{site_url}/a?b=1"))
        .header("x-forwarded-host", "other.example")
        .body("posted")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.text().await.unwrap(),
        format!("{public} /a?b=1 posted")
    );

    for path in ["/moved", "/moved-public"] {
        let response = client
            .get(format!("{site_url}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(response.headers()[header::LOCATION], "/app/landed");
    }

    for method in [Method::GET, Method::OPTIONS] {
        let response = client
            .request(method, format!("{site_url}/cors"))
            .header(header::ORIGIN, "https://other.example")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "PUT")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut cors: Vec<_> = response
            .headers()
            .iter()
            .filter(|(name, _)| {
                name.as_str().starts_with("access-control-") || *name == header::VARY
            })
            .map(|(name, value)| (name.clone(), value.to_str().unwrap()))
            .collect();
        cors.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        assert_eq!(cors, SITE_CORS);
    }

    for (origin, referer, expected) in [
        (
            site_url.clone(),
            format!("{site_url}/page?x"),
            format!("https://{name}.pkarr.net https://{name}.pkarr.net/page?x"),
        ),
        (
            "null".to_owned(),
            format!("{site_url}x/page"),
            format!("null {site_url}x/page"),
        ),
    ] {
        let response = client
            .get(format!("{site_url}/origin"))
            .header(header::ORIGIN, origin)
            .header(header::REFERER, referer)
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), expected);
    }

    let response = client.get(format!("{site_url}/")).send().await.unwrap();
    assert_eq!(response.text().await.unwrap(), format!("{public} / "));

    let response = client
        .get(format!("{site_url}/?debug"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), format!("{public} /?debug "));

    router.shutdown().await.unwrap();
    endpoint.close().await;
}

#[tokio::test]
async fn endpoint_sites_are_forwarded_without_pkarr() {
    tokio::time::timeout(Duration::from_secs(60), run_endpoint_sites())
        .await
        .unwrap();
}

async fn run_endpoint_sites() {
    let (apex, blog) = (spawn_origin().await, spawn_origin().await);
    let upstream = Endpoint::builder(presets::Minimal)
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let endpoint_id = upstream.id();
    let origin = |addr: SocketAddr| Authority::new("127.0.0.1".to_owned(), addr.port());
    let origins = Origins::default()
        .with_endpoint_site(endpoint_id, None, origin(apex))
        .with_endpoint_site(endpoint_id, Some("blog"), origin(blog))
        .with_host(OriginHost::Public);
    let router = Router::builder(upstream.clone())
        .accept(ALPN, UpstreamProxy::new(origins).unwrap())
        .spawn();
    let dht = Dht::builder().no_bootstrap().port(0).build().unwrap();
    let (endpoint, listen_addr) = setup_gateway(&upstream, dht).await;

    let id = upstream.id().to_z32();
    let port = listen_addr.port();
    for path in [format!("/iroh/{id}/a"), format!("/iroh/blog.{id}/a?b=1")] {
        let response = client_builder()
            .build()
            .unwrap()
            .post(format!("http://{listen_addr}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    for (host, origin) in [
        (format!("iroh-{id}.localhost"), apex),
        (format!("blog.iroh-{id}.localhost"), blog),
    ] {
        let client = client_builder()
            .resolve(&host, listen_addr)
            .build()
            .unwrap();
        let response = client
            .post(format!("http://{host}:{port}/a?b=1"))
            .header("x-forwarded-proto", "https")
            .body("posted")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.text().await.unwrap(),
            format!("{origin} - - for=\"_{}\" /a?b=1 posted", endpoint.id())
        );
        let site_url = format!("http://{host}:{port}");
        let response = client
            .get(format!("{site_url}/origin"))
            .header(header::ORIGIN, &site_url)
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), format!("{site_url} -"));
    }

    router.shutdown().await.unwrap();
    endpoint.close().await;
}

#[tokio::test]
async fn publishers_never_see_the_gateway_host() {
    tokio::time::timeout(Duration::from_secs(60), run_gateway_host())
        .await
        .unwrap();
}

async fn run_gateway_host() {
    let origin = spawn_origin().await;
    let upstream = Endpoint::builder(presets::Minimal)
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let authority = Authority::new("127.0.0.1".to_owned(), origin.port());
    let origins = Origins::default().with_endpoint_site(upstream.id(), None, authority);
    let proxy = UpstreamProxy::new(origins)
        .unwrap()
        .with_forwarded_headers(ForwardedHeaders::PassThrough);
    let router = Router::builder(upstream.clone())
        .accept(ALPN, proxy)
        .spawn();
    let dht = Dht::builder().no_bootstrap().port(0).build().unwrap();
    let (endpoint, listen_addr) = setup_gateway(&upstream, dht).await;

    let host = format!("iroh-{}.localhost", upstream.id().to_z32());
    let response = client_builder()
        .resolve(&host, listen_addr)
        .build()
        .unwrap()
        .get(format!("http://{host}:{}/a", listen_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.text().await.unwrap(),
        format!("{origin} - - - /a ")
    );

    router.shutdown().await.unwrap();
    endpoint.close().await;
}

#[tokio::test]
async fn only_failures_of_the_endpoint_get_the_gateway_page() {
    tokio::time::timeout(Duration::from_secs(60), run_endpoint_failures())
        .await
        .unwrap();
}

async fn run_endpoint_failures() {
    let origin = spawn_origin().await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let upstream = Endpoint::builder(presets::Minimal)
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let endpoint_id = upstream.id();
    let authority = |addr: SocketAddr| Authority::new("127.0.0.1".to_owned(), addr.port());
    let origins = Origins::default()
        .with_endpoint_site(endpoint_id, None, authority(origin))
        .with_endpoint_site(endpoint_id, Some("closed"), authority(closed));
    let router = Router::builder(upstream.clone())
        .accept(ALPN, UpstreamProxy::new(origins).unwrap())
        .spawn();
    let dht = Dht::builder().no_bootstrap().port(0).build().unwrap();
    let (endpoint, listen_addr) = setup_gateway(&upstream, dht).await;

    let id = endpoint_id.to_z32();
    let get = async |site: &str, path: &str| {
        let host = format!("{site}iroh-{id}.localhost");
        client_builder()
            .resolve(&host, listen_addr)
            .build()
            .unwrap()
            .get(format!("http://{host}:{}{path}", listen_addr.port()))
            .header(header::ACCEPT, "text/html")
            .send()
            .await
            .unwrap()
    };
    for (site, status, error) in [
        ("unknown.", StatusCode::FORBIDDEN, "http_request_denied"),
        ("closed.", StatusCode::BAD_GATEWAY, "connection_refused"),
    ] {
        let response = get(site, "/").await;
        assert_eq!(response.status(), status);
        let page = response.text().await.unwrap();
        assert!(page.contains(&format!("HTTP ERROR {}", status.as_u16())));
        assert!(page.contains(&format!("did not serve the request: {error}")));
    }
    let response = get("", "/bad-gateway").await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(response.text().await.unwrap(), "site failure");

    router.shutdown().await.unwrap();
    endpoint.close().await;
}
