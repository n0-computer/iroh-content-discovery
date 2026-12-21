//! Requests forwarded to the local origins of sites through an iroh endpoint.

use std::{convert::Infallible, net::SocketAddr, time::Duration};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use iroh::{Endpoint, address_lookup::memory::MemoryLookup, endpoint::presets, protocol::Router};
use iroh_link_proxy::{
    ALPN, Authority, DownstreamProxy, OriginHost, Origins, ProxyRecord, UpstreamProxy,
};
use tokio::net::TcpListener;

const SITE: [u8; 32] = [1; 32];

const UNKNOWN: [u8; 32] = [3; 32];

async fn origin(request: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let header = |name: &str| {
        request
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("-")
    };
    let forwarded = [
        header("host"),
        header("x-forwarded-host"),
        header("x-forwarded-proto"),
    ];
    let text = format!("{} {}", forwarded.join(" "), request.uri());
    Ok(Response::new(Full::new(text.into())))
}

async fn setup_site(host: OriginHost) -> (Router, DownstreamProxy, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(
                http1::Builder::new().serve_connection(TokioIo::new(stream), service_fn(origin)),
            );
        }
    });
    let upstream = Endpoint::builder(presets::Minimal)
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let origins = Origins::new([(
        SITE,
        Authority::new("127.0.0.1".to_owned(), origin_addr.port()),
    )])
    .with_host(host);
    let router = Router::builder(upstream.clone())
        .accept(ALPN, UpstreamProxy::new(origins).unwrap())
        .spawn();
    let endpoint = Endpoint::builder(presets::Minimal)
        .address_lookup(MemoryLookup::from_endpoint_info([upstream.addr()]))
        .bind()
        .await
        .unwrap();
    let proxy = DownstreamProxy::new(endpoint, Default::default());
    (router, proxy, origin_addr)
}

async fn get(
    proxy: &DownstreamProxy,
    router: &Router,
    pkarr_key: [u8; 32],
) -> (StatusCode, String) {
    let record = ProxyRecord::new(pkarr_key, router.endpoint().id());
    let request = Request::get("/a?b=1").body(Empty::<Bytes>::new()).unwrap();
    let response = proxy
        .send_request(&record.endpoint_authority(), request)
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn origins_receive_the_host_of_their_policy() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (router, proxy, origin) = setup_site(OriginHost::Origin).await;
        let public = ProxyRecord::new(SITE, router.endpoint().id()).public_host();
        assert_eq!(
            get(&proxy, &router, SITE).await.1,
            format!("{origin} {public} https /a?b=1")
        );
        router.shutdown().await.unwrap();

        let (router, proxy, _) = setup_site(OriginHost::Public).await;
        assert_eq!(
            get(&proxy, &router, SITE).await.1,
            format!("{public} {public} https /a?b=1")
        );
        router.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unknown_sites_and_tunnels_are_refused() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (router, proxy, _) = setup_site(OriginHost::Origin).await;
        assert_eq!(get(&proxy, &router, UNKNOWN).await.0, StatusCode::FORBIDDEN);
        let destination = ProxyRecord::new(SITE, router.endpoint().id()).endpoint_authority();
        let Err(err) = proxy.create_tunnel(&destination).await else {
            panic!("tunnel to a site was opened");
        };
        assert_eq!(err.response_status(), Some(StatusCode::FORBIDDEN));
        router.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
