//! A website named by a Pkarr key and forwarded to its endpoint over iroh.

mod common;

use std::{
    net::SocketAddr,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Router as HttpRouter,
    http::{HeaderMap, Uri, header},
};
use common::{Network, serve, temp_cache, within};
use iroh::{Endpoint, address_lookup::memory::MemoryLookup, endpoint::presets, protocol::Router};
use iroh_link_gateway::{Gateway, PkarrRelays};
use iroh_link_proxy::{ALPN, Authority, Origins, ProxyRecord, UpstreamProxy};
use iroh_mainline_endpoint_discovery::encode_signed_packet;
use n0_mainline::{MutableItem, SigningKey};
use reqwest::{Client, StatusCode, redirect::Policy};

#[tokio::test]
async fn a_site_is_forwarded_to_its_endpoint() {
    within(60, run()).await;
}

async fn spawn_origin() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = HttpRouter::new().fallback(|uri: Uri, headers: HeaderMap, body: String| async move {
        let public = headers["x-forwarded-host"].to_str().unwrap();
        format!("{public} {uri} {body}")
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

async fn serve_routes(routes: HttpRouter) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
    format!("http://{addr}")
}

async fn run() {
    // reqwest builds rustls without a crypto provider here, so install one.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let network = Network::new().await;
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
    let proxy = UpstreamProxy::new(Origins::new([(public_key, authority)])).unwrap();
    let router = Router::builder(upstream.clone())
        .accept(ALPN, proxy)
        .spawn();
    let record = ProxyRecord::new(public_key, upstream.id());
    let packet = record.to_packet().unwrap().build_bytes_vec().unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let item = MutableItem::new(&key, &packet, now.as_micros() as i64, None);
    network
        .node()
        .put_mutable(item.clone(), None)
        .await
        .unwrap();

    let endpoint = Endpoint::builder(presets::Minimal)
        .address_lookup(MemoryLookup::from_endpoint_info([upstream.addr()]))
        .bind()
        .await
        .unwrap();
    let base = serve(Gateway::new(endpoint.clone(), network.resolver().await)).await;
    let addr: SocketAddr = base.trim_start_matches("http://").parse().unwrap();
    let name = z32::encode(&public_key);
    let host = format!("{name}.pkarr.localhost");
    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .resolve(&host, addr)
        .build()
        .unwrap();

    // By path, a site moves to the origin of its own.
    let by_path = client.get(format!("{base}/pkarr/{name}/a?b=1"));
    let response = by_path.send().await.unwrap();
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let site = format!("http://{host}:{}", addr.port());
    assert_eq!(
        response.headers()[header::LOCATION],
        format!("{site}/a?b=1")
    );

    let request = client.post(format!("{site}/a?b=1")).body("posted");
    let response = request.send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // Pages of other origins cannot read a site.
    let cors = header::ACCESS_CONTROL_ALLOW_ORIGIN;
    assert!(!response.headers().contains_key(cors));
    let body = response.text().await.unwrap();
    assert_eq!(body, format!("{name}.pkarr.net /a?b=1 posted"));

    // A relay's record is enough for a gateway that has not joined Mainline yet.
    let (_dir, cache) = temp_cache().await;
    let answer = encode_signed_packet(&item).unwrap()[32..].to_vec();
    let relay = HttpRouter::new().fallback(move || async move { answer });
    let relay = PkarrRelays::new([serve_routes(relay).await]).unwrap();
    let early = Gateway::with_cache(endpoint.clone(), None, cache).with_pkarr_relays(relay);
    let early: SocketAddr = serve(early)
        .await
        .trim_start_matches("http://")
        .parse()
        .unwrap();
    let client_early = Client::builder().no_proxy().resolve(&host, early);
    let client_early = client_early.build().unwrap();
    let request = client_early.get(format!("http://{host}:{}/early", early.port()));
    let response = request.send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    router.shutdown().await.unwrap();
    let response = client.get(&site).send().await.unwrap();
    // The endpoint closed the connection, or stays silent when dialed again.
    let gone = [StatusCode::BAD_GATEWAY, StatusCode::GATEWAY_TIMEOUT];
    assert!(gone.contains(&response.status()));
    endpoint.close().await;
}
