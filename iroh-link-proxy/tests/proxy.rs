//! Requests forwarded to the local origins of sites through an iroh endpoint.

use std::{convert::Infallible, net::SocketAddr, time::Duration};

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use iroh::{
    Endpoint, SecretKey, address_lookup::memory::MemoryLookup, endpoint::presets, protocol::Router,
};
use iroh_link_proxy::{
    ALPN, Authority, DownstreamProxy, OriginHost, Origins, ProxyRecord, UpstreamProxy,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const SITE: [u8; 32] = [1; 32];

const UNREACHABLE: [u8; 32] = [2; 32];

const UNKNOWN: [u8; 32] = [3; 32];

const GATEWAY: [u8; 32] = [4; 32];

async fn origin(request: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let header = |name: &str| {
        request
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("-")
            .to_owned()
    };
    let forwarded = [
        header("host"),
        header("x-forwarded-host"),
        header("x-forwarded-proto"),
        header("forwarded"),
    ]
    .join(" ");
    let target = request.uri().to_string();
    if request.headers().contains_key(header::UPGRADE) {
        let upgrade = hyper::upgrade::on(request);
        tokio::spawn(async move {
            let mut io = TokioIo::new(upgrade.await.unwrap());
            let mut buf = [0; 4];
            io.read_exact(&mut buf).await.unwrap();
            io.write_all(&buf).await.unwrap();
        });
        let response = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, "websocket")
            .body(Full::default())
            .unwrap();
        return Ok(response);
    }
    let body = request.into_body().collect().await.unwrap().to_bytes();
    let text = format!("{forwarded} {target} {}", String::from_utf8_lossy(&body));
    Ok(Response::new(Full::new(text.into())))
}

async fn spawn_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(
                http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service_fn(origin))
                    .with_upgrades(),
            );
        }
    });
    addr
}

async fn setup_site(host: OriginHost) -> (Router, DownstreamProxy, SocketAddr) {
    let origin = spawn_origin().await;
    let unreachable = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let upstream = Endpoint::builder(presets::Minimal)
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let origins = Origins::new([
        (SITE, Authority::new("127.0.0.1".to_owned(), origin.port())),
        (
            UNREACHABLE,
            Authority::new("127.0.0.1".to_owned(), unreachable.port()),
        ),
    ])
    .with_host(host);
    let router = Router::builder(upstream.clone())
        .accept(ALPN, UpstreamProxy::new(origins).unwrap())
        .spawn();
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&GATEWAY))
        .address_lookup(MemoryLookup::from_endpoint_info([upstream.addr()]))
        .bind()
        .await
        .unwrap();
    (
        router,
        DownstreamProxy::new(endpoint, Default::default()),
        origin,
    )
}

fn record(router: &Router, pkarr_key: [u8; 32]) -> ProxyRecord {
    ProxyRecord::new(pkarr_key, router.endpoint().id())
}

fn forwarded_element(public: &str) -> String {
    let gateway = SecretKey::from_bytes(&GATEWAY).public();
    format!("for=\"_{gateway}\";host={public};proto=https")
}

async fn text<B: http_body::Body>(response: Response<B>) -> String
where
    B::Error: std::fmt::Debug,
{
    let body = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(body.to_vec()).unwrap()
}

#[tokio::test]
async fn requests_reach_the_origin_of_the_site() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (router, proxy, origin) = setup_site(OriginHost::Origin).await;
        let record = record(&router, SITE);
        let public = record.public_host();
        let element = forwarded_element(&public);
        for _ in 0..3 {
            let request = Request::get("http://gateway.example/a?b=1")
                .header(header::HOST, "key.pkarr.localhost")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let response = proxy
                .send_request(&record.endpoint_authority(), request)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                text(response).await,
                format!("{origin} {public} https {element} /a?b=1 ")
            );
        }
        let request = Request::post("/form")
            .body(Full::new(Bytes::from_static(b"posted")))
            .unwrap();
        let response = proxy
            .send_request(&record.endpoint_authority(), request)
            .await
            .unwrap();
        assert_eq!(
            text(response).await,
            format!("{origin} {public} https {element} /form posted")
        );
        router.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn origins_can_receive_the_public_host() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (router, proxy, _) = setup_site(OriginHost::Public).await;
        let record = record(&router, SITE);
        let request = Request::get("/").body(Empty::<Bytes>::new()).unwrap();
        let response = proxy
            .send_request(&record.endpoint_authority(), request)
            .await
            .unwrap();
        let public = record.public_host();
        let element = forwarded_element(&public);
        assert_eq!(
            text(response).await,
            format!("{public} {public} https {element} / ")
        );
        router.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sites_without_a_reachable_origin_are_refused() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (router, proxy, _) = setup_site(OriginHost::Origin).await;
        for (pkarr_key, status) in [
            (UNKNOWN, StatusCode::FORBIDDEN),
            (UNREACHABLE, StatusCode::BAD_GATEWAY),
        ] {
            let request = Request::get("/").body(Empty::<Bytes>::new()).unwrap();
            let destination = record(&router, pkarr_key).endpoint_authority();
            let response = proxy.send_request(&destination, request).await.unwrap();
            assert_eq!(response.status(), status);
        }
        router.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tunnels_to_sites_are_refused() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (router, proxy, _) = setup_site(OriginHost::Origin).await;
        let destination = record(&router, SITE).endpoint_authority();
        let Err(err) = proxy.create_tunnel(&destination).await else {
            panic!("tunnel to a site was opened");
        };
        assert_eq!(err.response_status(), Some(StatusCode::FORBIDDEN));
        router.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn upgrades_are_joined_end_to_end() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (router, proxy, _) = setup_site(OriginHost::Origin).await;
        let record = record(&router, SITE);
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = front.accept().await.unwrap();
            let service = service_fn(move |request: Request<Incoming>| {
                let proxy = proxy.clone();
                let record = record.clone();
                async move {
                    proxy
                        .send_request(&record.endpoint_authority(), request)
                        .await
                }
            });
            http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await
                .unwrap();
        });
        let mut stream = TcpStream::connect(front_addr).await.unwrap();
        stream
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        assert!(
            head.starts_with(b"HTTP/1.1 101"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        stream.write_all(b"ping").await.unwrap();
        let mut echo = [0; 4];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        router.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
