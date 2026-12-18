//! Pkarr redirects over a local DHT and a real HTTP listener.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::{Endpoint, address_lookup::memory::MemoryLookup, endpoint::presets, protocol::Router};
use iroh_blobs::{BlobsProtocol, format::collection::Collection, store::mem::MemStore};
use iroh_link_gateway::{Gateway, PkarrRelays};
use iroh_mainline_endpoint_discovery::{
    AddrIndex, BLAKE3_DOMAIN, Resolver, UdpClient, encode_signed_packet, infohash_from_blake3,
};
use n0_mainline::{Dht, Id, Mode, MutableItem, SigningKey};
use reqwest::{Client, StatusCode};
use simple_dns::{
    CLASS, Packet, ResourceRecord,
    rdata::{HTTPS, RData, SVCB},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use udp_addr_index::{Limits, Server};

mod common;

/// reqwest 0.13 builds rustls without a crypto provider here, so install one
/// before building a client.
fn client_builder() -> reqwest::ClientBuilder {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder()
}

async fn publish(dht: &Dht, key: &SigningKey, target: &str) {
    publish_ttl(dht, key, target, 0).await;
}

async fn publish_ttl(dht: &Dht, key: &SigningKey, target: &str, ttl: u32) {
    let name = z32::encode(key.verifying_key().as_bytes());
    let mut packet = Packet::new_reply(0);
    packet.answers.push(ResourceRecord::new(
        name.as_str().try_into().unwrap(),
        CLASS::IN,
        ttl,
        RData::HTTPS(HTTPS(SVCB::new(0, target.try_into().unwrap()))),
    ));
    publish_bytes(dht, key, &packet.build_bytes_vec_compressed().unwrap()).await;
}

async fn publish_bytes(dht: &Dht, key: &SigningKey, bytes: &[u8]) {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    dht.put_mutable(MutableItem::new(key, bytes, timestamp, None), None)
        .await
        .unwrap();
}

#[tokio::test]
async fn redirects_signed_records() {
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
    let publisher = node();
    let gateway_dht = node();
    // A content-addressed target is served inline, so the gateway needs a
    // index server and a provider as well as the DHT.
    let server = Server::new(Limits::for_tests());
    let server_handle = server.attach(node()).await.unwrap();
    let server_addr = std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::LOCALHOST,
        server_handle.local_addr().port(),
    );
    let text = b"served through a Pkarr name\n".to_vec();
    let store = MemStore::new();
    let text_tag = store.blobs().add_bytes(text.clone()).await.unwrap();
    let website = Collection::from_iter([("index.html", text_tag.hash)]);
    let website_tag = website.store(&store).await.unwrap();
    let provider = Endpoint::builder(presets::Minimal)
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let provider_router = Router::builder(provider.clone())
        .accept(iroh_blobs::ALPN, BlobsProtocol::new(&store, None))
        .spawn();
    let provider_dht = node();
    AddrIndex::udp(provider_dht.clone(), server_addr)
        .await
        .unwrap()
        .publish(provider.secret_key())
        .await
        .unwrap();
    for hash in [text_tag.hash, website_tag.hash()] {
        provider_dht
            .announce_peer(
                infohash_from_blake3(&blake3::Hash::from_bytes(*hash.as_bytes())).into(),
                None,
            )
            .await
            .unwrap();
    }
    let index = AddrIndex::udp(gateway_dht.clone(), server_addr)
        .await
        .unwrap();
    let resolver = Resolver::new(gateway_dht, index);
    let endpoint = Endpoint::builder(presets::Minimal)
        .address_lookup(MemoryLookup::from_endpoint_info([provider.addr()]))
        .bind()
        .await
        .unwrap();
    let gateway = Gateway::new(endpoint.clone(), resolver);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let base = format!("http://{listen_addr}/pkarr");
    let (shutdown, stopped) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        gateway
            .serve(listener, async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    let client = client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let key = SigningKey::from_bytes(&[42; 32]);
    let url = format!("{base}/{}", z32::encode(key.verifying_key().as_bytes()));
    publish(&publisher, &key, "example.com").await;
    for (suffix, path) in [
        ("", "/"),
        ("/", "/"),
        ("?a=b", "/?a=b"),
        (
            "/a%2Fb/file%20name?x=%2F&y=1",
            "/a%2Fb/file%20name?x=%2F&y=1",
        ),
    ] {
        let response = client.get(format!("{url}{suffix}")).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            response.headers()["location"],
            format!("https://example.com{path}")
        );
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
    // The per-key origin resolves the same record as the path route.
    let encoded_key = z32::encode(key.verifying_key().as_bytes());
    let origin_client = client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&format!("{encoded_key}.pkarr.localhost"), listen_addr)
        .build()
        .unwrap();
    let response = origin_client
        .get(format!(
            "http://{encoded_key}.pkarr.localhost:{}/a/b?x=1",
            listen_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        response.headers()["location"],
        "https://example.com/a/b?x=1"
    );

    // A content-addressed hostname is served here, not redirected to.
    let target = format!("{}.{BLAKE3_DOMAIN}", z32::encode(text_tag.hash.as_bytes()));
    publish(&publisher, &key, &target).await;
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // The key names content that changes, so the response must revalidate.
    assert_eq!(response.headers()["cache-control"], "public, no-cache");
    assert_eq!(response.bytes().await.unwrap().as_ref(), text);
    let response = origin_client
        .get(format!(
            "http://{encoded_key}.pkarr.localhost:{}/",
            listen_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.bytes().await.unwrap().as_ref(), text);
    // Content that the key does not name is still a miss.
    let response = client.get(format!("{url}/missing")).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // A collection with an `index.html` is served as a page at the key's root,
    // whose URL needs a slash for relative links to resolve.
    let target = format!(
        "{}.{BLAKE3_DOMAIN}",
        z32::encode(website_tag.hash().as_bytes())
    );
    publish(&publisher, &key, &target).await;
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers()["location"],
        format!("/pkarr/{encoded_key}/")
    );
    assert_eq!(response.headers()["cache-control"], "public, no-cache");
    let response = client.get(format!("{url}/")).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.bytes().await.unwrap().as_ref(), text);
    let response = origin_client
        .get(format!(
            "http://{encoded_key}.pkarr.localhost:{}/",
            listen_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.bytes().await.unwrap().as_ref(), text);

    publish(&publisher, &key, ".").await;
    assert_eq!(
        client.get(&url).send().await.unwrap().status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        client
            .get(format!("{base}/invalid"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let missing = SigningKey::from_bytes(&[43; 32]);
    let missing_url = format!("{base}/{}", z32::encode(missing.verifying_key().as_bytes()));
    let response = client.get(&missing_url).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(response.headers().get("retry-after").is_none());
    assert!(
        response
            .text()
            .await
            .unwrap()
            .starts_with("no Pkarr packet found for this key")
    );
    let response = client
        .get(&missing_url)
        .header("accept", "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(
        response.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert_eq!(response.headers()["vary"], "accept");
    let html = response.text().await.unwrap();
    assert!(!html.contains("location.reload"));
    publish(&publisher, &key, ".").await;
    let response = client
        .get(&url)
        .header("accept", "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(response.headers().get("retry-after").is_none());
    assert!(!response.text().await.unwrap().contains("location.reload"));

    // A valid BEP44 signature does not imply valid DNS data.
    publish_bytes(&publisher, &key, b"not a DNS packet").await;
    assert_eq!(
        client.get(&url).send().await.unwrap().status(),
        StatusCode::BAD_GATEWAY
    );

    // A warm cache serves the verified packet, applying each request's path
    // independently, even after a different record is published.
    let cached_key = SigningKey::from_bytes(&[44; 32]);
    let cached_url = format!(
        "{base}/{}",
        z32::encode(cached_key.verifying_key().as_bytes())
    );
    publish_ttl(&publisher, &cached_key, "cached.example", 300).await;
    let response = client.get(&cached_url).send().await.unwrap();
    assert_eq!(response.headers()["location"], "https://cached.example/");
    publish_ttl(&publisher, &cached_key, "changed.example", 300).await;
    let response = client
        .get(format!("{cached_url}/other?x=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.headers()["location"],
        "https://cached.example/other?x=1"
    );

    shutdown.send(()).unwrap();
    task.await.unwrap();
    endpoint.close().await;
    provider_router.shutdown().await.unwrap();
}

fn serve(gateway: Gateway) -> (String, tokio::task::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("http://{}/pkarr", listener.local_addr().unwrap());
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let task = tokio::spawn(async move {
        gateway
            .serve(listener, std::future::pending())
            .await
            .unwrap()
    });
    (base, task)
}

async fn gateway_on(dht: Dht) -> (Gateway, Endpoint) {
    let index = AddrIndex::from_udp(UdpClient::attach(dht.clone()).await.unwrap());
    let endpoint = Endpoint::builder(presets::Minimal).bind().await.unwrap();
    (
        Gateway::new(endpoint.clone(), Resolver::new(dht, index)),
        endpoint,
    )
}

async fn get_key(base: &str, key: &[u8; 32]) -> reqwest::Response {
    client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(format!("{base}/{}", z32::encode(key)))
        .send()
        .await
        .unwrap()
}

async fn get_hash(base: &str, hash: &[u8; 32]) -> reqwest::Response {
    let origin = base.strip_suffix("/pkarr").unwrap();
    client_builder()
        .build()
        .unwrap()
        .get(format!("{origin}/blake3/{}", z32::encode(hash)))
        .send()
        .await
        .unwrap()
}

async fn assert_not_connected(response: reqwest::Response) {
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["retry-after"], "5");
    assert_eq!(
        response.text().await.unwrap(),
        "not connected to the network yet"
    );
}

#[tokio::test]
async fn a_node_without_peers_says_so() {
    let lonely = Dht::builder().no_bootstrap().port(0).build().unwrap();
    let (gateway, endpoint) = gateway_on(lonely).await;
    let (base, task) = serve(gateway);
    assert_not_connected(get_key(&base, &[42; 32]).await).await;
    let response = client_builder()
        .build()
        .unwrap()
        .get(format!("{base}/{}", z32::encode(&[42; 32])))
        .header("accept", "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    common::assert_error_page_csp(&response);
    assert!(response.text().await.unwrap().contains("location.reload"));
    // The miss is not remembered, so the second request looks again.
    assert_not_connected(get_hash(&base, &[42; 32]).await).await;
    assert_not_connected(get_hash(&base, &[42; 32]).await).await;
    task.abort();
    endpoint.close().await;
}

#[tokio::test]
async fn a_node_whose_peers_left_says_so() {
    // Testnet binds port 6881 when it is free. Once this network is gone,
    // another test's node could take that port and answer.
    let node = |bootstrap: &[String]| {
        Dht::builder()
            .mode(Mode::Server)
            .bootstrap(bootstrap)
            .port(0)
            .build()
            .unwrap()
    };
    let first = node(&[]);
    let port = first.info().await.unwrap().local_addr().port();
    let bootstrap = [format!("127.0.0.1:{port}")];
    let network = [first, node(&bootstrap), node(&bootstrap)];
    // The first node has no one to bootstrap from, so only wait, as Testnet does.
    for peer in &network {
        peer.bootstrapped().await.unwrap();
    }
    let dht = Dht::builder()
        .bootstrap(&bootstrap)
        .port(0)
        .build()
        .unwrap();
    assert!(dht.bootstrapped().await.unwrap());
    // The dropped nodes stop on their next turn, and may answer one more
    // request before that. Wait until none answers.
    drop(network);
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let answered = dht.get_closest_nodes(Id::random()).await.unwrap();
            if answered.is_empty() {
                break;
            }
        }
    })
    .await
    .expect("the dropped nodes kept answering");
    assert!(dht.info().await.unwrap().routing_table_size() > 0);
    let (gateway, endpoint) = gateway_on(dht).await;
    let (base, task) = serve(gateway);
    assert_not_connected(get_key(&base, &[42; 32]).await).await;
    assert_not_connected(get_hash(&base, &[42; 32]).await).await;
    task.abort();
    endpoint.close().await;
}

/// Serves `body` as the answer to every request, as a Pkarr relay does.
async fn relay(body: Vec<u8>) -> String {
    relay_with("200 OK", body).await
}

/// Serves `body` with `status` as the answer to every request.
async fn relay_with(status: &'static str, body: Vec<u8>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let _ = socket.read(&mut request).await.unwrap();
            let head = format!(
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            socket.write_all(head.as_bytes()).await.unwrap();
            socket.write_all(&body).await.unwrap();
        }
    });
    format!("http://{addr}")
}

/// A relay answers for a key that Mainline cannot find.
#[tokio::test]
async fn a_relay_answers_when_mainline_cannot() {
    let key = SigningKey::from_bytes(&[44; 32]);
    // A relay answers without the leading key.
    let answer = encode_signed_packet(&record(&key, "example.com", 1)).unwrap()[32..].to_vec();
    let relays = PkarrRelays::new([relay(answer).await]).unwrap();
    let lonely = Dht::builder().no_bootstrap().port(0).build().unwrap();
    let (gateway, endpoint) = gateway_on(lonely).await;
    gateway.set_pkarr_relays(Some(relays));
    let (base, task) = serve(gateway);
    let response = get_key(&base, key.verifying_key().as_bytes()).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(response.headers()["location"], "https://example.com/");
    task.abort();
    endpoint.close().await;
}

/// Returns a record of `key` that points at `target`, with `sequence`.
fn record(key: &SigningKey, target: &str, sequence: i64) -> MutableItem {
    let name = z32::encode(key.verifying_key().as_bytes());
    let mut packet = Packet::new_reply(0);
    packet.answers.push(ResourceRecord::new(
        name.as_str().try_into().unwrap(),
        CLASS::IN,
        0,
        RData::HTTPS(HTTPS(SVCB::new(0, target.try_into().unwrap()))),
    ));
    MutableItem::new(
        key,
        &packet.build_bytes_vec_compressed().unwrap(),
        sequence,
        None,
    )
}

/// A relay that holds an older packet does not roll a name back.
#[tokio::test]
async fn a_newer_mainline_packet_beats_an_older_relay_packet() {
    let network = n0_mainline::Testnet::new(3).await.unwrap();
    let node = || {
        Dht::builder()
            .bootstrap(&network.bootstrap)
            .port(0)
            .build()
            .unwrap()
    };
    let key = SigningKey::from_bytes(&[45; 32]);
    let publisher = node();
    publisher
        .put_mutable(record(&key, "new.example", 2), None)
        .await
        .unwrap();
    // A relay answers without the leading key.
    let old = encode_signed_packet(&record(&key, "old.example", 1)).unwrap()[32..].to_vec();
    let relays = PkarrRelays::new([relay(old).await]).unwrap();
    let dht = node();
    assert!(dht.bootstrapped().await.unwrap());
    let (gateway, endpoint) = gateway_on(dht).await;
    gateway.set_pkarr_relays(Some(relays));
    let (base, task) = serve(gateway);
    let response = get_key(&base, key.verifying_key().as_bytes()).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(response.headers()["location"], "https://new.example/");
    task.abort();
    endpoint.close().await;
}

/// A key that a relay does not have is not found, even when Mainline is out of reach.
///
/// The key may be mistyped, so the answer carries no `Retry-After`.
#[tokio::test]
async fn a_relay_without_the_packet_means_not_found() {
    let relays = PkarrRelays::new([relay_with("404 Not Found", Vec::new()).await]).unwrap();
    let lonely = Dht::builder().no_bootstrap().port(0).build().unwrap();
    let (gateway, endpoint) = gateway_on(lonely).await;
    gateway.set_pkarr_relays(Some(relays));
    let (base, task) = serve(gateway);
    let response = get_key(&base, &[46; 32]).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(response.headers().get("retry-after").is_none());
    task.abort();
    endpoint.close().await;
}
