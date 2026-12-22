//! Pkarr redirects over a local DHT and a real HTTP listener.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::{Endpoint, address_lookup::memory::MemoryLookup, endpoint::presets, protocol::Router};
use iroh_blobs::{BlobsProtocol, format::collection::Collection, store::mem::MemStore};
use iroh_link_gateway::Gateway;
use iroh_mainline_endpoint_discovery::{
    AddrIndex, BLAKE3_DOMAIN, Resolver, UdpClient, infohash_from_blake3,
};
use n0_mainline::{Dht, Id, MutableItem, SigningKey};
use reqwest::{Client, StatusCode};
use simple_dns::{
    CLASS, Packet, ResourceRecord,
    rdata::{HTTPS, RData, SVCB},
};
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
    publish_records(dht, key, &[(&name, target)], ttl).await;
}

async fn publish_records(dht: &Dht, key: &SigningKey, records: &[(&str, &str)], ttl: u32) {
    let mut packet = Packet::new_reply(0);
    for (name, target) in records {
        packet.answers.push(ResourceRecord::new(
            (*name).try_into().unwrap(),
            CLASS::IN,
            ttl,
            RData::HTTPS(HTTPS(SVCB::new(0, (*target).try_into().unwrap()))),
        ));
    }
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
    let host = format!("pkarr-{encoded_key}.localhost");
    let dotted = format!("{encoded_key}.pkarr.localhost");
    let origin_client = client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&host, listen_addr)
        .resolve(&dotted, listen_addr)
        .build()
        .unwrap();
    let response = origin_client
        .get(format!("http://{dotted}:{}/a/b?x=1", listen_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        response.headers()["location"],
        format!("http://{host}:{}/a/b?x=1", listen_addr.port())
    );
    let response = origin_client
        .get(format!("http://{host}:{}/a/b?x=1", listen_addr.port()))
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
        .get(format!("http://{host}:{}/", listen_addr.port()))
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
        .get(format!("http://{host}:{}/", listen_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.bytes().await.unwrap().as_ref(), text);

    let text_target = format!("{}.{BLAKE3_DOMAIN}", z32::encode(text_tag.hash.as_bytes()));
    let chat_record = format!("chat.{encoded_key}");
    let records = [
        (encoded_key.as_str(), target.as_str()),
        (&chat_record, &text_target),
    ];
    publish_records(&publisher, &key, &records, 0).await;
    let response = client
        .get(format!("{base}/chat-{encoded_key}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.bytes().await.unwrap().as_ref(), text);
    let response = client
        .get(format!("{base}/other-{encoded_key}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let chat_host = format!("chat.pkarr-{encoded_key}.localhost");
    let chat_dotted = format!("chat-{encoded_key}.pkarr.localhost");
    let chat_client = client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&chat_host, listen_addr)
        .resolve(&chat_dotted, listen_addr)
        .build()
        .unwrap();
    let response = chat_client
        .get(format!("http://{chat_host}:{}/", listen_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.bytes().await.unwrap().as_ref(), text);
    let response = chat_client
        .get(format!("http://{chat_dotted}:{}/a?b", listen_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        response.headers()["location"],
        format!("http://{chat_host}:{}/a?b", listen_addr.port())
    );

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
    let vary = response.headers().get_all("vary");
    assert!(vary.iter().any(|value| value == "accept"));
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

    // A subdomain published while its key's packet is cached resolves at once.
    let site = SigningKey::from_bytes(&[45; 32]);
    let apex = z32::encode(site.verifying_key().as_bytes());
    publish_records(&publisher, &site, &[(&apex, "apex.example")], 300).await;
    let response = client.get(format!("{base}/{apex}")).send().await.unwrap();
    assert_eq!(response.headers()["location"], "https://apex.example/");
    let chat = format!("chat.{apex}");
    let records = [(apex.as_str(), "apex.example"), (&chat, "chat.example")];
    publish_records(&publisher, &site, &records, 300).await;
    let response = client
        .get(format!("{base}/chat-{apex}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.headers()["location"], "https://chat.example/");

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
    let network = n0_mainline::Testnet::new(3).await.unwrap();
    let dht = Dht::builder()
        .bootstrap(&network.bootstrap)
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
