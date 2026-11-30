//! A gateway with a store serves content it has seen without a provider.

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

use iroh::{Endpoint, address_lookup::memory::MemoryLookup, endpoint::presets, protocol::Router};
use iroh_blobs::{BlobsProtocol, format::collection::Collection, store::mem::MemStore};
use iroh_blobs_cache::{BlobCache, CacheConfig};
use iroh_link_gateway::{Gateway, KeptKind};
use iroh_mainline_endpoint_discovery::{AddrIndex, Resolver};
use n0_mainline::Dht;
use reqwest::{Client, StatusCode, header};
use udp_addr_index::{Limits, Server};

/// Larger than the store's streaming window, so it streams in several steps.
const BIG: usize = 6 * 1024 * 1024 + 123;
/// A file that is only partly fetched.
const PART: usize = 100 * 1024;
/// A blob kept on its own. No multiple of 32 bytes, so no hash sequence.
const RAW: usize = 50 * 1024 + 1;

#[tokio::test]
async fn stored_content_is_served_without_a_provider() {
    tokio::time::timeout(Duration::from_secs(120), run())
        .await
        .expect("store integration timed out");
}

async fn run() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let network = n0_mainline::Testnet::new(3).await.unwrap();
    let node = || {
        Dht::builder()
            .bootstrap(&network.bootstrap)
            .port(0)
            .build()
            .unwrap()
    };
    let server = Server::new(Limits::for_tests());
    let server_handle = server.attach(node()).await.unwrap();
    let server_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, server_handle.local_addr().port());

    let big: Vec<u8> = (0..BIG).map(|index| (index % 251) as u8).collect();
    let provider_store = MemStore::new();
    let page = provider_store
        .blobs()
        .add_bytes(b"<p>page</p>".to_vec())
        .await
        .unwrap();
    let wasm = provider_store.blobs().add_bytes(big.clone()).await.unwrap();
    let part = provider_store
        .blobs()
        .add_bytes(big[..PART].to_vec())
        .await
        .unwrap();
    let website = Collection::from_iter([
        ("index.html", page.hash),
        ("app.wasm", wasm.hash),
        ("part.bin", part.hash),
    ])
    .store(&provider_store)
    .await
    .unwrap();
    // Kept for offline use: a site, of which only the page is served first,
    // and one blob, of which only a range is served first.
    let extra: Vec<u8> = big[..PART].iter().map(|byte| byte ^ 0x55).collect();
    let extra_page = provider_store
        .blobs()
        .add_bytes(b"<p>kept</p>".to_vec())
        .await
        .unwrap();
    let extra_file = provider_store
        .blobs()
        .add_bytes(extra.clone())
        .await
        .unwrap();
    let kept_site = Collection::from_iter([
        ("index.html", extra_page.hash),
        ("extra.bin", extra_file.hash),
    ])
    .store(&provider_store)
    .await
    .unwrap();
    let raw: Vec<u8> = big[PART..PART + RAW].to_vec();
    let kept_raw = provider_store.blobs().add_bytes(raw.clone()).await.unwrap();
    let provider = Endpoint::builder(presets::Minimal)
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let provider_router = Router::builder(provider.clone())
        .accept(iroh_blobs::ALPN, BlobsProtocol::new(&provider_store, None))
        .spawn();

    let dir = tempfile::tempdir().unwrap();
    let cache = BlobCache::load(dir.path(), CacheConfig::new(1 << 30))
        .await
        .unwrap();
    let client_endpoint = Endpoint::builder(presets::Minimal)
        .address_lookup(MemoryLookup::from_endpoint_info([provider.addr()]))
        .bind()
        .await
        .unwrap();
    let gateway_dht = node();
    let index = AddrIndex::udp(gateway_dht.clone(), server_addr)
        .await
        .unwrap();
    let resolver = Resolver::new(gateway_dht, index);
    let serve = |gateway: Gateway| async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { gateway.serve(listener, std::future::pending()).await });
        base
    };
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    let hash = z32::encode(website.hash().as_bytes());
    let id = z32::encode(provider.id().as_bytes());

    // Online: a range first, then the whole file, which only needs the rest.
    let gateway = Gateway::with_cache(
        client_endpoint.clone(),
        Some(resolver.clone()),
        cache.clone(),
    );
    let base = serve(gateway.clone()).await;
    let res = client
        .get(format!("{base}/blake3/{hash}/?provider={id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.bytes().await.unwrap().as_ref(), b"<p>page</p>");
    let res = client
        .get(format!("{base}/blake3/{hash}/app.wasm"))
        .header(header::RANGE, "bytes=5000000-5000099")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        res.bytes().await.unwrap().as_ref(),
        &big[5_000_000..5_000_100]
    );
    let res = client
        .get(format!("{base}/blake3/{hash}/app.wasm"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.bytes().await.unwrap().as_ref(), big.as_slice());
    // Only the start and the end of this one: its type, and its size.
    for (range, bytes) in [("0-8191", &big[..8192]), ("-100", &big[PART - 100..PART])] {
        let res = client
            .get(format!("{base}/blake3/{hash}/part.bin"))
            .header(header::RANGE, format!("bytes={range}"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(res.bytes().await.unwrap().as_ref(), bytes);
    }

    // Served blobs are cached: the collection root, its names, the files.
    let usage = cache.evict().await.unwrap();
    assert_eq!(usage.entries, 5, "{usage:?}");

    // Keeping fetches what the store lacks, and pins it.
    let site_hash = z32::encode(kept_site.hash().as_bytes());
    let raw_hash = z32::encode(kept_raw.hash.as_bytes());
    let res = client
        .get(format!("{base}/blake3/{site_hash}/?provider={id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.bytes().await.unwrap().as_ref(), b"<p>kept</p>");
    let res = client
        .get(format!("{base}/blake3/{raw_hash}?provider={id}"))
        .header(header::RANGE, "bytes=0-99")
        .send()
        .await
        .unwrap();
    assert_eq!(res.bytes().await.unwrap().as_ref(), &raw[..100]);
    let site = gateway
        .keep("site", kept_site.hash(), |_| {})
        .await
        .unwrap();
    assert_eq!(site.kind, KeptKind::Collection);
    assert!(site.complete, "{site:?}");
    let mut last = None;
    let blob = gateway
        .keep("blob", kept_raw.hash, |progress| last = Some(progress))
        .await
        .unwrap();
    assert_eq!(blob.kind, KeptKind::Blob);
    assert!(blob.complete, "{blob:?}");
    assert_eq!(blob.bytes, RAW as u64);
    let last = last.expect("no progress");
    assert_eq!((last.have, last.total), (RAW as u64, Some(RAW as u64)));

    // Offline: the provider is gone, and a new gateway has no memory of it.
    provider_router.shutdown().await.unwrap();
    provider.close().await;
    let base = serve(Gateway::with_cache(
        client_endpoint.clone(),
        Some(resolver),
        cache.clone(),
    ))
    .await;
    let res = client
        .get(format!("{base}/blake3/{hash}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.bytes().await.unwrap().as_ref(), b"<p>page</p>");
    let res = client
        .get(format!("{base}/blake3/{hash}/app.wasm"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CONTENT_TYPE], "application/wasm");
    assert_eq!(res.bytes().await.unwrap().as_ref(), big.as_slice());
    let res = client
        .get(format!("{base}/blake3/{hash}/?listing&sizes"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    // What the store lacks fails with a status, not with a body cut short.
    let res = client
        .get(format!("{base}/blake3/{hash}/part.bin"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    // Kept content is all there, and a complete blob is kept again offline.
    let res = client
        .get(format!("{base}/blake3/{site_hash}/extra.bin"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.bytes().await.unwrap().as_ref(), extra.as_slice());
    let res = client
        .get(format!("{base}/blake3/{raw_hash}"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.bytes().await.unwrap().as_ref(), raw.as_slice());
    let again = gateway.keep("blob", kept_raw.hash, |_| {}).await.unwrap();
    assert_eq!((again.kind, again.complete), (KeptKind::Blob, true));
    let mut kept = gateway.kept().await.unwrap();
    kept.sort_by(|a, b| a.name.cmp(&b.name));
    let kept: Vec<_> = kept
        .iter()
        .map(|kept| (kept.name.as_str(), kept.kind, kept.complete))
        .collect();
    assert_eq!(
        kept,
        [
            ("blob", KeptKind::Blob, true),
            ("site", KeptKind::Collection, true),
        ]
    );
    gateway.unkeep("blob").await.unwrap();
    assert_eq!(gateway.kept().await.unwrap().len(), 1);

    // Before any network: no resolver yet, and the stored site still loads.
    let base = serve(Gateway::with_cache(
        client_endpoint.clone(),
        None,
        cache.clone(),
    ))
    .await;
    let res = client
        .get(format!("{base}/blake3/{hash}/app.wasm"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.bytes().await.unwrap().as_ref(), big.as_slice());
    cache.shutdown().await.unwrap();
}
