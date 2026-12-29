//! Helpers for the tests of a gateway with a cache.

// Each test file uses a part of these.
#![allow(dead_code)]

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    path::Path,
    time::Duration,
};

use iroh::{Endpoint, address_lookup::memory::MemoryLookup, endpoint::presets, protocol::Router};
use iroh_blobs::{
    BlobsProtocol, Hash,
    format::collection::Collection,
    provider::events::{ConnectMode, EventMask, EventSender, ProviderMessage, RequestMode},
    store::mem::MemStore,
};
use iroh_link_gateway::{
    Gateway, Offline, Site, SiteInfo,
    iroh_blobs_cache::{BlobCache, CacheConfig},
    open_cache,
};
use iroh_mainline_endpoint_discovery::{AddrIndex, Resolver, infohash_from_blake3};
use n0_future::StreamExt;
use n0_mainline::{Dht, Testnet};
use reqwest::{Client, Response, header::HeaderName};
use udp_addr_index::{Limits, Server, UdpHandle};

/// A provider of blobs, over iroh.
pub struct Provider {
    pub store: MemStore,
    pub endpoint: Endpoint,
    router: Router,
}

impl Provider {
    pub async fn new() -> Self {
        Self::with_events(MemStore::new(), None).await
    }

    /// Returns a provider answering requests for a name list only after `delay`.
    pub async fn slow_to_list(delay: Duration) -> Self {
        let mask = EventMask {
            get: RequestMode::Intercept,
            ..EventMask::DEFAULT
        };
        let (events, mut messages) = EventSender::channel(16, mask);
        tokio::spawn(async move {
            while let Some(message) = messages.recv().await {
                let ProviderMessage::GetRequestReceived(message) = message else {
                    continue;
                };
                let lists = message
                    .request
                    .ranges
                    .iter_non_empty_infinite()
                    .any(|(offset, _)| offset == 1);
                tokio::spawn(async move {
                    if lists {
                        tokio::time::sleep(delay).await;
                    }
                    message.tx.send(Ok(())).await.ok();
                });
            }
        });
        Self::with_events(MemStore::new(), Some(events)).await
    }

    /// Returns a provider that takes `delay` to accept each connection.
    pub async fn slow_to_connect(delay: Duration) -> Self {
        let mask = EventMask {
            connected: ConnectMode::Intercept,
            ..EventMask::DEFAULT
        };
        let (events, mut messages) = EventSender::channel(16, mask);
        tokio::spawn(async move {
            while let Some(message) = messages.recv().await {
                let ProviderMessage::ClientConnected(message) = message else {
                    continue;
                };
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    message.tx.send(Ok(())).await.ok();
                });
            }
        });
        Self::with_events(MemStore::new(), Some(events)).await
    }

    async fn with_events(store: MemStore, events: Option<EventSender>) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let endpoint = Endpoint::builder(presets::Minimal)
            .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
        let router = Router::builder(endpoint.clone())
            .accept(iroh_blobs::ALPN, BlobsProtocol::new(&store, events))
            .spawn();
        Self {
            store,
            endpoint,
            router,
        }
    }

    /// Returns the provider's id as a `?provider=` hint.
    pub fn hint(&self) -> String {
        format!("provider={}", z32::encode(self.endpoint.id().as_bytes()))
    }

    pub async fn add(&self, bytes: impl Into<bytes::Bytes>) -> Hash {
        self.store
            .blobs()
            .add_bytes(bytes.into())
            .await
            .unwrap()
            .hash
    }

    /// Stores a collection of `files`, whose content the provider may lack.
    pub async fn collection(&self, files: &[(&str, Hash)]) -> Hash {
        Collection::from_iter(files.iter().map(|(name, hash)| (*name, *hash)))
            .store(&self.store)
            .await
            .unwrap()
            .hash()
    }

    /// Returns an endpoint that can dial this provider without discovery.
    pub async fn client(&self) -> Endpoint {
        Endpoint::builder(presets::Minimal)
            .address_lookup(MemoryLookup::from_endpoint_info([self.endpoint.addr()]))
            .bind()
            .await
            .unwrap()
    }

    pub async fn shutdown(self) {
        self.router.shutdown().await.unwrap();
        self.endpoint.close().await;
    }
}

/// A local Mainline network with an index server.
pub struct Network {
    testnet: Testnet,
    _server: UdpHandle,
    server_addr: SocketAddrV4,
}

impl Network {
    pub async fn new() -> Self {
        let testnet = Testnet::new(3).await.unwrap();
        let server = Server::new(Limits::for_tests());
        let handle = server.attach(node(&testnet)).await.unwrap();
        let server_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, handle.local_addr().port());
        Self {
            testnet,
            _server: handle,
            server_addr,
        }
    }

    pub fn node(&self) -> Dht {
        node(&self.testnet)
    }

    pub async fn resolver(&self) -> Resolver {
        let dht = self.node();
        let index = AddrIndex::udp(dht.clone(), self.server_addr).await.unwrap();
        Resolver::new(dht, index)
    }

    /// Publishes `provider`'s address and announces it for `hashes`.
    pub async fn announce(&self, provider: &Provider, hashes: &[Hash]) {
        let dht = self.node();
        AddrIndex::udp(dht.clone(), self.server_addr)
            .await
            .unwrap()
            .publish(provider.endpoint.secret_key())
            .await
            .unwrap();
        for hash in hashes {
            let infohash = infohash_from_blake3(&blake3::Hash::from_bytes(*hash.as_bytes()));
            dht.announce_peer(infohash.into(), None).await.unwrap();
        }
    }
}

fn node(testnet: &Testnet) -> Dht {
    Dht::builder()
        .bootstrap(&testnet.bootstrap)
        .port(0)
        .build()
        .unwrap()
}

/// Opens a cache in `dir` that never runs short of disk, with a fast GC.
pub async fn cache(dir: &Path, max_bytes: u64) -> BlobCache {
    let config = CacheConfig::new(max_bytes).with_min_free_bytes(0);
    open_cache(dir, config, Duration::from_millis(100))
        .await
        .unwrap()
}

/// Opens a cache with a limit of 1 GiB in a new temporary directory.
pub async fn temp_cache() -> (tempfile::TempDir, BlobCache) {
    let dir = tempfile::tempdir().unwrap();
    let cache = cache(dir.path(), 1 << 30).await;
    (dir, cache)
}

/// Shuts down `cache` and its store.
pub async fn close(cache: &BlobCache) {
    cache.shutdown().await.unwrap();
    cache.store().shutdown().await.unwrap();
}

/// Runs `test` with a deadline, so a hang fails the test.
pub async fn within(seconds: u64, test: impl Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(seconds), test)
        .await
        .expect("test timed out");
}

/// Serves `gateway` on loopback and returns its base URL.
pub async fn serve(gateway: Gateway) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { gateway.serve(listener, std::future::pending()).await });
    base
}

pub fn client() -> Client {
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap()
}

/// Returns the bytes at `url`, checking the status is `200 OK`.
pub async fn get(url: &str) -> bytes::Bytes {
    let res = client().get(url).send().await.unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK, "{url}");
    res.bytes().await.unwrap()
}

/// Returns the response to a request for `url` with the header `name: value`.
pub async fn get_with(url: &str, name: HeaderName, value: &str) -> Response {
    client().get(url).header(name, value).send().await.unwrap()
}

/// Waits until `site` is available offline, and returns its state then.
pub async fn until_offline(gateway: &Gateway, site: &Site) -> SiteInfo {
    let mut watch = std::pin::pin!(gateway.watch_site(site));
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let info = watch.next().await.expect("watch ended");
            if info.offline == Offline::On {
                return info;
            }
        }
    })
    .await
    .expect("site did not turn available offline")
}

/// Returns `count` bytes that differ for each `seed`.
pub fn data(seed: u8, count: usize) -> Vec<u8> {
    (0..count).map(|index| (index % 251) as u8 ^ seed).collect()
}
