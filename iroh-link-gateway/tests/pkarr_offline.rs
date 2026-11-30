//! A gateway with a cache opens a Pkarr site it has seen without a network.

mod common;

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::{Network, Provider, cache, client, data, get, serve, until_offline};
use iroh_blobs::Hash;
use iroh_link_gateway::{Gateway, Offline, Site};
use iroh_mainline_endpoint_discovery::{BLAKE3_DOMAIN, encode_signed_packet};
use n0_future::StreamExt;
use n0_mainline::{Dht, MutableItem, SigningKey};
use reqwest::{Client, StatusCode, header};
use simple_dns::{
    CLASS, Packet, ResourceRecord,
    rdata::{HTTPS, RData, SVCB},
};

/// Runs `test` with a deadline, so a hang fails the test.
async fn within(seconds: u64, test: impl Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(seconds), test)
        .await
        .expect("test timed out");
}

/// Returns a signed record of `key` that points at `target`.
fn record(key: &SigningKey, target: &str, sequence: i64) -> MutableItem {
    let name = z32::encode(key.verifying_key().as_bytes());
    let mut packet = Packet::new_reply(0);
    packet.answers.push(ResourceRecord::new(
        name.as_str().try_into().unwrap(),
        CLASS::IN,
        300,
        RData::HTTPS(HTTPS(SVCB::new(0, target.try_into().unwrap()))),
    ));
    let bytes = packet.build_bytes_vec_compressed().unwrap();
    MutableItem::new(key, &bytes, sequence, None)
}

/// Returns the target of a record that points at the content `root`.
fn content(root: Hash) -> String {
    format!("{}.{BLAKE3_DOMAIN}", z32::encode(root.as_bytes()))
}

async fn publish(dht: &Dht, item: MutableItem) {
    dht.put_mutable(item, None).await.unwrap();
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64
}

#[tokio::test]
async fn stored_records_open_sites_offline() {
    within(90, run()).await;
}

async fn run() {
    let network = Network::new().await;
    let provider = Provider::new().await;
    let page = provider.add(&b"<p>named</p>"[..]).await;
    let website = provider.collection(&[("index.html", page)]).await;
    network.announce(&provider, &[website]).await;

    // The name points at the website.
    let key = SigningKey::from_bytes(&[7; 32]);
    let name = z32::encode(key.verifying_key().as_bytes());
    let timestamp = now();
    publish(&network.node(), record(&key, &content(website), timestamp)).await;

    let dir = tempfile::tempdir().unwrap();
    let cache = cache(dir.path(), 1 << 30).await;
    let endpoint = provider.client().await;

    // Online: the name resolves, and the record and the site are stored.
    let resolver = network.resolver().await;
    let base = serve(Gateway::with_cache(
        endpoint.clone(),
        Some(resolver.clone()),
        cache.clone(),
    ))
    .await;
    assert_eq!(
        get(&format!("{base}/pkarr/{name}/")).await.as_ref(),
        b"<p>named</p>"
    );
    // The record is stored under its own tag, with no generated tag beside it.
    let tags = cache.store().tags();
    assert!(tags.get(format!("pkarr/{name}")).await.unwrap().is_some());
    let generated: Vec<_> = tags.list_prefix("auto-").await.unwrap().collect().await;
    assert!(generated.is_empty(), "{generated:?}");

    // Offline: no provider, and a gateway that has no resolver at all.
    provider.shutdown().await;
    let base = serve(Gateway::with_cache(endpoint.clone(), None, cache.clone())).await;
    let started = Instant::now();
    assert_eq!(
        get(&format!("{base}/pkarr/{name}/")).await.as_ref(),
        b"<p>named</p>"
    );
    // The stored record is used after a short wait, not the full lookup timeout.
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    // Further requests reuse it at once.
    let started = Instant::now();
    get(&format!("{base}/pkarr/{name}/index.html")).await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );

    // A stored record newer than the one on the DHT wins over the lookup.
    let newer = record(&key, "newer.example", timestamp + 1);
    let stored = cache
        .store()
        .add_bytes(encode_signed_packet(&newer).unwrap())
        .with_named_tag(format!("pkarr/{name}"))
        .await
        .unwrap();
    let base = serve(Gateway::with_cache(endpoint, Some(resolver), cache.clone())).await;
    let res = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(format!("{base}/pkarr/{name}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(res.headers()["location"], "https://newer.example/");
    let tag = tags.get(format!("pkarr/{name}")).await.unwrap().unwrap();
    assert_eq!(tag.hash, stored.hash);
    cache.shutdown().await.unwrap();
    cache.store().shutdown().await.unwrap();
}

/// A name available offline at version one, whose record then moves to two.
struct Moved {
    network: Network,
    provider: Provider,
    key: SigningKey,
    gateway: Gateway,
    cache: iroh_link_gateway::iroh_blobs_cache::BlobCache,
    endpoint: iroh::Endpoint,
    /// The second version's root.
    two: Hash,
    _dir: tempfile::TempDir,
}

impl Moved {
    /// Makes the name available offline at version one, then publishes two.
    ///
    /// Version two has a file that is not served online, so it is not
    /// complete in the store unless the gateway saves it.
    async fn new(auto_update: bool) -> Self {
        let network = Network::new().await;
        let provider = Provider::new().await;
        let one_page = provider.add(&b"<p>one</p>"[..]).await;
        let one = provider.collection(&[("index.html", one_page)]).await;
        let two_page = provider.add(&b"<p>two</p>"[..]).await;
        let two_file = provider.add(data(2, 100 * 1024)).await;
        let two = provider
            .collection(&[("index.html", two_page), ("file.bin", two_file)])
            .await;
        network.announce(&provider, &[one, two]).await;
        let key = SigningKey::from_bytes(&[8; 32]);
        let timestamp = now();
        publish(&network.node(), record(&key, &content(one), timestamp)).await;

        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path(), 1 << 30).await;
        let endpoint = provider.client().await;
        let gateway = Gateway::with_cache(
            endpoint.clone(),
            Some(network.resolver().await),
            cache.clone(),
        );
        gateway.set_auto_update(auto_update);
        let site = Self::site_of(&key);
        gateway.set_offline(&site, true).await.unwrap();
        let info = until_offline(&gateway, &site).await;
        assert_eq!(info.version, Some(one));

        publish(&network.node(), record(&key, &content(two), timestamp + 1)).await;
        Self {
            network,
            provider,
            key,
            gateway,
            cache,
            endpoint,
            two,
            _dir: dir,
        }
    }

    fn site_of(key: &SigningKey) -> Site {
        Site::Name(iroh::PublicKey::from_bytes(key.verifying_key().as_bytes()).unwrap())
    }

    fn site(&self) -> Site {
        Self::site_of(&self.key)
    }

    fn name(&self) -> String {
        z32::encode(self.key.verifying_key().as_bytes())
    }

    /// Loads the name online, which finds version two.
    async fn load_online(&self) {
        let base = serve(self.gateway.clone()).await;
        let res = client()
            .get(format!("{base}/pkarr/{}/", self.name()))
            .header(header::CACHE_CONTROL, "no-cache")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.bytes().await.unwrap().as_ref(), b"<p>two</p>");
    }

    /// Returns the page of the name from a gateway without a network.
    async fn page_offline(self) -> bytes::Bytes {
        let name = self.name();
        let _network = self.network;
        self.provider.shutdown().await;
        let base = serve(Gateway::with_cache(self.endpoint, None, self.cache.clone())).await;
        let page = get(&format!("{base}/pkarr/{name}/")).await;
        self.cache.shutdown().await.unwrap();
        self.cache.store().shutdown().await.unwrap();
        page
    }
}

#[tokio::test]
async fn without_auto_update_an_offline_name_serves_its_saved_version() {
    within(120, async {
        let moved = Moved::new(false).await;
        moved.load_online().await;
        let info = moved.gateway.site(&moved.site()).await.unwrap();
        assert_eq!(info.version, Some(moved.two));
        assert_eq!(info.offline, Offline::On);
        assert_eq!(moved.page_offline().await.as_ref(), b"<p>one</p>");
    })
    .await;
}

#[tokio::test]
async fn with_auto_update_an_offline_name_follows_its_record() {
    within(120, async {
        let moved = Moved::new(true).await;
        moved.load_online().await;
        // The lookup found version two and saves it in the background.
        let tag = format!("offline/{}", moved.site());
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let saved = moved.cache.store().tags().get(&tag).await.unwrap();
                if saved.is_some_and(|saved| saved.hash == moved.two) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("version two not saved");
        let info = until_offline(&moved.gateway, &moved.site()).await;
        assert_eq!(info.version, Some(moved.two));
        assert_eq!(moved.page_offline().await.as_ref(), b"<p>two</p>");
    })
    .await;
}
