//! A page loaded before its Pkarr name moved gets the files of its own version.

mod common;

use std::{
    sync::atomic::{AtomicI64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use common::{Network, Provider, cache, client, serve};
use iroh::{Endpoint, address_lookup::memory::MemoryLookup, endpoint::presets};
use iroh_blobs::Hash;
use iroh_link_gateway::{Gateway, iroh_blobs_cache::BlobCache};
use iroh_mainline_endpoint_discovery::BLAKE3_DOMAIN;
use n0_mainline::{Dht, MutableItem, SigningKey};
use reqwest::{RequestBuilder, Response, StatusCode, header};
use simple_dns::{
    CLASS, Packet, ResourceRecord,
    rdata::{HTTPS, RData, SVCB},
};

/// Marks a response served from content the key named before.
const VERSION: &str = "iroh-link-version";

/// Runs `test` with a deadline, so a hang fails the test.
async fn within(seconds: u64, test: impl Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(seconds), test)
        .await
        .expect("test timed out");
}

/// A Pkarr name served by a gateway, and a provider of its versions.
struct Name {
    network: Network,
    /// The provider, until [`Self::stop_provider`].
    provider: Option<Provider>,
    key: SigningKey,
    /// The node that publishes the name's records.
    publisher: Dht,
    /// The addresses the gateway can dial.
    lookup: MemoryLookup,
    /// The cache of a gateway with a store.
    cache: Option<BlobCache>,
    base: String,
    /// The sequence number of the last record published.
    sequence: AtomicI64,
    _dir: tempfile::TempDir,
}

impl Name {
    /// Starts a network, a provider, and a gateway, with a store if `store` is set.
    async fn new(store: bool) -> Self {
        let network = Network::new().await;
        let provider = Provider::new().await;
        let lookup = MemoryLookup::from_endpoint_info([provider.endpoint.addr()]);
        let endpoint = Endpoint::builder(presets::Minimal)
            .address_lookup(lookup.clone())
            .bind()
            .await
            .unwrap();
        let resolver = network.resolver().await;
        let dir = tempfile::tempdir().unwrap();
        let (gateway, cache) = if store {
            let cache = cache(dir.path(), 1 << 30).await;
            let gateway = Gateway::with_cache(endpoint, Some(resolver), cache.clone());
            (gateway, Some(cache))
        } else {
            (Gateway::new(endpoint, resolver), None)
        };
        let base = serve(gateway).await;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        Self {
            publisher: network.node(),
            network,
            provider: Some(provider),
            key: SigningKey::from_bytes(&[45; 32]),
            lookup,
            cache,
            base,
            sequence: AtomicI64::new(now),
            _dir: dir,
        }
    }

    fn provider(&self) -> &Provider {
        self.provider.as_ref().expect("provider stopped")
    }

    async fn stop_provider(&mut self) {
        if let Some(provider) = self.provider.take() {
            provider.shutdown().await;
        }
    }

    /// Stores and announces a version with `files`.
    ///
    /// A file without bytes is named, but the provider does not have it.
    async fn version(&self, files: &[(&str, Option<&str>)]) -> Hash {
        let mut entries = Vec::new();
        for (name, bytes) in files {
            let hash = match bytes {
                Some(bytes) => self.provider().add(bytes.to_string()).await,
                None => Hash::new(format!("missing {name}")),
            };
            entries.push((*name, hash));
        }
        let root = self.provider().collection(&entries).await;
        self.network.announce(self.provider(), &[root]).await;
        root
    }

    /// Points the name at `root`.
    async fn publish(&self, root: Hash) {
        let name = z32::encode(self.key.verifying_key().as_bytes());
        let target = format!("{}.{BLAKE3_DOMAIN}", z32::encode(root.as_bytes()));
        let mut packet = Packet::new_reply(0);
        packet.answers.push(ResourceRecord::new(
            name.as_str().try_into().unwrap(),
            CLASS::IN,
            300,
            RData::HTTPS(HTTPS(SVCB::new(0, target.as_str().try_into().unwrap()))),
        ));
        let bytes = packet.build_bytes_vec_compressed().unwrap();
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        let item = MutableItem::new(&self.key, &bytes, sequence, None);
        // A put on a busy machine can time out before a node answers.
        for attempt in 1.. {
            match self.publisher.put_mutable(item.clone(), None).await {
                Ok(_) => break,
                Err(error) if attempt < 3 => eprintln!("put failed, retrying: {error}"),
                Err(error) => panic!("put failed: {error}"),
            }
        }
    }

    /// Returns a request for `path` under the name, as a page's script sends it.
    ///
    /// The packet cache would answer with the record from before it moved, so
    /// the request asks for the name as it is now.
    fn file(&self, path: &str) -> RequestBuilder {
        self.request(path, Some(("no-cors", "same-origin")))
            .header(header::CACHE_CONTROL, "no-cache")
    }

    /// Returns a request for `path`, which the packet cache may answer.
    fn cached_file(&self, path: &str) -> RequestBuilder {
        self.request(path, Some(("no-cors", "same-origin")))
    }

    /// Returns a request for `path` with `Sec-Fetch-Mode` and `Sec-Fetch-Site`.
    fn request(&self, path: &str, fetch: Option<(&str, &str)>) -> RequestBuilder {
        let name = z32::encode(self.key.verifying_key().as_bytes());
        let request = client().get(format!("{}/pkarr/{name}/{path}", self.base));
        match fetch {
            Some((mode, site)) => request
                .header("sec-fetch-mode", mode)
                .header("sec-fetch-site", site),
            None => request,
        }
    }

    /// Loads the top page of the name, which must be `page`.
    async fn load(&self, page: &str) {
        let response = self.file("").send().await.unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert_eq!((status, text.as_str()), (StatusCode::OK, page));
    }

    /// Serves version one, then moves the name to version two.
    async fn moved(&self, one: Hash, two: Hash) {
        self.publish(one).await;
        self.load("one").await;
        self.publish(two).await;
        self.load("two").await;
    }

    async fn shutdown(mut self) {
        self.stop_provider().await;
        if let Some(cache) = self.cache {
            cache.shutdown().await.unwrap();
            cache.store().shutdown().await.unwrap();
        }
    }
}

/// Returns the response's version header, if it has one.
fn version_of(response: &Response) -> Option<String> {
    response
        .headers()
        .get(VERSION)
        .map(|value| value.to_str().unwrap().to_owned())
}

#[tokio::test]
async fn a_page_gets_files_only_its_own_version_has() {
    within(60, async {
        let name = Name::new(false).await;
        let one = name
            .version(&[("index.html", Some("one")), ("a.js", Some("a of one"))])
            .await;
        let two = name
            .version(&[("index.html", Some("two")), ("b.js", Some("b of two"))])
            .await;
        name.moved(one, two).await;

        let response = name.file("a.js").send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(version_of(&response), Some(z32::encode(one.as_bytes())));
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, no-cache"
        );
        assert_eq!(response.text().await.unwrap(), "a of one");
        // A file of the current version needs no fallback.
        let response = name.file("b.js").send().await.unwrap();
        assert_eq!(version_of(&response), None);
        assert_eq!(response.text().await.unwrap(), "b of two");
        // A file that no version has stays missing.
        let response = name.file("c.js").send().await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        name.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn navigations_and_other_sites_get_the_current_version_only() {
    within(60, async {
        let name = Name::new(false).await;
        let one = name
            .version(&[("index.html", Some("one")), ("a.js", Some("a of one"))])
            .await;
        let two = name.version(&[("index.html", Some("two"))]).await;
        name.moved(one, two).await;

        for (mode, site) in [
            ("navigate", "same-origin"),
            ("cors", "same-site"),
            ("no-cors", "cross-site"),
            ("navigate", "none"),
        ] {
            let response = name
                .request("a.js", Some((mode, site)))
                .header(header::CACHE_CONTROL, "no-cache")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{mode} {site}");
        }
        // A client without fetch metadata, like curl, gets the fallback.
        let response = name
            .request("a.js", None)
            .header(header::CACHE_CONTROL, "no-cache")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        name.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn a_fallback_response_revalidates_with_its_etag() {
    within(60, async {
        let name = Name::new(false).await;
        let one = name
            .version(&[("index.html", Some("one")), ("a.js", Some("a of one"))])
            .await;
        let two = name.version(&[("index.html", Some("two"))]).await;
        name.moved(one, two).await;

        let response = name.file("a.js").send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let etag = response.headers()[header::ETAG].clone();
        let response = name
            .file("a.js")
            .header(header::IF_NONE_MATCH, etag)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(version_of(&response), Some(z32::encode(one.as_bytes())));
        name.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn a_directory_of_an_earlier_version_is_no_answer() {
    within(60, async {
        let name = Name::new(false).await;
        let one = name
            .version(&[
                ("index.html", Some("one")),
                ("old/index.html", Some("old page")),
            ])
            .await;
        let two = name.version(&[("index.html", Some("two"))]).await;
        name.moved(one, two).await;

        // Neither the redirect to `old/` nor its page or listing.
        for path in ["old", "old/", "old/?listing"] {
            let response = name.file(path).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        }
        let response = name.file("old/index.html").send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), "old page");
        name.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn an_earlier_version_the_gateway_lost_is_fetched_in_the_background() {
    within(120, async {
        let mut name = Name::new(false).await;
        let files = [("index.html", Some("one")), ("a.js", Some("a of one"))];
        let one = name.version(&files).await;
        // Another provider has both versions, but announces only two.
        let other = Provider::new().await;
        name.lookup.add_endpoint_info(other.endpoint.addr());
        let mut entries = Vec::new();
        for (file, bytes) in files {
            entries.push((file, other.add(bytes.unwrap().to_owned()).await));
        }
        assert_eq!(other.collection(&entries).await, one);
        let page = other.add("two").await;
        let two = other.collection(&[("index.html", page)]).await;
        name.network.announce(&other, &[two]).await;
        name.moved(one, two).await;
        // The gateway knew version one only over a connection that is gone.
        name.stop_provider().await;
        name.network.announce(&other, &[one]).await;

        // The packet cache answers, so the time is the fallback's own. The
        // gateway does not wait for version one, but fetches it meanwhile.
        let started = Instant::now();
        let response = name.cached_file("a.js").send().await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        loop {
            let response = name.cached_file("a.js").send().await.unwrap();
            if response.status() == StatusCode::OK {
                assert_eq!(version_of(&response), Some(z32::encode(one.as_bytes())));
                break;
            }
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        other.shutdown().await;
        name.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn an_earlier_version_that_fails_reports_its_error() {
    within(120, async {
        let name = Name::new(false).await;
        let one = name
            .version(&[("index.html", Some("one")), ("a.js", None)])
            .await;
        let two = name.version(&[("index.html", Some("two"))]).await;
        name.moved(one, two).await;

        let response = name.file("a.js").send().await.unwrap();
        assert_ne!(response.status(), StatusCode::OK);
        assert_ne!(
            response.text().await.unwrap(),
            "path not found in collection"
        );
        name.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn a_failing_file_of_the_current_version_does_not_fall_back() {
    within(120, async {
        let name = Name::new(false).await;
        let one = name
            .version(&[("index.html", Some("one")), ("a.js", Some("a of one"))])
            .await;
        let two = name
            .version(&[("index.html", Some("two")), ("a.js", None)])
            .await;
        name.moved(one, two).await;

        let response = name.file("a.js").send().await.unwrap();
        assert_ne!(response.status(), StatusCode::OK);
        assert_eq!(version_of(&response), None);
        name.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn with_a_store_earlier_versions_need_no_provider() {
    within(120, async {
        let mut name = Name::new(true).await;
        let one = name
            .version(&[("index.html", Some("one")), ("a.js", Some("a of one"))])
            .await;
        let two = name.version(&[("index.html", Some("two"))]).await;
        name.publish(one).await;
        name.load("one").await;
        let response = name.file("a.js").send().await.unwrap();
        assert_eq!(response.text().await.unwrap(), "a of one");
        name.publish(two).await;
        name.load("two").await;

        // Version one is in the store, though nobody saved it offline.
        name.stop_provider().await;
        let response = name.file("a.js").send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(version_of(&response), Some(z32::encode(one.as_bytes())));
        assert_eq!(response.text().await.unwrap(), "a of one");
        name.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn the_debug_page_lists_earlier_versions_to_the_user_only() {
    within(120, async {
        let name = Name::new(false).await;
        let one = name.version(&[("index.html", Some("one"))]).await;
        let two = name.version(&[("index.html", Some("two"))]).await;
        name.moved(one, two).await;

        let one = z32::encode(one.as_bytes());
        let encoded = z32::encode(name.key.verifying_key().as_bytes());
        let url = format!("{}/pkarr/{encoded}/?debug", name.base);
        let page = client()
            .get(&url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(page.contains("Served before"), "{page}");
        assert!(page.contains(&format!("/blake3/{one}/?debug")), "{page}");
        // Another page could read the answer, since any origin may.
        let page = client()
            .get(&url)
            .header(header::ORIGIN, "http://other.localhost")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!page.contains(&one), "{page}");
        name.shutdown().await;
    })
    .await;
}
