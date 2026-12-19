//! A page loaded before its Pkarr name moved gets the files of its own version.

mod common;

use std::{
    net::SocketAddr,
    sync::atomic::{AtomicI64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use common::{Network, Provider, client, serve, within};
use iroh::{Endpoint, address_lookup::memory::MemoryLookup, endpoint::presets};
use iroh_blobs::Hash;
use iroh_link_gateway::Gateway;
use iroh_mainline_endpoint_discovery::{BLAKE3_DOMAIN, Resolver};
use n0_mainline::{Dht, MutableItem, SigningKey};
use reqwest::{RequestBuilder, Response, StatusCode, header};
use simple_dns::{
    CLASS, Packet, ResourceRecord,
    rdata::{HTTPS, RData, SVCB},
};

/// Marks a response served from a previous content.
const VERSION: &str = "iroh-link-version";

/// A Pkarr name served by a gateway, and a provider of its versions.
struct Name {
    network: Network,
    /// The provider, until [`Self::stop_provider`].
    provider: Option<Provider>,
    key: SigningKey,
    publisher: Dht,
    /// The addresses the gateway can dial.
    lookup: MemoryLookup,
    base: String,
    /// The sequence number of the last record published.
    sequence: AtomicI64,
}

impl Name {
    /// Starts a network, a provider, and a gateway without a store.
    async fn new() -> Self {
        Self::with_gateway(Gateway::new).await
    }

    /// Starts a network, a provider, and the gateway `build` returns.
    async fn with_gateway(build: impl FnOnce(Endpoint, Resolver) -> Gateway) -> Self {
        let network = Network::new().await;
        let provider = Provider::new().await;
        let lookup = MemoryLookup::from_endpoint_info([provider.endpoint.addr()]);
        let endpoint = Endpoint::builder(presets::Minimal)
            .address_lookup(lookup.clone())
            .bind()
            .await
            .unwrap();
        let resolver = network.resolver().await;
        let base = serve(build(endpoint, resolver)).await;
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
            base,
            sequence: AtomicI64::new(now),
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

    /// Points the name at `root`, in a record the gateway keeps for `ttl` seconds.
    async fn publish(&self, root: Hash, ttl: u32) {
        let name = z32::encode(self.key.verifying_key().as_bytes());
        let target = format!("{}.{BLAKE3_DOMAIN}", z32::encode(root.as_bytes()));
        let mut packet = Packet::new_reply(0);
        packet.answers.push(ResourceRecord::new(
            name.as_str().try_into().unwrap(),
            CLASS::IN,
            ttl,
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

    /// Returns a request for `path` under the name, as a page's script tag sends it.
    fn file(&self, path: &str) -> RequestBuilder {
        self.request(path, Some(("script", "same-origin")))
    }

    /// Returns a request for `path` with `Sec-Fetch-Dest` and `Sec-Fetch-Site`.
    fn request(&self, path: &str, fetch: Option<(&str, &str)>) -> RequestBuilder {
        let name = z32::encode(self.key.verifying_key().as_bytes());
        let request = client().get(format!("{}/pkarr/{name}/{path}", self.base));
        match fetch {
            Some((dest, site)) => request
                .header("sec-fetch-dest", dest)
                .header("sec-fetch-site", site),
            None => request,
        }
    }

    /// Loads the top page of the name, and checks that it is `page`.
    async fn load(&self, page: &str) {
        let response = self.request("", None).send().await.unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert_eq!((status, text.as_str()), (StatusCode::OK, page));
    }

    /// Serves version one, then moves the name to version two.
    ///
    /// The gateway keeps only the record of version two in memory, so later
    /// requests need no lookup.
    async fn serve_and_move(&self, one: Hash, two: Hash) {
        self.publish(one, 0).await;
        self.load("one").await;
        self.publish(two, 300).await;
        self.load("two").await;
    }

    async fn shutdown(mut self) {
        self.stop_provider().await;
    }
}

/// Returns the response's version header, if it has one.
fn version_of(response: &Response) -> Option<String> {
    response
        .headers()
        .get(VERSION)
        .map(|value| value.to_str().unwrap().to_owned())
}

/// Returns whether a page of another origin may read the response.
fn has_cors(response: &Response) -> bool {
    response
        .headers()
        .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
}

#[tokio::test]
async fn a_page_gets_files_only_its_own_version_has() {
    within(60, async {
        let name = Name::new().await;
        let one = name
            .version(&[("index.html", Some("one")), ("a.js", Some("a of one"))])
            .await;
        let two = name
            .version(&[("index.html", Some("two")), ("b.js", Some("b of two"))])
            .await;
        name.serve_and_move(one, two).await;

        let response = name.file("a.js").send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(version_of(&response), Some(z32::encode(one.as_bytes())));
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, no-cache"
        );
        assert_eq!(response.text().await.unwrap(), "a of one");
        let response = name.file("b.js").send().await.unwrap();
        assert_eq!(version_of(&response), None);
        assert_eq!(response.text().await.unwrap(), "b of two");
        let response = name.file("c.js").send().await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        name.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn a_page_on_the_key_subdomain_gets_files_of_its_own_version() {
    within(60, async {
        let name = Name::new().await;
        let one = name
            .version(&[("index.html", Some("one")), ("a.js", Some("a of one"))])
            .await;
        let two = name.version(&[("index.html", Some("two"))]).await;
        name.serve_and_move(one, two).await;

        let encoded = z32::encode(name.key.verifying_key().as_bytes());
        let host = format!("{encoded}.pkarr.localhost");
        let addr: SocketAddr = name.base.trim_start_matches("http://").parse().unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .resolve(&host, addr)
            .build()
            .unwrap();
        let url = format!("http://{host}:{}/a.js", addr.port());
        let request = |site: &str| {
            client
                .get(&url)
                .header("sec-fetch-dest", "script")
                .header("sec-fetch-site", site)
        };
        let response = request("same-origin").send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(version_of(&response), Some(z32::encode(one.as_bytes())));
        assert_eq!(response.text().await.unwrap(), "a of one");
        let response = request("cross-site").send().await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        name.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn other_sites_get_the_current_version_only() {
    within(60, async {
        let name = Name::new().await;
        let one = name
            .version(&[("index.html", Some("one")), ("a.js", Some("a of one"))])
            .await;
        let two = name.version(&[("index.html", Some("two"))]).await;
        name.serve_and_move(one, two).await;

        for site in ["same-site", "cross-site", "none"] {
            let response = name
                .request("a.js", Some(("script", site)))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{site}");
        }
        name.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn a_document_gets_a_404_and_a_request_without_fetch_metadata_falls_back() {
    within(60, async {
        let name = Name::new().await;
        let one = name
            .version(&[("index.html", Some("one")), ("old.html", Some("old"))])
            .await;
        let two = name.version(&[("index.html", Some("two"))]).await;
        name.serve_and_move(one, two).await;

        for fetch in [("document", "same-origin"), ("iframe", "same-origin")] {
            let response = name.request("old.html", Some(fetch)).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{fetch:?}");
        }
        let response = name.request("old.html", None).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = name.file("old.html").send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        name.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn a_fallback_response_revalidates_with_its_etag() {
    within(60, async {
        let name = Name::new().await;
        let one = name
            .version(&[("index.html", Some("one")), ("a.js", Some("a of one"))])
            .await;
        let two = name.version(&[("index.html", Some("two"))]).await;
        name.serve_and_move(one, two).await;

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
async fn a_directory_of_a_previous_version_is_no_answer() {
    within(60, async {
        let name = Name::new().await;
        let one = name
            .version(&[
                ("index.html", Some("one")),
                ("old/index.html", Some("old page")),
            ])
            .await;
        let two = name.version(&[("index.html", Some("two"))]).await;
        name.serve_and_move(one, two).await;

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
async fn a_previous_version_the_gateway_lost_is_fetched_in_the_background() {
    within(120, async {
        let mut name = Name::new().await;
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
        name.serve_and_move(one, two).await;
        // The gateway knew version one only over a connection that is gone.
        name.stop_provider().await;
        name.network.announce(&other, &[one]).await;

        // A miss does not wait for the fetch of version one it starts.
        let response = name.file("a.js").send().await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        loop {
            let response = name.file("a.js").send().await.unwrap();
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
async fn a_previous_version_that_fails_reports_its_error() {
    within(120, async {
        let name = Name::new().await;
        let one = name
            .version(&[("index.html", Some("one")), ("a.js", None)])
            .await;
        let two = name.version(&[("index.html", Some("two"))]).await;
        name.serve_and_move(one, two).await;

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
        let name = Name::new().await;
        let one = name
            .version(&[("index.html", Some("one")), ("a.js", Some("a of one"))])
            .await;
        let two = name
            .version(&[("index.html", Some("two")), ("a.js", None)])
            .await;
        name.serve_and_move(one, two).await;

        let response = name.file("a.js").send().await.unwrap();
        assert_ne!(response.status(), StatusCode::OK);
        assert_eq!(version_of(&response), None);
        name.shutdown().await;
    })
    .await;
}

#[cfg(feature = "cache")]
#[tokio::test]
async fn with_a_store_previous_versions_need_no_provider() {
    within(120, async {
        let (_dir, cache) = common::store::temp_cache().await;
        let mut name = Name::with_gateway(|endpoint, resolver| {
            Gateway::with_cache(endpoint, Some(resolver), cache.clone())
        })
        .await;
        let one = name
            .version(&[("index.html", Some("one")), ("a.js", Some("a of one"))])
            .await;
        let two = name.version(&[("index.html", Some("two"))]).await;
        name.publish(one, 0).await;
        name.load("one").await;
        let response = name.file("a.js").send().await.unwrap();
        assert_eq!(response.text().await.unwrap(), "a of one");
        name.publish(two, 300).await;
        name.load("two").await;

        // Version one is in the store, though nobody saved it offline.
        name.stop_provider().await;
        let response = name.file("a.js").send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(version_of(&response), Some(z32::encode(one.as_bytes())));
        assert_eq!(response.text().await.unwrap(), "a of one");
        name.shutdown().await;
        common::store::close(&cache).await;
    })
    .await;
}

#[tokio::test]
async fn the_debug_page_lists_previous_versions_to_the_user_only() {
    within(120, async {
        let name = Name::new().await;
        let one = name.version(&[("index.html", Some("one"))]).await;
        let two = name.version(&[("index.html", Some("two"))]).await;
        name.serve_and_move(one, two).await;

        let one = z32::encode(one.as_bytes());
        let encoded = z32::encode(name.key.verifying_key().as_bytes());
        let url = format!("{}/pkarr/{encoded}/?debug", name.base);
        let response = client().get(&url).send().await.unwrap();
        assert!(!has_cors(&response));
        let page = response.text().await.unwrap();
        assert!(page.contains("Served before"), "{page}");
        assert!(page.contains(&format!("/blake3/{one}/?debug")), "{page}");
        let response = client()
            .get(&url)
            .header(header::ORIGIN, "http://other.localhost")
            .send()
            .await
            .unwrap();
        assert!(!has_cors(&response));
        let page = response.text().await.unwrap();
        assert!(!page.contains(&one), "{page}");
        name.shutdown().await;
    })
    .await;
}
