//! A gateway with a cache serves content it has seen without a provider.

mod common;

use std::time::Duration;

use common::{Network, Provider, cache, client, data, get, serve, until_offline};
use iroh_blobs::HashAndFormat;
use iroh_link_gateway::{Gateway, Offline, Site};
use reqwest::{StatusCode, header};

/// Larger than the store's streaming window, so it streams in several steps.
const BIG: usize = 6 * 1024 * 1024 + 123;
/// A file that is only partly fetched.
const PART: usize = 100 * 1024;
/// A cache limit that the content of the tests does not fit in.
const SMALL_LIMIT: u64 = 1024 * 1024;

/// Runs `test` with a deadline, so a hang fails the test.
async fn within(seconds: u64, test: impl Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(seconds), test)
        .await
        .expect("test timed out");
}

#[tokio::test]
async fn served_content_is_cached_and_served_offline() {
    within(120, async {
        let network = Network::new().await;
        let provider = Provider::new().await;
        let big = data(0, BIG);
        let page = provider.add(&b"<p>page</p>"[..]).await;
        let wasm = provider.add(big.clone()).await;
        let part = provider.add(big[..PART].to_vec()).await;
        let site = provider
            .collection(&[("index.html", page), ("app.wasm", wasm), ("part.bin", part)])
            .await;
        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path(), 1 << 30).await;
        let endpoint = provider.client().await;
        let resolver = network.resolver().await;
        let hash = z32::encode(site.as_bytes());

        // Online: a range first, then the whole file, which only needs the rest.
        let online = Gateway::with_cache(endpoint.clone(), Some(resolver.clone()), cache.clone());
        let base = serve(online.clone()).await;
        let page_url = format!("{base}/blake3/{hash}/?{}", provider.hint());
        assert_eq!(get(&page_url).await.as_ref(), b"<p>page</p>");
        let res = client()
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
        let wasm_url = format!("{base}/blake3/{hash}/app.wasm");
        assert_eq!(get(&wasm_url).await.as_ref(), big.as_slice());
        // Only the start and the end of this one: its type, and its size.
        for (range, bytes) in [("0-8191", &big[..8192]), ("-100", &big[PART - 100..PART])] {
            let res = client()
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
        // Every read so far fetched something.
        let stats = cache.stats();
        assert!(stats.misses > 0 && stats.hits == 0, "{stats:?}");
        let sites = online.sites().await.unwrap();
        assert_eq!(sites.len(), 1, "{sites:?}");
        assert_eq!(sites[0].site, Site::Content(site));
        assert!(sites[0].last_used.is_some(), "{sites:?}");
        // The cache page lists the site, but not to a page that asks.
        let res = client()
            .get(format!("{base}/debug/cache"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        // Without CORS headers, no other origin can read it.
        assert!(
            !res.headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
        assert!(String::from_utf8_lossy(&res.bytes().await.unwrap()).contains(&hash));
        let res = client()
            .get(format!("{base}/debug/cache"))
            .header(header::ORIGIN, "http://example.blake3.localhost")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // Offline: the provider is gone, and a new gateway has no memory of it.
        provider.shutdown().await;
        let base = serve(Gateway::with_cache(
            endpoint.clone(),
            Some(resolver),
            cache.clone(),
        ))
        .await;
        assert_eq!(
            get(&format!("{base}/blake3/{hash}/")).await.as_ref(),
            b"<p>page</p>"
        );
        let res = client()
            .get(format!("{base}/blake3/{hash}/app.wasm"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()[header::CONTENT_TYPE], "application/wasm");
        assert_eq!(res.bytes().await.unwrap().as_ref(), big.as_slice());
        let stats = cache.stats();
        assert!(stats.hit_bytes >= BIG as u64, "{stats:?}");
        get(&format!("{base}/blake3/{hash}/?listing&sizes")).await;
        // What the store lacks fails with a status, not with a body cut short.
        let res = client()
            .get(format!("{base}/blake3/{hash}/part.bin"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // Before any network: no resolver yet, and the stored site still loads.
        let base = serve(Gateway::with_cache(endpoint, None, cache.clone())).await;
        assert_eq!(
            get(&format!("{base}/blake3/{hash}/app.wasm"))
                .await
                .as_ref(),
            big.as_slice()
        );
        cache.shutdown().await.unwrap();
        cache.store().shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_site_available_offline_is_served_offline() {
    within(60, async {
        let provider = Provider::new().await;
        let extra = data(0x55, PART);
        let page = provider.add(&b"<p>kept</p>"[..]).await;
        let file = provider.add(extra.clone()).await;
        let root = provider
            .collection(&[("index.html", page), ("extra.bin", file)])
            .await;
        // No multiple of 32 bytes, so no hash sequence.
        let raw = data(0x33, 50 * 1024 + 1);
        let blob = provider.add(raw.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path(), 1 << 30).await;
        let endpoint = provider.client().await;
        let gateway = Gateway::with_cache(endpoint.clone(), None, cache.clone());
        let base = serve(gateway.clone()).await;
        // The links name the provider; only the page of the site is served.
        let site_hash = z32::encode(root.as_bytes());
        let blob_hash = z32::encode(blob.as_bytes());
        get(&format!("{base}/blake3/{site_hash}/?{}", provider.hint())).await;
        let res = client()
            .get(format!("{base}/blake3/{blob_hash}?{}", provider.hint()))
            .header(header::RANGE, "bytes=0-99")
            .send()
            .await
            .unwrap();
        assert_eq!(res.bytes().await.unwrap().as_ref(), &raw[..100]);

        let site = Site::Content(root);
        let blob_site = Site::Content(blob);
        assert_eq!(gateway.site(&site).await.unwrap().offline, Offline::Off);
        gateway.set_offline(&site, true).await.unwrap();
        gateway.set_offline(&blob_site, true).await.unwrap();
        let info = until_offline(&gateway, &site).await;
        assert!(info.bytes >= PART as u64, "{info:?}");
        let info = until_offline(&gateway, &blob_site).await;
        assert_eq!(info.bytes, raw.len() as u64);
        let mut sites: Vec<_> = gateway
            .sites()
            .await
            .unwrap()
            .into_iter()
            .map(|info| info.site)
            .collect();
        sites.sort_by_key(ToString::to_string);
        let mut expected = vec![site, blob_site];
        expected.sort_by_key(ToString::to_string);
        assert_eq!(sites, expected);
        cache.evict().await.unwrap();
        assert!(gateway.storage().offline >= (PART + raw.len()) as u64);

        // Offline, with a new gateway that has no memory of the provider.
        provider.shutdown().await;
        let base = serve(Gateway::with_cache(endpoint, None, cache.clone())).await;
        assert_eq!(
            get(&format!("{base}/blake3/{site_hash}/extra.bin"))
                .await
                .as_ref(),
            extra.as_slice()
        );
        assert_eq!(
            get(&format!("{base}/blake3/{blob_hash}")).await.as_ref(),
            raw.as_slice()
        );

        gateway.set_offline(&blob_site, false).await.unwrap();
        // Both stay listed, since both were served and are cached.
        let sites = gateway.sites().await.unwrap();
        assert_eq!(sites.len(), 2, "{sites:?}");
        let offline: Vec<_> = sites
            .iter()
            .filter(|info| info.offline != Offline::Off)
            .map(|info| info.site)
            .collect();
        assert_eq!(offline, [site], "{sites:?}");
        assert_eq!(
            gateway.site(&blob_site).await.unwrap().offline,
            Offline::Off
        );
        cache.shutdown().await.unwrap();
        cache.store().shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_complete_blob_of_hash_sequence_size_goes_offline_without_network() {
    within(60, async {
        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path(), 1 << 30).await;
        // 64 KiB parse as a hash sequence, whose name list is nowhere.
        let raw = data(7, 64 * 1024);
        let tag = cache
            .store()
            .add_bytes(raw.clone())
            .temp_tag()
            .await
            .unwrap();
        let endpoint = Provider::new().await.client().await;
        let gateway = Gateway::with_cache(endpoint, None, cache.clone());
        let site = Site::Content(tag.hash());
        gateway.set_offline(&site, true).await.unwrap();
        let info = until_offline(&gateway, &site).await;
        assert_eq!(info.bytes, raw.len() as u64);
        let tagged = cache
            .store()
            .tags()
            .get(format!("offline/{site}"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tagged.hash_and_format(), HashAndFormat::raw(tag.hash()));
        cache.shutdown().await.unwrap();
        cache.store().shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn saving_a_site_does_not_evict_cached_content() {
    within(60, async {
        let provider = Provider::new().await;
        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path(), SMALL_LIMIT).await;
        let gateway = Gateway::with_cache(provider.client().await, None, cache.clone());
        let base = serve(gateway.clone()).await;
        // Fill most of the cache, below its high water mark.
        let mut cached = Vec::new();
        for seed in 0..4 {
            let hash = provider.add(data(seed, 200 * 1024)).await;
            cached.push(hash);
            let hash = z32::encode(hash.as_bytes());
            get(&format!("{base}/blake3/{hash}?{}", provider.hint())).await;
        }
        let before = cache.evict().await.unwrap();
        assert_eq!(before.entries, 4, "{before:?}");
        assert!(before.cached > 0, "{before:?}");

        // A site three times the limit.
        let mut files = Vec::new();
        for seed in 10..13 {
            files.push(provider.add(data(seed, 1024 * 1024)).await);
        }
        let root = provider
            .collection(&[
                ("a.bin", files[0]),
                ("b.bin", files[1]),
                ("c.bin", files[2]),
            ])
            .await;
        get(&format!(
            "{base}/blake3/{}/?listing&{}",
            z32::encode(root.as_bytes()),
            provider.hint()
        ))
        .await;
        let site = Site::Content(root);
        gateway.set_offline(&site, true).await.unwrap();
        let info = until_offline(&gateway, &site).await;
        assert!(info.bytes >= 3 * 1024 * 1024, "{info:?}");

        // Nothing was evicted: the cached blobs outlast garbage collection.
        let after = cache.evict().await.unwrap();
        assert_eq!(after.reclaiming, 0, "{after:?}");
        assert!(after.cached <= SMALL_LIMIT, "{after:?}");
        assert!(after.tagged >= 3 * 1024 * 1024, "{after:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
        for hash in &cached {
            assert!(cache.store().observe(*hash).await.unwrap().is_complete());
        }
        cache.shutdown().await.unwrap();
        cache.store().shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_stopped_save_keeps_its_data_and_continues_on_start() {
    within(120, async {
        let network = Network::new().await;
        let provider = Provider::new().await;
        // Large, so that much of it arrives before the provider fails on the
        // second file and resets the stream.
        let first = data(1, 4 * 1024 * 1024);
        let second = data(2, 300 * 1024);
        let first_hash = provider.add(first).await;
        // The provider lacks the second file for now.
        let second_hash = iroh_blobs::Hash::new(&second);
        let root = provider
            .collection(&[("a.bin", first_hash), ("b.bin", second_hash)])
            .await;
        network.announce(&provider, &[root]).await;
        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path(), 1 << 30).await;
        let endpoint = provider.client().await;
        let resolver = network.resolver().await;
        let gateway = Gateway::with_cache(endpoint.clone(), Some(resolver.clone()), cache.clone());
        let site = Site::Content(root);
        gateway.set_offline(&site, true).await.unwrap();
        // The save gets much of the first file, then stops. Several garbage
        // collections run meanwhile, and what it fetched stays.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let info = gateway.site(&site).await.unwrap();
        assert!(
            matches!(info.offline, Offline::Saving { done, .. } if done >= 1024 * 1024),
            "{info:?}"
        );
        drop(gateway);

        // On the next start, with the file there, the save continues.
        provider.add(second).await;
        let gateway = Gateway::with_cache(endpoint, Some(resolver), cache.clone());
        let info = until_offline(&gateway, &site).await;
        assert!(info.bytes >= (4 * 1024 + 300) * 1024, "{info:?}");
        cache.shutdown().await.unwrap();
        cache.store().shutdown().await.unwrap();
    })
    .await;
}

/// Review B5: turning a site on again restarts a save that stopped.
#[tokio::test]
async fn turning_a_stopped_save_on_again_continues_it() {
    within(120, async {
        let network = Network::new().await;
        let provider = Provider::new().await;
        let first = provider.add(data(1, 1024 * 1024)).await;
        // The provider lacks the second file for now, so the save stops.
        let second = data(2, 300 * 1024);
        let second_hash = iroh_blobs::Hash::new(&second);
        let root = provider
            .collection(&[("a.bin", first), ("b.bin", second_hash)])
            .await;
        network.announce(&provider, &[root]).await;
        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path(), 1 << 30).await;
        let gateway = Gateway::with_cache(
            provider.client().await,
            Some(network.resolver().await),
            cache.clone(),
        );
        let site = Site::Content(root);
        gateway.set_offline(&site, true).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        let info = gateway.site(&site).await.unwrap();
        assert!(matches!(info.offline, Offline::Saving { .. }), "{info:?}");

        provider.add(second).await;
        gateway.set_offline(&site, true).await.unwrap();
        let info = until_offline(&gateway, &site).await;
        assert!(info.bytes >= (1024 + 300) * 1024, "{info:?}");
        cache.shutdown().await.unwrap();
        cache.store().shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_download_is_not_cached() {
    within(60, async {
        let provider = Provider::new().await;
        let bytes = data(9, PART);
        let hash = provider.add(bytes.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path(), 1 << 30).await;
        let gateway = Gateway::with_cache(provider.client().await, None, cache.clone());
        let base = serve(gateway).await;
        let encoded = z32::encode(hash.as_bytes());
        let url = format!("{base}/blake3/{encoded}?download&{}", provider.hint());
        assert_eq!(get(&url).await.as_ref(), bytes.as_slice());
        let usage = cache.evict().await.unwrap();
        assert_eq!(usage.entries, 0, "{usage:?}");
        // Garbage collection deletes it once the response is done.
        let store = cache.store().clone();
        tokio::time::timeout(Duration::from_secs(10), async {
            while store.observe(hash).await.unwrap().is_complete() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("download still in the store");
        cache.shutdown().await.unwrap();
        cache.store().shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn multiple_ranges_are_served_from_the_store() {
    within(60, async {
        let provider = Provider::new().await;
        let bytes = data(4, PART);
        let hash = provider.add(bytes.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path(), 1 << 30).await;
        let endpoint = provider.client().await;
        let base = serve(Gateway::with_cache(endpoint.clone(), None, cache.clone())).await;
        let encoded = z32::encode(hash.as_bytes());
        get(&format!("{base}/blake3/{encoded}?{}", provider.hint())).await;
        provider.shutdown().await;

        let base = serve(Gateway::with_cache(endpoint, None, cache.clone())).await;
        let res = client()
            .get(format!("{base}/blake3/{encoded}"))
            .header(header::RANGE, "bytes=0-9,100-109")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
        let content_type = res.headers()[header::CONTENT_TYPE].to_str().unwrap();
        assert!(
            content_type.starts_with("multipart/byteranges"),
            "{content_type}"
        );
        let body = res.bytes().await.unwrap();
        let contains = |part: &[u8]| body.windows(part.len()).any(|window| window == part);
        assert!(contains(&bytes[..10]));
        assert!(contains(&bytes[100..110]));
        assert!(contains(b"Content-Range: bytes 100-109/"));
        cache.shutdown().await.unwrap();
        cache.store().shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_hinted_provider_needs_no_resolver() {
    within(60, async {
        let provider = Provider::new().await;
        let hash = provider.add(&b"hinted"[..]).await;
        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path(), 1 << 30).await;
        let base = serve(Gateway::with_cache(
            provider.client().await,
            None,
            cache.clone(),
        ))
        .await;
        let started = std::time::Instant::now();
        let url = format!(
            "{base}/blake3/{}?{}",
            z32::encode(hash.as_bytes()),
            provider.hint()
        );
        assert_eq!(get(&url).await.as_ref(), b"hinted");
        // The resolver wait is 45 s; the hint answers long before.
        assert!(started.elapsed() < Duration::from_secs(10));
        cache.shutdown().await.unwrap();
        cache.store().shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn forget_removes_the_entries_of_a_site() {
    within(60, async {
        let provider = Provider::new().await;
        let page = provider.add(&b"<p>forget me</p>"[..]).await;
        let file = provider.add(data(3, PART)).await;
        let root = provider
            .collection(&[("index.html", page), ("file.bin", file)])
            .await;
        let other = provider.add(data(5, PART)).await;
        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path(), 1 << 30).await;
        let gateway = Gateway::with_cache(provider.client().await, None, cache.clone());
        let base = serve(gateway.clone()).await;
        let encoded = z32::encode(root.as_bytes());
        get(&format!("{base}/blake3/{encoded}/?{}", provider.hint())).await;
        get(&format!("{base}/blake3/{encoded}/file.bin")).await;
        get(&format!(
            "{base}/blake3/{}?{}",
            z32::encode(other.as_bytes()),
            provider.hint()
        ))
        .await;
        let before = cache.evict().await.unwrap();
        assert_eq!(before.entries, 5, "{before:?}");
        let site = Site::Content(root);
        let info = gateway.site(&site).await.unwrap();
        assert!(info.bytes >= PART as u64, "{info:?}");

        let forgotten = gateway.forget(&site).await.unwrap();
        assert!(forgotten >= PART as u64, "{forgotten}");
        // The other site's blob stays.
        let after = cache.evict().await.unwrap();
        assert_eq!(after.entries, 1, "{after:?}");
        cache.shutdown().await.unwrap();
        cache.store().shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_root_without_its_name_list_is_not_served_as_bytes() {
    within(60, async {
        let provider = Provider::new().await;
        let page = provider.add(&b"<p>page</p>"[..]).await;
        let root = provider.collection(&[("index.html", page)]).await;
        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path(), 1 << 30).await;
        // The store has the root, as after a download of it, but not the
        // name list.
        let root_bytes = provider.store.get_bytes(root).await.unwrap();
        let _tag = cache
            .store()
            .add_bytes(root_bytes)
            .temp_tag()
            .await
            .unwrap();
        let base = serve(Gateway::with_cache(
            provider.client().await,
            None,
            cache.clone(),
        ))
        .await;
        let res = client()
            .get(format!(
                "{base}/blake3/{}/?{}",
                z32::encode(root.as_bytes()),
                provider.hint()
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.bytes().await.unwrap().as_ref(), b"<p>page</p>");
        cache.shutdown().await.unwrap();
        cache.store().shutdown().await.unwrap();
    })
    .await;
}
