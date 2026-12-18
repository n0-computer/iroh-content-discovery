//! A gateway with a cache serves content it has seen without a provider.

mod common;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use common::{
    Network, Provider, client, data, get, get_with, serve,
    store::{cache, close, temp_cache, until_offline},
    within,
};
use iroh_blobs::{Hash, HashAndFormat, format::collection::Collection};
use iroh_link_gateway::{
    Gateway, Offline, Site, SiteError, SiteInfo, iroh_blobs_cache::CacheConfig, open_cache,
};
use n0_future::StreamExt;
use reqwest::{StatusCode, header};
use tokio::sync::Notify;

/// Larger than the store's streaming window, so it streams in several steps.
const BIG: usize = 6 * 1024 * 1024 + 123;
/// A file that is only partly fetched.
const PART: usize = 100 * 1024;
/// A cache limit that the content of the tests does not fit in.
const SMALL_LIMIT: u64 = 1024 * 1024;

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
        let (_dir, cache) = temp_cache().await;
        let endpoint = provider.client().await;
        let resolver = network.resolver().await;
        let hash = z32::encode(site.as_bytes());

        // Online: a range first, then the whole file, which only needs the rest.
        let online = Gateway::with_cache(endpoint.clone(), Some(resolver.clone()), cache.clone());
        let base = serve(online.clone()).await;
        let page_url = format!("{base}/blake3/{hash}/?{}", provider.hint());
        assert_eq!(get(&page_url).await.as_ref(), b"<p>page</p>");
        let wasm_url = format!("{base}/blake3/{hash}/app.wasm");
        let res = get_with(&wasm_url, header::RANGE, "bytes=5000000-5000099").await;
        assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
        let body = res.bytes().await.unwrap();
        assert_eq!(body.as_ref(), &big[5_000_000..5_000_100]);
        assert_eq!(get(&wasm_url).await.as_ref(), big.as_slice());
        // Only the start and the end of this one: its type, and its size.
        let part_url = format!("{base}/blake3/{hash}/part.bin");
        for (range, bytes) in [("0-8191", &big[..8192]), ("-100", &big[PART - 100..PART])] {
            let res = get_with(&part_url, header::RANGE, &format!("bytes={range}")).await;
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
        // The cache page lists the site, without CORS headers, and not to a page that asks.
        let cache_url = format!("{base}/debug/cache");
        let res = client().get(&cache_url).send().await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(
            !res.headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
        let page = String::from_utf8_lossy(&res.bytes().await.unwrap()).into_owned();
        let port = base.rsplit_once(':').unwrap().1;
        let link = format!("http://{hash}.blake3.localhost:{port}/");
        assert!(page.contains(&link), "{page}");
        let res = get_with(
            &cache_url,
            header::ORIGIN,
            "http://example.blake3.localhost",
        )
        .await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // Offline: the provider is gone, and a new gateway has no memory of it.
        provider.shutdown().await;
        let offline = Gateway::with_cache(endpoint.clone(), Some(resolver), cache.clone());
        let base = serve(offline).await;
        let page = get(&format!("{base}/blake3/{hash}/")).await;
        assert_eq!(page.as_ref(), b"<p>page</p>");
        let res = client()
            .get(format!("{base}/blake3/{hash}/app.wasm"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()[header::CONTENT_TYPE], "application/wasm");
        assert_eq!(res.bytes().await.unwrap().as_ref(), big.as_slice());
        // A window's fill counts its hit as it ends, which can be just
        // after the client has the last byte.
        let start = Instant::now();
        let mut stats = cache.stats();
        while stats.hit_bytes < BIG as u64 && start.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(10)).await;
            stats = cache.stats();
        }
        assert!(stats.hit_bytes >= BIG as u64, "{stats:?}");
        get(&format!("{base}/blake3/{hash}/?listing&sizes")).await;
        // What the store lacks fails with a status, not with a body cut short.
        let res = client()
            .get(format!("{base}/blake3/{hash}/part.bin"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Before any network: no resolver yet, and the stored site still loads.
        let base = serve(Gateway::with_cache(endpoint, None, cache.clone())).await;
        let wasm = get(&format!("{base}/blake3/{hash}/app.wasm")).await;
        assert_eq!(wasm.as_ref(), big.as_slice());
        close(&cache).await;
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
        let (_dir, cache) = temp_cache().await;
        let endpoint = provider.client().await;
        let gateway = Gateway::with_cache(endpoint.clone(), None, cache.clone());
        let base = serve(gateway.clone()).await;
        // The links name the provider; only the page of the site is served.
        let site_hash = z32::encode(root.as_bytes());
        let blob_hash = z32::encode(blob.as_bytes());
        get(&format!("{base}/blake3/{site_hash}/?{}", provider.hint())).await;
        let blob_url = format!("{base}/blake3/{blob_hash}?{}", provider.hint());
        let res = get_with(&blob_url, header::RANGE, "bytes=0-99").await;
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
        let sites = gateway.sites().await.unwrap();
        let mut sites: Vec<_> = sites.into_iter().map(|info| info.site).collect();
        sites.sort_by_key(ToString::to_string);
        let mut expected = vec![site, blob_site];
        expected.sort_by_key(ToString::to_string);
        assert_eq!(sites, expected);
        cache.evict().await.unwrap();
        assert!(gateway.storage().offline >= (PART + raw.len()) as u64);

        // Offline, with a new gateway that has no memory of the provider.
        provider.shutdown().await;
        let base = serve(Gateway::with_cache(endpoint, None, cache.clone())).await;
        let served = get(&format!("{base}/blake3/{site_hash}/extra.bin")).await;
        assert_eq!(served.as_ref(), extra.as_slice());
        let served = get(&format!("{base}/blake3/{blob_hash}")).await;
        assert_eq!(served.as_ref(), raw.as_slice());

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
        let blob_info = gateway.site(&blob_site).await.unwrap();
        assert_eq!(blob_info.offline, Offline::Off);
        close(&cache).await;
    })
    .await;
}

#[tokio::test]
async fn a_complete_blob_of_hash_sequence_size_goes_offline_without_network() {
    within(60, async {
        let (_dir, cache) = temp_cache().await;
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
        let tags = cache.store().tags();
        let tagged = tags.get(format!("offline/{site}")).await.unwrap().unwrap();
        assert_eq!(tagged.hash_and_format(), HashAndFormat::raw(tag.hash()));
        close(&cache).await;
    })
    .await;
}

#[tokio::test]
async fn a_root_saved_as_a_blob_is_saved_again_as_a_collection() {
    within(60, async {
        let (_dir, cache) = temp_cache().await;
        let store = cache.store();
        let file = store
            .add_bytes(&b"<p>file</p>"[..])
            .temp_tag()
            .await
            .unwrap();
        let collection = Collection::from_iter([("index.html", file.hash())]);
        let root = collection.store(store).await.unwrap();
        let site = Site::Content(root.hash());
        let tag = format!("offline/{site}");
        // A save offline keeps the root as a blob when no provider sends the name list.
        let raw = HashAndFormat::raw(root.hash());
        store.tags().set(&tag, raw).await.unwrap();
        let endpoint = Provider::new().await.client().await;
        let gateway = Gateway::with_cache(endpoint, None, cache.clone());
        assert_eq!(gateway.site(&site).await.unwrap().offline, Offline::On);

        gateway.set_offline(&site, true).await.unwrap();
        until_offline(&gateway, &site).await;
        let saved = store.tags().get(&tag).await.unwrap().unwrap();
        assert_eq!(
            saved.hash_and_format(),
            HashAndFormat::hash_seq(root.hash())
        );
        close(&cache).await;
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
        // Fill part of the cache with blobs it admits, below an eighth of it.
        let mut cached = Vec::new();
        for seed in 0..4 {
            let hash = provider.add(data(seed, 100 * 1024)).await;
            cached.push(hash);
            let hash = z32::encode(hash.as_bytes());
            get(&format!("{base}/blake3/{hash}?{}", provider.hint())).await;
        }
        let before = cache.evict().await.unwrap();
        assert_eq!(before.entries, 4, "{before:?}");
        assert!(before.cached > 0, "{before:?}");

        // A site three times the limit.
        let mut files = Vec::new();
        for (seed, name) in [(10, "a.bin"), (11, "b.bin"), (12, "c.bin")] {
            files.push((name, provider.add(data(seed, 1024 * 1024)).await));
        }
        let root = provider.collection(&files).await;
        let encoded = z32::encode(root.as_bytes());
        get(&format!(
            "{base}/blake3/{encoded}/?listing&{}",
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
        close(&cache).await;
    })
    .await;
}

#[tokio::test]
async fn a_save_does_not_start_while_the_disk_is_nearly_full() {
    within(60, async {
        let dir = tempfile::tempdir().unwrap();
        let config = CacheConfig::new(1 << 30).with_min_free_bytes(u64::MAX);
        let cache = open_cache(dir.path(), config, Duration::from_millis(100))
            .await
            .unwrap();
        // The pass finds less free space than the cache keeps free.
        cache.evict().await.unwrap();
        let endpoint = Provider::new().await.client().await;
        let gateway = Gateway::with_cache(endpoint, None, cache.clone());
        let site = Site::Content(Hash::new(b"anything"));
        let error = gateway.set_offline(&site, true).await.unwrap_err();
        assert!(matches!(error, SiteError::NoSpace { .. }), "{error}");
        assert_eq!(gateway.site(&site).await.unwrap().offline, Offline::Off);
        close(&cache).await;
    })
    .await;
}

#[tokio::test]
async fn a_stopped_save_keeps_its_data_and_continues_on_start() {
    within(120, async {
        let network = Network::new().await;
        let provider = Provider::new().await;
        // The provider lacks the second file. The first is large, so much of
        // it arrives before the save stops.
        let first = provider.add(data(1, 4 * 1024 * 1024)).await;
        let second = data(2, 300 * 1024);
        let files = [("a.bin", first), ("b.bin", Hash::new(&second))];
        let root = provider.collection(&files).await;
        network.announce(&provider, &[root]).await;
        let (_dir, cache) = temp_cache().await;
        let endpoint = provider.client().await;
        let resolver = Some(network.resolver().await);
        let gateway = Gateway::with_cache(endpoint.clone(), resolver, cache.clone());
        let site = Site::Content(root);
        gateway.set_offline(&site, true).await.unwrap();
        let mut watch = std::pin::pin!(gateway.watch_site(&site));
        let is_started = |info: &SiteInfo| {
            matches!(info.offline, Offline::Saving { done, .. } if done >= 1024 * 1024)
        };
        while !is_started(&watch.next().await.unwrap()) {}
        gateway.shutdown().await;
        // Garbage collection runs every 100 ms meanwhile.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let info = gateway.site(&site).await.unwrap();
        assert!(is_started(&info), "{info:?}");

        // On the next start, with the file there, the save continues.
        provider.add(second).await;
        let resolver = Some(network.resolver().await);
        let gateway = Gateway::with_cache(endpoint, resolver, cache.clone());
        let info = until_offline(&gateway, &site).await;
        assert!(info.bytes >= (4 * 1024 + 300) * 1024, "{info:?}");
        close(&cache).await;
    })
    .await;
}

#[tokio::test]
async fn a_download_is_not_cached_and_a_hint_needs_no_resolver() {
    within(60, async {
        let provider = Provider::new().await;
        let bytes = data(9, PART);
        let hash = provider.add(bytes.clone()).await;
        let (_dir, cache) = temp_cache().await;
        let gateway = Gateway::with_cache(provider.client().await, None, cache.clone());
        let base = serve(gateway).await;
        let encoded = z32::encode(hash.as_bytes());
        let started = Instant::now();
        let url = format!("{base}/blake3/{encoded}?download&{}", provider.hint());
        assert_eq!(get(&url).await.as_ref(), bytes.as_slice());
        // The resolver wait is 45 s; the hint answers long before.
        assert!(started.elapsed() < Duration::from_secs(10));
        let usage = cache.evict().await.unwrap();
        assert_eq!(usage.entries, 0, "{usage:?}");
        // It streams from the provider and never enters the store.
        let stored = cache.store().observe(hash).await.unwrap();
        assert!(stored.ranges.is_empty(), "{stored:?}");
        close(&cache).await;
    })
    .await;
}

#[tokio::test]
async fn a_large_blob_and_a_saved_navigation_stream_without_the_store() {
    within(60, async {
        let provider = Provider::new().await;
        // The blob is above an eighth of the limit, and no multiple of 32 bytes.
        let large = data(8, 200 * 1024 + 1);
        let large_hash = provider.add(large.clone()).await;
        let archive = data(9, PART);
        let archive_hash = provider.add(archive.clone()).await;
        let root = provider.collection(&[("site.zip", archive_hash)]).await;
        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path(), SMALL_LIMIT).await;
        let base = serve(Gateway::with_cache(
            provider.client().await,
            None,
            cache.clone(),
        ))
        .await;
        let encoded = z32::encode(large_hash.as_bytes());
        let url = format!("{base}/blake3/{encoded}?{}", provider.hint());
        assert_eq!(get(&url).await.as_ref(), large.as_slice());
        let encoded = z32::encode(root.as_bytes());
        let url = format!("{base}/blake3/{encoded}/site.zip?{}", provider.hint());
        let res = client()
            .get(url)
            .header("sec-fetch-mode", "navigate")
            .header("sec-fetch-dest", "document")
            .send()
            .await
            .unwrap();
        assert_eq!(res.headers()[header::CONTENT_TYPE], "application/zip");
        assert_eq!(res.bytes().await.unwrap().as_ref(), archive.as_slice());
        for hash in [large_hash, archive_hash] {
            let stored = cache.store().observe(hash).await.unwrap();
            assert!(stored.ranges.is_empty(), "{stored:?}");
        }
        close(&cache).await;
    })
    .await;
}

#[tokio::test]
async fn a_resolver_set_after_the_start_finds_providers() {
    within(60, async {
        let network = Network::new().await;
        let provider = Provider::new().await;
        let bytes = data(10, PART + 1);
        let hash = provider.add(bytes.clone()).await;
        network.announce(&provider, &[hash]).await;
        let (_dir, cache) = temp_cache().await;
        let gateway = Gateway::with_cache(provider.client().await, None, cache.clone());
        let arrived = Arc::new(Notify::new());
        let router = gateway.router().layer(axum::middleware::from_fn({
            let arrived = arrived.clone();
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                arrived.notify_one();
                next.run(request)
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        let url = format!("http://{address}/blake3/{}", z32::encode(hash.as_bytes()));
        let mut request = tokio::spawn(async move { get(&url).await });
        arrived.notified().await;
        let waited = tokio::time::timeout(Duration::from_millis(500), &mut request).await;
        assert!(waited.is_err());
        gateway.set_resolver(network.resolver().await);
        assert_eq!(request.await.unwrap().as_ref(), bytes.as_slice());
        close(&cache).await;
    })
    .await;
}

#[tokio::test]
async fn a_download_of_cached_content_comes_from_the_store() {
    within(60, async {
        let provider = Provider::new().await;
        let bytes = data(5, PART);
        let hash = provider.add(bytes.clone()).await;
        let (_dir, cache) = temp_cache().await;
        let endpoint = provider.client().await;
        let base = serve(Gateway::with_cache(endpoint.clone(), None, cache.clone())).await;
        let encoded = z32::encode(hash.as_bytes());
        get(&format!("{base}/blake3/{encoded}?{}", provider.hint())).await;
        provider.shutdown().await;

        let base = serve(Gateway::with_cache(endpoint, None, cache.clone())).await;
        let url = format!("{base}/blake3/{encoded}?download");
        assert_eq!(get(&url).await.as_ref(), bytes.as_slice());
        close(&cache).await;
    })
    .await;
}

#[tokio::test]
async fn a_read_of_several_windows_is_served_whole_and_cached() {
    within(60, async {
        let provider = Provider::new().await;
        // Larger than the first windows, so later ones stream while they arrive.
        let bytes = data(6, 20 * PART);
        let hash = provider.add(bytes.clone()).await;
        let (_dir, cache) = temp_cache().await;
        let base = serve(Gateway::with_cache(
            provider.client().await,
            None,
            cache.clone(),
        ))
        .await;
        let encoded = z32::encode(hash.as_bytes());
        let url = format!("{base}/blake3/{encoded}?{}", provider.hint());
        assert_eq!(get(&url).await.as_ref(), bytes.as_slice());
        let stored = cache.store().observe(hash).await.unwrap();
        assert!(stored.is_complete(), "{stored:?}");
        close(&cache).await;
    })
    .await;
}

#[tokio::test]
async fn multiple_ranges_are_served_from_the_store() {
    within(60, async {
        let provider = Provider::new().await;
        let bytes = data(4, PART);
        let hash = provider.add(bytes.clone()).await;
        let (_dir, cache) = temp_cache().await;
        let endpoint = provider.client().await;
        let base = serve(Gateway::with_cache(endpoint.clone(), None, cache.clone())).await;
        let encoded = z32::encode(hash.as_bytes());
        get(&format!("{base}/blake3/{encoded}?{}", provider.hint())).await;
        provider.shutdown().await;

        let base = serve(Gateway::with_cache(endpoint, None, cache.clone())).await;
        let url = format!("{base}/blake3/{encoded}");
        let res = get_with(&url, header::RANGE, "bytes=0-9,100-109").await;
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
        close(&cache).await;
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
        let (_dir, cache) = temp_cache().await;
        let gateway = Gateway::with_cache(provider.client().await, None, cache.clone());
        let base = serve(gateway.clone()).await;
        let encoded = z32::encode(root.as_bytes());
        get(&format!("{base}/blake3/{encoded}/?{}", provider.hint())).await;
        get(&format!("{base}/blake3/{encoded}/file.bin")).await;
        let other = z32::encode(other.as_bytes());
        get(&format!("{base}/blake3/{other}?{}", provider.hint())).await;
        let before = cache.evict().await.unwrap();
        assert_eq!(before.entries, 5, "{before:?}");
        let site = Site::Content(root);
        let info = gateway.site(&site).await.unwrap();
        assert!(info.bytes >= PART as u64, "{info:?}");
        assert!(info.last_used.is_some(), "{info:?}");

        let forgotten = gateway.forget(&site).await.unwrap();
        assert!(forgotten >= PART as u64, "{forgotten}");
        // The other site's blob stays.
        let after = cache.evict().await.unwrap();
        assert_eq!(after.entries, 1, "{after:?}");
        close(&cache).await;
    })
    .await;
}

#[tokio::test]
async fn a_root_without_its_name_list_is_not_cached_as_bytes() {
    within(60, async {
        let provider = Provider::new().await;
        let page = provider.add(&b"<p>page</p>"[..]).await;
        let root = provider.collection(&[("index.html", page)]).await;
        let (_dir, cache) = temp_cache().await;
        // The store has the root, as after a download of it, but not the
        // name list.
        let root_bytes = provider.store.get_bytes(root).await.unwrap();
        let _tag = cache
            .store()
            .add_bytes(root_bytes)
            .temp_tag()
            .await
            .unwrap();
        let gateway = Gateway::with_cache(provider.client().await, None, cache.clone());
        let base = serve(gateway).await;
        let encoded = z32::encode(root.as_bytes());
        let started = Instant::now();
        let res = client()
            .get(format!("{base}/blake3/{encoded}"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()[header::CACHE_CONTROL], "public, no-cache");
        assert!(started.elapsed() < Duration::from_secs(2));
        let url = format!("{base}/blake3/{encoded}/?{}", provider.hint());
        assert_eq!(get(&url).await.as_ref(), b"<p>page</p>");
        close(&cache).await;
    })
    .await;
}
