//! Helpers for the tests of a gateway with a cache.

use std::{path::Path, time::Duration};

use iroh_link_gateway::{
    Gateway, Offline, Site, SiteInfo,
    iroh_blobs_cache::{BlobCache, CacheConfig},
    open_cache,
};
use n0_future::StreamExt;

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
