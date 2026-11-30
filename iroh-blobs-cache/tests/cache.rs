//! Eviction against a real file store, with fast garbage collection.

use std::time::Duration;

use iroh_blobs::{Hash, HashAndFormat, hashseq::HashSeq};
use iroh_blobs_cache::{BlobCache, CacheConfig, CacheError};

const MIB: u64 = 1024 * 1024;

fn config(max_bytes: u64) -> CacheConfig {
    let mut config = CacheConfig::new(max_bytes);
    config.min_free_bytes = 0;
    config.gc_interval = Duration::from_millis(200);
    // Passes only when a test asks for one.
    config.eviction_interval = Duration::from_secs(3600);
    config
}

/// Returns a distinct 1 MiB of data for each seed.
fn data(seed: u8) -> Vec<u8> {
    (0..MIB as usize)
        .map(|index| (index as u8).wrapping_mul(31) ^ seed)
        .collect()
}

/// Stores a distinct 1 MiB blob and records its use.
async fn add(cache: &BlobCache, seed: u8) -> Hash {
    let tag = cache
        .store()
        .blobs()
        .add_bytes(data(seed))
        .temp_tag()
        .await
        .unwrap();
    cache.touch(tag.hash()).await.unwrap();
    tag.hash()
}

/// Stores a distinct 1 MiB blob and pins it as `pin-<seed>`, without caching it.
async fn add_pinned(cache: &BlobCache, seed: u8) -> Hash {
    let tag = cache
        .store()
        .blobs()
        .add_bytes(data(seed))
        .temp_tag()
        .await
        .unwrap();
    cache
        .pin(&format!("pin-{seed}"), HashAndFormat::raw(tag.hash()))
        .await
        .unwrap();
    tag.hash()
}

/// Waits until garbage collection deleted `hash`, or panics.
async fn wait_gone(cache: &BlobCache, hash: Hash) {
    for _ in 0..50 {
        if !cache.store().has(hash).await.unwrap() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{hash} was not collected");
}

/// Waits for two garbage collections.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(600)).await;
}

#[tokio::test]
async fn least_recently_used_blobs_go_first() {
    let dir = tempfile::tempdir().unwrap();
    let cache = BlobCache::load(dir.path(), config(10 * MIB)).await.unwrap();
    let mut blobs = Vec::new();
    for seed in 0..10 {
        blobs.push(add(&cache, seed).await);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    // The oldest becomes the newest.
    cache.touch(blobs[0]).await.unwrap();

    let usage = cache.evict().await.unwrap();
    assert!(usage.pending > 0, "{usage:?}");
    wait_gone(&cache, blobs[1]).await;
    settle().await;
    assert!(cache.store().has(blobs[0]).await.unwrap());
    assert!(cache.store().has(blobs[9]).await.unwrap());

    // Freed bytes leave the pending count, and nothing more is evicted.
    let usage = cache.evict().await.unwrap();
    assert!(usage.footprint <= 9 * MIB, "{usage:?}");
    let kept = usage.blobs;
    let usage = cache.evict().await.unwrap();
    assert_eq!(usage.blobs, kept, "{usage:?}");
    cache.shutdown().await.unwrap();
}

#[tokio::test]
async fn pinned_and_temp_pinned_blobs_stay() {
    let dir = tempfile::tempdir().unwrap();
    // 3 MiB besides the pinned blob, over the high water mark of 2.7 MiB.
    let cache = BlobCache::load(dir.path(), config(3 * MIB)).await.unwrap();
    let pinned = add(&cache, 1).await;
    let temp_pinned = add(&cache, 2).await;
    let plain = add(&cache, 3).await;
    cache.pin("site", HashAndFormat::raw(pinned)).await.unwrap();
    let _pin = cache.temp_pin(temp_pinned).await.unwrap();
    // Like a download in progress: temp-pinned, but not cached yet.
    let _download = cache.temp_pin(Hash::new(b"not stored yet")).await.unwrap();
    let data = vec![9u8; MIB as usize];
    let fetching = cache
        .store()
        .blobs()
        .add_bytes(data)
        .temp_tag()
        .await
        .unwrap();
    let fetching_hash = fetching.hash();
    let _fetch_pin = cache.temp_pin(fetching_hash).await.unwrap();
    drop(fetching);

    cache.evict().await.unwrap();
    wait_gone(&cache, plain).await;
    settle().await;
    assert!(cache.store().has(pinned).await.unwrap());
    assert!(cache.store().has(temp_pinned).await.unwrap());
    assert!(cache.store().has(fetching_hash).await.unwrap());
    // Eviction skipped them rather than counting bytes GC would not free.
    for hash in [pinned, temp_pinned] {
        let tag = cache
            .store()
            .tags()
            .get(format!("cache/{hash}"))
            .await
            .unwrap();
        assert!(tag.is_some(), "{hash} lost its cache tag");
    }
    cache.shutdown().await.unwrap();
}

#[tokio::test]
async fn the_use_order_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let cache = BlobCache::load(dir.path(), config(64 * MIB)).await.unwrap();
    let old = add(&cache, 1).await;
    tokio::time::sleep(Duration::from_millis(2)).await;
    let new = add(&cache, 2).await;
    tokio::time::sleep(Duration::from_millis(2)).await;
    cache.touch(old).await.unwrap();
    cache.shutdown().await.unwrap();
    drop(cache);

    // Room for one of the two only: the one used last stays.
    let cache = BlobCache::load(dir.path(), config(2 * MIB)).await.unwrap();
    assert_eq!(cache.evict().await.unwrap().blobs, 1);
    wait_gone(&cache, new).await;
    assert!(cache.store().has(old).await.unwrap());
    cache.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_smaller_limit_evicts() {
    let dir = tempfile::tempdir().unwrap();
    let cache = BlobCache::load(dir.path(), config(64 * MIB)).await.unwrap();
    let old = add(&cache, 1).await;
    tokio::time::sleep(Duration::from_millis(2)).await;
    let new = add(&cache, 2).await;
    assert_eq!(cache.evict().await.unwrap().blobs, 2);
    cache.set_max_bytes(2 * MIB);
    assert_eq!(cache.max_bytes(), 2 * MIB);
    assert_eq!(cache.evict().await.unwrap().blobs, 1);
    wait_gone(&cache, old).await;
    assert!(cache.store().has(new).await.unwrap());
    cache.shutdown().await.unwrap();
}

#[tokio::test]
async fn clear_drops_everything_but_pins() {
    let dir = tempfile::tempdir().unwrap();
    let cache = BlobCache::load(dir.path(), config(64 * MIB)).await.unwrap();
    let pinned = add(&cache, 1).await;
    let plain = add(&cache, 2).await;
    cache.pin("keep", HashAndFormat::raw(pinned)).await.unwrap();
    cache.clear().await.unwrap();
    wait_gone(&cache, plain).await;
    assert!(cache.store().has(pinned).await.unwrap());
    assert_eq!(cache.evict().await.unwrap().blobs, 0);
    cache.shutdown().await.unwrap();
}

#[tokio::test]
async fn overlapping_passes_release_the_excess_once() {
    let dir = tempfile::tempdir().unwrap();
    let cache = BlobCache::load(dir.path(), config(10 * MIB)).await.unwrap();
    for seed in 0..10 {
        add(&cache, seed).await;
    }
    let (first, second) = tokio::join!(cache.evict(), cache.evict());
    first.unwrap();
    second.unwrap();
    // About 10 MiB on disk and a low water mark of 7 MiB: one pass releases
    // about 4 MiB, and the other finds nothing left to do.
    let usage = cache.usage();
    assert!(usage.pending <= 5 * MIB, "{usage:?}");
    cache.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_configuration_that_cannot_work_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let mut above = config(10 * MIB);
    above.low_water = 2.0;
    let mut nan = config(10 * MIB);
    nan.high_water = f64::NAN;
    let mut spinning = config(10 * MIB);
    spinning.eviction_interval = Duration::ZERO;
    for config in [above, nan, spinning] {
        let error = BlobCache::load(dir.path(), config.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(error, CacheError::Config { .. }),
            "{config:?}: {error}"
        );
    }
}

#[tokio::test]
async fn debug_output_does_not_list_the_cache() {
    let dir = tempfile::tempdir().unwrap();
    let cache = BlobCache::load(dir.path(), config(64 * MIB)).await.unwrap();
    let hash = add(&cache, 1).await;
    let pin = cache.temp_pin(hash).await.unwrap();
    let other = add(&cache, 2).await;
    for output in [format!("{cache:?}"), format!("{pin:?}")] {
        assert!(!output.contains(&other.to_string()), "{output}");
    }
    drop(pin);
    cache.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_hash_sequence_pin_keeps_its_children() {
    let dir = tempfile::tempdir().unwrap();
    // 3 MiB besides the pinned child, over the high water mark of 2.7 MiB.
    let cache = BlobCache::load(dir.path(), config(3 * MIB)).await.unwrap();
    // The oldest blob, so the first to go if the pin did not cover it.
    let child = add(&cache, 1).await;
    let plain = add(&cache, 2).await;
    add(&cache, 3).await;
    add(&cache, 4).await;
    let seq = cache
        .store()
        .add_bytes(HashSeq::from_iter([child]))
        .temp_tag()
        .await
        .unwrap();
    cache
        .pin("site", HashAndFormat::hash_seq(seq.hash()))
        .await
        .unwrap();
    assert_eq!(
        cache.pins().await.unwrap(),
        vec![("site".to_owned(), HashAndFormat::hash_seq(seq.hash()))]
    );

    cache.evict().await.unwrap();
    wait_gone(&cache, plain).await;
    settle().await;
    assert!(cache.store().has(child).await.unwrap());
    let tag = cache
        .store()
        .tags()
        .get(format!("cache/{child}"))
        .await
        .unwrap();
    assert!(tag.is_some(), "{child} lost its cache tag");
    cache.shutdown().await.unwrap();
}

#[tokio::test]
async fn pinned_content_does_not_count_against_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let cache = BlobCache::load(dir.path(), config(4 * MIB)).await.unwrap();
    for seed in 0..6 {
        add_pinned(&cache, seed).await;
    }
    add(&cache, 10).await;
    add(&cache, 11).await;
    // 8 MiB on disk, but only 2 MiB of it is cached.
    let usage = cache.evict().await.unwrap();
    assert!(usage.pinned >= 6 * MIB, "{usage:?}");
    assert_eq!(usage.blobs, 2, "{usage:?}");
    cache.shutdown().await.unwrap();
}

#[tokio::test]
async fn unpinned_content_does_not_push_out_the_cache() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(4 * MIB);
    // No collection during the test: the unpinned blobs stay on disk.
    config.gc_interval = Duration::from_secs(3600);
    let cache = BlobCache::load(dir.path(), config).await.unwrap();
    for seed in 0..6 {
        add_pinned(&cache, seed).await;
    }
    add(&cache, 10).await;
    add(&cache, 11).await;
    cache.evict().await.unwrap();
    for seed in 0..6 {
        cache.unpin(&format!("pin-{seed}")).await.unwrap();
    }
    // They wait for garbage collection, and count as pending meanwhile.
    let usage = cache.evict().await.unwrap();
    assert_eq!(usage.pinned, 0, "{usage:?}");
    assert!(usage.pending >= 6 * MIB, "{usage:?}");
    assert_eq!(usage.blobs, 2, "{usage:?}");
    cache.shutdown().await.unwrap();
}
