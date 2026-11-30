//! Eviction against real stores, with fast garbage collection.
//!
//! Most tests use a file store with the state in its directory, as the
//! gateway does. Tests that wait for garbage collection poll for a
//! condition. They never rely on a fixed sleep.

use std::{
    future::Future,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use iroh_blobs::{
    Hash, HashAndFormat,
    hashseq::HashSeq,
    protocol::{ChunkRanges, ChunkRangesExt},
    store::{
        GcConfig,
        fs::{FsStore, options::Options},
        mem::{self, MemStore},
    },
};
use iroh_blobs_cache::{BlobCache, CacheConfig, CacheError, Stats};

const MIB: u64 = 1024 * 1024;
/// A limit that tests fill a cache under, before they lower it.
///
/// Every touch wakes the eviction task. A test that filled a cache under its
/// final limit could see a pass evict part of it while it fills.
const FILL: u64 = 1024 * MIB;
/// How long a test waits for garbage collection before it fails.
const PATIENCE: Duration = Duration::from_secs(20);
/// Garbage collection interval of most tests.
const FAST_GC: Duration = Duration::from_millis(100);
/// Garbage collection interval of tests that must not see a collection.
const NO_GC: Duration = Duration::from_secs(3600);

fn config(max_bytes: u64) -> CacheConfig {
    CacheConfig::new(max_bytes)
        .with_min_free_bytes(0)
        // Passes only when a test asks for one.
        .with_eviction_interval(Duration::from_secs(3600))
}

fn gc(interval: Duration) -> Option<GcConfig> {
    Some(GcConfig {
        interval,
        add_protected: None,
    })
}

/// Opens a file store in `dir` with fast garbage collection, and a cache over it.
async fn open(dir: &Path, config: CacheConfig) -> BlobCache {
    open_with_gc(dir, config, FAST_GC).await
}

/// Opens a file store in `dir`, and a cache over it with its state in `dir`.
async fn open_with_gc(dir: &Path, config: CacheConfig, interval: Duration) -> BlobCache {
    let mut options = Options::new(dir);
    options.gc = gc(interval);
    let store = FsStore::load_with_opts(dir.join("blobs.db"), options)
        .await
        .unwrap();
    let config = config.with_store_dir(dir).with_state_dir(dir);
    BlobCache::new(store, config).await.unwrap()
}

/// Shuts down the cache and its store.
async fn close(cache: &BlobCache) {
    cache.shutdown().await.unwrap();
    cache.store().shutdown().await.unwrap();
}

/// Returns the names of the membership tags.
async fn cache_tags(cache: &BlobCache) -> Vec<String> {
    let mut tags = cache.store().tags().list_prefix("cache/").await.unwrap();
    let mut names = Vec::new();
    while let Some(tag) = n0_future::StreamExt::next(&mut tags).await {
        names.push(String::from_utf8(tag.unwrap().name.0.to_vec()).unwrap());
    }
    names.sort();
    names
}

/// Returns `len` bytes of distinct data for each seed.
fn data(seed: u32, len: u64) -> Vec<u8> {
    let seed = seed.to_le_bytes();
    (0..len)
        .map(|index| {
            let index = index.to_le_bytes();
            index[0].wrapping_mul(31) ^ index[1] ^ seed[0] ^ seed[1].rotate_left(3)
        })
        .collect()
}

/// Stores `data` without caching or pinning it.
async fn put(cache: &BlobCache, data: Vec<u8>) -> Hash {
    // A temp tag that is dropped at once, so that nothing names the blob.
    let tag = cache.store().add_bytes(data).temp_tag().await.unwrap();
    tag.hash()
}

/// Stores a distinct blob of `len` bytes and records its use in `group`.
async fn add_in(cache: &BlobCache, seed: u32, len: u64, group: &str) -> Hash {
    let hash = Hash::new(data(seed, len));
    // As a reader does: protected while it is fetched, then cached.
    let protection = cache.temp_protect(hash).await.unwrap();
    assert_eq!(put(cache, data(seed, len)).await, hash);
    cache.touch(hash, Some(group)).await.unwrap();
    drop(protection);
    hash
}

/// Stores a distinct blob of `len` bytes and records its use.
async fn add_sized(cache: &BlobCache, seed: u32, len: u64) -> Hash {
    add_in(cache, seed, len, "test").await
}

/// Stores a distinct 1 MiB blob and records its use.
async fn add(cache: &BlobCache, seed: u32) -> Hash {
    add_sized(cache, seed, MIB).await
}

/// Sets the named tag `name` to `content`.
async fn tag(cache: &BlobCache, name: &str, content: HashAndFormat) {
    cache.store().tags().set(name, content).await.unwrap();
}

/// Removes the named tag `name`.
async fn untag(cache: &BlobCache, name: &str) {
    cache.store().tags().delete(name).await.unwrap();
}

/// Stores a distinct 1 MiB blob and tags it as `tag-<seed>`, without caching it.
async fn add_tagged(cache: &BlobCache, seed: u32) -> Hash {
    let hash = Hash::new(data(seed, MIB));
    let protection = cache.temp_protect(hash).await.unwrap();
    put(cache, data(seed, MIB)).await;
    tag(cache, &format!("tag-{seed}"), HashAndFormat::raw(hash)).await;
    drop(protection);
    hash
}

/// Polls `condition` until it holds, or panics after [`PATIENCE`].
async fn wait_until<F, Fut>(what: &str, mut condition: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let result = tokio::time::timeout(PATIENCE, async {
        while !condition().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(result.is_ok(), "timed out waiting until {what}");
}

/// Waits until garbage collection deleted `hash`.
async fn wait_gone(cache: &BlobCache, hash: Hash) {
    wait_until(&format!("{hash} is collected"), || async move {
        !cache.store().has(hash).await.unwrap()
    })
    .await;
}

/// Waits until garbage collection has run from start to end at least once.
///
/// An untracked blob goes with the next sweep. A second one, added after
/// the first is gone, goes with a sweep that started after the first ended.
async fn wait_for_gc(cache: &BlobCache) {
    static CANARIES: AtomicU64 = AtomicU64::new(0);
    for _ in 0..2 {
        let canary = CANARIES.fetch_add(1, Ordering::Relaxed);
        let hash = put(cache, format!("canary {canary}").into_bytes()).await;
        wait_gone(cache, hash).await;
    }
}

/// Waits until the pass that the eviction task runs at the start is done.
///
/// A test that counts passes needs this: a touch only wakes the task after
/// a pause of a second.
async fn wait_for_first_pass(cache: &BlobCache) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while cache.usage().limit == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("no first pass");
}

async fn has(cache: &BlobCache, hash: Hash) -> bool {
    cache.store().has(hash).await.unwrap()
}

#[tokio::test]
async fn least_recently_used_blobs_go_first() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(FILL)).await;
    let mut blobs = Vec::new();
    for seed in 0..10 {
        blobs.push(add(&cache, seed).await);
    }
    // The oldest becomes the newest.
    cache.touch(blobs[0], None).await.unwrap();

    cache.set_max_bytes(10 * MIB);
    let usage = cache.evict().await.unwrap();
    assert!(usage.reclaiming >= 3 * MIB, "{usage:?}");
    assert!(usage.cached <= 7 * MIB + MIB / 10, "{usage:?}");
    wait_gone(&cache, blobs[1]).await;
    wait_for_gc(&cache).await;
    assert!(has(&cache, blobs[0]).await);
    assert!(has(&cache, blobs[9]).await);

    // Collected bytes leave the reclaiming count, and nothing more is evicted.
    let usage = cache.evict().await.unwrap();
    assert_eq!(usage.reclaiming, 0, "{usage:?}");
    let kept = usage.entries;
    let usage = cache.evict().await.unwrap();
    assert_eq!(usage.entries, kept, "{usage:?}");
    close(&cache).await;
}

#[tokio::test]
async fn tagged_and_temp_protected_blobs_stay() {
    let dir = tempfile::tempdir().unwrap();
    // 4 MiB besides the held blobs, over the high water mark of 2.7 MiB.
    let cache = open(dir.path(), config(FILL)).await;
    let tagged = add(&cache, 1).await;
    let temp_protected = add(&cache, 2).await;
    let plain = add(&cache, 3).await;
    for seed in 4..7 {
        add(&cache, seed).await;
    }
    tag(&cache, "site", HashAndFormat::raw(tagged)).await;
    let _protection = cache.temp_protect(temp_protected).await.unwrap();
    // Like a download in progress: temp-protected, but not cached.
    let _download = cache
        .temp_protect(Hash::new(b"not stored yet"))
        .await
        .unwrap();

    cache.set_max_bytes(3 * MIB);
    let usage = cache.evict().await.unwrap();
    assert!(usage.tagged >= MIB, "{usage:?}");
    assert!(usage.temp_protected >= MIB, "{usage:?}");
    wait_gone(&cache, plain).await;
    wait_for_gc(&cache).await;
    assert!(has(&cache, tagged).await);
    assert!(has(&cache, temp_protected).await);
    // Eviction skipped them, rather than counting bytes GC would not free.
    let usage = cache.evict().await.unwrap();
    assert_eq!(usage.entries, 4, "{usage:?}");
    close(&cache).await;
}

#[tokio::test]
async fn the_use_order_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    let old = add(&cache, 1).await;
    let new = add(&cache, 2).await;
    cache.touch(old, None).await.unwrap();
    close(&cache).await;
    drop(cache);

    // Room for one of the two only: the one used last stays.
    let cache = open(dir.path(), config(2 * MIB)).await;
    assert_eq!(cache.evict().await.unwrap().entries, 1);
    wait_gone(&cache, new).await;
    assert!(has(&cache, old).await);
    close(&cache).await;
}

#[tokio::test]
async fn a_smaller_limit_evicts() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    let old = add(&cache, 1).await;
    let new = add(&cache, 2).await;
    assert_eq!(cache.evict().await.unwrap().entries, 2);
    cache.set_max_bytes(2 * MIB);
    assert_eq!(cache.max_bytes(), 2 * MIB);
    assert_eq!(cache.evict().await.unwrap().entries, 1);
    wait_gone(&cache, old).await;
    assert!(has(&cache, new).await);
    close(&cache).await;
}

#[tokio::test]
async fn clear_drops_everything_but_tags() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    let tagged = add(&cache, 1).await;
    let plain = add(&cache, 2).await;
    tag(&cache, "keep", HashAndFormat::raw(tagged)).await;
    cache.clear().await.unwrap();
    assert_eq!(cache.usage().entries, 0);
    wait_gone(&cache, plain).await;
    assert!(has(&cache, tagged).await);
    assert_eq!(cache.evict().await.unwrap().entries, 0);
    close(&cache).await;
    drop(cache);

    // The clear is on disk.
    let cache = open(dir.path(), config(64 * MIB)).await;
    assert_eq!(cache.evict().await.unwrap().entries, 0);
    close(&cache).await;
}

#[tokio::test]
async fn overlapping_passes_release_the_excess_once() {
    let dir = tempfile::tempdir().unwrap();
    // No collection during the test, so that the reclaiming count stays.
    let cache = open_with_gc(dir.path(), config(FILL), NO_GC).await;
    for seed in 0..10 {
        add(&cache, seed).await;
    }
    cache.set_max_bytes(10 * MIB);
    let (first, second) = tokio::join!(cache.evict(), cache.evict());
    first.unwrap();
    second.unwrap();
    // About 10 MiB cached and a low water mark of 7 MiB: one pass releases
    // 3 or 4 blobs, and the other finds nothing left to do.
    let usage = cache.usage();
    assert!(
        (3 * MIB..=4 * MIB + MIB / 10).contains(&usage.reclaiming),
        "{usage:?}"
    );
    assert!(usage.entries >= 6, "{usage:?}");
    close(&cache).await;
}

#[tokio::test]
async fn a_configuration_that_cannot_work_is_rejected() {
    let above = config(10 * MIB).with_watermarks(0.9, 2.0);
    let nan = config(10 * MIB).with_watermarks(f64::NAN, 0.5);
    let zero = config(10 * MIB).with_eviction_interval(Duration::ZERO);
    let probation = config(10 * MIB).with_probation_share(1.5);
    for config in [above, nan, zero, probation] {
        let error = BlobCache::new(MemStore::new(), config.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(error, CacheError::Config { .. }),
            "{config:?}: {error}"
        );
    }
}

#[tokio::test]
async fn evicted_blobs_count_as_reclaiming_until_collected() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open_with_gc(dir.path(), config(MIB), NO_GC).await;
    add(&cache, 1).await;
    add(&cache, 2).await;
    let usage = cache.evict().await.unwrap();
    assert!(usage.reclaiming > 0, "{usage:?}");
    close(&cache).await;
}

#[tokio::test]
async fn debug_output_does_not_list_the_cache() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    let hash = add(&cache, 1).await;
    let protection = cache.temp_protect(hash).await.unwrap();
    assert_eq!(protection.hash(), hash);
    let other = add(&cache, 2).await;
    for output in [format!("{cache:?}"), format!("{protection:?}")] {
        assert!(!output.contains(&other.to_string()), "{output}");
    }
    drop(protection);
    close(&cache).await;
}

/// Review D3: listing skips the membership tags, and only those.
#[tokio::test]
async fn tagged_lists_every_tag_but_the_membership_tags() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    let hash = add(&cache, 1).await;
    cache.touch(hash, Some("site")).await.unwrap();
    // Names that sort right before, between, and after the `cache/` tags.
    let names = ["cache", "cache.", "cache0", "cachez", "a", "z"];
    for name in names {
        tag(&cache, name, HashAndFormat::raw(hash)).await;
    }
    let mut listed: Vec<String> = cache
        .tagged()
        .await
        .unwrap()
        .into_iter()
        .map(|tagged| String::from_utf8(tagged.name.0.to_vec()).unwrap())
        .collect();
    listed.sort();
    let mut expected: Vec<String> = names.iter().map(|name| name.to_string()).collect();
    expected.sort();
    assert_eq!(listed, expected);
    close(&cache).await;
}

#[tokio::test]
async fn a_hash_sequence_pin_keeps_its_children() {
    let dir = tempfile::tempdir().unwrap();
    // 3 MiB besides the tagged child, over the high water mark of 2.7 MiB.
    let cache = open(dir.path(), config(FILL)).await;
    // The oldest blob, so the first to go if the tag did not cover it.
    let child = add(&cache, 1).await;
    let plain = add(&cache, 2).await;
    add(&cache, 3).await;
    add(&cache, 4).await;
    let seq = HashSeq::from_iter([child]).into_inner().to_vec();
    let seq_hash = Hash::new(&seq);
    let protection = cache.temp_protect(seq_hash).await.unwrap();
    put(&cache, seq).await;
    tag(&cache, "site", HashAndFormat::hash_seq(seq_hash)).await;
    drop(protection);
    let tagged = cache.tagged().await.unwrap();
    assert_eq!(tagged.len(), 1);
    assert_eq!(tagged[0].name, "site".into());
    assert_eq!(tagged[0].content, HashAndFormat::hash_seq(seq_hash));
    assert!(tagged[0].complete);
    assert_eq!(tagged[0].bytes, MIB + 32);

    cache.set_max_bytes(3 * MIB);
    cache.evict().await.unwrap();
    wait_gone(&cache, plain).await;
    wait_for_gc(&cache).await;
    assert!(has(&cache, child).await);
    assert!(has(&cache, seq_hash).await);
    close(&cache).await;
}

#[tokio::test]
async fn tagged_content_does_not_count_against_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(FILL)).await;
    for seed in 0..6 {
        add_tagged(&cache, seed).await;
    }
    add(&cache, 10).await;
    add(&cache, 11).await;
    // 8 MiB on disk, but only 2 MiB of it is cached.
    cache.set_max_bytes(4 * MIB);
    let usage = cache.evict().await.unwrap();
    assert!(usage.tagged >= 6 * MIB, "{usage:?}");
    assert!((2 * MIB..3 * MIB).contains(&usage.cached), "{usage:?}");
    assert_eq!(usage.entries, 2, "{usage:?}");
    close(&cache).await;
}

#[tokio::test]
async fn untagged_content_does_not_push_out_the_cache() {
    let dir = tempfile::tempdir().unwrap();
    // No collection during the test: the untagged blobs stay on disk.
    let cache = open_with_gc(dir.path(), config(FILL), NO_GC).await;
    for seed in 0..6 {
        add_tagged(&cache, seed).await;
    }
    add(&cache, 10).await;
    add(&cache, 11).await;
    cache.set_max_bytes(4 * MIB);
    cache.evict().await.unwrap();
    for seed in 0..6 {
        untag(&cache, &format!("tag-{seed}")).await;
    }
    // They wait for garbage collection, and count as reclaiming meanwhile.
    let usage = cache.evict().await.unwrap();
    assert_eq!(usage.tagged, 0, "{usage:?}");
    assert!(usage.reclaiming >= 6 * MIB, "{usage:?}");
    assert_eq!(usage.entries, 2, "{usage:?}");
    close(&cache).await;
}

/// Review B1: blobs stored in the database count, and eviction frees them.
#[tokio::test]
async fn many_small_blobs_keep_about_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(FILL)).await;
    // 3.2 MiB of blobs that the store keeps in its database.
    for seed in 0..400 {
        add_sized(&cache, seed, 8 * 1024).await;
    }
    cache.set_max_bytes(MIB);
    let usage = cache.evict().await.unwrap();
    // Down to the low water mark of 0.7 MiB, not to nothing.
    assert!(
        (MIB / 2..=MIB * 7 / 10).contains(&usage.cached),
        "{usage:?}"
    );
    assert!(usage.entries >= 64, "{usage:?}");
    assert!(usage.overhead > 0, "{usage:?}");
    // The database does not shrink, but the next pass does not evict again.
    wait_for_gc(&cache).await;
    let again = cache.evict().await.unwrap();
    assert_eq!(again.entries, usage.entries, "{again:?}");
    close(&cache).await;
}

/// Review B3: a temp protection taken after eviction keeps the blob through GC.
#[tokio::test]
async fn a_temp_protection_keeps_an_evicted_blob_through_gc() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    let hash = add(&cache, 1).await;
    cache.evict().await.unwrap();
    assert!(cache.forget("test").await.unwrap() >= MIB);
    let protection = cache.temp_protect(hash).await.unwrap();
    wait_for_gc(&cache).await;
    assert!(has(&cache, hash).await);
    drop(protection);
    wait_gone(&cache, hash).await;
    close(&cache).await;
}

/// A download fetched under a temp protection only counts nowhere, and goes after.
#[tokio::test]
async fn a_download_is_untracked() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    let hash = Hash::new(data(1, MIB));
    let protection = cache.temp_protect(hash).await.unwrap();
    put(&cache, data(1, MIB)).await;
    let usage = cache.evict().await.unwrap();
    assert_eq!(usage.cached, 0, "{usage:?}");
    assert_eq!(usage.entries, 0, "{usage:?}");
    assert!(usage.temp_protected >= MIB, "{usage:?}");
    drop(protection);
    wait_gone(&cache, hash).await;
    let usage = cache.evict().await.unwrap();
    assert_eq!(usage.temp_protected, 0, "{usage:?}");
    assert_eq!(usage.cached, 0, "{usage:?}");
    close(&cache).await;
}

/// Review B4: dropped eviction passes leave entries and the store in step.
#[tokio::test]
async fn cancelled_passes_leave_the_cache_consistent() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(4 * MIB)).await;
    let mut blobs = Vec::new();
    for seed in 0..8 {
        blobs.push(add(&cache, seed).await);
    }
    for micros in (0..2000).step_by(50) {
        let _ = tokio::time::timeout(Duration::from_micros(micros), cache.evict()).await;
        let _ = n0_future::future::poll_once(std::pin::pin!(cache.evict())).await;
    }
    let usage = cache.evict().await.unwrap();
    wait_for_gc(&cache).await;
    let mut present = 0;
    for hash in &blobs {
        if has(&cache, *hash).await {
            present += 1;
        }
    }
    // Every entry still has its blob, and every blob left has an entry.
    assert_eq!(present, usage.entries, "{usage:?}");
    assert!(usage.entries >= 2, "{usage:?}");
    close(&cache).await;
}

#[tokio::test]
async fn an_unreadable_state_keeps_the_entries() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    let first = add(&cache, 1).await;
    let second = add(&cache, 2).await;
    close(&cache).await;
    drop(cache);
    std::fs::write(dir.path().join("cache-state"), vec![0xab; 4096]).unwrap();

    // The tags still say what is cached. Only the order is lost.
    let cache = open(dir.path(), config(64 * MIB)).await;
    let usage = cache.evict().await.unwrap();
    assert_eq!(usage.entries, 2, "{usage:?}");
    assert!(usage.cached >= 2 * MIB, "{usage:?}");
    wait_for_gc(&cache).await;
    assert!(has(&cache, first).await);
    assert!(has(&cache, second).await);
    close(&cache).await;
}

#[tokio::test]
async fn each_group_has_its_own_tag() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    let shared = add_in(&cache, 1, MIB, "a").await;
    cache.touch(shared, Some("b/c")).await.unwrap();
    let plain = add_sized(&cache, 2, 1024).await;
    let ungrouped = Hash::new(data(3, 1024));
    let protection = cache.temp_protect(ungrouped).await.unwrap();
    put(&cache, data(3, 1024)).await;
    cache.touch(ungrouped, None).await.unwrap();
    drop(protection);
    let mut expected = vec![
        format!("cache/a/{shared}"),
        format!("cache/b%2Fc/{shared}"),
        format!("cache/test/{plain}"),
        format!("cache/{ungrouped}"),
    ];
    expected.sort();
    assert_eq!(cache_tags(&cache).await, expected);
    // The cache's tags are not tagged content.
    assert!(cache.tagged().await.unwrap().is_empty());

    // Another group keeps the blob.
    cache.forget("a").await.unwrap();
    wait_for_gc(&cache).await;
    assert!(has(&cache, shared).await);
    cache.forget("b/c").await.unwrap();
    wait_gone(&cache, shared).await;
    close(&cache).await;
}

#[tokio::test]
async fn tags_set_while_the_cache_was_closed_become_entries() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    let kept = add(&cache, 1).await;
    let dropped = add_in(&cache, 2, MIB, "gone").await;
    close(&cache).await;
    drop(cache);

    let mut options = Options::new(dir.path());
    options.gc = None;
    let store = FsStore::load_with_opts(dir.path().join("blobs.db"), options)
        .await
        .unwrap();
    let added = Hash::new(data(3, MIB));
    store
        .add_bytes(data(3, MIB))
        .with_named_tag(format!("cache/new/{added}"))
        .await
        .unwrap();
    store
        .tags()
        .delete(format!("cache/gone/{dropped}"))
        .await
        .unwrap();
    store.shutdown().await.unwrap();

    let cache = open(dir.path(), config(64 * MIB)).await;
    let names: Vec<String> = cache.groups().into_iter().map(|group| group.name).collect();
    assert_eq!(names, vec!["test".to_owned(), "new".to_owned()]);
    let usage = cache.evict().await.unwrap();
    assert_eq!(usage.entries, 2, "{usage:?}");
    wait_gone(&cache, dropped).await;
    assert!(has(&cache, kept).await);
    assert!(has(&cache, added).await);
    close(&cache).await;
}

#[tokio::test]
async fn a_mem_store_works_without_directories() {
    let store = MemStore::new_with_opts(mem::Options {
        gc_config: gc(FAST_GC),
    });
    let cache = BlobCache::new(store.clone(), config(FILL)).await.unwrap();
    let mut blobs = Vec::new();
    for seed in 0..10 {
        blobs.push(add(&cache, seed).await);
    }
    cache.touch(blobs[0], None).await.unwrap();
    cache.set_max_bytes(10 * MIB);
    let usage = cache.evict().await.unwrap();
    assert_eq!(usage.overhead, 0, "{usage:?}");
    assert_eq!(usage.limit, 10 * MIB, "{usage:?}");
    wait_gone(&cache, blobs[1]).await;
    wait_for_gc(&cache).await;
    assert!(has(&cache, blobs[0]).await);
    assert!(has(&cache, blobs[9]).await);
    let usage = cache.evict().await.unwrap();
    assert_eq!(usage.reclaiming, 0, "{usage:?}");
    cache.shutdown().await.unwrap();
    store.shutdown().await.unwrap();
}

#[tokio::test]
async fn partial_blobs_count_what_is_present() {
    let source = MemStore::new();
    let data = data(1, 4 * MIB);
    let hash = source.add_slice(&data).temp_tag().await.unwrap().hash();
    // The first MiB and the last chunk, which proves the size.
    let ranges = ChunkRanges::bytes(..MIB) | ChunkRanges::last_chunk();
    let bao = source
        .export_bao(hash, ranges.clone())
        .bao_to_vec()
        .await
        .unwrap();

    let store = MemStore::new();
    let cache = BlobCache::new(store.clone(), config(FILL)).await.unwrap();
    let protection = cache.temp_protect(hash).await.unwrap();
    store.import_bao_bytes(hash, ranges, bao).await.unwrap();
    cache.touch(hash, None).await.unwrap();
    drop(protection);
    let usage = cache.evict().await.unwrap();
    // The present bytes and the outboard of the whole blob, 16 KiB.
    assert!(
        (MIB + 16 * 1024..MIB + 64 * 1024).contains(&usage.cached),
        "{usage:?}"
    );
    cache.shutdown().await.unwrap();
    store.shutdown().await.unwrap();
    source.shutdown().await.unwrap();
}

#[tokio::test]
async fn tagged_reports_what_each_tag_keeps() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    // Tagged before the content is in the store, as a download to keep does.
    let hash = Hash::new(data(1, MIB));
    tag(&cache, "offline/site", HashAndFormat::raw(hash)).await;
    let tagged = cache.tagged().await.unwrap();
    assert_eq!(tagged.len(), 1);
    assert!(!tagged[0].complete);
    assert_eq!(tagged[0].bytes, 0);

    put(&cache, data(1, MIB)).await;
    wait_for_gc(&cache).await;
    assert!(has(&cache, hash).await);
    let tagged = cache.tagged().await.unwrap();
    assert!(tagged[0].complete);
    assert_eq!(tagged[0].bytes, MIB);
    let usage = cache.evict().await.unwrap();
    assert!(usage.tagged >= MIB, "{usage:?}");
    assert_eq!(usage.cached, 0, "{usage:?}");

    untag(&cache, "offline/site").await;
    wait_gone(&cache, hash).await;
    close(&cache).await;
}

/// Plan P4: blobs that only an old version of a tag kept are reclaiming.
#[tokio::test]
async fn blobs_a_moved_tag_left_count_as_reclaiming() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    let old = add_tagged(&cache, 1).await;
    let usage = cache.evict().await.unwrap();
    assert!(usage.tagged >= MIB, "{usage:?}");

    // Same size, so the tagged total does not change.
    let new = Hash::new(data(2, MIB));
    let protection = cache.temp_protect(new).await.unwrap();
    put(&cache, data(2, MIB)).await;
    tag(&cache, "tag-1", HashAndFormat::raw(new)).await;
    drop(protection);
    let usage = cache.evict().await.unwrap();
    assert!(usage.reclaiming >= MIB, "{usage:?}");
    assert!(usage.tagged >= MIB, "{usage:?}");
    assert_eq!(usage.cached, 0, "{usage:?}");

    // Collection runs, and the count goes back to zero.
    wait_gone(&cache, old).await;
    wait_for_gc(&cache).await;
    let usage = cache.evict().await.unwrap();
    assert_eq!(usage.reclaiming, 0, "{usage:?}");
    close(&cache).await;
}

#[tokio::test]
async fn forget_drops_the_entries_in_no_other_group() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    let tagged = add_in(&cache, 1, MIB, "a").await;
    let plain = add_in(&cache, 2, MIB, "a").await;
    let shared = add_in(&cache, 3, MIB, "a").await;
    let other = add_in(&cache, 4, MIB, "b").await;
    cache.touch(shared, Some("b")).await.unwrap();
    tag(&cache, "keep", HashAndFormat::raw(tagged)).await;
    assert_eq!(cache.evict().await.unwrap().entries, 4);

    let bytes = cache.forget("a").await.unwrap();
    // Only the plain blob counted: the tagged one never did.
    assert!((MIB..2 * MIB).contains(&bytes), "{bytes}");
    assert_eq!(cache.usage().entries, 2);
    wait_gone(&cache, plain).await;
    wait_for_gc(&cache).await;
    for hash in [tagged, shared, other] {
        assert!(has(&cache, hash).await);
    }
    assert_eq!(cache.forget("a").await.unwrap(), 0);
    close(&cache).await;
}

#[tokio::test]
async fn an_entry_of_a_blob_not_in_the_store_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    wait_for_first_pass(&cache).await;
    cache.touch(Hash::new(b"never stored"), None).await.unwrap();
    let fetching = Hash::new(b"being fetched");
    let protection = cache.temp_protect(fetching).await.unwrap();
    cache.touch(fetching, None).await.unwrap();
    // One pass that finds a blob missing is not enough.
    assert_eq!(cache.evict().await.unwrap().entries, 2);
    drop(protection);
    assert_eq!(cache.evict().await.unwrap().entries, 1);
    assert_eq!(cache.evict().await.unwrap().entries, 0);
    close(&cache).await;
}

/// Review B3: a blob whose first fetch ends between two passes keeps its entry.
#[tokio::test]
async fn a_blob_fetched_after_a_pass_found_it_missing_keeps_its_entry() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    wait_for_first_pass(&cache).await;
    let bytes = data(1, MIB);
    let hash = Hash::new(&bytes);
    // A read touches the blob before its first bytes arrive.
    cache.touch(hash, Some("site")).await.unwrap();
    assert_eq!(cache.evict().await.unwrap().entries, 1);
    // The fetch completes, and the read's protection ends.
    put(&cache, bytes).await;
    assert_eq!(cache.evict().await.unwrap().entries, 1);
    assert_eq!(cache.evict().await.unwrap().entries, 1);
    wait_for_gc(&cache).await;
    assert!(has(&cache, hash).await);
    close(&cache).await;
}

#[tokio::test]
async fn shutdown_twice_is_fine() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    cache.shutdown().await.unwrap();
    close(&cache).await;
}

/// Adds blobs `0..5` used twice, then blobs `5..10` used once, 1 MiB each.
///
/// The blobs used twice are the oldest.
async fn add_used_twice_then_once(cache: &BlobCache) -> Vec<Hash> {
    let mut blobs = Vec::new();
    for seed in 0..5 {
        let hash = add(cache, seed).await;
        cache.touch(hash, None).await.unwrap();
        blobs.push(hash);
    }
    for seed in 5..10 {
        blobs.push(add(cache, seed).await);
    }
    blobs
}

#[tokio::test]
async fn blobs_used_once_go_before_blobs_used_again() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(FILL)).await;
    let blobs = add_used_twice_then_once(&cache).await;

    // Down to 7 MiB: three or four of the blobs used once go, the oldest
    // first. Each blob takes a little more than 1 MiB on disk.
    cache.set_max_bytes(10 * MIB);
    cache.evict().await.unwrap();
    wait_gone(&cache, blobs[5]).await;
    wait_for_gc(&cache).await;
    for hash in &blobs[..5] {
        assert!(has(&cache, *hash).await);
    }
    assert!(!has(&cache, blobs[7]).await);
    assert!(has(&cache, blobs[9]).await);
    close(&cache).await;
}

#[tokio::test]
async fn a_probation_share_of_one_evicts_least_recently_used_first() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(FILL).with_probation_share(1.0);
    let cache = open(dir.path(), config).await;
    let blobs = add_used_twice_then_once(&cache).await;

    cache.set_max_bytes(10 * MIB);
    cache.evict().await.unwrap();
    wait_gone(&cache, blobs[0]).await;
    wait_for_gc(&cache).await;
    assert!(!has(&cache, blobs[2]).await);
    for hash in &blobs[4..] {
        assert!(has(&cache, *hash).await);
    }
    close(&cache).await;
}

#[tokio::test]
async fn use_counts_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(FILL)).await;
    let blobs = add_used_twice_then_once(&cache).await;
    close(&cache).await;
    drop(cache);

    let cache = open(dir.path(), config(10 * MIB)).await;
    cache.evict().await.unwrap();
    wait_gone(&cache, blobs[5]).await;
    wait_for_gc(&cache).await;
    assert!(has(&cache, blobs[0]).await);
    close(&cache).await;
}

#[tokio::test]
async fn stats_count_reads_evictions_and_refetches() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(FILL)).await;
    assert_eq!(cache.stats(), Stats::default());
    cache.record_hit(100);
    cache.record_hit(50);
    cache.record_miss(1000);
    let mut blobs = Vec::new();
    for seed in 0..10 {
        blobs.push(add(&cache, seed).await);
    }
    cache.set_max_bytes(10 * MIB);
    cache.evict().await.unwrap();
    let stats = cache.stats();
    assert_eq!((stats.hits, stats.hit_bytes), (2, 150));
    assert_eq!((stats.misses, stats.miss_bytes), (1, 1000));
    // Each blob takes a little more than 1 MiB on disk.
    assert!((3..=4).contains(&stats.evicted), "{stats:?}");
    assert!(stats.evicted_bytes >= stats.evicted * MIB, "{stats:?}");
    assert_eq!(stats.refetched, 0);

    // The oldest blob was evicted, and is used again.
    cache.touch(blobs[0], None).await.unwrap();
    cache.touch(blobs[0], None).await.unwrap();
    assert_eq!(cache.stats().refetched, 1);
    close(&cache).await;
}

#[tokio::test]
async fn groups_report_their_entries_and_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(64 * MIB)).await;
    add_in(&cache, 1, MIB, "a").await;
    add_in(&cache, 2, MIB, "a").await;
    add_in(&cache, 3, MIB, "b").await;
    cache.evict().await.unwrap();
    let groups = cache.groups();
    let summary: Vec<(&str, usize)> = groups
        .iter()
        .map(|group| (group.name.as_str(), group.entries))
        .collect();
    assert_eq!(summary, vec![("b", 1), ("a", 2)]);
    assert!(groups[1].bytes >= 2 * MIB, "{groups:?}");
    assert!(groups[0].last_used >= groups[1].last_used);
    close(&cache).await;
    drop(cache);

    // Sizes are measured again by the first pass.
    let cache = open(dir.path(), config(64 * MIB)).await;
    cache.evict().await.unwrap();
    assert_eq!(cache.groups(), groups);
    cache.clear().await.unwrap();
    assert!(cache.groups().is_empty());
    close(&cache).await;
    drop(cache);

    let cache = open(dir.path(), config(64 * MIB)).await;
    assert!(cache.groups().is_empty());
    close(&cache).await;
}

#[tokio::test]
async fn a_group_goes_with_its_last_entry() {
    let dir = tempfile::tempdir().unwrap();
    let cache = open(dir.path(), config(FILL)).await;
    add_in(&cache, 1, MIB, "old").await;
    for seed in 2..5 {
        add_in(&cache, seed, MIB, "new").await;
    }
    // Down to 2.8 MiB: the blob of "old" and one of "new" go.
    cache.set_max_bytes(4 * MIB);
    cache.evict().await.unwrap();
    cache.evict().await.unwrap();
    let names: Vec<String> = cache.groups().into_iter().map(|group| group.name).collect();
    assert_eq!(names, vec!["new".to_owned()]);
    close(&cache).await;
    drop(cache);

    // The name is gone from disk too.
    let cache = open(dir.path(), config(64 * MIB)).await;
    let names: Vec<String> = cache.groups().into_iter().map(|group| group.name).collect();
    assert_eq!(names, vec!["new".to_owned()]);
    close(&cache).await;
}
