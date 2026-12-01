# iroh-blobs-cache

A size-bounded, least-recently-used cache over an
[iroh-blobs](https://github.com/n0-computer/iroh-blobs) store.

```rust
// Any store works. Turn its garbage collection on: it deletes what the
// cache evicts.
let mut options = Options::new(&dir);
options.gc = Some(GcConfig { interval: Duration::from_secs(30), add_protected: None });
let store = FsStore::load_with_opts(dir.join("blobs.db"), options).await?;
let config = CacheConfig::new(512 * 1024 * 1024)
    .with_store_dir(&dir)
    .with_state_dir(&dir);
let cache = BlobCache::new(store.clone(), config).await?;

// While fetching into the store and reading: an iroh-blobs temp tag keeps the
// blob from garbage collection and eviction.
let temp_tag = store.tags().temp_tag(HashAndFormat::raw(hash)).await?;
store.remote().fetch(connection, hash).complete().await?;
// Records the use in a group: the blob is cached from now on.
cache.touch(hash, Some("example.org")).await?;
drop(temp_tag);

// Never evicted, and not counted. A hash sequence tag keeps its blobs too.
store.tags().set("offline/my-site", HashAndFormat::hash_seq(root)).await?;
```

## Design

The cache counts and evicts only what it can free. An entry of a blob that
something else also keeps is never counted or evicted, since its eviction
frees nothing. Garbage collection deletes everything that nothing keeps.

- An entry is a blob that was touched. It has a raw tag in the store per
  group: `<prefix><group>/<hash>`, or `<prefix><hash>` without a group. The
  prefix is `cache/` by default. `%` and `/` in group names are escaped. The
  tags keep the entry from garbage collection, and decide what is in the
  cache. On start and every 5 minutes, the entries are compared with the
  tags.
- Every other named tag keeps its content, and so does every temp tag, of
  any scope. A hash sequence keeps its children too. An eviction pass lists
  both kinds of tag once.
- Caches can share a store with different prefixes, such as `cache/` and
  `media/`. Each counts the other's tags as named tags. A prefix is one name
  and a `/`, so no prefix is the start of another. The cache owns every tag
  under its prefix, and deletes the ones it did not set.
- Tag changes are queued with the change to the entries, under one lock and
  without an await, and applied in order. A dropped future leaves them
  queued for the next pass.
- Above 95% of the limit, entries go until the cached bytes are at 85%.
  Entries used once go first while they take more than 10% of the limit
  (`probation_share`), as in SLRU and S3-FIFO. Then the least recently used
  go. One visit to a large site thus does not push out what is used again.
  A use counts only a minute (`use_gap`) after the last one, so that the
  range requests of one read count once.
- Readers keep a blob with a temp tag while they fetch and read it. A
  download fetched under one and never touched is not counted, and goes
  with the next garbage collection after the temp tag. `admits(size)` tells
  a reader not to touch a blob larger than an eighth of the limit
  (`max_entry_share`, as in Chromium), or anything while less than half of
  `min_free_bytes` is free on disk (as `bstop` in cachefilesd). iroh-blobs garbage
  collection lists the temp tags before the named tags. A temp tag taken
  between the two lists, of a blob whose membership tag is already gone,
  does not keep it. The fix belongs in iroh-blobs.
- The cached bytes are what the store reports for the entries: the bytes
  present, and the outboard. Each entry counts at least 4 KiB
  (`min_entry_bytes`): small blobs live in `blobs.db` with their tags, at
  about 3 KiB each, and that file never shrinks. Tagged content, including the children of hash
  sequence tags, is measured too, and not counted. With `store_dir`,
  `blobs.db` counts as overhead, and the limit keeps `min_free_bytes` of the
  disk free.
- iroh-blobs cannot run garbage collection on demand
  ([#235](https://github.com/n0-computer/iroh-blobs/issues/235)). Evicted
  bytes count as reclaiming until the store no longer has them. A warning
  comes if they stay for 10 minutes: then garbage collection is off.
- With `state_dir`, the last use and use count of each entry are saved to
  `cache-state` every `save_interval` and on `shutdown`. An entry without a
  saved use, most likely added after the last save, gets the time of that
  save (or of the start, without a file) as its last use, on probation.
- `stats()` counts hits, misses, evictions, refetches of the last 4096
  evicted blobs, and eviction passes by cause: the limit, or low free disk
  space. Readers report hits and misses.

## License

This project is licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](../LICENSE-APACHE) or
  https://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](../LICENSE-MIT) or
  https://opensource.org/licenses/MIT)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.
