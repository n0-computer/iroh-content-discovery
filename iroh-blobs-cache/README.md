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

// While fetching into the store and reading: keeps the blob from garbage
// collection and eviction.
let protection = cache.temp_protect(hash).await?;
store.remote().fetch(connection, hash).complete().await?;
// Records the use in a group: the blob is cached from now on.
cache.touch(hash, Some("example.org")).await?;
drop(protection);

// Never evicted, and not counted. A hash sequence tag keeps its blobs too.
store.tags().set("offline/my-site", HashAndFormat::hash_seq(root)).await?;
```

The cache counts and evicts its entries. Content under another tag or a
temp protection is never counted or evicted. Garbage collection deletes
everything else.

- An entry is a blob that was touched. It has a raw tag in the store per
  group: `cache/<group>/<hash>`, or `cache/<hash>` without a group. The
  tags keep it from garbage collection, and decide what is in the cache.
- Above 90% of the limit, entries go until the cached bytes are at 70%,
  and the store's garbage collection deletes them. Entries used once go
  first while they take more than 10% of the limit (`probation_share`).
  Then the least recently used go.
- A temp protection holds an iroh-blobs temp tag. A download fetched under
  one and never touched is not counted, and goes with the first garbage
  collection after the protection.
- The cached bytes are what the store reports for the entries: the bytes
  present and the outboard. With `store_dir`, the store's database counts
  as overhead, and the limit keeps `min_free_bytes` of the disk free.
- iroh-blobs cannot run garbage collection on demand
  ([#235](https://github.com/n0-computer/iroh-blobs/issues/235)). Evicted
  bytes count as reclaiming until the store no longer has them.
- With `state_dir`, the order of use is saved to the file `cache-state`
  every `save_interval` and on `shutdown`. Without it, or if the file is
  lost, entries without a saved use count as the oldest.
- `groups()` lists the groups with their entries, bytes, and last use.
  `forget(group)` removes a group's tags, and `clear()` removes all.
- `stats()` counts hits, misses, evictions, and refetches of evicted blobs.
  Readers report hits and misses with `record_hit` and `record_miss`.

See [the design notes](https://github.com/n0-computer/iroh-content-discovery/blob/main/iroh-link-gateway/docs/store-cache.md)
for the reasoning, measurements, and how [decdn](https://github.com/decdn/decdn)
does the same.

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
