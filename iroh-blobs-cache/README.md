# iroh-blobs-cache

A size-bounded, least-recently-used cache on an
[iroh-blobs](https://github.com/n0-computer/iroh-blobs) file store.

```rust
let cache = BlobCache::load(dir, CacheConfig::new(512 * 1024 * 1024)).await?;

// While fetching into the store and reading: keeps the blob from garbage
// collection and eviction.
let protection = cache.temp_protect(hash);
cache.store().remote().fetch(connection, hash).complete().await?;
// Records the use in a group: the blob is cached from now on.
cache.touch(hash, Some("example.org"));
drop(protection);

// Never evicted, and not counted. A hash sequence tag keeps its blobs too.
cache.store().tags().set("offline/my-site", HashAndFormat::hash_seq(root)).await?;
```

The cache counts and evicts its entries. Content under a tag or a temp
protection is never counted or evicted. Garbage collection deletes
everything else.

- An entry is a blob that was touched. Above 90% of the limit, entries go
  until the cached bytes are at 70%, and the store's garbage collection
  deletes them. Entries used once go first while they take more than
  10% of the limit (`probation_share`). Then the least recently used go.
- A download fetched under a temp protection and never touched is not
  counted, and goes with the first garbage collection after the protection.
- The cached bytes are what evicting the entries frees: allocated blocks of
  their files (partial blobs are sparse), and the size of blobs stored in
  the store's database. The database files are overhead outside the limit.
- The limit drops to keep `min_free_bytes` of the disk free.
- iroh-blobs cannot run garbage collection on demand
  ([#235](https://github.com/n0-computer/iroh-blobs/issues/235)). Evicted
  bytes count as reclaiming until a collection has deleted them.
- The entries live in `cache.redb` in the store directory. Uses are written
  every few seconds, and durably every `save_interval` and on `shutdown`.
- `groups()` lists the groups with their entries, bytes, and last use.
  `forget(group)` removes a group's entries, and `clear()` removes all.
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
