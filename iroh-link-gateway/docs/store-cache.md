# A size-bounded cache on the iroh-blobs store

The first draft of the gateway's store grew without bound. Bounding it needs
three things that iroh-blobs 0.105 does not give: a size, an order of use,
and a way to drop the least used content. Below are what iroh-blobs offers,
what we measured, what decdn does, and the design we built.

## What iroh-blobs gives us

- **Tags.** Named tags (`tags().set`, `list_prefix`, `delete_prefix`) map a
  name to a `HashAndFormat` and live in the store's redb database. A raw tag
  keeps one blob. A `HashSeq` tag also keeps every blob the sequence names.
- **Temp tags.** `blobs().batch().temp_tag(..)` or `tags().temp_tag(..)` keep
  content while the handle lives, and are not persisted.
- **Garbage collection.** `GcConfig { interval, add_protected }` in the
  `FsStore` options runs a mark-and-sweep every `interval`. The mark phase
  treats temp tags, named tags and the children of `HashSeq` roots as live,
  and so does anything the `add_protected` callback adds. Blobs written while
  a run is in progress are protected for that run. GC is off by default.
- **What is missing:**
  - There is no way to run GC now: `gc_run_once` is `pub` but in a private
    module, and `Blobs::delete` is `pub(crate)`. Space is reclaimed only
    on the timer. The issue is
    [iroh-blobs#235](https://github.com/n0-computer/iroh-blobs/issues/235),
    which is still open: the maintainers prefer frequent GC.
  - There is no access time and no size accounting.
  - There is no way to drop a byte range of a blob, only whole blobs.
- **Downloads take no temp tag.** `remote().execute_get` and `fetch` write
  without protection, so a partial blob whose download stalls through a
  whole GC run is swept. Callers must hold a temp tag. #236 only documented
  this.
- The bug where a child of a `HashSeq` root was swept when its root was
  already live (#317) is fixed in 0.105.

## Measured (0.105, ext4, GC every 2 s)

| State | Files | File length | Allocated | `blobs.db` |
| --- | --- | --- | --- | --- |
| 2 MiB of a 64 MiB blob | `.data`, `.obao4`, `.sizes4`, `.bitfield` | 34.2 MiB | 2.1 MiB | 1.0 MiB |
| the whole 64 MiB blob | `.data`, `.obao4` | 65.3 MiB | 64.3 MiB | 1.0 MiB |
| plus 5000 small blobs (inline, under 16 KiB) | the same | 80.3 MiB | 73.3 MiB | 16.1 MiB |
| all tags dropped, after GC | only `blobs.db` | 16.1 MiB | 9.1 MiB | 16.1 MiB |

- **Partial blobs are sparse files.** Their length says nothing. Count
  allocated blocks (`st_blocks`) or the bitfield's `total_bytes()`.
- **The outboard adds about 0.4%** of a blob's size (64 bytes per 16 KiB).
- **Blobs up to 16 KiB are inlined into `blobs.db`.** That file never
  shrinks: freed pages are reused, but the file keeps its peak size, and
  compaction is not exposed.
- **A blob was gone 1.5 s after its tag was dropped,** within one GC interval.

## Prior art: decdn

[decdn](https://github.com/decdn/decdn) runs a size-bounded LRU cache on
`FsStore` (`crates/cache`). The parts that matter here:

- **Units.** Each raw blob has one named tag, which only exists to protect it
  from GC. Eviction drops the tag, and the periodic GC reclaims the space.
  They use no hash sequences.
- **Recency.** Kept in memory (`Hash -> Instant`). After a restart every blob
  gets the same old time, so anything used since ranks newer.
- **Footprint.** The content size of complete blobs plus the bitfield bytes of
  partial ones, the latter cached for 30 s, because `observe()` on an idle
  partial blob syncs its files. Outboards and `blobs.db` are not counted. A
  `statvfs` check keeps a minimum of free disk space instead.
- **Loop.** Every second: above 90% of the limit, drop the least recently
  used tags (at most 16 per tick) until 80%. Bytes that were released but not
  yet reclaimed by GC (`pending_reclaim`) are subtracted, so the same
  headroom is not released twice while waiting for the sweep (GC every 300 s
  by default).
- **In use.** An in-memory refcount keeps blobs that are being fetched or
  served out of eviction. Pinned hashes are never evicted.
- **Their open problem** is the one in #235: space comes back only on the GC
  timer.

## Design

[`iroh-blobs-cache`](../../iroh-blobs-cache) implements the cache. It is a
layer over any iroh-blobs `Store`: the caller creates the store, a file
store or a memory store, and turns its garbage collection on. The cache
never builds the store and never sets its `GcConfig`. It uses iroh-blobs'
own means: named tags keep its entries, temp tags keep blobs in use, and the
store's status and bitfields give the sizes. It adds what iroh-blobs lacks:
an order of use, groups, eviction, and counters.

The gateway opens both with `open_cache(dir, config, gc_interval)`: a file
store in `dir` with garbage collection every `gc_interval`, and a cache with
its state in `dir`. The gateway binary uses `STORE_GC_INTERVAL`, 30 seconds. It touches every blob it stores or serves, temp-protects a blob
while it fetches or serves it, and tags content that is available offline.

### Terms

One rule covers the whole design. The cache counts and evicts its entries.
Content under another tag or a temp protection is never counted or evicted.
Garbage collection deletes everything else.

| Term | Meaning | Counts against the limit | Evicted |
| --- | --- | --- | --- |
| entry | a blob with a `cache/` tag | yes | used once first, then least recently used |
| group | a label on entries, such as the site | | |
| tag | any other iroh-blobs named tag, set through the store | no | never |
| temp protection | an iroh-blobs temp tag, while a fetch or response runs | no | never while held |
| untracked | in the store with none of the above | no | GC deletes it |
| reclaiming | left the cache, not deleted by GC yet | no | being deleted |
| overhead | `blobs.db` and `cache-state` | no, bounded by free disk | no |

A download that should not stay is fetched under a temp protection and never
touched. It is untracked once the response ends, and the next GC deletes it.

### Unit: one blob

- An entry covers one blob: a file, a collection root, or a name list.
- Collections are not entries as a whole, so a site's large file can be
  evicted on its own. A page that misses a file fetches it again.
- Per-root eviction would keep sites whole. But one large video would then
  push out everything else of its site.

### Membership: tags in the store

- An entry has one raw tag per group it was used in: `cache/<group>/<hash>`.
  A use without a group gives `cache/<hash>`, so the tags of earlier
  versions, which had that form, are entries without a group.
- `%` and `/` in a group name are escaped as `%25` and `%2F`, so that a
  group name never reads as another group or as a hash.
- The tags decide what is in the cache, and keep it from garbage
  collection. The store's GC needs nothing else from the cache, so no
  `add_protected` callback is set, and no sweep depends on the cache being
  loaded.
- A blob in two groups has two tags. GC deletes it only once both are gone.
  `forget(group)` deletes the group's tags with one `delete_prefix`, and
  `clear()` deletes every `cache/` tag.
- Tag changes are queued in memory together with the change to the
  entries, under one lock and without an await. A task then applies them in
  order, under an async lock. A change leaves the queue only once the store
  applied it. A dropped future or a failed write leaves it for the next
  pass. Every change can be applied twice.
- A new membership is added only while that lock is held, and `touch`
  returns once its tag is set. Thus a reader holds its temp protection until
  the tag keeps the blob, and a `forget` that runs at the same time cannot
  remove a tag that a touch is about to set.
- On start and every 5 minutes, the cache compares its entries with the
  tags. A tag without an entry becomes an entry with no known use, which
  goes first. An entry without a tag goes. A tag under `cache/` that the
  cache cannot read is deleted, since nothing else would ever remove it.

### State: a snapshot of the order, optional

- With membership and groups in tags, the only state left is the order:
  the last use and the number of uses of each entry. Losing it is
  harmless, since entries without a saved use go first. So it is a plain
  file in the state directory, not a database.
- The file `cache-state` holds a magic, a version byte, and the list of
  (hash, last use, uses) in postcard, about 41 bytes per entry. It is
  written as a whole to a temporary file, synced, and renamed over the old
  one, every `save_interval` (5 minutes), on shutdown, and after `forget`
  and `clear`. A crash loses the uses since the last save.
- A file that cannot be read or has another version is ignored with a
  warning. The entries then come from the tags, as the oldest.
- Sizes are not saved. The first pass after a start asks the store once for
  each entry. The last use per group is not saved either: after a restart,
  a group's last use is the last use of its newest entry in any group.
- Without a state directory, the order lives in memory only.

### Temp protection: iroh-blobs temp tags

- `temp_protect(hash)` takes a temp tag through the store's tags API, and
  counts the hash in memory. The temp tag keeps the blob from GC. The count
  keeps eviction off it, and keeps it out of the cached bytes.
- Take it before the fetch starts. iroh-blobs' `fetch` and `execute_get` take
  no temp tag themselves, so a partial blob without one is swept by the
  next GC.
- Known gap (review B2): GC lists the temp tags, then the named tags. A blob
  that eviction released, and that a reader protects between the two lists,
  is in neither, and GC deletes it while the response streams. The body
  then fails with "incomplete data in the store". The window is the GC mark
  phase, which grows with the number of tags. iroh-blobs has a TODO for it
  in `store/gc.rs`: list every temp tag that existed during the run. A fix
  in the cache is not possible: a named tag set after GC listed the tags is
  missed in the same way, and a refetch writes into the blob being swept.

### Accounting

- **Cached bytes** are what evicting the entries frees, as the store
  reports it. A complete blob counts its size and its outboard: 64 bytes
  per 16 KiB. Its size comes from one `status` call, and is kept, since a
  complete blob does not change. A partial blob counts the bytes its
  bitfield says are present, and the outboard of its whole size. It is
  measured again every pass until it is complete.
- These are logical bytes. On disk, partial blobs are sparse files and
  small blobs live in `blobs.db`, so the disk use differs a little. The
  limit is for logical bytes.
- **Tagged bytes** are measured the same way, for the roots of all other
  named tags and the children of hash sequence tags. A pass measures them
  when the set of roots changed, and on every pass while any of it is
  incomplete. Blobs that were complete are not asked for again. This keeps
  the entries of content that is still being saved for offline use from
  being evicted as cache.
- **Temp-protected bytes** are reported, and do not count.
- **Reclaiming bytes** are those of evicted entries and of blobs that left
  the tagged set. A pass asks the store for each of them, and stops counting
  a blob once the store no longer has it. If an evicted blob is still there
  after 10 minutes, a warning asks whether GC is on: the iroh-blobs GC loop
  stops for good at its first error, and without GC the space never comes
  back.
- **Overhead** is the size of `blobs.db` and `cache-state`, if their
  directories are configured. `blobs.db` never shrinks. Freed pages are
  reused, so evicting a small blob makes room for the next one.

### Eviction

- A pass runs at most once a second after a use, and every 10 seconds
  otherwise. When a pass takes long, passes come further apart, so that
  they take at most a tenth of the time.
- Above 90% of the limit, a pass removes entries until the cached bytes are
  at 70%. It removes entries only, so the target can always be reached.
  Their tags go right after, and GC deletes the blobs with its next run.
- The wide gap leaves room for the GC interval, since GC cannot be started
  on demand.
- The order has two segments, as in SLRU, 2Q and S3-FIFO. An entry used
  once is on probation. A second use moves it to the main segment. While
  the entries on probation take more than `probation_share` of the limit
  (10% by default), the least recently used of them go first. Then the
  main segment goes, least recently used first, and then the rest of
  probation.
- So one visit to a large site, or a list that loads many thumbnails, does
  not push out the sites used every day. Probation at 10% still gives a new
  blob some time for its second use.
- The use count is saved with the order, so it survives a restart. Every touch counts, up to 255. The gateway touches a blob once
  per response, so a video that a browser reads in many ranges leaves
  probation at once. That costs little: it is then an ordinary LRU entry.
- `probation_share` 1.0 turns the segments off: eviction is then least
  recently used first.
- Uses have a logical clock: each use gets a time at least one millisecond
  after the last. Uses within one millisecond keep their order, and so do
  uses after the wall clock steps back.

### Limit

- Configurable. The command line defaults to 1 GiB (`--store-max-mib`).
- With a store directory, the limit drops to keep at least 1 GiB of the
  disk free. The cache may use the free space above that, what it uses now,
  and what it is reclaiming. Tagged content and overhead take disk space, so
  they lower the limit through the free space.

### Groups

- A use can name a group. An entry is in every group it was used in, with a
  tag and a last use for each. A use without a group adds no group to an
  entry that has one. Group names live in the tags. In memory they are
  interned, and an entry holds the ids.
- `groups()` lists every group with its number of entries, their bytes as
  the last pass measured them, and the last use in that group. Most
  recently used come first. A blob in two groups counts in both. The bytes
  include entries of tagged content, so a site that is available offline
  shows what it stores.
- A group goes once its last entry goes, at the latest with the next pass.
  Group names are a browsing history, so they stay no longer than the
  content.
- `forget(group)` deletes the group's tags. Entries in no other group go.
  Files that another group used stay. `clear()` removes every entry and
  group. Both delete the tags and write durably before they return, since
  "remove site data" is a privacy action.

### Counters

`stats()` returns counters since the cache was created. They are not saved.

| Counter | Counted by |
| --- | --- |
| `hits`, `hit_bytes` | the reader, with `record_hit(bytes)` |
| `misses`, `miss_bytes` | the reader, with `record_miss(bytes)` |
| `evicted`, `evicted_bytes` | eviction passes, not `forget` or `clear` |
| `refetched` | a touch that adds an entry for a recently evicted blob |

- The cache does not see reads. A touch says that a blob was used, not
  whether its bytes were in the store. So readers report each read once.
  `record_hit` means every byte was in the store. `record_miss` means some
  were fetched. Both take the bytes of the whole read, so that
  `hit_bytes / (hit_bytes + miss_bytes)` is the byte hit ratio.
- In the gateway, the hook is `Fetcher::fill`. It computes the chunks of a
  window that the store lacks. If none are missing, it calls `record_hit`
  with the window's length. After a fetch that worked, it calls
  `record_miss` with the window's length. Downloads count too. The page
  `/debug/cache` shows the counters, the usage, and the groups.
- A refetch is a use of one of the last 4096 evicted blobs. The ring holds
  hashes only, 128 KiB, in memory. This is the ghost queue of S3-FIFO, used
  only to count. Many refetches mean the limit is too small, or the order
  is wrong for the load. `clear()` empties the ring.

### What stays out of reach

These need changes upstream:
- Reclaiming space right away (#235: a public `gc_run_once`, or a way to
  wake GC early).
- Shrinking `blobs.db`.
- Evicting part of a blob.

They only cost headroom.

### Platforms

Outside Unix, the overhead counts the length of the database files, not
their allocated blocks.

## Once this works

The offline caches in front of the gateway become redundant and can be
removed:
- The `cache.rs` of `iroh-link-embedded` on desktop, about 850 lines.
- The cache in Android's `GatewayClient`, about 450 lines.

They exist because the gateway kept nothing. Pkarr names still revalidate in
the browser through the gateway's ETags. Offline, the gateway answers from the
kept record and the store.
