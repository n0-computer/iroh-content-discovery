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

[`iroh-blobs-cache`](../../iroh-blobs-cache) implements the cache. The
gateway uses it as follows: it touches every blob it stores or serves, with
the site as the group. It also temp-protects a blob while it fetches or
serves it, and tags content that the user keeps offline.

### Terms

One rule covers the whole design. The cache counts and evicts its entries.
Content under a tag or a temp protection is never counted or evicted.
Garbage collection deletes everything else.

| Term | Meaning | Counts against the limit | Evicted |
| --- | --- | --- | --- |
| entry | a blob the cache tracks, in `cache.redb` | yes | used once first, then least recently used |
| group | a label on entries, such as the site | | |
| tag | an iroh-blobs named tag, set through the store | no | never |
| temp protection | in memory, while a fetch or response runs | no | never while held |
| untracked | in the store with none of the above | no | GC deletes it |
| reclaiming | released by eviction, not deleted by GC yet | no | being deleted |
| overhead | `blobs.db` and `cache.redb` | no, bounded by free disk | no |

A download that should not stay is fetched under a temp protection and never
touched. It is untracked once the response ends, and the next GC deletes it.

### Unit: one blob

- An entry covers one blob: a file, a collection root, or a name list.
- Collections are not entries as a whole, so a site's large file can be
  evicted on its own. A page that misses a file fetches it again.
- Per-root eviction would keep sites whole. But one large video would then
  push out everything else of its site.

### State: `cache.redb`, not tags

- The entries live in memory and in a redb database next to the store:
  `entries` (hash to last use, use count, group id, bytes, inline bytes),
  `groups` (id to name), and `meta` (schema version).
- A use changes memory only. A write every 5 seconds commits the changed
  entries without an fsync. Every `save_interval` (5 minutes) and on
  shutdown, a commit makes them durable. A crash loses the uses since the
  last durable commit. It never loses tags.
- Earlier versions kept a raw tag `cache/<hash>` per blob and a `recency`
  file. On the first load, both move into `cache.redb` and are then deleted.
- If `cache.redb` cannot be read or has another schema, it is replaced. Every
  blob in the store then becomes an entry, as the oldest, so the next GC does
  not delete the cache.

### Protection from GC: `add_protected`

- The cache owns the store and its GC. It sets `GcConfig::add_protected` to
  a callback that adds every entry and every temp protection to the live set.
  iroh-blobs calls it after the mark phase, right before the sweep.
- Membership and protection are the same set in memory. A dropped future
  cannot leave a blob with a tag but no entry, or the reverse. Eviction
  removes an entry and checks for temp protection under one lock, without an
  await.
- A temp protection taken before the callback runs keeps its blob, whatever
  order the tags change in.
- A blob whose entry goes is kept through the GC run under way, and goes
  with the next. The mark phase lists the tags before the callback runs. A
  tag set on a cached blob after that listing, while eviction or `clear`
  removes its entry, would otherwise not keep it. The next run lists the
  tags again. The cost is one more GC interval before the space comes back.
- The callback aborts the GC run while the entries are not loaded yet, or if
  the cache is gone. A sweep without the entries would delete the cache.

### Accounting

- **Cached bytes** are what evicting the entries frees. A pass walks
  `data/` and groups the files by hash. An entry with files counts their
  allocated blocks. Partial blobs are sparse, so this is what they take, not
  their length. A complete blob without an `.obao4` file has its outboard in
  `blobs.db`, and the computed outboard size counts too. An entry without
  files is stored in `blobs.db`. Its size comes from one `status` call, and
  it is kept, since a complete blob does not change.
- **Tagged bytes** are measured the same way, for the roots of all named tags
  and the children of hash sequence tags. A pass lists the tags and measures
  them again when the set changed. While tagged content is incomplete, it
  also measures them every minute and before any pass that would evict.
  This keeps the entries of content that a keep is still fetching from being
  evicted as cache.
- **Temp-protected bytes** are reported, and do not count.
- **Reclaiming bytes** are those of evicted entries and of blobs that left
  the tagged set. A blob stops counting once a second GC sweep started
  after its release and its files are gone, or after a third sweep. The cache sees a
  sweep start through the callback, not through a timer guess. If no sweep
  comes for three intervals, a warning says so: the iroh-blobs GC loop stops
  for good at its first error.
- **Overhead** is the size of `blobs.db` and `cache.redb`. `blobs.db` never
  shrinks. Freed pages are reused, so evicting a small blob makes room for
  the next one.

### Eviction

- A pass runs at most once a second after a use, and every 10 seconds
  otherwise. When the walk takes long, passes come further apart, so that
  the walk takes at most a tenth of the time.
- Above 90% of the limit, a pass removes entries until the cached bytes are
  at 70%. It removes entries only, so the target can always be reached.
- The order has two segments, as in SLRU, 2Q and S3-FIFO. An entry used
  once is on probation. A second use moves it to the main segment. While
  the entries on probation take more than `probation_share` of the limit
  (10% by default), the least recently used of them go first. Then the
  main segment goes, least recently used first, and then the rest of
  probation.
- So one visit to a large site, or a list that loads many thumbnails, does
  not push out the sites used every day. Probation at 10% still gives a new
  blob some time for its second use.
- The use count is part of the entry in `cache.redb`, so it survives a
  restart. Every touch counts, up to 255. The gateway touches a blob once
  per response, so a video that a browser reads in many ranges leaves
  probation at once. That costs little: it is then an ordinary LRU entry.
- `probation_share` 1.0 turns the segments off: eviction is then least
  recently used first.
- The wide gap leaves room for the GC interval (30 seconds), since GC cannot
  be started on demand.
- Uses have a logical clock: each use gets a time at least one millisecond
  after the last. Uses within one millisecond keep their order, and so do
  uses after the wall clock steps back.

### Limit

- Configurable. The command line defaults to 1 GiB (`--store-max-mib`).
- The limit drops to keep at least 1 GiB of the disk free. The cache may use
  the free space above that, what it uses now, and what it is reclaiming.
  Tagged content and overhead take disk space, so they lower the limit
  through the free space.

### Groups

- A use can name a group. The entry keeps the group of its last use that
  named one. Group names are interned: `cache.redb` stores each name once,
  in `groups`, and an entry holds the id.
- `groups()` lists every group with its number of entries, their bytes as
  the last pass measured them, and the last use. Most recently used come
  first. The bytes include entries of tagged content, so a site that is
  available offline shows what it stores.
- A group goes once its last entry goes, at the latest with the next pass.
  Group names are a browsing history, so they stay no longer than the
  content.
- `forget(group)` removes the entries whose last use was in that group.
  Files that another group used since stay. `clear()` removes every entry
  and group. Both write durably before they return, since "remove site
  data" is a privacy action.

### Counters

`stats()` returns counters since the cache was loaded. They are not saved.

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
- In the gateway, the hook is `Fetcher::fill`. It already computes the
  chunks of a window that the store lacks. If none are missing, it calls
  `record_hit` with the window's length. After a fetch that worked, it
  calls `record_miss` with the window's length. The fetcher needs a clone
  of the `BlobCache` for that. The gateway does not report them yet.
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

Outside Unix, the walk counts the length of files, not their allocated
blocks. Partial blobs then count their full length until they are complete.

## Once this works

The offline caches in front of the gateway become redundant and can be
removed:
- The `cache.rs` of `iroh-link-embedded` on desktop, about 850 lines.
- The cache in Android's `GatewayClient`, about 450 lines.

They exist because the gateway kept nothing. Pkarr names still revalidate in
the browser through the gateway's ETags. Offline, the gateway answers from the
kept record and the store.
