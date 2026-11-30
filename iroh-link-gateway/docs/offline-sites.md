# Sites available offline

A user can make a site available offline: all of its content stays in the
store, outside the cache limit, and the site works without a network. The
gateway does this with iroh-blobs tags. The cache never counts or evicts
tagged content (see [store-cache.md](store-cache.md)).

## Sites and groups

A site is what one browser origin of the gateway serves:

- `Site::Content(hash)`, served on `<z32>.blake3.localhost`: a blob or a
  collection.
- `Site::Name(key)`, served on `<z32>.pkarr.localhost`: a Pkarr name whose
  record points at content.

The host label, `<z32>.blake3` or `<z32>.pkarr`, is also the site's group in
the cache. Every blob served for the site is touched in that group, so
`forget(&site)` removes the cache entries of exactly the blobs whose last
use was for this site. The `/blake3/<z32>` and `/pkarr/<z32>` paths use the
same label as the subdomain.

A `?download` response temp-protects its blob and does not touch it. The
blob counts nowhere, and garbage collection deletes what the download
fetched once the response ends.

## Tags

| Tag | Content | Set when |
| --- | --- | --- |
| `offline/<label>` | what the site is served from offline | a save is complete |
| `offline-next/<label>` | what is being saved | a save starts |
| `offline-record/<key>` | the record that points at `offline/` | a name's save is complete |
| `pkarr/<key>` | the newest record any lookup found | a lookup finds a newer record |

A collection is tagged as a hash sequence, so its tag keeps the name list
and every file too.

## Saving

`set_offline(&site, true)` does the first step and returns:

1. For a name, look the name up. The lookup waits for the network, and uses
   the newest stored record if it fails.
2. Find out whether the root is a collection. The store answers if it has
   the root and the name list. Otherwise a provider is asked, and the root
   and name list are stored.
3. Tag the content `offline-next/<label>`.

A background task then fetches the rest, and renames `offline-next/<label>`
to `offline/<label>` in one step once all of it is in the store. For a name,
it also stores the record as `offline-record/<key>`.

From the first step on, the content is tagged. It does not count against the
cache limit, so a save larger than the limit does not push cached content
out. A save that fails, or stops with the process, keeps what it fetched.
It continues when the gateway starts again, and when it gets a resolver.

At most one save runs per site. `watch_site` reports its progress.

## Names that move

A name available offline has two records in the store: `pkarr/<key>`, the
newest one seen, and `offline-record/<key>`, the one its offline content
belongs to.

- **Online**, the newest record wins, as without a cache.
- **Offline**, or when the lookup takes longer than 3 seconds, the newest of
  the two records whose content is complete in the store answers. A newer
  record whose content was never saved does not break the site.
- **With automatic updates on** (the default), a lookup that finds a record
  newer than `offline-record/<key>` starts a save of its content. The old
  content stays under `offline/<label>` until the new one is complete, so the
  site works offline throughout. A record that moves to the same content
  only replaces `offline-record/<key>`.
- **With automatic updates off**, for example on a metered network,
  `set_offline(&site, true)` on a site that is on already checks for a newer
  record and saves it.

Old versions are not kept. Once the update is complete, the blobs that only
the old version used lose their tag, and garbage collection deletes them.

## Removing

- `set_offline(&site, false)` stops a save and removes the `offline/`,
  `offline-next/` and `offline-record/` tags. Blobs served for the site stay
  cached. The rest is deleted by garbage collection.
- `forget(&site)` does the same, removes the site's cache entries, and for a
  name its `pkarr/<key>` record.
- `clear()` removes every cache entry, and the `pkarr/<key>` records of names
  that are not available offline. Sites available offline stay.

## Records and lookups

- Lookups of the same key share one task, owned by the gateway.
- A record is written only if it is newer than the stored one. The compare
  and the write run under one lock, so two lookups that finish together
  cannot roll a name back.
