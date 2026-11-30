//! The gateway's cache: an iroh-blobs store behind the gateway.
//!
//! An [`iroh_blobs_cache::BlobCache`] bounds its size. With a cache, verified
//! content is stored: requests are served from the store, and only chunks it
//! lacks are fetched from a provider, Bao-verified into the store on the way.
//! Content that is fully in the store needs no provider, so it works offline
//! and survives restarts. The newest verified Pkarr record of each name is
//! stored as well, as a blob under a `pkarr/<key>` tag, and used when a lookup
//! fails or finds an older one.
//!
//! The store is keyed by hash, not URL, so the same file under different
//! names or hosts is stored once, and a transfer that broke off continues
//! where it stopped: the store knows which chunks it has.
//!
//! Every blob the gateway serves for a site is recorded as used, with the
//! site's host label as its group, so the cache evicts the least recently
//! used ones once it is over its limit. Downloads are not recorded: garbage
//! collection deletes them once the response is done. Fetches and responses
//! temp-protect their blob, so garbage collection cannot delete a partial
//! download.

use std::{ops::Range, sync::Arc};

use axum::http::StatusCode;
use bytes::Bytes;
use iroh::endpoint::Connection;
use iroh_blobs::{
    BlobFormat, Hash, HashAndFormat,
    api::{Store, proto::ExportRangesItem, remote::GetProgressItem},
    format::collection::Collection,
    hashseq::HashSeq,
    protocol::GetRequest,
};
use iroh_blobs_cache::BlobCache;
use iroh_mainline_endpoint_discovery::{decode_signed_packet, encode_signed_packet};
use n0_future::{Stream, StreamExt};
use tracing::{debug, warn};

use crate::{
    Gateway, HttpError, MAX_COLLECTION_ROOT_BYTES, READ_TIMEOUT, Site, SiteError, chunks_for,
    site::{fetch_failed, store_failed as site_store_failed},
};

/// Bytes fetched and served in the first step of a read.
///
/// Small, so that a request for missing data gets its first bytes after a
/// short fetch rather than after a whole [`MAX_WINDOW`].
const FIRST_WINDOW: u64 = 256 * 1024;
/// Largest number of bytes fetched and served in one step.
///
/// Windows double from [`FIRST_WINDOW`] up to this size. A large file thus
/// streams while it arrives, with few round trips to the provider.
const MAX_WINDOW: u64 = 4 * 1024 * 1024;

/// The gateway's cache.
#[derive(Clone)]
pub(crate) struct Local {
    cache: BlobCache,
    /// Lets one record write of a name at a time compare and write.
    ///
    /// Two lookups that write at once could otherwise roll a name back.
    records: Arc<tokio::sync::Mutex<()>>,
}

/// Why a blob is read.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Use<'a> {
    /// For a site, named by its host label: the blob is cached.
    Site(&'a str),
    /// For a download: the blob is fetched, served, and then left to
    /// garbage collection.
    Download,
}

/// What the store knows about a root.
#[derive(Debug)]
pub(crate) enum Stored {
    /// A collection whose root and name list are in the store.
    Collection {
        /// The collection.
        collection: Collection,
        /// The hash of its name list.
        names: Hash,
    },
    /// A blob that is no collection.
    Raw,
    /// The store cannot tell: the root is missing or incomplete, or it
    /// parses as a hash sequence whose name list is missing.
    Unknown,
}

impl Local {
    pub(crate) fn new(cache: BlobCache) -> Self {
        Self {
            cache,
            records: Arc::default(),
        }
    }

    pub(crate) fn cache(&self) -> &BlobCache {
        &self.cache
    }

    pub(crate) fn store(&self) -> &Store {
        self.cache.store()
    }

    /// Records a use of `hash` in `group`, so the cache keeps it over older blobs.
    ///
    /// A failure only costs the order of eviction, so it is logged.
    async fn touch(&self, hash: Hash, group: Option<&str>) {
        if let Err(error) = self.cache.touch(hash, group).await {
            warn!(%error, %hash, ?group, "cannot record a use in the cache");
        }
    }

    /// Returns the verified size of `hash` if the store can prove it.
    pub(crate) async fn size(&self, hash: Hash) -> Option<u64> {
        self.store().observe(hash).await.ok()?.validated_size()
    }

    /// Returns the size and the first `limit` bytes of `hash`.
    ///
    /// Returns `None` unless the store has those bytes and can prove the size.
    pub(crate) async fn prefix(&self, hash: Hash, limit: u64) -> Option<(u64, Vec<u8>)> {
        let bitfield = self.store().observe(hash).await.ok()?;
        let size = bitfield.validated_size()?;
        let end = size.min(limit);
        if !bitfield.ranges.is_superset(&chunks_for(&(0..end))) {
            return None;
        }
        let prefix = self
            .store()
            .export_ranges(hash, 0..end)
            .concatenate()
            .await
            .ok()?;
        Some((size, prefix))
    }

    /// Returns what the store knows about the root `hash`.
    ///
    /// A root is raw if its size rules out a hash sequence, or if its name
    /// list is in the store and does not load as a collection. A root that
    /// parses as a hash sequence whose name list is missing is unknown, not
    /// raw: the provider may have the name list.
    pub(crate) async fn stored(&self, hash: Hash) -> Stored {
        let Ok(bitfield) = self.store().observe(hash).await else {
            return Stored::Unknown;
        };
        let Some(size) = bitfield.validated_size() else {
            return Stored::Unknown;
        };
        if !could_be_hash_seq(size) {
            return Stored::Raw;
        }
        if !bitfield.is_complete() {
            return Stored::Unknown;
        }
        let Ok(bytes) = self.store().get_bytes(hash).await else {
            return Stored::Unknown;
        };
        let Some(names) = HashSeq::new(bytes).and_then(|seq| seq.into_iter().next()) else {
            return Stored::Raw;
        };
        match self.store().observe(names).await {
            Ok(bitfield) if bitfield.is_complete() => {}
            _ => return Stored::Unknown,
        }
        match Collection::load(hash, self.store()).await {
            Ok(collection) => Stored::Collection { collection, names },
            Err(error) => {
                debug!(%hash, %error, "root and name list in the store are no collection");
                Stored::Raw
            }
        }
    }

    /// Returns the collection at `hash` if it is in the store, and records its use.
    pub(crate) async fn collection(&self, hash: Hash, group: Option<&str>) -> Stored {
        let stored = self.stored(hash).await;
        if let Stored::Collection { names, .. } = &stored {
            self.touch_collection(hash, *names, group).await;
        }
        stored
    }

    /// Returns whether all of the content `root` names is in the store.
    ///
    /// For a collection that is its root, its name list and all its files.
    pub(crate) async fn complete(&self, root: Hash) -> bool {
        let content = match self.stored(root).await {
            Stored::Collection { .. } => HashAndFormat::hash_seq(root),
            Stored::Raw => HashAndFormat::raw(root),
            Stored::Unknown => return false,
        };
        self.local_bytes(content)
            .await
            .is_ok_and(|(_, complete)| complete)
    }

    /// Returns the bytes of `content` in the store, and whether it is complete.
    pub(crate) async fn local_bytes(
        &self,
        content: HashAndFormat,
    ) -> Result<(u64, bool), SiteError> {
        let local = self
            .store()
            .remote()
            .local(content)
            .await
            .map_err(site_store_failed)?;
        Ok((local.local_bytes(), local.is_complete()))
    }

    /// Stores a collection read from a provider.
    ///
    /// Storing it again yields the same blobs, so the hash is checked: a
    /// collection that encodes differently is not stored. Its root and name
    /// list are cached like other blobs, without its files: those are
    /// cached as they are served, and evicted on their own.
    pub(crate) async fn keep_collection(
        &self,
        hash: Hash,
        names: Hash,
        collection: &Collection,
        group: Option<&str>,
    ) {
        match collection.clone().store(self.store()).await {
            Ok(tag) if tag.hash() == hash => self.touch_collection(hash, names, group).await,
            Ok(tag) => {
                debug!(%hash, stored = %tag.hash(), "collection encodes differently; not stored");
            }
            Err(error) => warn!(%error, %hash, "cannot store collection"),
        }
    }

    /// Records a use of the collection at `hash`: its root and its name list.
    ///
    /// Both are needed to load it from the store, so they age together.
    /// Otherwise the name list, used once, is evicted long before the root.
    pub(crate) async fn touch_collection(&self, hash: Hash, names: Hash, group: Option<&str>) {
        self.touch(hash, group).await;
        self.touch(names, group).await;
    }

    /// Opens `range` of `hash` for reading, fetching missing chunks into the store.
    ///
    /// The first window is in the store before this returns, so a request
    /// that cannot get it fails with a status instead of a body that stops
    /// short. Later windows are fetched while the body streams. See
    /// [`Fetcher::fill`] for which provider is asked. A read for a site
    /// records a use of the blob in the site's group. A download does not,
    /// so garbage collection deletes the blob after the response, unless it
    /// was cached or tagged before.
    pub(crate) async fn read(
        self,
        gateway: Gateway,
        root: Hash,
        hash: Hash,
        connection: Option<Connection>,
        range: Range<u64>,
        purpose: Use<'_>,
    ) -> Result<impl Stream<Item = std::io::Result<Bytes>> + Send + use<>, HttpError> {
        // Keeps a partial download through garbage collection, and the blob
        // out of eviction while it is read.
        let protection = self
            .cache
            .temp_protect(hash)
            .await
            .map_err(|error| store_failed("temp_protect", hash, error))?;
        if let Use::Site(group) = purpose {
            self.touch(hash, Some(group)).await;
        }
        let mut fetcher = Fetcher {
            cache: self.cache.clone(),
            gateway,
            root,
            hash,
            connection,
        };
        let mut windows = windows(range);
        let mut window = windows.next();
        if let Some(first) = &window {
            fetcher.fill(first).await?;
        }
        let store = self.store().clone();
        Ok(async_stream::try_stream! {
            let _protection = protection;
            while let Some(current) = window {
                let mut data = store.export_ranges(hash, current.clone()).stream();
                let mut offset = current.start;
                while let Some(item) = data.next().await {
                    match item {
                        ExportRangesItem::Size(_) => {}
                        ExportRangesItem::Data(leaf) => {
                            if leaf.offset != offset {
                                Err(std::io::Error::other("noncontiguous data in the store"))?;
                            }
                            offset += leaf.data.len() as u64;
                            yield leaf.data;
                        }
                        ExportRangesItem::Error(error) => Err(std::io::Error::other(error))?,
                    }
                }
                if offset != current.end {
                    Err(std::io::Error::other("incomplete data in the store"))?;
                }
                window = windows.next();
                if let Some(next) = &window {
                    fetcher.fill(next).await?;
                }
            }
        })
    }

    /// Stores `item` as the record of `key`, unless a newer one is stored.
    ///
    /// Returns the record stored afterwards: `item`, or the newer one.
    /// Sequence numbers only grow, so an older answer comes from stale nodes
    /// and must not roll the name back. The compare and the write run under
    /// one lock, so two lookups that finish at once cannot interleave.
    pub(crate) async fn keep_record(
        &self,
        key: &[u8; 32],
        item: &n0_mainline::MutableItem,
    ) -> n0_mainline::MutableItem {
        let _guard = self.records.lock().await;
        if let Some(kept) = self.record(&record_tag(key), key).await
            && kept.seq() >= item.seq()
        {
            if kept.seq() > item.seq() {
                debug!(
                    kept = kept.seq(),
                    found = item.seq(),
                    "Pkarr lookup found an older record than the stored one"
                );
            }
            return kept;
        }
        self.write_record(&record_tag(key), item).await;
        item.clone()
    }

    /// Stores `item` as a blob under the tag `tag`.
    pub(crate) async fn write_record(&self, tag: &str, item: &n0_mainline::MutableItem) {
        let Some(bytes) = encode_signed_packet(item) else {
            return;
        };
        // Awaiting `add_bytes` on its own would also create an `auto-` tag,
        // one per lookup, that nothing ever deletes.
        let result = self.store().add_bytes(bytes).with_named_tag(tag).await;
        if let Err(error) = result {
            warn!(%error, tag, "cannot store Pkarr record");
        }
    }

    /// Returns the Pkarr record of `key` under `tag`, checking its signature again.
    pub(crate) async fn record(
        &self,
        tag: &str,
        key: &[u8; 32],
    ) -> Option<n0_mainline::MutableItem> {
        let tag = self.store().tags().get(tag).await.ok()??;
        let bytes = self.store().get_bytes(tag.hash).await.ok()?;
        decode_signed_packet(&bytes).filter(|item| item.key() == key)
    }

    /// Fetches everything `content` lacks into the store.
    ///
    /// The caller protects `content` from garbage collection, with a tag.
    /// `progress` gets the bytes in the store and the total, if known.
    pub(crate) async fn fetch(
        &self,
        gateway: &Gateway,
        content: HashAndFormat,
        progress: &mut (dyn FnMut(u64, Option<u64>) + Send),
    ) -> Result<(), SiteError> {
        let local = self
            .store()
            .remote()
            .local(content)
            .await
            .map_err(site_store_failed)?;
        let start = local.local_bytes();
        if local.is_complete() {
            progress(start, Some(start));
            return Ok(());
        }
        let connection = gateway
            .connection(content.hash)
            .await
            .map_err(fetch_failed)?;
        let total = self.total(gateway, content, &connection).await;
        progress(start, total);
        debug!(?content, start, ?total, "fetching content for offline use");
        let fetch = self.store().remote().fetch(connection, content).stream();
        let mut fetch = std::pin::pin!(fetch);
        loop {
            let item = tokio::time::timeout(READ_TIMEOUT, fetch.next())
                .await
                .map_err(|elapsed| fetch_failed(HttpError::timeout(elapsed)))?;
            match item {
                Some(GetProgressItem::Progress(fetched)) => progress(start + fetched, total),
                Some(GetProgressItem::Done(_)) => break,
                Some(GetProgressItem::Error(error)) => {
                    return Err(fetch_failed(HttpError::upstream(error)));
                }
                None => {
                    return Err(fetch_failed(HttpError::upstream(
                        "fetch ended without a result",
                    )));
                }
            }
        }
        let (have, complete) = self.local_bytes(content).await?;
        progress(have, total.or(Some(have)));
        if complete {
            Ok(())
        } else {
            Err(fetch_failed(HttpError::upstream(
                "provider did not send all of the content",
            )))
        }
    }

    /// Returns the size of `content` in bytes, root and children.
    ///
    /// Returns `None` unless every size is known or can be fetched over
    /// `connection`.
    async fn total(
        &self,
        gateway: &Gateway,
        content: HashAndFormat,
        connection: &Connection,
    ) -> Option<u64> {
        let root = gateway.size(content.hash, Some(connection)).await.ok()?;
        if content.format == BlobFormat::Raw {
            return Some(root);
        }
        let children: Vec<Hash> = HashSeq::new(self.store().get_bytes(content.hash).await.ok()?)?
            .into_iter()
            .collect();
        let sizes = gateway
            .sizes(children.clone(), Some(connection.clone()))
            .await;
        let mut total = root;
        for hash in &children {
            total += sizes.get(hash)?;
        }
        Some(total)
    }
}

/// Returns the hash of the name list of `collection`.
///
/// The name list is the first blob a collection stores, and the encoding is
/// deterministic, so this is the hash the store has it under.
pub(crate) fn names_hash(collection: &Collection) -> Hash {
    let names = collection
        .to_blobs()
        .next()
        .expect("a collection always has a name list");
    Hash::new(names)
}

/// Returns whether a blob of `size` bytes can be a collection root.
pub(crate) fn could_be_hash_seq(size: u64) -> bool {
    size >= 32 && size.is_multiple_of(32) && size <= MAX_COLLECTION_ROOT_BYTES
}

/// Returns the tag of the newest verified record of the Pkarr name `key`.
pub(crate) fn record_tag(key: &[u8; 32]) -> String {
    format!("pkarr/{}", z32::encode(key))
}

/// Returns the tag of the content that keeps `site` available offline.
pub(crate) fn offline_tag(site: &Site) -> String {
    format!("{OFFLINE_PREFIX}{site}")
}

/// Returns the tag of the content `site` is being saved or updated to.
pub(crate) fn offline_next_tag(site: &Site) -> String {
    format!("{OFFLINE_NEXT_PREFIX}{site}")
}

/// Returns the tag of the record that points at an offline name's content.
pub(crate) fn offline_record_tag(key: &[u8; 32]) -> String {
    format!("offline-record/{}", z32::encode(key))
}

/// Tag prefix of the content of sites available offline.
pub(crate) const OFFLINE_PREFIX: &str = "offline/";
/// Tag prefix of the content sites are being saved or updated to.
pub(crate) const OFFLINE_NEXT_PREFIX: &str = "offline-next/";
/// Tag prefix of the newest records of Pkarr names.
pub(crate) const RECORD_PREFIX: &str = "pkarr/";

/// Fetches the chunks of one blob that the store lacks.
struct Fetcher {
    /// The cache, whose store the chunks go into, and which counts the reads.
    cache: BlobCache,
    gateway: Gateway,
    /// The hash the request named, whose providers also have `hash`.
    root: Hash,
    hash: Hash,
    /// The provider of the last fetch, used again while it stays open.
    connection: Option<Connection>,
}

impl Fetcher {
    /// Fetches the chunks of `window` that the store lacks.
    ///
    /// A provider is dialed only when chunks are missing: the last one if it
    /// is still open, otherwise one for `root`, within [`READ_TIMEOUT`].
    ///
    /// Counts the window as a hit in the cache if the store has all of it,
    /// and as a miss once a fetch completes it.
    async fn fill(&mut self, window: &Range<u64>) -> Result<(), HttpError> {
        let wanted = chunks_for(window);
        let missing = wanted.clone() - self.have().await?;
        let bytes = window.end - window.start;
        if missing.is_empty() {
            self.cache.record_hit(bytes);
            return Ok(());
        }
        let connection = match &self.connection {
            Some(connection) if connection.close_reason().is_none() => connection.clone(),
            _ => {
                // A body that stalls while a provider is found holds the
                // client, so the dial gets the time of one read.
                let connection =
                    tokio::time::timeout(READ_TIMEOUT, self.gateway.connection(self.root))
                        .await
                        .map_err(HttpError::timeout)??;
                self.connection = Some(connection.clone());
                connection
            }
        };
        debug!(hash = %self.hash, ?missing, "fetching into the store");
        let progress = self
            .cache
            .store()
            .remote()
            .execute_get(connection, GetRequest::blob_ranges(self.hash, missing))
            .stream();
        let mut progress = std::pin::pin!(progress);
        // A provider that stops sending fails the request, as it does
        // without a store.
        loop {
            let item = tokio::time::timeout(READ_TIMEOUT, progress.next())
                .await
                .map_err(HttpError::timeout)?;
            match item {
                Some(GetProgressItem::Progress(_)) => {}
                Some(GetProgressItem::Done(_)) => break,
                Some(GetProgressItem::Error(error)) => return Err(HttpError::upstream(error)),
                None => return Err(HttpError::upstream("fetch ended without a result")),
            }
        }
        // A provider can end a request without every range it was asked
        // for. The body must not start, or stop short, on chunks not there.
        if !self.have().await?.is_superset(&wanted) {
            return Err(HttpError::upstream(
                "provider did not send the requested range",
            ));
        }
        self.cache.record_miss(bytes);
        Ok(())
    }

    /// Returns the chunks of the blob in the store.
    async fn have(&self) -> Result<bao_tree::ChunkRanges, HttpError> {
        let bitfield = self
            .cache
            .store()
            .observe(self.hash)
            .await
            .map_err(|error| store_failed("observe", self.hash, error))?;
        Ok(bitfield.ranges)
    }
}

/// Returns the windows of a read of `range`, in order.
///
/// The first is [`FIRST_WINDOW`] long, and each next one twice as long as the
/// one before, up to [`MAX_WINDOW`].
fn windows(range: Range<u64>) -> impl Iterator<Item = Range<u64>> {
    let mut start = range.start;
    let mut size = FIRST_WINDOW;
    std::iter::from_fn(move || {
        if start >= range.end {
            return None;
        }
        let window = start..start.saturating_add(size).min(range.end);
        start = window.end;
        size = (size * 2).min(MAX_WINDOW);
        Some(window)
    })
}

/// Logs a failed store `operation` on `hash` and returns the answer to the request.
fn store_failed(operation: &'static str, hash: Hash, error: impl std::fmt::Display) -> HttpError {
    warn!(%error, operation, %hash, "store failed");
    HttpError(StatusCode::INTERNAL_SERVER_ERROR, "store failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_double_up_to_the_largest_and_cover_the_range() {
        let range = 100..20 * 1024 * 1024;
        let windows: Vec<_> = windows(range.clone()).collect();
        assert_eq!(windows[0], 100..100 + FIRST_WINDOW);
        assert_eq!(windows[1].end - windows[1].start, 2 * FIRST_WINDOW);
        assert!(
            windows
                .iter()
                .all(|window| window.end - window.start <= MAX_WINDOW)
        );
        assert_eq!(windows.last().unwrap().end, range.end);
        for pair in windows.windows(2) {
            assert_eq!(pair[0].end, pair[1].start);
        }
    }

    #[test]
    fn a_short_range_is_one_window_and_an_empty_one_none() {
        let mut short = windows(5..10);
        assert_eq!(short.next(), Some(5..10));
        assert_eq!(short.next(), None);
        assert_eq!(windows(7..7).count(), 0);
    }

    #[test]
    fn hash_sequence_sizes() {
        assert!(!could_be_hash_seq(0));
        assert!(!could_be_hash_seq(33));
        assert!(could_be_hash_seq(64));
        assert!(!could_be_hash_seq(MAX_COLLECTION_ROOT_BYTES + 32));
    }

    async fn cache() -> Local {
        let store = iroh_blobs::store::mem::MemStore::new();
        let config = iroh_blobs_cache::CacheConfig::new(1 << 30);
        Local::new(BlobCache::new(store, config).await.unwrap())
    }

    #[tokio::test]
    async fn a_complete_raw_blob_of_hash_sequence_size_is_raw() {
        let local = cache().await;
        // 64 bytes parse as two hashes, of which the first names no blob
        // in the store: unknown. With that blob there and no collection
        // metadata in it, raw.
        let names = local.store().add_bytes(vec![1; 10]).await.unwrap();
        let mut bytes = names.hash.as_bytes().to_vec();
        bytes.extend_from_slice(&[2; 32]);
        let root = local.store().add_bytes(bytes).await.unwrap();
        assert!(matches!(local.stored(root.hash).await, Stored::Raw));
        let unknown = local.store().add_bytes(vec![3; 64]).await.unwrap();
        assert!(matches!(local.stored(unknown.hash).await, Stored::Unknown));
        let odd = local.store().add_bytes(vec![4; 65]).await.unwrap();
        assert!(matches!(local.stored(odd.hash).await, Stored::Raw));
        local.cache().shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn an_older_record_does_not_replace_a_newer_one() {
        let local = cache().await;
        let signing = n0_mainline::SigningKey::from_bytes(&[5; 32]);
        let key = *signing.verifying_key().as_bytes();
        let item = |seq| n0_mainline::MutableItem::new(&signing, b"packet", seq, None);
        // Two lookups finish together; the stale one comes last.
        let (seven, six) = (item(7), item(6));
        let (newer, older) = tokio::join!(local.keep_record(&key, &seven), async {
            tokio::task::yield_now().await;
            local.keep_record(&key, &six).await
        });
        assert_eq!(newer.seq(), 7);
        assert_eq!(older.seq(), 7);
        let stored = local.record(&record_tag(&key), &key).await.unwrap();
        assert_eq!(stored.seq(), 7);
        assert_eq!(local.keep_record(&key, &item(8)).await.seq(), 8);
        local.cache().shutdown().await.unwrap();
    }
}
