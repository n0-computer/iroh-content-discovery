//! The gateway's cache: an iroh-blobs store behind the gateway.
//!
//! Reads fetch the chunks the store lacks into it, and serve from it. Every
//! blob served for a site is touched in the site's group. Downloads and
//! blobs the cache does not admit are not cached: they come from the store
//! only if it has them, and stream from a provider otherwise.

use std::{
    ops::Range,
    sync::{Arc, OnceLock},
    time::{Duration, SystemTime},
};

use axum::http::StatusCode;
use bao_tree::{ChunkNum, ChunkRanges};
use bytes::Bytes;
use iroh::{Endpoint, endpoint::Connection};
use iroh_blobs::{
    BlobFormat, Hash, HashAndFormat,
    api::{Store, proto::ExportRangesItem, remote::GetProgressItem},
    format::collection::Collection,
    hashseq::HashSeq,
    protocol::GetRequest,
    store::{
        GcConfig,
        fs::{FsStore, options::Options},
    },
};
use iroh_blobs_cache::{BlobCache, CacheConfig};
use iroh_mainline_endpoint_discovery::{Resolver, decode_signed_packet, encode_signed_packet};
use n0_error::e;
use n0_future::{
    Stream, StreamExt,
    boxed::BoxStream,
    task::{self, AbortOnDropHandle},
};
use tracing::{debug, warn};

use crate::{
    Gateway, HttpError, NoCollection, PkarrName, READ_TIMEOUT, Site, SiteError, chunks_for,
    could_be_hash_seq, format_age, format_size, html_escape,
    site::{fetch_failed, store_failed as site_store_failed},
};

/// Bytes fetched and served in the first step of a read, small for a quick first byte.
const FIRST_WINDOW: u64 = 256 * 1024;
/// Largest number of bytes fetched and served in one step, with few round trips.
const MAX_WINDOW: u64 = 4 * 1024 * 1024;
/// How often a save checks that the disk is not nearly full.
const DISK_CHECK: Duration = Duration::from_secs(1);
/// Interval of the store's garbage collection that the gateway binary uses.
pub const STORE_GC_INTERVAL: Duration = Duration::from_secs(30);

impl Gateway {
    /// Constructs a gateway that serves from and stores verified content in `cache`.
    ///
    /// [`open_cache`] opens a store and a cache in a directory. The resolver
    /// may come later, with [`Self::set_resolver`]: until then the gateway
    /// serves what is in the store, and requests for anything else wait for
    /// the resolver. Saves for offline use that did not finish continue in
    /// the background. Call it within a Tokio runtime.
    pub fn with_cache(endpoint: Endpoint, resolver: Option<Resolver>, cache: BlobCache) -> Self {
        let gateway = Self::build(endpoint, resolver, Some(Local::new(cache)));
        gateway.resume_saves();
        gateway
    }

    /// Sets or replaces the resolver, and continues saves for offline use that stopped.
    pub fn set_resolver(&self, resolver: Resolver) {
        self.0.resolver.send_replace(Some(resolver));
        self.resume_saves();
    }
}

/// Opens the file store in `dir`, and a cache over it, for [`Gateway::with_cache`].
///
/// The store runs garbage collection every `gc_interval`, and the cache
/// keeps its state in `dir`. Shut the cache down before the store.
///
/// # Errors
///
/// Returns an error if the store or the cache cannot be opened.
pub async fn open_cache(
    dir: impl AsRef<std::path::Path>,
    config: CacheConfig,
    gc_interval: Duration,
) -> n0_error::Result<BlobCache> {
    let dir = dir.as_ref();
    let mut options = Options::new(dir);
    options.gc = Some(GcConfig {
        interval: gc_interval,
        add_protected: None,
    });
    let store = FsStore::load_with_opts(dir.join("blobs.db"), options).await?;
    let config = config.with_store_dir(dir).with_state_dir(dir);
    Ok(BlobCache::new(store, config).await?)
}

/// The gateway's cache.
#[derive(Clone)]
pub(crate) struct Local {
    cache: BlobCache,
    /// Lets one record write at a time compare and write, so two cannot roll a name back.
    records: Arc<tokio::sync::Mutex<()>>,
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

    /// Records a use of `hash` in `group`, and logs a failure, which only costs the order.
    async fn touch(&self, hash: Hash, group: Option<&str>) {
        if let Err(error) = self.cache.touch(hash, group).await {
            warn!(%error, %hash, ?group, "cannot record a use in the cache");
        }
    }

    /// Returns whether the disk is nearly full, so that the cache admits not even an empty blob.
    pub(crate) fn is_disk_low(&self) -> bool {
        !self.cache.admits(0)
    }

    /// Returns whether to cache a blob of `size` bytes that is read for the site `group`.
    ///
    /// Blobs that the cache does not admit, such as large ones, are cached
    /// only for a site saved offline.
    pub(crate) async fn caches(&self, group: &str, size: u64) -> bool {
        if self.cache.admits(size) {
            return true;
        }
        let Ok(site) = group.parse::<Site>() else {
            return false;
        };
        let offline = self.store().tags().get(offline_tag(&site)).await;
        matches!(offline, Ok(Some(_)))
    }

    /// Returns the verified size of `hash` if the store can prove it.
    pub(crate) async fn size(&self, hash: Hash) -> Option<u64> {
        self.store().observe(hash).await.ok()?.validated_size()
    }

    /// Returns the size and the first `limit` bytes of `hash`, if the store has them.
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

    /// Loads the collection at the root `hash` and the hash of its name list from the store.
    ///
    /// A root that parses as a hash sequence whose name list is missing is
    /// unknown, not raw: the provider may have the name list.
    pub(crate) async fn load_collection(
        &self,
        hash: Hash,
    ) -> Result<(Collection, Hash), NoCollection> {
        let bitfield = self
            .store()
            .observe(hash)
            .await
            .map_err(|_| NoCollection::Unknown)?;
        let size = bitfield.validated_size().ok_or(NoCollection::Unknown)?;
        if !could_be_hash_seq(size) {
            return Err(NoCollection::Raw);
        }
        if !bitfield.is_complete() {
            return Err(NoCollection::Unknown);
        }
        let bytes = self
            .store()
            .get_bytes(hash)
            .await
            .map_err(|_| NoCollection::Unknown)?;
        let names = HashSeq::new(bytes)
            .and_then(|seq| seq.into_iter().next())
            .ok_or(NoCollection::Raw)?;
        match self.store().observe(names).await {
            Ok(bitfield) if bitfield.is_complete() => {}
            _ => return Err(NoCollection::Unknown),
        }
        match Collection::load(hash, self.store()).await {
            Ok(collection) => Ok((collection, names)),
            Err(error) => {
                debug!(%hash, %error, "root and name list in the store are no collection");
                Err(NoCollection::Raw)
            }
        }
    }

    /// Returns the content at `root` as the store knows it, a collection or a blob.
    pub(crate) async fn content(&self, root: Hash) -> Option<HashAndFormat> {
        match self.load_collection(root).await {
            Ok(_) => Some(HashAndFormat::hash_seq(root)),
            Err(NoCollection::Raw) => Some(HashAndFormat::raw(root)),
            Err(NoCollection::Unknown) => None,
        }
    }

    /// Returns whether all of the content `root` names is in the store.
    pub(crate) async fn complete(&self, root: Hash) -> bool {
        let Some(content) = self.content(root).await else {
            return false;
        };
        let local = self.local_bytes(content).await;
        local.is_ok_and(|(_, complete)| complete)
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

    /// Returns the collection at `hash` if it is in the store, and records its use.
    pub(crate) async fn collection(
        &self,
        hash: Hash,
        group: Option<&str>,
    ) -> Result<(Collection, Hash), NoCollection> {
        let (collection, names) = self.load_collection(hash).await?;
        self.touch_collection(hash, names, group).await;
        Ok((collection, names))
    }

    /// Stores a collection read from a provider, unless it encodes differently.
    ///
    /// Its files are cached as they are served, and evicted on their own.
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

    /// Records a use of the root and the name list of a collection, which age together.
    pub(crate) async fn touch_collection(&self, hash: Hash, names: Hash, group: Option<&str>) {
        self.touch(hash, group).await;
        self.touch(names, group).await;
    }

    /// Returns whether the store has every chunk of `range` of `hash`.
    pub(crate) async fn has(&self, hash: Hash, range: &Range<u64>) -> bool {
        match self.store().observe(hash).await {
            Ok(bitfield) => bitfield.ranges.is_superset(&chunks_for(range)),
            Err(error) => {
                debug!(%hash, %error, "cannot read which chunks the store has");
                false
            }
        }
    }

    /// Opens `range` of `hash` for reading, fetching missing chunks into the store.
    ///
    /// The first window is in the store before this returns, so a request
    /// that cannot get it fails with a status instead of a body that stops
    /// short. Later windows are fetched while the body streams. A read
    /// records a use in the site `group` before its first fetch. A read that
    /// is not cached, such as a download, has no group.
    pub(crate) async fn read(
        self,
        gateway: Gateway,
        root: Hash,
        hash: Hash,
        connection: Option<Connection>,
        range: Range<u64>,
        group: Option<&str>,
    ) -> Result<BoxStream<std::io::Result<Bytes>>, HttpError> {
        // Keeps a partial download through garbage collection, and the blob
        // out of eviction while it is read.
        let temp_tag = self
            .store()
            .tags()
            .temp_tag(HashAndFormat::raw(hash))
            .await
            .map_err(|error| store_failed("temp_tag", hash, error))?;
        if group.is_some() {
            self.touch(hash, group).await;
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
        let mut fetcher = Some(fetcher);
        Ok(Box::pin(async_stream::try_stream! {
            let _temp_tag = temp_tag;
            // The first window is in the store already.
            let mut first = true;
            while let Some(current) = window {
                if first {
                    first = false;
                    let mut data = std::pin::pin!(export(&store, hash, current.clone()));
                    while let Some(bytes) = data.next().await {
                        yield bytes?;
                    }
                    window = windows.next();
                    continue;
                }
                // Later windows go out as their chunks arrive. A client such
                // as Android's download manager gives up after 20 s without
                // a byte, and a window can take longer than that.
                let updates = store.observe(hash).stream().await.map_err(std::io::Error::other)?;
                let mut updates = std::pin::pin!(updates);
                // The fill runs in a task of its own, so it goes on while the
                // client pauses reading. Its read timeout is for the provider,
                // not for the client.
                let mut fill = AbortOnDropHandle::new(task::spawn({
                    let window = current.clone();
                    let mut fetcher = fetcher
                        .take()
                        .ok_or_else(|| std::io::Error::other("the last fill kept the fetcher"))?;
                    async move {
                        let result = fetcher.fill(&window).await;
                        (fetcher, result)
                    }
                }));
                let (mut filled, mut observing) = (false, true);
                let mut offset = current.start;
                while offset < current.end {
                    let event = tokio::select! {
                        result = &mut fill, if !filled => Event::Filled(result),
                        update = updates.next(), if observing => Event::Update(update),
                    };
                    let have = match event {
                        Event::Filled(joined) => {
                            let (returned, result) = joined.map_err(std::io::Error::other)?;
                            fetcher = Some(returned);
                            result?;
                            filled = true;
                            store.observe(hash).await.map_err(std::io::Error::other)?.ranges
                        }
                        Event::Update(Some(bitfield)) => bitfield.ranges,
                        Event::Update(None) => {
                            observing = false;
                            continue;
                        }
                    };
                    let end = available_end(&have, offset, current.end);
                    if end > offset {
                        let mut data = std::pin::pin!(export(&store, hash, offset..end));
                        while let Some(bytes) = data.next().await {
                            yield bytes?;
                        }
                        offset = end;
                    }
                    // The fill checked the window, so chunks went missing since.
                    // Nothing would wake the loop for them.
                    if filled && offset < current.end {
                        Err(std::io::Error::other("incomplete data in the store"))?;
                    }
                }
                // All bytes arrived. The fill still checks the range and counts the miss.
                if !filled {
                    let (returned, result) = fill.await.map_err(std::io::Error::other)?;
                    fetcher = Some(returned);
                    result?;
                }
                window = windows.next();
            }
        }))
    }

    /// Stores `item` as the record of `key`, unless a newer one is stored.
    ///
    /// Returns the record stored afterwards. An older answer comes from
    /// stale nodes and must not roll the name back.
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

    /// Returns the newest stored record of `name`'s key, and the record of its offline content.
    pub(crate) async fn records(
        &self,
        name: &PkarrName,
    ) -> (
        Option<n0_mainline::MutableItem>,
        Option<n0_mainline::MutableItem>,
    ) {
        let key = name.key.as_bytes();
        let newest = self.record(&record_tag(key), key).await;
        let offline = self.record(&offline_record_tag(name), key).await;
        (newest, offline)
    }

    /// Renders the usage, the counters and the sites of the cache as HTML tables.
    ///
    /// A site links to its origin on `port`, the `:port` suffix of the page's host.
    pub(crate) fn cache_tables(&self, port: &str) -> String {
        let usage = self.cache.usage();
        let stats = self.cache.stats();
        let rows = |rows: &[(&str, String)]| {
            let mut html = String::from("<table>\n");
            for (name, value) in rows {
                html.push_str(&format!(
                    "<tr><td>{name}</td><td class=\"size\">{}</td></tr>\n",
                    html_escape(value)
                ));
            }
            html.push_str("</table>\n");
            html
        };
        let mut html = String::from("<h2>Usage</h2>\n");
        html.push_str(&rows(&[
            ("cached", format_size(usage.cached)),
            ("limit", format_size(usage.limit)),
            ("tagged", format_size(usage.tagged)),
            ("reclaiming", format_size(usage.reclaiming)),
            ("overhead", format_size(usage.overhead)),
            ("entries", usage.entries.to_string()),
        ]));
        html.push_str("<h2>Counters</h2>\n");
        html.push_str(&rows(&[
            ("hits", stats.hits.to_string()),
            ("hit bytes", format_size(stats.hit_bytes)),
            ("misses", stats.misses.to_string()),
            ("miss bytes", format_size(stats.miss_bytes)),
            ("evicted", stats.evicted.to_string()),
            ("evicted bytes", format_size(stats.evicted_bytes)),
            ("passes for the limit", stats.limit_passes.to_string()),
            ("passes for free disk", stats.disk_passes.to_string()),
            ("refetched", stats.refetched.to_string()),
        ]));
        html.push_str(
            "<h2>Sites</h2>\n<table>\n<tr><th>Site</th><th class=\"size\">Entries</th>\
             <th class=\"size\">Bytes</th><th class=\"size\">Last use</th></tr>\n",
        );
        let now = SystemTime::now();
        for group in self.cache.groups() {
            let name = html_escape(&group.name);
            let label = match group.name.parse::<Site>() {
                Ok(_) => format!("<a href=\"http://{name}.localhost{port}/\">{name}</a>"),
                Err(_) => name,
            };
            let age = now
                .duration_since(group.last_used)
                .unwrap_or_default()
                .as_secs();
            html.push_str(&format!(
                "<tr><td>{label}</td><td class=\"size\">{}</td><td class=\"size\">{}</td>\
                 <td class=\"size\">{} ago</td></tr>\n",
                group.entries,
                format_size(group.bytes),
                format_age(age),
            ));
        }
        html.push_str("</table>\n");
        html
    }

    /// Fetches everything `content`, which the caller tags, lacks into the store.
    ///
    /// `progress` gets the bytes in the store and the total, if known.
    pub(crate) async fn fetch(
        &self,
        gateway: &Gateway,
        content: HashAndFormat,
        progress: &mut (dyn FnMut(u64, Option<u64>) + Send),
    ) -> Result<(), SiteError> {
        let (start, complete) = self.local_bytes(content).await?;
        if complete {
            progress(start, Some(start));
            return Ok(());
        }
        if self.is_disk_low() {
            return Err(e!(SiteError::NoSpace));
        }
        let connection = gateway
            .connection(content.hash)
            .await
            .map_err(fetch_failed)?;
        progress(start, None);
        debug!(?content, start, "fetching content for offline use");
        let fetch = self
            .store()
            .remote()
            .fetch(connection.clone(), content)
            .stream();
        // The total takes a request per file, so it is counted while the fetch runs.
        let total = OnceLock::new();
        let count = async {
            if let Some(sum) = self.total(gateway, content, &connection).await {
                total.set(sum).ok();
            }
            std::future::pending().await
        };
        // Tagged content is outside the cache's limit, so only the free disk bounds a save.
        let disk_low = async {
            while !self.is_disk_low() {
                tokio::time::sleep(DISK_CHECK).await;
            }
        };
        let transfer = finish(fetch, |fetched| {
            progress(start + fetched, total.get().copied());
        });
        tokio::select! {
            result = transfer => result.map_err(fetch_failed)?,
            () = disk_low => return Err(e!(SiteError::NoSpace)),
            () = count => {}
        }
        let (have, complete) = self.local_bytes(content).await?;
        progress(have, total.get().copied().or(Some(have)));
        if complete {
            Ok(())
        } else {
            Err(fetch_failed(HttpError::upstream(
                "provider did not send all of the content",
            )))
        }
    }

    /// Returns the size of `content` in bytes, root and children, if every size is known.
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

/// Returns the tag of the newest verified record of the Pkarr key `key`.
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

/// Returns the tag of the record pointing at the offline content of `name`.
///
/// The apex of a key keeps the tag `offline-record/<key>`.
pub(crate) fn offline_record_tag(name: &PkarrName) -> String {
    format!("{OFFLINE_RECORD_PREFIX}{name}")
}

/// Tag prefix of the content of sites available offline.
pub(crate) const OFFLINE_PREFIX: &str = "offline/";
/// Tag prefix of the content sites are being saved or updated to.
pub(crate) const OFFLINE_NEXT_PREFIX: &str = "offline-next/";
/// Tag prefix of the newest records of Pkarr keys.
pub(crate) const RECORD_PREFIX: &str = "pkarr/";
/// Tag prefix of the records Pkarr names available offline are served from.
pub(crate) const OFFLINE_RECORD_PREFIX: &str = "offline-record/";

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
    /// Fetches the chunks of `window` that the store lacks, and counts a hit or a miss.
    ///
    /// A provider is dialed only when chunks are missing: the last one if it
    /// is still open, otherwise one for `root`, within [`READ_TIMEOUT`].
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
        let request = GetRequest::blob_ranges(self.hash, missing);
        let remote = self.cache.store().remote();
        finish(remote.execute_get(connection, request).stream(), drop).await?;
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
    async fn have(&self) -> Result<ChunkRanges, HttpError> {
        let bitfield = self
            .cache
            .store()
            .observe(self.hash)
            .await
            .map_err(|error| store_failed("observe", self.hash, error))?;
        Ok(bitfield.ranges)
    }
}

/// What a window's stream waits for: the end of its fill, or new chunks in the store.
enum Event<F, U> {
    Filled(F),
    Update(Option<U>),
}

/// Streams `range` of `hash` from the store, which must have all of it.
fn export(
    store: &Store,
    hash: Hash,
    range: Range<u64>,
) -> impl Stream<Item = std::io::Result<Bytes>> + use<> {
    let data = store.export_ranges(hash, range.clone()).stream();
    async_stream::try_stream! {
        let mut data = std::pin::pin!(data);
        let mut offset = range.start;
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
        if offset != range.end {
            Err(std::io::Error::other("incomplete data in the store"))?;
        }
    }
}

/// Returns where the bytes from `offset` that the chunks `have` cover end, at most at `end`.
///
/// Returns `offset` if the chunk at `offset` is missing.
fn available_end(have: &ChunkRanges, offset: u64, end: u64) -> u64 {
    let wanted = ChunkRanges::from(ChunkNum::full_chunks(offset)..ChunkNum::chunks(end));
    match (wanted - have.clone()).boundaries().first() {
        Some(missing) => missing.to_bytes().clamp(offset, end),
        None => end,
    }
}

/// Returns the windows of a read of `range`, from [`FIRST_WINDOW`] doubling up to [`MAX_WINDOW`].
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

/// Drives a transfer to its end, and gives `progress` the bytes fetched so far.
///
/// A provider that stops sending for [`READ_TIMEOUT`] fails it, as it does
/// without a store.
async fn finish(
    transfer: impl Stream<Item = GetProgressItem>,
    mut progress: impl FnMut(u64),
) -> Result<(), HttpError> {
    let mut transfer = std::pin::pin!(transfer);
    loop {
        let item = tokio::time::timeout(READ_TIMEOUT, transfer.next());
        match item.await.map_err(HttpError::timeout)? {
            Some(GetProgressItem::Progress(fetched)) => progress(fetched),
            Some(GetProgressItem::Done(_)) => return Ok(()),
            Some(GetProgressItem::Error(error)) => return Err(HttpError::upstream(error)),
            None => return Err(HttpError::upstream("fetch ended without a result")),
        }
    }
}

/// Logs a failed store `operation` on `hash` and returns the answer to the request.
fn store_failed(operation: &'static str, hash: Hash, error: impl std::fmt::Display) -> HttpError {
    warn!(%error, operation, %hash, "store failed");
    HttpError::new(StatusCode::INTERNAL_SERVER_ERROR, "store failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn available_bytes_end_at_the_first_missing_chunk() {
        let have = ChunkRanges::from(ChunkNum(0)..ChunkNum(4)) | ChunkRanges::from(ChunkNum(6)..);
        // Chunks are 1024 bytes. The run from chunk 0 ends before chunk 4.
        assert_eq!(available_end(&have, 100, 10_000), 4096);
        assert_eq!(available_end(&have, 100, 3000), 3000);
        // Chunk 4 is missing, so nothing from inside it is available.
        assert_eq!(available_end(&have, 4096, 10_000), 4096);
        assert_eq!(available_end(&have, 4500, 10_000), 4500);
        assert_eq!(available_end(&have, 6144, 10_000), 10_000);
    }

    #[test]
    fn windows_double_up_to_the_largest_and_cover_the_range() {
        assert!(windows(5..10).eq(std::iter::once(5..10)));
        assert_eq!(windows(7..7).count(), 0);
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
        let found = local.load_collection(root.hash).await;
        assert_eq!(found.err(), Some(NoCollection::Raw));
        let unknown = local.store().add_bytes(vec![3; 64]).await.unwrap();
        let found = local.load_collection(unknown.hash).await;
        assert_eq!(found.err(), Some(NoCollection::Unknown));
        let odd = local.store().add_bytes(vec![4; 65]).await.unwrap();
        let found = local.load_collection(odd.hash).await;
        assert_eq!(found.err(), Some(NoCollection::Raw));
        local.cache().shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn an_older_record_does_not_replace_a_newer_one() {
        let local = cache().await;
        let signing = n0_mainline::SigningKey::from_bytes(&[5; 32]);
        let key = *signing.verifying_key().as_bytes();
        let item = |seq| n0_mainline::MutableItem::new(&signing, b"packet", seq, None);
        // Two lookups finish together, and the stale one comes last.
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
