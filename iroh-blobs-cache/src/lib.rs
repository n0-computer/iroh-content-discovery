//! A size-bounded, least-recently-used cache over an iroh-blobs store.
//!
//! [`BlobCache`] works over any [`Store`]. The caller creates the store and
//! turns its garbage collection on. The cache keeps its entries with `cache/`
//! tags in the store, and evicts the least recently used. Content under other
//! tags or a [`TempProtection`] is never counted or evicted. The README
//! describes the design.
//!
//! # Examples
//!
//! ```
//! # #[tokio::main]
//! # async fn main() -> n0_error::Result<()> {
//! use iroh_blobs::{Hash, HashAndFormat, store::mem::MemStore};
//! use iroh_blobs_cache::{BlobCache, CacheConfig};
//!
//! let store = MemStore::new();
//! let cache = BlobCache::new(store.clone(), CacheConfig::new(512 * 1024 * 1024)).await?;
//! let data = b"some content";
//! let hash = Hash::new(data);
//! // Taken before the blob is stored, so that garbage collection cannot
//! // delete a partial download.
//! let protection = cache.temp_protect(hash).await?;
//! store.add_slice(data).temp_tag().await?;
//! // Records the use: the blob is cached from now on.
//! cache.touch(hash, Some("example.org")).await?;
//! drop(protection);
//! // Never evicted, and not counted against the limit.
//! store.tags().set("my-site", HashAndFormat::raw(hash)).await?;
//! cache.shutdown().await?;
//! # Ok(())
//! # }

#![deny(clippy::all)]
#![warn(clippy::pedantic)]

mod disk;
mod state;

use std::{
    collections::{HashMap, HashSet},
    fmt,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

/// The iroh-blobs crate, whose types appear in this crate's API.
pub use iroh_blobs;
use iroh_blobs::{
    BlobFormat, Hash, HashAndFormat,
    api::{Store, Tag, TempTag, proto::BlobStatus, tags::ListOptions},
    hashseq::HashSeq,
};
use n0_error::{AnyError, e, stack_error};
use n0_future::{StreamExt, task::AbortOnDropHandle};
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use crate::{
    disk::{Disk, Snapshot},
    state::{Observed, PREFIX, PREFIX_END, Reclaim, State, TagOp, Tagged},
};

/// Shortest pause between two eviction passes.
const MIN_PASS_GAP: Duration = Duration::from_secs(1);
/// Passes take at most one part in this many of the time.
const PASS_SHARE: u32 = 10;
/// How often a pass compares the entries with the membership tags.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(300);
/// How long an evicted blob may stay in the store before a warning.
const RECLAIM_STALL: Duration = Duration::from_secs(600);

/// Limits and timing of a [`BlobCache`].
///
/// Start from [`CacheConfig::new`] and change what you need with the `with_`
/// methods.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CacheConfig {
    /// Upper bound for cached content. Tagged content and overhead do not count.
    pub max_bytes: u64,
    /// Disk space to leave free, if [`Self::store_dir`] is set.
    pub min_free_bytes: u64,
    /// Share of the limit above which eviction starts.
    pub high_water: f64,
    /// Share of the limit that eviction brings the cached content down to.
    pub low_water: f64,
    /// Share of the limit that entries used once may take before they go first.
    pub probation_share: f64,
    /// Interval of eviction passes when nothing asks for one sooner.
    ///
    /// Passes come further apart when they take long, so that they take at
    /// most a tenth of the time.
    pub eviction_interval: Duration,
    /// How often the order of use is saved, if [`Self::state_dir`] is set.
    pub save_interval: Duration,
    /// Directory of the file store, to count its database and the free disk space.
    pub store_dir: Option<PathBuf>,
    /// Directory for the order of use, saved in the file `cache-state`.
    pub state_dir: Option<PathBuf>,
}

impl CacheConfig {
    /// Returns a configuration with a limit of `max_bytes`.
    ///
    /// The other fields have defaults: 1 GiB kept free, eviction from 90%
    /// down to 70%, 10% of the limit for entries used once, an eviction pass
    /// every 10 seconds, a save every 5 minutes, and no directories.
    #[must_use]
    pub fn new(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            min_free_bytes: 1024 * 1024 * 1024,
            high_water: 0.9,
            low_water: 0.7,
            probation_share: 0.1,
            eviction_interval: Duration::from_secs(10),
            save_interval: Duration::from_secs(300),
            store_dir: None,
            state_dir: None,
        }
    }

    /// Sets the disk space to leave free.
    #[must_use]
    pub fn with_min_free_bytes(mut self, min_free_bytes: u64) -> Self {
        self.min_free_bytes = min_free_bytes;
        self
    }

    /// Sets the shares of the limit where eviction starts and stops.
    #[must_use]
    pub fn with_watermarks(mut self, high_water: f64, low_water: f64) -> Self {
        self.high_water = high_water;
        self.low_water = low_water;
        self
    }

    /// Sets the share of the limit that entries used once may take.
    ///
    /// Zero makes them always go first. One makes eviction least recently
    /// used first, without regard to the number of uses.
    #[must_use]
    pub fn with_probation_share(mut self, probation_share: f64) -> Self {
        self.probation_share = probation_share;
        self
    }

    /// Sets the interval of eviction passes.
    #[must_use]
    pub fn with_eviction_interval(mut self, eviction_interval: Duration) -> Self {
        self.eviction_interval = eviction_interval;
        self
    }

    /// Sets how often the order of use is saved.
    #[must_use]
    pub fn with_save_interval(mut self, save_interval: Duration) -> Self {
        self.save_interval = save_interval;
        self
    }

    /// Sets the directory of the file store.
    #[must_use]
    pub fn with_store_dir(mut self, store_dir: impl Into<PathBuf>) -> Self {
        self.store_dir = Some(store_dir.into());
        self
    }

    /// Sets the directory for the order of use.
    #[must_use]
    pub fn with_state_dir(mut self, state_dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(state_dir.into());
        self
    }

    fn validate(&self) -> Result<(), CacheError> {
        // Written so that NaN fails too.
        let watermarks =
            self.low_water > 0.0 && self.low_water <= self.high_water && self.high_water <= 1.0;
        let reason = if !watermarks {
            "watermarks must satisfy 0 < low_water <= high_water <= 1"
        } else if !(0.0..=1.0).contains(&self.probation_share) {
            "probation_share must be between 0 and 1"
        } else if self.eviction_interval.is_zero() || self.save_interval.is_zero() {
            "intervals must not be zero"
        } else {
            return Ok(());
        };
        Err(e!(CacheError::Config { reason }))
    }
}

/// The state of a cache after its last eviction pass.
///
/// Removals through [`BlobCache::forget`] and [`BlobCache::clear`] show at
/// once. Other changes show after the next pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Usage {
    /// Bytes of cached content, which count against the limit.
    ///
    /// It is what evicting every entry would free. Entries of tagged or
    /// temp-protected blobs do not count here.
    pub cached: u64,
    /// Bytes of content that named tags keep.
    pub tagged: u64,
    /// Bytes of temp-protected content that is not tagged.
    pub temp_protected: u64,
    /// Bytes that left the cache and garbage collection has not deleted yet.
    pub reclaiming: u64,
    /// Bytes of the store's database and the state file, if their directories are set.
    pub overhead: u64,
    /// The limit for cached content in effect, less than the maximum when the disk is full.
    pub limit: u64,
    /// Number of entries.
    pub entries: usize,
}

/// Counters of a cache since it was created.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Ranges read that had all their bytes in the store, see [`BlobCache::record_hit`].
    pub hits: u64,
    /// Bytes of the ranges in [`Self::hits`].
    pub hit_bytes: u64,
    /// Ranges read that needed a fetch first, see [`BlobCache::record_miss`].
    pub misses: u64,
    /// Bytes of the ranges in [`Self::misses`].
    pub miss_bytes: u64,
    /// Entries that eviction removed, not counting [`BlobCache::forget`] and [`BlobCache::clear`].
    pub evicted: u64,
    /// Bytes that the entries in [`Self::evicted`] counted.
    pub evicted_bytes: u64,
    /// Uses of one of the last 4096 evicted blobs.
    ///
    /// Many refetches mean that the limit is too small for what is used.
    pub refetched: u64,
}

/// A group, as [`BlobCache::groups`] returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GroupUsage {
    /// The name of the group.
    pub name: String,
    /// Number of entries in the group.
    pub entries: usize,
    /// Bytes of the entries, as the last eviction pass measured them.
    ///
    /// A blob in several groups counts in each. Entries of tagged or
    /// temp-protected blobs count too.
    pub bytes: u64,
    /// The last use of an entry in the group.
    pub last_used: SystemTime,
}

/// A named tag, as [`BlobCache::tagged`] returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TaggedUsage {
    /// The name of the tag.
    pub name: Tag,
    /// The content the tag keeps.
    pub content: HashAndFormat,
    /// Bytes of the content in the store.
    pub bytes: u64,
    /// Whether the content is all in the store.
    pub complete: bool,
}

/// Failure of a [`BlobCache`] operation.
#[stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum CacheError {
    /// The configuration cannot work.
    #[error("invalid cache configuration: {reason}")]
    Config {
        /// What is wrong with it.
        reason: &'static str,
    },
    /// The store did not carry out a request.
    #[error("blob store failed")]
    Store {
        /// The store's error.
        source: AnyError,
    },
    /// The cache's state file could not be saved.
    #[error("cache state failed")]
    State {
        /// The file system's error.
        source: AnyError,
    },
    /// The store's files could not be measured on disk.
    #[error("cannot measure the store on disk")]
    Disk {
        /// The underlying IO failure.
        #[error(std_err)]
        source: std::io::Error,
    },
}

/// A size-bounded cache over an iroh-blobs [`Store`].
///
/// Clones share the cache. The eviction task runs until the last clone is
/// dropped or [`Self::shutdown`] is called. Dropping the last clone without a
/// shutdown loses the uses since the last save.
#[derive(Clone)]
pub struct BlobCache {
    inner: Arc<Inner>,
    task: Arc<AbortOnDropHandle<()>>,
}

// Not derived: the state lists every cached blob.
impl fmt::Debug for BlobCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobCache")
            .field("max_bytes", &self.max_bytes())
            .field("usage", &self.usage())
            .finish_non_exhaustive()
    }
}

struct Inner {
    store: Store,
    config: CacheConfig,
    /// [`CacheConfig::max_bytes`], changeable at runtime.
    max_bytes: AtomicU64,
    state: Arc<Mutex<State>>,
    snapshot: Option<Arc<Snapshot>>,
    /// Wakes the eviction task early.
    wake: Notify,
    /// Lets one eviction pass run at a time, so that two do not release the same excess.
    passes: tokio::sync::Mutex<()>,
    /// Lets one task change the membership tags at a time, in queue order.
    ///
    /// New memberships are added to the state only while it is held, so that
    /// a tag and its membership change together.
    tag_writes: tokio::sync::Mutex<()>,
    /// When the entries were last compared with the membership tags.
    reconciled: Mutex<Instant>,
    /// How long the last pass took, in milliseconds.
    pass_ms: AtomicU64,
    /// Whether the last pass could not read the free disk space.
    free_unknown: AtomicBool,
    /// Whether evicted blobs stayed in the store for long at the last pass.
    reclaim_stalled: AtomicBool,
    shut_down: AtomicBool,
}

/// Keeps a blob from garbage collection and eviction until dropped.
///
/// It holds an iroh-blobs temp tag. The blob does not count against the
/// cache limit meanwhile.
#[must_use = "the blob is only protected while the TempProtection lives"]
pub struct TempProtection {
    state: Arc<Mutex<State>>,
    hash: Hash,
    _tag: TempTag,
}

impl fmt::Debug for TempProtection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut f = f.debug_struct("TempProtection");
        f.field("hash", &self.hash).finish_non_exhaustive()
    }
}

impl Drop for TempProtection {
    fn drop(&mut self) {
        let mut state = self.state.lock().expect("poisoned");
        state.remove_temp_protection(self.hash);
    }
}

impl BlobCache {
    /// Creates a cache over `store`, and starts its eviction task.
    ///
    /// Turn the store's garbage collection on, or evicted blobs stay. The
    /// entries come from the membership tags in the store, and their order
    /// from `cache-state` in [`CacheConfig::state_dir`]. Call it within a
    /// Tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Config`] if `config` cannot work, and
    /// [`CacheError::Store`] if the store's tags cannot be read or changed.
    #[allow(
        clippy::missing_panics_doc,
        reason = "the locks it takes are new, so they cannot be poisoned"
    )]
    pub async fn new(store: impl Into<Store>, config: CacheConfig) -> Result<Self, CacheError> {
        config.validate()?;
        let snapshot = config
            .state_dir
            .clone()
            .map(|dir| Arc::new(Snapshot::new(dir)));
        let inner = Arc::new(Inner {
            store: store.into(),
            max_bytes: AtomicU64::new(config.max_bytes),
            config,
            state: Arc::new(Mutex::new(State::default())),
            snapshot,
            wake: Notify::new(),
            passes: tokio::sync::Mutex::new(()),
            tag_writes: tokio::sync::Mutex::new(()),
            reconciled: Mutex::new(Instant::now()),
            pass_ms: AtomicU64::new(0),
            free_unknown: AtomicBool::new(false),
            reclaim_stalled: AtomicBool::new(false),
            shut_down: AtomicBool::new(false),
        });
        let (entries, _) = inner.reconcile().await?;
        let mut saved = 0;
        if let Some(snapshot) = inner.snapshot.clone() {
            let uses = tokio::task::spawn_blocking(move || snapshot.load())
                .await
                .unwrap_or_default();
            saved = uses.len();
            inner.lock().seed_uses(&uses);
        }
        info!(entries, saved, "blob cache started");
        let task = n0_future::task::spawn(run(inner.clone()));
        let task = Arc::new(AbortOnDropHandle::new(task));
        Ok(Self { inner, task })
    }

    /// Returns the store.
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    /// Records a use of `hash` in `group`, and adds an entry if it has none.
    ///
    /// Call it when a blob was stored or read, while a [`TempProtection`]
    /// keeps it. `group` labels the entry, for example with the site the
    /// blob was served for. A use without a group adds no group to an entry
    /// that has one. Once this returns, the entry's tag is in the store, and
    /// the protection may go.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Store`] if a new tag cannot be set. The use
    /// is recorded, and the next pass sets the tag.
    pub async fn touch(&self, hash: Hash, group: Option<&str>) -> Result<(), CacheError> {
        let known = self.inner.lock().touch_existing(hash, group);
        self.inner.wake.notify_one();
        if known {
            return Ok(());
        }
        let _writes = self.inner.tag_writes.lock().await;
        self.inner.lock().touch(hash, group);
        self.inner.flush_locked().await
    }

    /// Keeps `hash` from garbage collection and eviction, without an entry.
    ///
    /// The protection lasts while the returned [`TempProtection`] lives. Take
    /// it before fetching a blob into the store, or garbage collection may
    /// delete a partial download, and while reading one. Content that is
    /// only temp-protected, such as a download, is deleted by garbage
    /// collection after the protection is dropped.
    ///
    /// A blob that eviction released, and that is not deleted yet, can still
    /// be lost. iroh-blobs garbage collection lists the temp tags before the
    /// named tags. A protection taken between the two lists, of a blob whose
    /// membership tag is already gone, is in neither, so the blob is
    /// deleted while it is read. The fix belongs in iroh-blobs.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Store`] if the store cannot create a temp tag.
    pub async fn temp_protect(&self, hash: Hash) -> Result<TempProtection, CacheError> {
        let tags = self.inner.store.tags();
        let tag = tags
            .temp_tag(HashAndFormat::raw(hash))
            .await
            .map_err(store_failed)?;
        self.inner.lock().add_temp_protection(hash);
        let state = self.inner.state.clone();
        Ok(TempProtection {
            state,
            hash,
            _tag: tag,
        })
    }

    /// Returns every named tag but the cache's own, with how much of its content is in the store.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Store`] if the store cannot list the tags or
    /// their content.
    pub async fn tagged(&self) -> Result<Vec<TaggedUsage>, CacheError> {
        let mut usages = Vec::new();
        for (name, content) in self.inner.other_tags().await? {
            let remote = self.inner.store.remote();
            let local = remote.local(content).await.map_err(store_failed)?;
            usages.push(TaggedUsage {
                name,
                content,
                bytes: local.local_bytes(),
                complete: local.is_complete(),
            });
        }
        Ok(usages)
    }

    /// Returns every group that has entries, most recently used first.
    #[must_use]
    pub fn groups(&self) -> Vec<GroupUsage> {
        self.inner.lock().group_usages()
    }

    /// Removes `group`: its tags, and the entries in no other group.
    ///
    /// Returns the bytes the removed entries counted as cached. The tags are
    /// gone from the store, and the saved order no longer lists the removed
    /// entries, before this returns.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Store`] if the tags cannot be removed, and
    /// [`CacheError::State`] if the order cannot be saved. The removal is in
    /// effect in memory then, and done with the next pass or save.
    pub async fn forget(&self, group: &str) -> Result<u64, CacheError> {
        let bytes = {
            let _writes = self.inner.tag_writes.lock().await;
            let bytes = self.inner.lock().forget(group);
            info!(group, bytes, "forgot a group of the blob cache");
            self.inner.flush_locked().await?;
            bytes
        };
        self.inner.save().await?;
        Ok(bytes)
    }

    /// Removes every entry and group, with their tags.
    ///
    /// The tags are gone from the store, and the saved order is empty, before
    /// this returns.
    ///
    /// # Errors
    ///
    /// As for [`Self::forget`].
    pub async fn clear(&self) -> Result<(), CacheError> {
        {
            let _writes = self.inner.tag_writes.lock().await;
            info!("clearing the blob cache");
            self.inner.lock().clear();
            self.inner.flush_locked().await?;
        }
        self.inner.save().await
    }

    /// Returns the upper bound for cached content.
    #[must_use]
    pub fn max_bytes(&self) -> u64 {
        self.inner.max_bytes.load(Ordering::Relaxed)
    }

    /// Changes the upper bound for cached content, and starts an eviction pass.
    pub fn set_max_bytes(&self, max_bytes: u64) {
        info!(max_bytes, "blob cache limit changed");
        self.inner.max_bytes.store(max_bytes, Ordering::Relaxed);
        self.inner.wake.notify_one();
    }

    /// Returns the state after the last eviction pass.
    #[must_use]
    pub fn usage(&self) -> Usage {
        self.inner.lock().usage
    }

    /// Returns the counters since the cache was created.
    #[must_use]
    pub fn stats(&self) -> Stats {
        self.inner.lock().stats
    }

    /// Counts a read of `bytes` bytes that found all of them in the store.
    ///
    /// The cache does not see reads, so readers report each range they read
    /// with this or [`Self::record_miss`]. Neither records a use.
    pub fn record_hit(&self, bytes: u64) {
        let stats = &mut self.inner.lock().stats;
        stats.hits += 1;
        stats.hit_bytes += bytes;
    }

    /// Counts a read of `bytes` bytes, the whole range, that had to fetch some of them.
    pub fn record_miss(&self, bytes: u64) {
        let stats = &mut self.inner.lock().stats;
        stats.misses += 1;
        stats.miss_bytes += bytes;
    }

    /// Runs an eviction pass now and returns the state after it.
    ///
    /// The pass evicts only above the high water mark. Dropping the future
    /// leaves the cache consistent.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Store`] if the store fails, and
    /// [`CacheError::Disk`] if the store's files cannot be measured.
    pub async fn evict(&self) -> Result<Usage, CacheError> {
        self.inner.pass().await
    }

    /// Stops the eviction task, applies the queued tag changes, and saves the order.
    ///
    /// The store stays open: it belongs to the caller. Calls after the first
    /// do nothing.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Store`] if queued tag changes cannot be
    /// applied, and [`CacheError::State`] if the order cannot be saved.
    pub async fn shutdown(&self) -> Result<(), CacheError> {
        if self.inner.shut_down.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        info!("shutting down the blob cache");
        self.task.abort();
        let flushed = self.inner.flush().await;
        self.inner.save().await?;
        flushed
    }
}

impl Inner {
    /// Measures the cache and evicts entries if it is too large.
    ///
    /// Every change to the state happens in one step without an await, and
    /// tag changes are queued, so the pass can be dropped at any await.
    #[tracing::instrument(level = "debug", name = "eviction pass", skip_all)]
    async fn pass(&self) -> Result<Usage, CacheError> {
        let _pass = self.passes.lock().await;
        let started = Instant::now();
        self.flush().await?;
        if self.reconciled.lock().expect("poisoned").elapsed() >= RECONCILE_INTERVAL {
            let (added, removed) = self.reconcile().await?;
            if added + removed > 0 {
                info!(added, removed, "entries changed to match the cache tags");
            }
        }
        let roots: HashSet<_> = self
            .other_tags()
            .await?
            .into_iter()
            .map(|(_, c)| c)
            .collect();
        // Incomplete tagged content grows as it is fetched, and may name
        // more blobs by then. Their entries must not be evicted as cache.
        let tags_due = {
            let tagged = &self.lock().tagged;
            !tagged.measured || !tagged.complete || tagged.roots != roots
        };
        if tags_due {
            self.measure_tags(roots).await?;
        }
        self.measure_entries().await?;
        let temp_protected = self.measure_temp_protected().await?;
        self.measure_reclaiming().await?;
        let state_file = self.snapshot.as_ref().map(|snapshot| snapshot.path());
        let disk = disk::measure(self.config.store_dir.clone(), state_file)
            .await
            .map_err(|source| e!(CacheError::Disk, source))?;
        let (usage, need) = self.account(&disk, temp_protected);
        let took = started.elapsed();
        let took_ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
        self.pass_ms.store(took_ms, Ordering::Relaxed);
        debug!(?usage, took_ms, "measured the cache");
        if need == 0 {
            return Ok(usage);
        }
        let usage = self.release(need, usage.limit);
        self.flush().await?;
        Ok(usage)
    }

    /// Applies the queued tag changes.
    async fn flush(&self) -> Result<(), CacheError> {
        let _writes = self.tag_writes.lock().await;
        self.flush_locked().await
    }

    /// Applies the queued tag changes, in order. Hold `tag_writes` to call it.
    ///
    /// A change leaves the queue only once the store applied it, so a
    /// dropped future or an error leaves it for the next flush. Every change
    /// can be applied twice.
    async fn flush_locked(&self) -> Result<(), CacheError> {
        loop {
            let Some(op) = self.lock().next_op() else {
                return Ok(());
            };
            let tags = self.store.tags();
            match op {
                TagOp::Set(name, hash) => tags.set(name, HashAndFormat::raw(hash)).await,
                TagOp::Delete(name) => tags.delete(name).await.map(drop),
                TagOp::DeletePrefix(prefix) => tags.delete_prefix(prefix).await.map(drop),
            }
            .map_err(store_failed)?;
            self.lock().op_done();
        }
    }

    /// Makes the entries match the membership tags, and returns the entries added and removed.
    async fn reconcile(&self) -> Result<(usize, usize), CacheError> {
        let _writes = self.tag_writes.lock().await;
        // No change may be queued or running while the tags are listed.
        self.flush_locked().await?;
        let tags = self.store.tags();
        let mut list = tags.list_prefix(PREFIX).await.map_err(store_failed)?;
        let mut observed = Observed::new();
        let mut foreign = Vec::new();
        while let Some(tag) = list.next().await {
            let tag = tag.map_err(store_failed)?;
            match state::group_of(&tag.name) {
                Ok(group) => observed.entry(tag.hash).or_default().push(group),
                Err(()) => foreign.push(tag.name),
            }
        }
        // The prefix is the cache's, and nothing would ever remove these.
        for name in foreign {
            warn!(
                ?name,
                "deleting a tag under cache/ that the cache did not set"
            );
            tags.delete(name).await.map_err(store_failed)?;
        }
        let counts = self.lock().reconcile(observed);
        *self.reconciled.lock().expect("poisoned") = Instant::now();
        Ok(counts)
    }

    /// Returns the store's named tags but the membership tags, with their content.
    ///
    /// The two ranges around the membership tags are listed, so that a pass
    /// does not stream every membership tag only to skip it.
    async fn other_tags(&self) -> Result<Vec<(Tag, HashAndFormat)>, CacheError> {
        let tags = self.store.tags();
        let mut list = Vec::new();
        for range in [
            ListOptions::range(..PREFIX),
            ListOptions::range(PREFIX_END..),
        ] {
            let mut range = tags.list_with_opts(range).await.map_err(store_failed)?;
            while let Some(tag) = range.next().await {
                let tag = tag.map_err(store_failed)?;
                list.push((tag.name.clone(), tag.hash_and_format()));
            }
        }
        Ok(list)
    }

    /// Returns the bytes `hash` takes in the store, and its size if complete.
    ///
    /// Returns `None` if the store does not have the blob.
    async fn measure(&self, hash: Hash) -> Result<Option<(u64, Option<u64>)>, CacheError> {
        let status = self
            .store
            .blobs()
            .status(hash)
            .await
            .map_err(store_failed)?;
        Ok(match status {
            BlobStatus::NotFound => None,
            BlobStatus::Complete { size } => Some((disk::blob_bytes(size, size), Some(size))),
            BlobStatus::Partial { .. } => {
                let bitfield = self.store.observe(hash).await.map_err(store_failed)?;
                let bytes = disk::blob_bytes(bitfield.total_bytes(), bitfield.size());
                Some((bytes, None))
            }
        })
    }

    /// Measures what the tags keep, and counts what they no longer keep as reclaiming.
    ///
    /// Blobs that were complete at the last measure are not asked for again.
    async fn measure_tags(&self, roots: HashSet<HashAndFormat>) -> Result<(), CacheError> {
        let mut blobs = HashSet::new();
        let mut complete = true;
        for root in &roots {
            blobs.insert(root.hash);
            if root.format == BlobFormat::HashSeq {
                match self.store.get_bytes(root.hash).await {
                    Ok(bytes) => blobs.extend(HashSeq::new(bytes).into_iter().flatten()),
                    // Not in the store yet, so its children are not known.
                    Err(_) => complete = false,
                }
            }
        }
        let known: HashMap<Hash, (u64, bool)> = self.lock().tagged.hashes.clone();
        let mut hashes = HashMap::with_capacity(blobs.len());
        for hash in blobs {
            if let Some(&(bytes, true)) = known.get(&hash) {
                hashes.insert(hash, (bytes, true));
                continue;
            }
            let measured = self.measure(hash).await?;
            let blob_complete = matches!(measured, Some((_, Some(_))));
            complete &= blob_complete;
            let bytes = measured.map_or(0, |(bytes, _)| bytes);
            hashes.insert(hash, (bytes, blob_complete));
        }
        debug!(
            tags = roots.len(),
            blobs = hashes.len(),
            complete,
            "measured the tags"
        );
        let tagged = Tagged {
            roots,
            hashes,
            complete,
            measured: true,
        };
        let mut state = self.lock();
        let old = std::mem::replace(&mut state.tagged, tagged);
        for (hash, (bytes, _)) in old.hashes {
            if !state.is_protected(&hash) && !state.entries.contains_key(&hash) {
                state.reclaiming.insert(hash, Reclaim::new(bytes));
            }
        }
        Ok(())
    }

    /// Measures the entries that are not known to be complete.
    ///
    /// A complete blob does not change, so it is measured once. An entry of
    /// a blob that two passes in a row find missing from the store, and not
    /// temp-protected, is removed. One pass is not enough: a reader touches
    /// a blob before its first fetch, and its protection can end between the
    /// measure and the check.
    async fn measure_entries(&self) -> Result<(), CacheError> {
        let unknown: Vec<Hash> = self
            .lock()
            .entries
            .iter()
            .filter(|(_, entry)| entry.size.is_none())
            .map(|(hash, _)| *hash)
            .collect();
        for hash in unknown {
            let measured = self.measure(hash).await?;
            let mut state = self.lock();
            let protected = state.temp_protected.contains_key(&hash);
            let Some(entry) = state.entries.get_mut(&hash) else {
                continue;
            };
            match measured {
                Some((bytes, size)) => {
                    (entry.bytes, entry.size, entry.missing) = (bytes, size, false);
                }
                None if protected => {}
                None if entry.missing => {
                    state.remove_missing(hash);
                    debug!(%hash, "dropped the entry of a blob not in the store");
                }
                None => entry.missing = true,
            }
        }
        Ok(())
    }

    /// Returns the bytes of temp-protected blobs that are not tagged.
    async fn measure_temp_protected(&self) -> Result<u64, CacheError> {
        let (mut bytes, unknown) = {
            let state = self.lock();
            let mut bytes = 0;
            let mut unknown = Vec::new();
            for hash in state.temp_protected.keys() {
                if state.tagged.hashes.contains_key(hash) {
                    continue;
                }
                match state.entries.get(hash) {
                    Some(entry) => bytes += entry.bytes,
                    None => unknown.push(*hash),
                }
            }
            (bytes, unknown)
        };
        for hash in unknown {
            bytes += self.measure(hash).await?.map_or(0, |(bytes, _)| bytes);
        }
        Ok(bytes)
    }

    /// Stops counting blobs that garbage collection deleted.
    ///
    /// Warns once if evicted blobs stay in the store for long: the store's
    /// collection loop stops for good at its first error.
    async fn measure_reclaiming(&self) -> Result<(), CacheError> {
        let hashes: Vec<Hash> = self.lock().reclaiming.keys().copied().collect();
        for hash in hashes {
            let status = self
                .store
                .blobs()
                .status(hash)
                .await
                .map_err(store_failed)?;
            if matches!(status, BlobStatus::NotFound) {
                self.lock().reclaiming.remove(&hash);
            }
        }
        let stalled = self
            .lock()
            .reclaiming
            .values()
            .any(|reclaim| reclaim.since.elapsed() >= RECLAIM_STALL);
        if self.reclaim_stalled.swap(stalled, Ordering::Relaxed) != stalled && stalled {
            warn!(
                after_s = RECLAIM_STALL.as_secs(),
                "evicted blobs are still in the store; is garbage collection on?"
            );
        }
        Ok(())
    }

    /// Counts cached, tagged and reclaiming bytes, and computes the limit.
    ///
    /// Returns the usage, and the bytes to release to get down to the low
    /// water mark.
    fn account(&self, disk: &Disk, temp_protected: u64) -> (Usage, u64) {
        let max_bytes = self.max_bytes.load(Ordering::Relaxed);
        let mut state = self.lock();
        state.drop_unused_groups();
        let State {
            entries,
            temp_protected: protections,
            tagged,
            reclaiming,
            usage,
            ..
        } = &mut *state;
        let held = |hash: &Hash| tagged.hashes.contains_key(hash) || protections.contains_key(hash);
        let cached = entries
            .iter()
            .filter(|(hash, _)| !held(hash))
            .map(|(_, entry)| entry.bytes)
            .sum();
        let tagged_bytes = tagged.hashes.values().map(|(bytes, _)| bytes).sum();
        // Blobs held again are no longer reclaiming.
        reclaiming.retain(|hash, _| !entries.contains_key(hash) && !held(hash));
        let reclaiming_bytes = reclaiming.values().map(|reclaim| reclaim.bytes).sum();
        let limit = match &disk.free {
            Some(Ok(free)) => {
                self.free_unknown.store(false, Ordering::Relaxed);
                // The cache may use what is free above the minimum, what it
                // uses now, and what garbage collection is about to free.
                let room = free.saturating_sub(self.config.min_free_bytes);
                max_bytes.min(cached + reclaiming_bytes + room)
            }
            Some(Err(error)) => {
                if !self.free_unknown.swap(true, Ordering::Relaxed) {
                    warn!(%error, "cannot read the free disk space; only the maximum limits the cache");
                }
                max_bytes
            }
            None => max_bytes,
        };
        let need = if cached > share(limit, self.config.high_water) {
            cached - share(limit, self.config.low_water)
        } else {
            0
        };
        *usage = Usage {
            cached,
            tagged: tagged_bytes,
            temp_protected,
            reclaiming: reclaiming_bytes,
            overhead: disk.overhead,
            limit,
            entries: entries.len(),
        };
        (*usage, need)
    }

    /// Evicts entries until `need` bytes are released, and queues the removal of their tags.
    fn release(&self, need: u64, limit: u64) -> Usage {
        let candidates = self.lock().candidates();
        // Sorted outside the lock, which every use takes: at 100k entries
        // the sort takes about 16 ms.
        let order = candidates.into_order(share(limit, self.config.probation_share));
        let mut state = self.lock();
        let mut released = 0;
        let mut count = 0usize;
        for candidate in order {
            if released >= need {
                break;
            }
            let hash = candidate.hash;
            // Used or protected since the sort: keep it.
            let unchanged = state
                .entries
                .get(&hash)
                .is_some_and(|entry| entry.last_used_ms == candidate.last_used_ms);
            if !unchanged || state.is_protected(&hash) {
                continue;
            }
            if let Some(bytes) = state.evict(hash) {
                released += bytes;
                count += 1;
                debug!(%hash, bytes, "evicted");
            }
        }
        let usage = state.usage;
        info!(
            released,
            entries = count,
            cached = usage.cached,
            limit = usage.limit,
            "evicted blobs"
        );
        usage
    }

    /// Saves the order of use, if there is a state directory.
    ///
    /// The save runs on a blocking thread and finishes even if this future
    /// is dropped. Saves run one at a time, in order.
    async fn save(&self) -> Result<(), CacheError> {
        let Some(snapshot) = self.snapshot.clone() else {
            return Ok(());
        };
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || snapshot.save(&state))
            .await
            .map_err(state_failed)?
            .map_err(state_failed)
    }

    /// Returns the pause after a pass, so that passes take a tenth of the time.
    fn pause(&self) -> Duration {
        let took = Duration::from_millis(self.pass_ms.load(Ordering::Relaxed));
        MIN_PASS_GAP.max(took.saturating_mul(PASS_SHARE))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("poisoned")
    }
}

/// What woke the eviction task.
enum Event {
    Woken,
    Pass,
    Save,
}

/// The eviction task: passes, and saves of the order of use.
///
/// A pass runs every [`CacheConfig::eviction_interval`], or one pause after
/// something wakes the task.
async fn run(inner: Arc<Inner>) {
    let mut next_pass = tokio::time::Instant::now();
    let first_save = tokio::time::Instant::now() + inner.config.save_interval;
    let mut saves = tokio::time::interval_at(first_save, inner.config.save_interval);
    saves.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut failing = false;
    loop {
        let event = tokio::select! {
            () = inner.wake.notified() => Event::Woken,
            () = tokio::time::sleep_until(next_pass) => Event::Pass,
            _ = saves.tick() => Event::Save,
        };
        match event {
            Event::Woken => {
                next_pass = next_pass.min(tokio::time::Instant::now() + inner.pause());
            }
            Event::Pass => {
                match inner.pass().await {
                    Ok(_) if failing => {
                        info!("eviction passes work again");
                        failing = false;
                    }
                    Ok(_) => {}
                    // Logged once per failure streak, since passes come often.
                    Err(error) if !failing => {
                        warn!(%error, "eviction pass failed");
                        failing = true;
                    }
                    Err(error) => debug!(%error, "eviction pass failed again"),
                }
                next_pass =
                    tokio::time::Instant::now() + inner.config.eviction_interval.max(inner.pause());
            }
            Event::Save => {
                if let Err(error) = inner.save().await {
                    warn!(%error, "cannot save the cache state");
                }
            }
        }
    }
}

/// Returns `share` of `bytes`.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a share of a byte count needs no more precision than f64 has, and is positive"
)]
fn share(bytes: u64, share: f64) -> u64 {
    (bytes as f64 * share) as u64
}

#[track_caller]
fn store_failed(error: impl std::error::Error + Send + Sync + 'static) -> CacheError {
    e!(CacheError::Store, AnyError::from_std(error))
}

#[track_caller]
fn state_failed(error: impl std::error::Error + Send + Sync + 'static) -> CacheError {
    e!(CacheError::State, AnyError::from_std(error))
}
