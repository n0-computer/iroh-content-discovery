//! A size-bounded, least-recently-used cache over an iroh-blobs store.
//!
//! [`BlobCache`] works over any [`Store`], such as an [`FsStore`] or a
//! [`MemStore`]. The caller creates the store and turns its garbage
//! collection on. The cache decides what garbage collection keeps, with the
//! store's own tags. It counts and evicts its entries. Content under another
//! tag or a temp protection is never counted or evicted. Garbage collection
//! deletes everything else.
//!
//! - **Entry**: a blob the cache tracks. [`BlobCache::touch`] records a use,
//!   and adds an entry for a new blob. Entries count against the limit.
//!   Above the high water mark, eviction removes entries until the cached
//!   bytes are down to the low water mark. Entries used once go first while
//!   they take more than [`CacheConfig::probation_share`] of the limit, then
//!   the least recently used of all.
//! - **Group**: a label on entries, chosen by the caller, such as the site a
//!   blob was served for. A blob can be in several groups.
//!   [`BlobCache::groups`] lists them with their size, and
//!   [`BlobCache::forget`] removes a group.
//! - **Tag**: an iroh-blobs named tag, set through the store. Tagged content
//!   is never evicted and does not count against the limit. A hash sequence
//!   tag keeps the blobs it names too. [`BlobCache::tagged`] reports what
//!   each tag keeps.
//! - **Temp protection**: a [`TempProtection`] keeps a blob while a fetch or
//!   a read runs. It holds an iroh-blobs temp tag, and does not count against
//!   the limit either. A download that should not stay in the cache is
//!   fetched under a temp protection without a touch: it never becomes an
//!   entry, and garbage collection deletes it once the protection is
//!   dropped.
//!
//! Each entry has a raw tag per group in the store: `cache/<group>/<hash>`,
//! or `cache/<hash>` for a use without a group. The tags keep the entries
//! from garbage collection, and decide what is in the cache. Leave the
//! `cache/` prefix to the cache.
//!
//! Evicted content counts as reclaiming until garbage collection has
//! deleted it. That takes up to one interval of the store's collection,
//! which the caller sets in its [`GcConfig`]. An interval between 30 seconds
//! and 5 minutes works well.
//!
//! The cached bytes are what evicting the entries frees, as the store
//! reports it: the bytes of a blob that are present, and its outboard. With
//! [`CacheConfig::store_dir`], the cache also reads the size of the store's
//! database as overhead, and keeps [`CacheConfig::min_free_bytes`] of the
//! disk free.
//!
//! The tags hold what is cached. The only other state is the order of use.
//! With [`CacheConfig::state_dir`], the last use and the number of uses of
//! each entry are saved to the file `cache-state` there, every
//! [`CacheConfig::save_interval`] and on [`BlobCache::shutdown`]. Without it,
//! or if the file is lost, entries without a saved use count as the oldest.
//!
//! [`BlobCache::stats`] counts hits, misses, evictions, and refetches of
//! evicted blobs since the cache was created. The cache does not see reads,
//! so readers report them with [`BlobCache::record_hit`] and
//! [`BlobCache::record_miss`].
//!
//! [`FsStore`]: iroh_blobs::store::fs::FsStore
//! [`MemStore`]: iroh_blobs::store::mem::MemStore
//! [`GcConfig`]: iroh_blobs::store::GcConfig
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
//! ```

#![deny(clippy::all)]
#![warn(clippy::pedantic)]

mod disk;
mod snapshot;
mod state;
mod tags;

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
use n0_error::{AnyError, e, ensure, stack_error};
use n0_future::{StreamExt, task::AbortOnDropHandle};
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use crate::{
    disk::Disk,
    snapshot::Snapshot,
    state::{Observed, Reclaim, State, Tagged},
    tags::TagOp,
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
/// methods. More fields may come in later versions.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CacheConfig {
    /// Upper bound for cached content.
    ///
    /// Tagged content and overhead do not count against it.
    pub max_bytes: u64,
    /// Disk space to leave free, if [`Self::store_dir`] is set.
    ///
    /// The limit drops below [`Self::max_bytes`] when the disk fills up.
    pub min_free_bytes: u64,
    /// Share of the limit above which eviction starts.
    pub high_water: f64,
    /// Share of the limit that eviction brings the cached content down to.
    pub low_water: f64,
    /// Share of the limit that entries used once may take before they go first.
    ///
    /// Above it, eviction removes the least recently used of these entries
    /// before any entry used twice or more. So one visit to a large site does
    /// not push out what is used again.
    pub probation_share: f64,
    /// Interval of eviction passes when nothing asks for one sooner.
    ///
    /// Passes come further apart when they take long, so that they take at
    /// most a tenth of the time.
    pub eviction_interval: Duration,
    /// How often the order of use is saved, if [`Self::state_dir`] is set.
    ///
    /// A crash loses the uses since the last save.
    pub save_interval: Duration,
    /// Directory of the file store, to measure it on disk.
    ///
    /// With it, the store's database counts as overhead, and the limit keeps
    /// [`Self::min_free_bytes`] of the disk free.
    pub store_dir: Option<PathBuf>,
    /// Directory for the order of use, saved in the file `cache-state`.
    ///
    /// Without it, the order lives in memory only.
    pub state_dir: Option<PathBuf>,
}

impl CacheConfig {
    /// Returns a configuration with a limit of `max_bytes`.
    ///
    /// The other fields have defaults: 1 GiB kept free, eviction from 90%
    /// down to 70%, 10% of the limit for entries used once, an eviction pass
    /// every 10 seconds, a save every 5 minutes, and no
    /// directories.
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

    /// Sets the directory of the file store, to measure it on disk.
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

    /// Rejects values that would make eviction do the wrong thing.
    fn validate(&self) -> Result<(), CacheError> {
        // Written so that NaN fails too.
        ensure!(
            self.low_water > 0.0 && self.low_water <= self.high_water && self.high_water <= 1.0,
            CacheError::Config {
                reason: "watermarks must satisfy 0 < low_water <= high_water <= 1"
            }
        );
        ensure!(
            (0.0..=1.0).contains(&self.probation_share),
            CacheError::Config {
                reason: "probation_share must be between 0 and 1"
            }
        );
        ensure!(
            !self.eviction_interval.is_zero() && !self.save_interval.is_zero(),
            CacheError::Config {
                reason: "intervals must not be zero"
            }
        );
        Ok(())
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
    ///
    /// Content that lost its last tag counts here too.
    pub reclaiming: u64,
    /// Bytes of the store's database and the cache's state file.
    ///
    /// Zero unless [`CacheConfig::store_dir`] or [`CacheConfig::state_dir`]
    /// is set.
    pub overhead: u64,
    /// The limit for cached content in effect.
    ///
    /// It is less than the maximum when free disk space is low.
    pub limit: u64,
    /// Number of entries.
    pub entries: usize,
}

/// Counters of a cache since it was created.
///
/// They are not saved, and start at zero with every [`BlobCache::new`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Ranges read that had all their bytes in the store.
    ///
    /// Readers report them with [`BlobCache::record_hit`]. One read of a
    /// blob can report several ranges.
    pub hits: u64,
    /// Bytes of the ranges in [`Self::hits`].
    pub hit_bytes: u64,
    /// Ranges read that needed a fetch first.
    ///
    /// Readers report them with [`BlobCache::record_miss`].
    pub misses: u64,
    /// Bytes of the ranges in [`Self::misses`], fetched or not.
    pub miss_bytes: u64,
    /// Entries that eviction removed.
    ///
    /// Removals through [`BlobCache::forget`] and [`BlobCache::clear`] do
    /// not count.
    pub evicted: u64,
    /// Bytes that the entries in [`Self::evicted`] counted.
    pub evicted_bytes: u64,
    /// Evicted blobs that were used again.
    ///
    /// Only the last 4096 evicted blobs are known. Many refetches mean that
    /// the limit is too small for what is used.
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
///
/// Every operation that talks to the store can fail with
/// [`CacheError::Store`].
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
    /// The saved order of use, if there is a state directory.
    snapshot: Option<Arc<Snapshot>>,
    /// Wakes the eviction task early.
    wake: Notify,
    /// Lets one eviction pass run at a time.
    ///
    /// Two passes that overlap would both release the same excess.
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
    /// Whether [`BlobCache::shutdown`] was called.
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

impl TempProtection {
    /// Returns the hash of the protected blob.
    #[must_use]
    pub fn hash(&self) -> Hash {
        self.hash
    }
}

impl fmt::Debug for TempProtection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TempProtection")
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}

impl Drop for TempProtection {
    fn drop(&mut self) {
        self.state
            .lock()
            .expect("poisoned")
            .remove_temp_protection(self.hash);
    }
}

impl BlobCache {
    /// Creates a cache over `store`, and starts its eviction task.
    ///
    /// Turn the store's garbage collection on, or evicted blobs stay. The
    /// entries come from the membership tags in the store, and their order
    /// from `cache-state` in [`CacheConfig::state_dir`]. Entries without a
    /// saved use count as the oldest. Call it within a Tokio runtime.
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
        Ok(Self {
            inner,
            task: Arc::new(AbortOnDropHandle::new(task)),
        })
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
    /// the protection may go. It also wakes the eviction task, since the
    /// cache may have grown.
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
    /// membership tag is already gone, is in neither list, so the blob is
    /// deleted while it is read. The fix belongs in iroh-blobs, which plans
    /// to list every temp tag that existed during a run.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Store`] if the store cannot create a temp tag.
    pub async fn temp_protect(&self, hash: Hash) -> Result<TempProtection, CacheError> {
        let tag = self
            .inner
            .store
            .tags()
            .temp_tag(HashAndFormat::raw(hash))
            .await
            .map_err(store_failed)?;
        self.inner.lock().add_temp_protection(hash);
        Ok(TempProtection {
            state: self.inner.state.clone(),
            hash,
            _tag: tag,
        })
    }

    /// Returns every named tag, with how much of its content is in the store.
    ///
    /// The cache's own `cache/` tags are not listed.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Store`] if the store cannot list the tags or
    /// their content.
    pub async fn tagged(&self) -> Result<Vec<TaggedUsage>, CacheError> {
        let list = self.inner.other_tags().await?;
        let mut usages = Vec::with_capacity(list.len());
        for (name, content) in list {
            let local = self
                .inner
                .store
                .remote()
                .local(content)
                .await
                .map_err(store_failed)?;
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
    ///
    /// A group goes once it has no entries, at the latest with the next
    /// eviction pass.
    #[must_use]
    pub fn groups(&self) -> Vec<GroupUsage> {
        self.inner.lock().group_usages()
    }

    /// Removes `group`: its tags, and the entries in no other group.
    ///
    /// Returns the bytes the removed entries counted as cached. Garbage
    /// collection then deletes the blobs, unless another group, a tag or a
    /// temp protection keeps them. The tags are gone from the store, and the
    /// saved order of use no longer lists the removed entries, before this
    /// returns.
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
    /// Garbage collection then deletes the blobs, except tagged and
    /// temp-protected ones. The tags are gone from the store, and the saved
    /// order of use is empty, before this returns.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Store`] if the tags cannot be removed, and
    /// [`CacheError::State`] if the order cannot be saved. The removal is in
    /// effect in memory then, and done with the next pass or save.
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

    /// Changes the upper bound for cached content.
    ///
    /// A smaller bound starts an eviction pass.
    pub fn set_max_bytes(&self, max_bytes: u64) {
        info!(max_bytes, "blob cache limit changed");
        self.inner.max_bytes.store(max_bytes, Ordering::Relaxed);
        self.inner.wake.notify_one();
    }

    /// Returns the state after the last eviction pass.
    ///
    /// Before the first pass, every field but the entries is zero.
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
    /// The cache does not see reads, so readers report them. Call it for each
    /// range read from the store, and [`Self::record_miss`] for each range
    /// that needed a fetch first. Neither records a use: call
    /// [`Self::touch`] for that.
    pub fn record_hit(&self, bytes: u64) {
        let stats = &mut self.inner.lock().stats;
        stats.hits += 1;
        stats.hit_bytes += bytes;
    }

    /// Counts a read of `bytes` bytes that had to fetch some of them.
    ///
    /// `bytes` is the whole range read, not only the fetched part. See
    /// [`Self::record_hit`].
    pub fn record_miss(&self, bytes: u64) {
        let stats = &mut self.inner.lock().stats;
        stats.misses += 1;
        stats.miss_bytes += bytes;
    }

    /// Runs an eviction pass now and returns the state after it.
    ///
    /// The pass evicts only if the cached content is above the high water
    /// mark. Dropping the future leaves the cache consistent.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Store`] if the store cannot list or change
    /// tags or report on blobs, and [`CacheError::Disk`] if the store's
    /// files cannot be measured.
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

/// What a pass found.
struct Account {
    usage: Usage,
    /// Bytes to release to get down to the low water mark, or zero.
    need: u64,
}

impl Inner {
    /// Measures the cache and evicts entries if it is too large.
    ///
    /// Releasing starts above the high water mark and stops at the low water
    /// mark. Every change to the state happens in one step without an await,
    /// and tag changes are queued, so the pass can be dropped at any await.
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
        let roots = self.tag_roots().await?;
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
        let account = self.account(&disk, temp_protected);
        let took = started.elapsed();
        self.pass_ms.store(
            u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        debug!(
            cached = account.usage.cached,
            tagged = account.usage.tagged,
            temp_protected = account.usage.temp_protected,
            reclaiming = account.usage.reclaiming,
            overhead = account.usage.overhead,
            limit = account.usage.limit,
            took_ms = took.as_millis(),
            "measured the cache"
        );
        if account.need == 0 {
            return Ok(account.usage);
        }
        let usage = self.release(account.need, account.usage.limit);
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
            let op = self.lock().next_op();
            let Some(op) = op else {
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

    /// Makes the entries match the membership tags in the store.
    ///
    /// Returns the number of entries added and removed.
    async fn reconcile(&self) -> Result<(usize, usize), CacheError> {
        let _writes = self.tag_writes.lock().await;
        // No change may be queued or running while the tags are listed.
        self.flush_locked().await?;
        let mut tags = self
            .store
            .tags()
            .list_prefix(tags::PREFIX)
            .await
            .map_err(store_failed)?;
        let mut observed = Observed::new();
        let mut foreign = Vec::new();
        while let Some(tag) = tags.next().await {
            let tag = tag.map_err(store_failed)?;
            match tags::group_of(&tag.name) {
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
            self.store.tags().delete(name).await.map_err(store_failed)?;
        }
        let counts = self.lock().reconcile(observed);
        *self.reconciled.lock().expect("poisoned") = Instant::now();
        Ok(counts)
    }

    /// Returns the content that the store's named tags name, but for the cache's.
    async fn tag_roots(&self) -> Result<HashSet<HashAndFormat>, CacheError> {
        let tags = self.other_tags().await?;
        Ok(tags.into_iter().map(|(_, content)| content).collect())
    }

    /// Returns the store's named tags but the membership tags, with their content.
    ///
    /// The membership tags sort together, one per entry and group. The two
    /// ranges around them are listed, so that a pass does not stream every
    /// membership tag only to skip it.
    async fn other_tags(&self) -> Result<Vec<(Tag, HashAndFormat)>, CacheError> {
        let tags = self.store.tags();
        let mut list = Vec::new();
        for range in [
            ListOptions::range(..tags::PREFIX),
            ListOptions::range(tags::PREFIX_END..),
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
                Some((
                    disk::blob_bytes(bitfield.total_bytes(), bitfield.size()),
                    None,
                ))
            }
        })
    }

    /// Measures what the tags keep, and counts what they no longer keep.
    ///
    /// Blobs that were complete at the last measure are not asked for again.
    /// Blobs that left the tagged set and have no entry count as reclaiming.
    async fn measure_tags(&self, roots: HashSet<HashAndFormat>) -> Result<(), CacheError> {
        let mut blobs = HashSet::new();
        let mut complete = true;
        for root in &roots {
            blobs.insert(root.hash);
            if root.format == BlobFormat::HashSeq {
                match self.store.get_bytes(root.hash).await {
                    Ok(bytes) => {
                        if let Some(seq) = HashSeq::new(bytes) {
                            blobs.extend(seq);
                        }
                    }
                    // Not in the store yet, so its children are not known.
                    Err(_) => complete = false,
                }
            }
        }
        let known: HashMap<Hash, u64> = self
            .lock()
            .tagged
            .hashes
            .iter()
            .filter(|(_, (_, complete))| *complete)
            .map(|(hash, (bytes, _))| (*hash, *bytes))
            .collect();
        let mut hashes = HashMap::with_capacity(blobs.len());
        for hash in blobs {
            if let Some(bytes) = known.get(&hash) {
                hashes.insert(hash, (*bytes, true));
                continue;
            }
            let measured = self.measure(hash).await?;
            let blob_complete = matches!(measured, Some((_, Some(_))));
            complete &= blob_complete;
            hashes.insert(
                hash,
                (measured.map_or(0, |(bytes, _)| bytes), blob_complete),
            );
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
            if state.tagged.hashes.contains_key(&hash)
                || state.entries.contains_key(&hash)
                || state.temp_protected.contains_key(&hash)
            {
                continue;
            }
            state.reclaiming.insert(
                hash,
                Reclaim {
                    bytes,
                    since: Instant::now(),
                },
            );
        }
        Ok(())
    }

    /// Measures the entries that are not known to be complete.
    ///
    /// A complete blob does not change, so it is measured once. An entry of
    /// a blob that two passes in a row find missing from the store, and not
    /// temp-protected, is removed, since there is nothing to keep. One pass
    /// is not enough: a reader touches a blob before its first fetch, and
    /// its protection can end between the measure and the check.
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
            match measured {
                Some((bytes, size)) => {
                    if let Some(entry) = state.entries.get_mut(&hash) {
                        entry.bytes = bytes;
                        entry.size = size;
                        entry.missing = false;
                    }
                }
                None if !state.temp_protected.contains_key(&hash) => {
                    let Some(entry) = state.entries.get_mut(&hash) else {
                        continue;
                    };
                    if entry.missing {
                        state.remove_missing(hash);
                        debug!(%hash, "dropped the entry of a blob not in the store");
                    } else {
                        entry.missing = true;
                    }
                }
                None => {}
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
    /// Warns once if evicted blobs stay in the store for long, which means
    /// that garbage collection is off or stopped. The store's collection
    /// loop stops for good at its first error.
    async fn measure_reclaiming(&self) -> Result<(), CacheError> {
        let hashes: Vec<Hash> = self.lock().reclaiming.keys().copied().collect();
        for hash in hashes {
            let gone = matches!(
                self.store
                    .blobs()
                    .status(hash)
                    .await
                    .map_err(store_failed)?,
                BlobStatus::NotFound
            );
            if gone {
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
    fn account(&self, disk: &Disk, temp_protected: u64) -> Account {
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
        let cached = entries
            .iter()
            .filter(|(hash, _)| {
                !tagged.hashes.contains_key(*hash) && !protections.contains_key(*hash)
            })
            .map(|(_, entry)| entry.bytes)
            .sum();
        let tagged_bytes = tagged.hashes.values().map(|(bytes, _)| bytes).sum();
        // Blobs held again are no longer reclaiming.
        reclaiming.retain(|hash, _| {
            !entries.contains_key(hash)
                && !tagged.hashes.contains_key(hash)
                && !protections.contains_key(hash)
        });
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
        let high = share(limit, self.config.high_water);
        let need = if cached > high {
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
        Account {
            usage: *usage,
            need,
        }
    }

    /// Evicts entries until `need` bytes are released.
    ///
    /// Entries used once go first while they take more than
    /// [`CacheConfig::probation_share`] of `limit`. Then entries go least
    /// recently used first. Their tags are queued for removal.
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
        info!(
            released,
            entries = count,
            cached = state.usage.cached,
            limit = state.usage.limit,
            "evicted blobs"
        );
        state.usage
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
/// something wakes the task. [`BlobCache`] aborts the task when its last
/// clone is dropped.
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

/// Wraps a failure of the store into [`CacheError::Store`].
#[track_caller]
fn store_failed(error: impl std::error::Error + Send + Sync + 'static) -> CacheError {
    e!(CacheError::Store, AnyError::from_std(error))
}

/// Wraps a failure to save the state into [`CacheError::State`].
#[track_caller]
fn state_failed(error: impl std::error::Error + Send + Sync + 'static) -> CacheError {
    e!(CacheError::State, AnyError::from_std(error))
}
