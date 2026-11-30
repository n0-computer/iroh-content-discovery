//! A size-bounded, least-recently-used cache on an iroh-blobs file store.
//!
//! [`BlobCache`] opens an [`FsStore`] with garbage collection on, and decides
//! what garbage collection keeps. The cache counts and evicts its entries.
//! Content under a tag or a temp protection is never counted or evicted.
//! Garbage collection deletes everything else.
//!
//! - **Entry**: a blob the cache tracks. [`BlobCache::touch`] records a use,
//!   and adds an entry for a new blob. Entries count against the limit.
//!   Above the high water mark, eviction removes entries until the cached
//!   bytes are down to the low water mark. Entries used once go first while
//!   they take more than [`CacheConfig::probation_share`] of the limit, then
//!   the least recently used of all.
//! - **Group**: a label on entries, chosen by the caller, such as the site a
//!   blob was served for. [`BlobCache::groups`] lists them with their size,
//!   and [`BlobCache::forget`] removes a group's entries.
//! - **Tag**: an iroh-blobs named tag, set through [`BlobCache::store`].
//!   Tagged content is never evicted and does not count against the limit.
//!   A hash sequence tag keeps the blobs it names too.
//!   [`BlobCache::tagged`] reports what each tag keeps.
//! - **Temp protection**: a [`TempProtection`] keeps a blob while a fetch or
//!   a read runs. It does not count against the limit either. A download
//!   that should not stay in the cache is fetched under a temp protection
//!   without a touch: it never becomes an entry, and garbage collection
//!   deletes it once the protection is dropped.
//!
//! Evicted content counts as reclaiming until garbage collection has
//! deleted it. iroh-blobs offers no way to run a collection on demand, and
//! the run under way at an eviction keeps the blob, so that takes up to two
//! [`CacheConfig::gc_interval`]s and the time of the runs.
//!
//! The cached bytes are what evicting the entries frees: the allocated
//! blocks of their files (partial blobs are sparse), and for blobs stored in
//! the store's database, their size there. The store's database and the
//! cache's own state file are overhead. They are not part of the limit, and
//! the store's database never shrinks. The limit drops below
//! [`CacheConfig::max_bytes`] to keep [`CacheConfig::min_free_bytes`] of the
//! disk free.
//!
//! [`BlobCache::stats`] counts hits, misses, evictions, and refetches of
//! evicted blobs since the cache was loaded. The cache does not see reads,
//! so readers report them with [`BlobCache::record_hit`] and
//! [`BlobCache::record_miss`].
//!
//! The entries live in memory and in `cache.redb` in the store directory.
//! Uses are written every few seconds without an fsync, and durably every
//! [`CacheConfig::save_interval`] and on [`BlobCache::shutdown`]. A crash
//! loses the uses since the last durable write, never tags.
//!
//! # Examples
//!
//! ```
//! # #[tokio::main]
//! # async fn main() -> n0_error::Result<()> {
//! use iroh_blobs::{Hash, HashAndFormat};
//! use iroh_blobs_cache::{BlobCache, CacheConfig};
//!
//! # let dir = tempfile::tempdir()?;
//! let cache = BlobCache::load(dir.path(), CacheConfig::new(512 * 1024 * 1024)).await?;
//! let data = b"some content";
//! let hash = Hash::new(data);
//! // Taken before the blob is stored, so that garbage collection cannot
//! // delete a partial download.
//! let protection = cache.temp_protect(hash);
//! cache.store().add_slice(data).temp_tag().await?;
//! // Records the use: the blob is cached from now on.
//! cache.touch(hash, Some("example.org"));
//! drop(protection);
//! // Never evicted, and not counted against the limit.
//! cache
//!     .store()
//!     .tags()
//!     .set("my-site", HashAndFormat::raw(hash))
//!     .await?;
//! cache.shutdown().await?;
//! # Ok(())
//! # }
//! ```

#![deny(clippy::all)]
#![warn(clippy::pedantic)]

mod db;
mod disk;
mod migrate;
mod state;

use std::{
    collections::{HashMap, HashSet},
    fmt,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

/// The iroh-blobs crate, whose types appear in this crate's API.
pub use iroh_blobs;
use iroh_blobs::{
    BlobFormat, Hash, HashAndFormat,
    api::{Store, Tag, proto::BlobStatus},
    hashseq::HashSeq,
    store::{
        GcConfig, ProtectCb, ProtectOutcome,
        fs::{FsStore, options::Options},
    },
};
use n0_error::{AnyError, e, ensure, stack_error};
use n0_future::{StreamExt, task::AbortOnDropHandle};
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use crate::{
    db::{Db, Origin},
    disk::Disk,
    state::{Reclaim, State, Tagged},
};

/// The store's database, in the store directory.
const STORE_DB_FILE: &str = "blobs.db";
/// The cache's state database, in the store directory.
const STATE_FILE: &str = "cache.redb";
/// Shortest pause between two eviction passes.
const MIN_PASS_GAP: Duration = Duration::from_secs(1);
/// How often a pass measures the tags again while tagged content is incomplete.
///
/// Incomplete tagged content can grow as it is fetched.
const TAGS_REMEASURE: Duration = Duration::from_secs(60);
/// Measuring the store takes at most one part in this many of the time.
const WALK_SHARE: u32 = 10;
/// How often uses are written to the state database without an fsync.
const WRITE_INTERVAL: Duration = Duration::from_secs(5);
/// Collection intervals without a run after which reclaiming content warns.
const GC_STALL_INTERVALS: u32 = 3;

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
    /// Disk space to leave free.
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
    /// Interval of the store's garbage collection, which deletes evicted blobs.
    pub gc_interval: Duration,
    /// Interval of eviction passes when nothing asks for one sooner.
    ///
    /// Passes come further apart when measuring the store takes long, so that
    /// measuring takes at most a tenth of the time.
    pub eviction_interval: Duration,
    /// How often the uses are written to disk durably.
    ///
    /// Writes without an fsync come every few seconds in between.
    pub save_interval: Duration,
}

impl CacheConfig {
    /// Returns a configuration with a limit of `max_bytes`.
    ///
    /// The other fields have defaults: 1 GiB kept free, eviction from 90%
    /// down to 70%, 10% of the limit for entries used once, garbage
    /// collection every 30 seconds, an eviction pass every 10 seconds, and a
    /// durable write every 5 minutes.
    #[must_use]
    pub fn new(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            min_free_bytes: 1024 * 1024 * 1024,
            high_water: 0.9,
            low_water: 0.7,
            probation_share: 0.1,
            gc_interval: Duration::from_secs(30),
            eviction_interval: Duration::from_secs(10),
            save_interval: Duration::from_secs(300),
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

    /// Sets the interval of the store's garbage collection.
    #[must_use]
    pub fn with_gc_interval(mut self, gc_interval: Duration) -> Self {
        self.gc_interval = gc_interval;
        self
    }

    /// Sets the interval of eviction passes.
    #[must_use]
    pub fn with_eviction_interval(mut self, eviction_interval: Duration) -> Self {
        self.eviction_interval = eviction_interval;
        self
    }

    /// Sets how often the uses are written to disk durably.
    #[must_use]
    pub fn with_save_interval(mut self, save_interval: Duration) -> Self {
        self.save_interval = save_interval;
        self
    }

    /// Rejects values that would make eviction do the wrong thing.
    ///
    /// A zero garbage collection interval would also make the store's
    /// collection loop spin.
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
            !self.gc_interval.is_zero()
                && !self.eviction_interval.is_zero()
                && !self.save_interval.is_zero(),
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
    /// Bytes that eviction released and garbage collection has not deleted yet.
    ///
    /// Content that lost its last tag counts here too.
    pub reclaiming: u64,
    /// Bytes of the store's database and the cache's state database.
    pub overhead: u64,
    /// The limit for cached content in effect.
    ///
    /// It is less than the maximum when free disk space is low.
    pub limit: u64,
    /// Number of entries.
    pub entries: usize,
}

/// Counters of a cache since it was loaded.
///
/// They are not saved, and start at zero with every load.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Reads that found all their bytes in the store.
    pub hits: u64,
    /// Bytes of the reads in [`Self::hits`].
    pub hit_bytes: u64,
    /// Reads that had to fetch some of their bytes.
    pub misses: u64,
    /// Bytes of the reads in [`Self::misses`], fetched or not.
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
    /// Entries of tagged or temp-protected blobs count here too.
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
    /// The store could not be opened, or did not carry out a request.
    #[error("blob store failed")]
    Store {
        /// The store's error.
        source: AnyError,
    },
    /// The cache's state database could not be opened or written.
    #[error("cache state failed")]
    State {
        /// The database's error.
        source: AnyError,
    },
    /// The store could not be measured on disk.
    #[error("cannot measure the store on disk")]
    Disk {
        /// The underlying IO failure.
        #[error(std_err)]
        source: std::io::Error,
    },
}

/// A size-bounded cache on an iroh-blobs [`FsStore`].
///
/// Clones share the cache. The eviction task runs until the last clone is
/// dropped or [`Self::shutdown`] is called. Dropping the last clone without a
/// shutdown loses the uses since the last durable write.
#[derive(Clone)]
pub struct BlobCache {
    inner: Arc<Inner>,
    task: Arc<AbortOnDropHandle<()>>,
}

// Not derived: the state lists every cached blob.
impl fmt::Debug for BlobCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobCache")
            .field("dir", &self.inner.dir)
            .field("max_bytes", &self.max_bytes())
            .field("usage", &self.usage())
            .finish_non_exhaustive()
    }
}

struct Inner {
    store: FsStore,
    dir: PathBuf,
    config: CacheConfig,
    /// [`CacheConfig::max_bytes`], changeable at runtime.
    max_bytes: AtomicU64,
    state: Arc<Mutex<State>>,
    db: Arc<Db>,
    /// Wakes the eviction task early.
    wake: Notify,
    /// Lets one eviction pass run at a time.
    ///
    /// Two passes that overlap would both release the same excess.
    passes: tokio::sync::Mutex<()>,
    /// How long the last walk of the store took, in milliseconds.
    walk_ms: AtomicU64,
    /// Whether the last pass could not read the free disk space.
    free_unknown: AtomicBool,
    /// Whether garbage collection looked stalled at the last pass.
    gc_stalled: AtomicBool,
    /// When the cache was loaded.
    started: Instant,
    /// Whether [`BlobCache::shutdown`] was called.
    shut_down: AtomicBool,
}

/// Keeps a blob from garbage collection and eviction until dropped.
///
/// The blob does not count against the cache limit meanwhile.
#[must_use = "the blob is only protected while the TempProtection lives"]
pub struct TempProtection {
    state: Arc<Mutex<State>>,
    hash: Hash,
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
    /// Opens or creates the store in `dir` and starts the eviction task.
    ///
    /// The store keeps its database in `blobs.db` and its larger blobs in
    /// `data/`. The cache adds `cache.redb`. A `cache.redb` that cannot be
    /// read is replaced, and every blob in the store becomes an entry, as the
    /// oldest. Cache tags and the use order file of earlier versions move
    /// into `cache.redb`. Call it within a Tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Config`] if `config` cannot work,
    /// [`CacheError::Store`] if the store cannot be opened or read, and
    /// [`CacheError::State`] if `cache.redb` cannot be opened or written.
    #[allow(
        clippy::missing_panics_doc,
        reason = "the lock it takes is new, so it cannot be poisoned"
    )]
    pub async fn load(dir: impl AsRef<Path>, config: CacheConfig) -> Result<Self, CacheError> {
        config.validate()?;
        let dir = dir.as_ref().to_owned();
        let state = Arc::new(Mutex::new(State::default()));
        let mut options = Options::new(&dir);
        options.gc = Some(GcConfig {
            interval: config.gc_interval,
            add_protected: Some(protect_callback(Arc::downgrade(&state))),
        });
        let store = FsStore::load_with_opts(dir.join(STORE_DB_FILE), options)
            .await
            .map_err(|source| e!(CacheError::Store, source))?;
        let path = dir.join(STATE_FILE);
        let (db, loaded) = tokio::task::spawn_blocking(move || Db::open(&path))
            .await
            .map_err(state_failed)?
            .map_err(state_failed)?;
        let mut entries = loaded.entries;
        let legacy = migrate::tagged(&store, &dir).await?;
        let migrated = legacy.is_some();
        let mut added = migrate::merge(&mut entries, legacy.unwrap_or_default());
        if loaded.origin == Origin::Replaced {
            added.extend(migrate::merge(&mut entries, migrate::all(&store).await?));
        }
        info!(
            entries = entries.len(),
            added = added.len(),
            origin = ?loaded.origin,
            dir = %dir.display(),
            "blob cache loaded"
        );
        state
            .lock()
            .expect("poisoned")
            .load(entries, loaded.groups, added);
        let inner = Arc::new(Inner {
            store,
            dir,
            max_bytes: AtomicU64::new(config.max_bytes),
            config,
            state,
            db: Arc::new(db),
            wake: Notify::new(),
            passes: tokio::sync::Mutex::new(()),
            walk_ms: AtomicU64::new(0),
            free_unknown: AtomicBool::new(false),
            gc_stalled: AtomicBool::new(false),
            started: Instant::now(),
            shut_down: AtomicBool::new(false),
        });
        if migrated {
            // The tags go only once the entries are durably elsewhere.
            inner.write(true).await?;
            migrate::remove(&inner.store, &inner.dir).await?;
        }
        let task = n0_future::task::spawn(run(inner.clone()));
        Ok(Self {
            inner,
            task: Arc::new(AbortOnDropHandle::new(task)),
        })
    }

    /// Returns the store.
    ///
    /// Add and read blobs through it as usual, and set tags on content that
    /// must stay. Content added there is deleted by garbage collection unless
    /// it is touched, tagged, or temp-protected.
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    /// Records a use of `hash` in `group`, and adds an entry if it has none.
    ///
    /// Call it when a blob was stored or read. `group` labels the entry, for
    /// example with the site the blob was served for. A use without a group
    /// keeps the label of earlier uses. It also wakes the eviction task,
    /// since the cache may have grown.
    pub fn touch(&self, hash: Hash, group: Option<&str>) {
        self.inner.lock().touch(hash, group);
        self.inner.wake.notify_one();
    }

    /// Keeps `hash` from garbage collection and eviction, without an entry.
    ///
    /// The protection lasts while the returned [`TempProtection`] lives. Take
    /// it before fetching a blob into the store, or garbage collection may
    /// delete a partial download, and while reading one. Content that is
    /// only temp-protected, such as a download, is deleted by garbage
    /// collection after the protection is dropped.
    pub fn temp_protect(&self, hash: Hash) -> TempProtection {
        self.inner.lock().add_temp_protection(hash);
        TempProtection {
            state: self.inner.state.clone(),
            hash,
        }
    }

    /// Returns every named tag, with how much of its content is in the store.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Store`] if the store cannot list the tags or
    /// their content.
    pub async fn tagged(&self) -> Result<Vec<TaggedUsage>, CacheError> {
        let mut tags = self.inner.store.tags().list().await.map_err(store_failed)?;
        let mut list = Vec::new();
        while let Some(tag) = tags.next().await {
            let tag = tag.map_err(store_failed)?;
            list.push((tag.name.clone(), tag.hash_and_format()));
        }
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

    /// Removes the entries whose last use was in `group`, and the group.
    ///
    /// Returns the bytes the removed entries counted as cached. Garbage
    /// collection then deletes the blobs, unless a tag or a temp protection
    /// keeps them. Entries that another group used since stay. The removal
    /// is written to disk durably before this returns.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::State`] if the removal cannot be written. It
    /// is in effect in memory then, and written with the next write.
    pub async fn forget(&self, group: &str) -> Result<u64, CacheError> {
        let bytes = self.inner.lock().forget(group);
        info!(group, bytes, "forgot a group of the blob cache");
        self.inner.write(true).await?;
        Ok(bytes)
    }

    /// Removes every entry and group.
    ///
    /// Garbage collection then deletes the blobs, except tagged and
    /// temp-protected ones. The removal is written to disk durably before
    /// this returns.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::State`] if the removal cannot be written. It
    /// is in effect in memory then, and written with the next write.
    pub async fn clear(&self) -> Result<(), CacheError> {
        info!("clearing the blob cache");
        self.inner.lock().clear();
        self.inner.write(true).await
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
    /// Before the first pass, every field is zero.
    #[must_use]
    pub fn usage(&self) -> Usage {
        self.inner.lock().usage
    }

    /// Returns the counters since the cache was loaded.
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
    /// Returns [`CacheError::Disk`] if the store cannot be measured on
    /// disk, and [`CacheError::Store`] if its tags cannot be read.
    pub async fn evict(&self) -> Result<Usage, CacheError> {
        self.inner.pass().await
    }

    /// Stops the eviction task, writes the uses durably, and shuts the store down.
    ///
    /// The store is shut down for every clone, so their operations fail
    /// afterwards. Calls after the first do nothing.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::State`] if the uses cannot be written, and
    /// [`CacheError::Store`] if the store fails to shut down.
    pub async fn shutdown(&self) -> Result<(), CacheError> {
        if self.inner.shut_down.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        info!(dir = %self.inner.dir.display(), "shutting down the blob cache");
        self.task.abort();
        let written = self.inner.write(true).await;
        self.inner.store.shutdown().await.map_err(store_failed)?;
        written
    }
}

/// What a pass found.
struct Account {
    usage: Usage,
    /// Bytes to release to get down to the low water mark, or zero.
    need: u64,
}

impl Inner {
    /// Measures the cache and releases least recently used blobs if it is too large.
    ///
    /// Releasing starts above the high water mark and stops at the low water
    /// mark. Every change to the state happens in one step without an await,
    /// so the pass can be dropped at any await.
    #[tracing::instrument(level = "debug", name = "eviction pass", skip_all)]
    async fn pass(&self) -> Result<Usage, CacheError> {
        let _pass = self.passes.lock().await;
        let started = Instant::now();
        let disk = disk::measure(self.dir.clone())
            .await
            .map_err(|source| e!(CacheError::Disk, source))?;
        let walk = started.elapsed();
        self.walk_ms.store(
            u64::try_from(walk.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        let roots = self.tag_roots().await?;
        let tags_due = {
            let state = self.lock();
            let tagged = &state.tagged;
            tagged.roots != roots
                || tagged.measured_at.is_none_or(|measured_at| {
                    !tagged.complete && measured_at.elapsed() >= TAGS_REMEASURE
                })
        };
        if tags_due {
            self.measure_tags(roots.clone(), &disk).await?;
        }
        self.measure_inline(&disk).await;
        let mut account = self.account(&disk);
        if account.need > 0 && !tags_due && !self.lock().tagged.complete {
            // Incomplete tagged content may name more blobs by now, and
            // their entries must not be released as cache.
            self.measure_tags(roots, &disk).await?;
            account = self.account(&disk);
        }
        debug!(
            cached = account.usage.cached,
            tagged = account.usage.tagged,
            temp_protected = account.usage.temp_protected,
            reclaiming = account.usage.reclaiming,
            overhead = account.usage.overhead,
            limit = account.usage.limit,
            walk_ms = walk.as_millis(),
            "measured the cache"
        );
        if account.need == 0 {
            return Ok(account.usage);
        }
        Ok(self.release(account.need, account.usage.limit))
    }

    /// Returns the content that the store's named tags name.
    async fn tag_roots(&self) -> Result<HashSet<HashAndFormat>, CacheError> {
        let mut tags = self.store.tags().list().await.map_err(store_failed)?;
        let mut roots = HashSet::new();
        while let Some(tag) = tags.next().await {
            roots.insert(tag.map_err(store_failed)?.hash_and_format());
        }
        Ok(roots)
    }

    /// Measures what the tags keep, and counts what they no longer keep.
    ///
    /// Blobs that left the tagged set and have no entry count as reclaiming.
    async fn measure_tags(
        &self,
        roots: HashSet<HashAndFormat>,
        disk: &Disk,
    ) -> Result<(), CacheError> {
        let mut hashes = HashMap::new();
        let mut complete = true;
        for root in &roots {
            hashes.insert(root.hash, None);
            if root.format == BlobFormat::HashSeq {
                match self.store.get_bytes(root.hash).await {
                    Ok(bytes) => {
                        if let Some(seq) = HashSeq::new(bytes) {
                            hashes.extend(seq.into_iter().map(|hash| (hash, None)));
                        }
                    }
                    // Not in the store yet, so its children are not known.
                    Err(_) => complete = false,
                }
            }
        }
        for (hash, size) in &mut hashes {
            match self
                .store
                .blobs()
                .status(*hash)
                .await
                .map_err(store_failed)?
            {
                BlobStatus::Complete {
                    size: complete_size,
                } => *size = Some(complete_size),
                _ => complete = false,
            }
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
            measured_at: Some(Instant::now()),
        };
        let mut state = self.lock();
        let old = std::mem::replace(&mut state.tagged, tagged);
        for (hash, size) in old.hashes {
            if state.tagged.hashes.contains_key(&hash)
                || state.entries.contains_key(&hash)
                || state.temp_protected.contains_key(&hash)
            {
                continue;
            }
            let bytes = disk.bytes(&hash).or(size).unwrap_or(0);
            state.reclaiming.insert(hash, Reclaim { bytes, gc_runs: 0 });
        }
        Ok(())
    }

    /// Learns the size of entries without files, or drops them.
    ///
    /// Entries with files have their size from the walk. The others are
    /// asked for once: they are stored in the database, and a complete blob
    /// does not change. An entry of a blob that is not in the store and not
    /// temp-protected is removed, since there is nothing to keep.
    async fn measure_inline(&self, disk: &Disk) {
        let unknown: Vec<Hash> = {
            let state = self.lock();
            state
                .entries
                .iter()
                .filter(|(hash, entry)| entry.inline.is_none() && disk.bytes(hash).is_none())
                .map(|(hash, _)| *hash)
                .collect()
        };
        for hash in unknown {
            let Ok(status) = self.store.blobs().status(hash).await else {
                continue;
            };
            let mut state = self.lock();
            match status {
                BlobStatus::Complete { size } => {
                    if let Some(entry) = state.entries.get_mut(&hash) {
                        entry.inline = Some(size);
                        state.changes.entries.insert(hash);
                    }
                }
                // Nothing to reclaim either, so not `State::remove`.
                BlobStatus::NotFound
                    if !state.temp_protected.contains_key(&hash)
                        && state.entries.remove(&hash).is_some() =>
                {
                    state.changes.entries.insert(hash);
                    debug!(%hash, "dropped the entry of a blob not in the store");
                }
                _ => {}
            }
        }
    }

    /// Counts cached, tagged and temp-protected bytes, and computes the limit.
    fn account(&self, disk: &Disk) -> Account {
        let max_bytes = self.max_bytes.load(Ordering::Relaxed);
        let mut state = self.lock();
        state.drop_unused_groups();
        let State {
            entries,
            temp_protected,
            tagged,
            reclaiming,
            changes,
            usage,
            last_gc,
            ..
        } = &mut *state;
        let mut cached = 0;
        for (hash, entry) in entries.iter_mut() {
            let bytes = disk.bytes(hash).or(entry.inline).unwrap_or(0);
            if entry.bytes != bytes {
                entry.bytes = bytes;
                changes.entries.insert(*hash);
            }
            if !tagged.hashes.contains_key(hash) && !temp_protected.contains_key(hash) {
                cached += bytes;
            }
        }
        let tagged_bytes = tagged
            .hashes
            .iter()
            .map(|(hash, size)| disk.bytes(hash).or(*size).unwrap_or(0))
            .sum();
        let temp_protected_bytes = temp_protected
            .keys()
            .filter(|hash| !tagged.hashes.contains_key(*hash))
            .map(|hash| {
                disk.bytes(hash)
                    .or_else(|| entries.get(hash).and_then(|entry| entry.inline))
                    .unwrap_or(0)
            })
            .sum();
        // The first sweep after a release keeps the blob. It is reclaimed
        // once a second sweep ran and its files are gone, or after a third
        // sweep whatever happened. Blobs held again are no longer reclaiming.
        reclaiming.retain(|hash, reclaim| {
            if entries.contains_key(hash)
                || tagged.hashes.contains_key(hash)
                || temp_protected.contains_key(hash)
            {
                return false;
            }
            match reclaim.gc_runs {
                0 | 1 => true,
                2 => match disk.bytes(hash) {
                    Some(bytes) => {
                        reclaim.bytes = bytes;
                        true
                    }
                    None => false,
                },
                _ => false,
            }
        });
        let reclaiming_bytes = reclaiming.values().map(|reclaim| reclaim.bytes).sum();
        if reclaiming.is_empty() {
            self.gc_stalled.store(false, Ordering::Relaxed);
        } else {
            self.warn_if_gc_stalled(*last_gc);
        }
        let limit = match &disk.free {
            Ok(free) => {
                self.free_unknown.store(false, Ordering::Relaxed);
                // The cache may use what is free above the minimum, what it
                // uses now, and what garbage collection is about to free.
                let room = free.saturating_sub(self.config.min_free_bytes);
                max_bytes.min(cached + reclaiming_bytes + room)
            }
            Err(error) => {
                if !self.free_unknown.swap(true, Ordering::Relaxed) {
                    warn!(%error, "cannot read the free disk space; only the maximum limits the cache");
                }
                max_bytes
            }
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
            temp_protected: temp_protected_bytes,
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

    /// Warns once if garbage collection has not run for several intervals.
    ///
    /// The store's collection loop stops for good at its first error, and
    /// reclaiming bytes then never come back.
    fn warn_if_gc_stalled(&self, last_gc: Option<Instant>) {
        let since = last_gc.unwrap_or(self.started).elapsed();
        let stalled = since > self.config.gc_interval.saturating_mul(GC_STALL_INTERVALS);
        if self.gc_stalled.swap(stalled, Ordering::Relaxed) != stalled && stalled {
            warn!(
                since_s = since.as_secs(),
                "garbage collection has not run; evicted blobs stay on disk"
            );
        }
    }

    /// Evicts entries until `need` bytes are released.
    ///
    /// Entries used once go first while they take more than
    /// [`CacheConfig::probation_share`] of `limit`. Then entries go least
    /// recently used first.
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

    /// Writes the changed entries to the state database.
    ///
    /// The write runs on a blocking thread and finishes even if this future
    /// is dropped. Writes run one at a time, in order.
    async fn write(&self, durable: bool) -> Result<(), CacheError> {
        let db = self.db.clone();
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || db.write(&state, durable))
            .await
            .map_err(state_failed)?
            .map_err(state_failed)
    }

    /// Returns the pause after a pass, so that walks take a tenth of the time.
    fn pause(&self) -> Duration {
        let walk = Duration::from_millis(self.walk_ms.load(Ordering::Relaxed));
        MIN_PASS_GAP.max(walk.saturating_mul(WALK_SHARE))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("poisoned")
    }
}

/// What woke the eviction task.
enum Event {
    Woken,
    Pass,
    Write,
}

/// The eviction task: passes, and writes of the state.
///
/// A pass runs every [`CacheConfig::eviction_interval`], or one pause after
/// something wakes the task. [`BlobCache`] aborts the task when its last
/// clone is dropped.
async fn run(inner: Arc<Inner>) {
    let mut next_pass = tokio::time::Instant::now();
    let mut writes = tokio::time::interval(WRITE_INTERVAL);
    writes.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_durable = Instant::now();
    let mut failing = false;
    loop {
        let event = tokio::select! {
            () = inner.wake.notified() => Event::Woken,
            () = tokio::time::sleep_until(next_pass) => Event::Pass,
            _ = writes.tick() => Event::Write,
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
            Event::Write => {
                let durable = last_durable.elapsed() >= inner.config.save_interval;
                match inner.write(durable).await {
                    Ok(()) if durable => last_durable = Instant::now(),
                    Ok(()) => {}
                    Err(error) => warn!(%error, durable, "cannot write the cache state"),
                }
            }
        }
    }
}

/// Returns the garbage collection callback, which adds what the cache holds.
///
/// It aborts the run if the cache is gone or its state cannot be read, so
/// that the sweep does not delete the cache.
fn protect_callback(state: Weak<Mutex<State>>) -> ProtectCb {
    Arc::new(move |live: &mut HashSet<Hash>| {
        let outcome = match state.upgrade() {
            // A poisoned lock means a panic elsewhere. The sweep must not run
            // on state that may be half changed.
            Some(state) => match state.lock() {
                Ok(mut state) => state.protect(live),
                Err(_) => ProtectOutcome::Abort,
            },
            None => ProtectOutcome::Abort,
        };
        Box::pin(std::future::ready(outcome))
            as Pin<Box<dyn Future<Output = ProtectOutcome> + Send + Sync>>
    })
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

/// Wraps a failure of the state database into [`CacheError::State`].
#[track_caller]
fn state_failed(error: impl std::error::Error + Send + Sync + 'static) -> CacheError {
    e!(CacheError::State, AnyError::from_std(error))
}
