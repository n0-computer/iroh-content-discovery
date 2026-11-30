//! Sites, and keeping them available offline.
//!
//! A site is what one browser origin of the gateway serves: content named by
//! its hash, or a Pkarr name. Its host label, `<z32>.blake3` or
//! `<z32>.pkarr`, is also its group in the cache, so the cache can list and
//! forget what was served for it.
//!
//! A site available offline has its content under a tag, so it is never
//! evicted and does not count against the cache limit:
//!
//! - `offline/<label>`: the content the site is served from offline. It is
//!   only set once all of it is in the store.
//! - `offline-next/<label>`: the content being saved, the first time or
//!   for an update. The old content stays tagged until the new one is
//!   complete, so the site works offline throughout. A save that fails or
//!   is stopped keeps what it fetched, and continues on the next start.
//! - `offline-record/<key>`: for a name, the record that points at the
//!   content under `offline/`. Offline, a lookup uses the newest of this
//!   record and the newest record seen (`pkarr/<key>`) whose content is
//!   complete.
//!
//! With automatic updates on, a lookup that finds a newer record of a name
//! available offline saves the new content in the background.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    str::FromStr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use axum::http::StatusCode;
use iroh::PublicKey;
use iroh_blobs::{Hash, HashAndFormat};
use n0_error::{AnyError, e, stack_error};
use n0_future::{Stream, StreamExt, task::AbortOnDropHandle};
use tokio::sync::{OwnedMutexGuard, oneshot, watch};
use tracing::{debug, info, warn};

use crate::{
    COLLECTION_PROBE_TIMEOUT, Gateway, HttpError,
    local::{
        Local, OFFLINE_NEXT_PREFIX, OFFLINE_PREFIX, RECORD_PREFIX, Stored, offline_next_tag,
        offline_record_tag, offline_tag, record_tag,
    },
    parse_z32_bytes,
    pkarr_redirect::{self, Lookup},
};

/// Shortest pause between two items of [`Gateway::watch_site`].
const WATCH_INTERVAL: Duration = Duration::from_millis(250);

/// How long a failed update to a record is not tried again.
///
/// Lookups find the same record until the name moves on, and each one
/// would otherwise start a save that fails the same way.
const FOLLOW_RETRY: Duration = Duration::from_secs(5 * 60);

/// A site: content named by its hash, or a Pkarr name.
///
/// It displays and parses as its host label, `<z32>.blake3` or
/// `<z32>.pkarr`, the subdomain of `localhost` the gateway serves it on.
///
/// # Examples
///
/// ```
/// use iroh_blobs::Hash;
/// use iroh_link_gateway::Site;
///
/// let site = Site::Content(Hash::new(b"index"));
/// let label = site.to_string();
/// assert!(label.ends_with(".blake3"));
/// assert_eq!(label.parse::<Site>().unwrap(), site);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Site {
    /// A blob or a collection, named by its root hash.
    Content(Hash),
    /// A Pkarr name, whose record points at content.
    Name(PublicKey),
}

impl Site {
    /// Returns the site of a Pkarr name given as its 32 key bytes.
    pub(crate) fn name(key: &[u8; 32]) -> Option<Self> {
        PublicKey::from_bytes(key).ok().map(Self::Name)
    }
}

impl fmt::Display for Site {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Content(hash) => write!(f, "{}.blake3", z32::encode(hash.as_bytes())),
            Self::Name(key) => write!(f, "{}.pkarr", z32::encode(key.as_bytes())),
        }
    }
}

impl FromStr for Site {
    type Err = ParseSiteError;

    /// Parses a host label, `<z32>.blake3` or `<z32>.pkarr`.
    fn from_str(label: &str) -> Result<Self, Self::Err> {
        let (encoded, kind) = label.split_once('.').ok_or(e!(ParseSiteError))?;
        let bytes = parse_z32_bytes(encoded).map_err(|_| e!(ParseSiteError))?;
        match kind {
            "blake3" => Ok(Self::Content(Hash::from_bytes(bytes))),
            "pkarr" => Self::name(&bytes).ok_or(e!(ParseSiteError)),
            _ => Err(e!(ParseSiteError)),
        }
    }
}

/// Rejection of a string that is not a site's host label.
#[stack_error(derive, add_meta)]
#[error("expected <z32>.blake3 or <z32>.pkarr")]
pub struct ParseSiteError {}

/// What the gateway stores for a site.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SiteInfo {
    /// The site.
    pub site: Site,
    /// The content the site points at now, as far as the gateway knows.
    ///
    /// For a name, the content of the newest record seen, which is `None`
    /// before the first lookup and for a record that points elsewhere.
    pub version: Option<Hash>,
    /// Whether the site is available offline.
    pub offline: Offline,
    /// Bytes of the site's content in the store, cached or offline.
    ///
    /// For a site available offline, of the content it is served from
    /// offline. Otherwise of [`Self::version`].
    pub bytes: u64,
    /// The last time the gateway served the site, if the cache knows.
    ///
    /// The cache forgets it once it has evicted all the site's blobs.
    pub last_used: Option<SystemTime>,
}

/// Whether a site is available offline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Offline {
    /// It is not.
    Off,
    /// It will be once its content is all in the store.
    ///
    /// A save that failed or stopped stays here, and continues on the next
    /// start, or when the gateway gets its resolver.
    Saving {
        /// Bytes of the content in the store.
        done: u64,
        /// Bytes of the whole content, if known.
        total: Option<u64>,
    },
    /// It is.
    On,
    /// It is, and a newer version of a name is being saved.
    ///
    /// The site works offline with the older version meanwhile.
    Updating {
        /// The root of the newer version.
        to: Hash,
        /// Bytes of the newer version in the store.
        done: u64,
        /// Bytes of the whole newer version, if known.
        total: Option<u64>,
    },
}

/// How much of the gateway's cache is in use, for a settings page.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Storage {
    /// Bytes of cached content, which count against the limit.
    pub cached: u64,
    /// Bytes of tagged content, outside the limit.
    ///
    /// This is mostly the content of sites available offline, and of saves
    /// that are not done yet. It also includes the stored Pkarr records,
    /// which are small, and content under any other tag of the store.
    pub offline: u64,
    /// The limit for cached content.
    pub limit: u64,
}

/// Failure of a site operation of the [`Gateway`].
#[stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum SiteError {
    /// The gateway was made without a cache.
    #[error("the gateway has no cache")]
    NoCache,
    /// The gateway has no resolver yet, or the network is not reachable.
    #[error("not connected to the network")]
    NotConnected,
    /// No provider has the content, or no record of the name was found.
    #[error("content or name not found")]
    NotFound,
    /// The name's record does not point at content.
    #[error("the name does not point at content")]
    NotContent,
    /// Finding a provider, or the transfer, took too long.
    #[error("lookup or transfer timed out")]
    TimedOut,
    /// The provider failed, or sent content that does not verify.
    #[error("fetching from the provider failed")]
    Fetch,
    /// The store did not carry out a request.
    #[error("store failed")]
    Store {
        /// The store's error.
        source: AnyError,
    },
}

/// Turns the answer to a request into a [`SiteError`].
pub(crate) fn fetch_failed(error: HttpError) -> SiteError {
    match error.0 {
        StatusCode::SERVICE_UNAVAILABLE => e!(SiteError::NotConnected),
        StatusCode::NOT_FOUND => e!(SiteError::NotFound),
        StatusCode::GATEWAY_TIMEOUT => e!(SiteError::TimedOut),
        StatusCode::UNPROCESSABLE_ENTITY => e!(SiteError::NotContent),
        _ => e!(SiteError::Fetch),
    }
}

/// Turns a failure of the store into a [`SiteError`].
pub(crate) fn store_failed(error: impl std::error::Error + Send + Sync + 'static) -> SiteError {
    e!(SiteError::Store, AnyError::from_std(error))
}

/// The gateway's saves of sites for offline use.
#[derive(Debug)]
pub(crate) struct Sites {
    /// The running saves, at most one per site.
    saves: Mutex<HashMap<Site, Save>>,
    /// Whether names available offline follow their records.
    auto_update: AtomicBool,
    /// Counts changes to sites, for [`Gateway::watch_site`].
    changes: watch::Sender<u64>,
    /// The id of the next save.
    next_id: AtomicU64,
    /// The task that continues saves after a start.
    resume: Mutex<Option<AbortOnDropHandle<()>>>,
    /// One lock per site, held while a save plans and while the site is turned off.
    ///
    /// A save that plans after the site was turned off thus sees its tags gone.
    locks: Mutex<HashMap<Site, Arc<tokio::sync::Mutex<()>>>>,
    /// The record sequence number and time of the last failed update of a name.
    failed_follows: Mutex<HashMap<Site, (i64, Instant)>>,
}

impl Default for Sites {
    fn default() -> Self {
        Self {
            saves: Mutex::default(),
            auto_update: AtomicBool::new(true),
            changes: watch::Sender::new(0),
            next_id: AtomicU64::new(0),
            resume: Mutex::default(),
            locks: Mutex::default(),
            failed_follows: Mutex::default(),
        }
    }
}

impl Sites {
    fn changed(&self) {
        self.changes
            .send_modify(|count| *count = count.wrapping_add(1));
    }
}

/// A running save of a site.
#[derive(Debug)]
struct Save {
    id: u64,
    done: u64,
    total: Option<u64>,
    task: AbortOnDropHandle<()>,
}

/// Why a save starts.
#[derive(Debug)]
enum Start {
    /// The user turned the site on, so the save tags its content.
    User,
    /// A lookup found this newer record of a name.
    ///
    /// The save only updates a site that is still on, or being saved.
    Follow(n0_mainline::MutableItem),
    /// The gateway continues a save after a start.
    ///
    /// The save only continues if the site is still on, or being saved.
    Resume,
}

/// What a save fetches and then tags.
struct Plan {
    content: HashAndFormat,
    /// For a name, the record that points at `content`.
    record: Option<n0_mainline::MutableItem>,
}

impl Gateway {
    /// Returns what the gateway stores for `site`.
    ///
    /// # Errors
    ///
    /// Returns [`SiteError::NoCache`] without a cache, and
    /// [`SiteError::Store`] if the store fails.
    pub async fn site(&self, site: &Site) -> Result<SiteInfo, SiteError> {
        let label = site.to_string();
        let last_used = self
            .local()?
            .cache()
            .groups()
            .into_iter()
            .find(|group| group.name == label)
            .map(|group| group.last_used);
        self.site_info(site, last_used).await
    }

    /// Returns what the gateway stores for `site`, last used at `last_used`.
    async fn site_info(
        &self,
        site: &Site,
        last_used: Option<SystemTime>,
    ) -> Result<SiteInfo, SiteError> {
        let local = self.local()?;
        let tags = local.store().tags();
        let offline = tags
            .get(offline_tag(site))
            .await
            .map_err(store_failed)?
            .map(|tag| tag.hash_and_format());
        let next = tags
            .get(offline_next_tag(site))
            .await
            .map_err(store_failed)?
            .map(|tag| tag.hash_and_format());
        let version = match site {
            Site::Content(hash) => Some(*hash),
            Site::Name(key) => local
                .record(&record_tag(key.as_bytes()), key.as_bytes())
                .await
                .as_ref()
                .and_then(pkarr_redirect::record_content),
        };
        let running = self
            .0
            .sites
            .saves
            .lock()
            .expect("poisoned")
            .get(site)
            .map(|save| (save.done, save.total));
        let progress = async |content: HashAndFormat| match running {
            Some(progress) => Ok(progress),
            None => local
                .local_bytes(content)
                .await
                .map(|(done, _)| (done, None)),
        };
        let (state, bytes) = match (offline, next) {
            (None, None) => {
                let bytes = match version {
                    Some(root) => {
                        local
                            .local_bytes(stored_content(local, root).await)
                            .await?
                            .0
                    }
                    None => 0,
                };
                (Offline::Off, bytes)
            }
            (None, Some(next)) => {
                let (done, total) = progress(next).await?;
                (Offline::Saving { done, total }, done)
            }
            (Some(content), None) => (Offline::On, local.local_bytes(content).await?.0),
            (Some(content), Some(next)) => {
                let (done, total) = progress(next).await?;
                let state = Offline::Updating {
                    to: next.hash,
                    done,
                    total,
                };
                (state, local.local_bytes(content).await?.0)
            }
        };
        Ok(SiteInfo {
            site: *site,
            version,
            offline: state,
            bytes,
            last_used,
        })
    }

    /// Returns the sites the gateway stores something for.
    ///
    /// These are the sites with cached blobs, most recently used first,
    /// then the other sites that are available offline or being saved.
    ///
    /// # Errors
    ///
    /// Returns [`SiteError::NoCache`] without a cache, and
    /// [`SiteError::Store`] if the store fails.
    pub async fn sites(&self) -> Result<Vec<SiteInfo>, SiteError> {
        let groups = self.local()?.cache().groups();
        let mut used: Vec<(Site, Option<SystemTime>)> = groups
            .into_iter()
            .filter_map(|group| match group.name.parse() {
                Ok(site) => Some((site, Some(group.last_used))),
                Err(_) => {
                    debug!(
                        group = group.name,
                        "ignoring cache group that names no site"
                    );
                    None
                }
            })
            .collect();
        for site in self.offline_sites().await? {
            if !used.iter().any(|(known, _)| *known == site) {
                used.push((site, None));
            }
        }
        let mut sites = Vec::with_capacity(used.len());
        for (site, last_used) in used {
            sites.push(self.site_info(&site, last_used).await?);
        }
        Ok(sites)
    }

    /// Makes `site` available offline, or stops that.
    ///
    /// Turning it on finds the site's content and marks it, then returns.
    /// The gateway fetches the rest in the background: see
    /// [`Self::watch_site`] for its progress. For a name, the content its
    /// newest record points at is saved. For a name that is on already,
    /// this checks for a newer record, which is how to update a name with
    /// automatic updates off.
    ///
    /// Turning it off stops a save and removes the tags. Blobs that were
    /// served for the site stay cached. The rest is deleted by garbage
    /// collection.
    ///
    /// # Errors
    ///
    /// Returns [`SiteError::NoCache`] without a cache, and
    /// [`SiteError::Store`] if the store fails. Turning it on can also fail
    /// with [`SiteError::NotConnected`], [`SiteError::NotFound`],
    /// [`SiteError::NotContent`], [`SiteError::TimedOut`], or
    /// [`SiteError::Fetch`], if the site's root or record cannot be found.
    pub async fn set_offline(&self, site: &Site, offline: bool) -> Result<(), SiteError> {
        let local = self.local()?;
        if offline {
            info!(%site, "making site available offline");
            return match self.start_save(*site, Start::User) {
                Some(planned) => planned.await.unwrap_or(Ok(())),
                // The running save saves the newest version it can find.
                None => Ok(()),
            };
        }
        info!(%site, "site no longer available offline");
        self.turn_off(local, site).await?;
        Ok(())
    }

    /// Stops the save of `site` and removes its tags.
    ///
    /// Returns the site's lock: no save plans until the caller drops it.
    async fn turn_off(&self, local: &Local, site: &Site) -> Result<OwnedMutexGuard<()>, SiteError> {
        // A save holds the lock while it plans, so it is stopped first.
        self.stop_save(site).await;
        let guard = self.lock_site(site).await;
        // A save that started meanwhile waits for the lock, or never needs it.
        self.stop_save(site).await;
        let tags = local.store().tags();
        tags.delete(offline_next_tag(site))
            .await
            .map_err(store_failed)?;
        tags.delete(offline_tag(site)).await.map_err(store_failed)?;
        if let Site::Name(key) = site {
            tags.delete(offline_record_tag(key.as_bytes()))
                .await
                .map_err(store_failed)?;
        }
        self.0
            .sites
            .failed_follows
            .lock()
            .expect("poisoned")
            .remove(site);
        self.0.sites.changed();
        Ok(guard)
    }

    /// Returns the lock of `site`, once it is free.
    async fn lock_site(&self, site: &Site) -> OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self.0.sites.locks.lock().expect("poisoned");
            // Drops the locks that nobody holds or waits for.
            locks.retain(|_, lock| Arc::strong_count(lock) > 1);
            locks.entry(*site).or_default().clone()
        };
        lock.lock_owned().await
    }

    /// Returns a stream of what the gateway stores for `site`.
    ///
    /// The first item comes at once, and a new one whenever the gateway
    /// changes the site: while saving it, and when it turns available
    /// offline or not. Items come at most every 250 ms. Cached bytes from
    /// browsing are not watched.
    pub fn watch_site(&self, site: &Site) -> impl Stream<Item = SiteInfo> + Send + 'static {
        let gateway = self.clone();
        let site = *site;
        let mut changes = self.0.sites.changes.subscribe();
        async_stream::stream! {
            let mut last = None;
            loop {
                changes.borrow_and_update();
                match gateway.site(&site).await {
                    Ok(info) if last.as_ref() != Some(&info) => {
                        last = Some(info.clone());
                        yield info;
                    }
                    Ok(_) => {}
                    Err(error) => debug!(%site, %error, "cannot read site for watchers"),
                }
                if changes.changed().await.is_err() {
                    break;
                }
                tokio::time::sleep(WATCH_INTERVAL).await;
            }
        }
    }

    /// Removes everything the gateway stores for `site`.
    ///
    /// Turns offline availability off, removes the cache entries that no
    /// other site used, and for a name, its stored record. Returns the bytes
    /// the removed entries counted as cached. Garbage collection then
    /// deletes the blobs, except those that another site available offline
    /// keeps.
    ///
    /// # Errors
    ///
    /// Returns [`SiteError::NoCache`] without a cache, and
    /// [`SiteError::Store`] if the store fails.
    pub async fn forget(&self, site: &Site) -> Result<u64, SiteError> {
        let local = self.local()?;
        info!(%site, "forgetting site");
        let _guard = self.turn_off(local, site).await?;
        if let Site::Name(key) = site {
            local
                .store()
                .tags()
                .delete(record_tag(key.as_bytes()))
                .await
                .map_err(store_failed)?;
            self.0
                .pkarr
                .lock()
                .expect("poisoned")
                .remove(key.as_bytes());
        }
        let bytes = local
            .cache()
            .forget(&site.to_string())
            .await
            .map_err(store_failed)?;
        info!(%site, bytes, "forgot site");
        self.0.sites.changed();
        Ok(bytes)
    }

    /// Removes all cached content, and the records of names not available offline.
    ///
    /// Sites available offline stay. The gateway's memory of providers and
    /// collections is cleared as well.
    ///
    /// # Errors
    ///
    /// Returns [`SiteError::NoCache`] without a cache, and
    /// [`SiteError::Store`] if the store fails.
    pub async fn clear(&self) -> Result<(), SiteError> {
        let local = self.local()?;
        local.cache().clear().await.map_err(store_failed)?;
        let offline: HashSet<[u8; 32]> = self
            .offline_sites()
            .await?
            .into_iter()
            .filter_map(|site| match site {
                Site::Name(key) => Some(*key.as_bytes()),
                Site::Content(_) => None,
            })
            .collect();
        let tags = local.store().tags();
        let mut records = Vec::new();
        let mut list = tags
            .list_prefix(RECORD_PREFIX)
            .await
            .map_err(store_failed)?;
        while let Some(tag) = list.next().await {
            records.push(tag.map_err(store_failed)?.name);
        }
        for name in records {
            let key = std::str::from_utf8(name.as_ref())
                .ok()
                .and_then(|name| name.strip_prefix(RECORD_PREFIX))
                .and_then(|key| parse_z32_bytes(key).ok());
            if key.is_none_or(|key| !offline.contains(&key)) {
                tags.delete(name).await.map_err(store_failed)?;
            }
        }
        *self.0.pkarr.lock().expect("poisoned") = pkarr_redirect::Cache::default();
        self.0.sources.lock().expect("poisoned").clear();
        self.0.collections.lock().expect("poisoned").clear();
        self.0.sizes.lock().expect("poisoned").clear();
        info!("cleared the gateway cache");
        self.0.sites.changed();
        Ok(())
    }

    /// Returns how much of the cache is in use, after its last eviction pass.
    ///
    /// Without a cache, every field is zero.
    #[must_use]
    pub fn storage(&self) -> Storage {
        let Some(local) = &self.0.local else {
            return Storage::default();
        };
        let usage = local.cache().usage();
        Storage {
            cached: usage.cached,
            offline: usage.tagged,
            limit: usage.limit,
        }
    }

    /// Turns automatic updates of names available offline on or off.
    ///
    /// On by default. When on, a lookup that finds a newer record of such a
    /// name saves the new content in the background. The name stays
    /// available offline with the older content until the new one is
    /// complete. When off, [`Self::set_offline`] updates a name.
    pub fn set_auto_update(&self, on: bool) {
        info!(on, "automatic updates of offline names");
        self.0.sites.auto_update.store(on, Ordering::Relaxed);
    }

    /// Starts saving the name `key` at `record`, if automatic updates are on.
    ///
    /// Does nothing if the name is no longer available offline when the
    /// save plans, or if an update to the same record failed recently.
    pub(crate) fn follow(&self, key: &[u8; 32], record: n0_mainline::MutableItem) {
        if !self.0.sites.auto_update.load(Ordering::Relaxed) {
            return;
        }
        let Some(site) = Site::name(key) else {
            return;
        };
        let failed = self
            .0
            .sites
            .failed_follows
            .lock()
            .expect("poisoned")
            .get(&site)
            .copied();
        if let Some((sequence, at)) = failed
            && sequence == record.seq()
            && at.elapsed() < FOLLOW_RETRY
        {
            debug!(%site, sequence, "update to this record failed recently; not trying again yet");
            return;
        }
        debug!(%site, sequence = record.seq(), "offline name has a newer record");
        // The receiver is not needed: the save logs its own failures.
        drop(self.start_save(site, Start::Follow(record)));
    }

    /// Continues the saves that were running before the gateway started.
    ///
    /// Runs in the background. Saves that run already are left alone.
    pub(crate) fn resume_saves(&self) {
        if self.0.local.is_none() {
            return;
        }
        let gateway = self.clone();
        let task = n0_future::task::spawn(async move {
            let sites = match gateway.saving_sites().await {
                Ok(sites) => sites,
                Err(error) => {
                    warn!(%error, "cannot list the saves to continue");
                    return;
                }
            };
            for site in sites {
                debug!(%site, "continuing save");
                drop(gateway.start_save(site, Start::Resume));
            }
        });
        *self.0.sites.resume.lock().expect("poisoned") = Some(AbortOnDropHandle::new(task));
    }

    fn local(&self) -> Result<&Local, SiteError> {
        self.0.local.as_ref().ok_or(e!(SiteError::NoCache))
    }

    /// Returns the sites with an `offline/` or `offline-next/` tag.
    async fn offline_sites(&self) -> Result<Vec<Site>, SiteError> {
        let mut sites = self.tagged_sites(OFFLINE_PREFIX).await?;
        for site in self.saving_sites().await? {
            if !sites.contains(&site) {
                sites.push(site);
            }
        }
        Ok(sites)
    }

    /// Returns the sites with an `offline-next/` tag.
    async fn saving_sites(&self) -> Result<Vec<Site>, SiteError> {
        self.tagged_sites(OFFLINE_NEXT_PREFIX).await
    }

    /// Returns the sites named by the tags under `prefix`.
    async fn tagged_sites(&self, prefix: &str) -> Result<Vec<Site>, SiteError> {
        let local = self.local()?;
        let mut tags = local
            .store()
            .tags()
            .list_prefix(prefix)
            .await
            .map_err(store_failed)?;
        let mut sites = Vec::new();
        while let Some(tag) = tags.next().await {
            let tag = tag.map_err(store_failed)?;
            let site = std::str::from_utf8(tag.name.as_ref())
                .ok()
                .and_then(|name| name.strip_prefix(prefix))
                .and_then(|label| label.parse().ok());
            match site {
                Some(site) => sites.push(site),
                None => debug!(tag = %tag.name, "ignoring tag that names no site"),
            }
        }
        Ok(sites)
    }

    /// Starts a save of `site`, unless one runs.
    ///
    /// The receiver gets the result of the first step, which finds and tags
    /// the content.
    fn start_save(
        &self,
        site: Site,
        start: Start,
    ) -> Option<oneshot::Receiver<Result<(), SiteError>>> {
        let mut saves = self.0.sites.saves.lock().expect("poisoned");
        if saves.contains_key(&site) {
            debug!(%site, "a save of this site runs already");
            return None;
        }
        let id = self.0.sites.next_id.fetch_add(1, Ordering::Relaxed);
        let (planned, receiver) = oneshot::channel();
        // The lock is held until the save is listed, so the task, which
        // takes the lock to remove itself, cannot end before that.
        let task = n0_future::task::spawn(self.clone().save(site, id, start, planned));
        saves.insert(
            site,
            Save {
                id,
                done: 0,
                total: None,
                task: AbortOnDropHandle::new(task),
            },
        );
        Some(receiver)
    }

    /// Stops the save of `site`, if one runs, and waits until it has stopped.
    async fn stop_save(&self, site: &Site) {
        let save = self.0.sites.saves.lock().expect("poisoned").remove(site);
        if let Some(save) = save {
            save.task.abort();
            // Its tag writes must be done before the caller removes the tags.
            let _ = save.task.await;
        }
    }

    /// Saves `site`: finds and tags its content, fetches it, then moves the tag.
    async fn save(
        self,
        site: Site,
        id: u64,
        start: Start,
        planned: oneshot::Sender<Result<(), SiteError>>,
    ) {
        let followed = match &start {
            Start::Follow(record) => Some(record.seq()),
            Start::User | Start::Resume => None,
        };
        let result = async {
            let local = self.local()?;
            let plan = self.plan(local, &site, start).await;
            let plan = match plan {
                Ok(plan) => {
                    planned.send(Ok(())).ok();
                    plan
                }
                // The caller of `set_offline` gets the error. Without one,
                // the error is logged.
                Err(error) => {
                    return match planned.send(Err(error)) {
                        Ok(()) => Ok(()),
                        Err(unsent) => unsent,
                    };
                }
            };
            let Some(plan) = plan else {
                debug!(%site, "site is up to date");
                return Ok(());
            };
            self.progress(&site, id, 0, None);
            info!(%site, content = ?plan.content, "saving site for offline use");
            local
                .fetch(&self, plan.content, &mut |done, total| {
                    self.progress(&site, id, done, total);
                })
                .await?;
            self.commit(local, &site, plan).await
        }
        .await;
        let result: Result<(), SiteError> = result;
        let mut failed_follows = self.0.sites.failed_follows.lock().expect("poisoned");
        match (result, followed) {
            (Ok(()), _) => {
                failed_follows.remove(&site);
            }
            (Err(error), Some(sequence)) => {
                warn!(%site, %error, sequence, "update stopped; it is tried again later");
                failed_follows.insert(site, (sequence, Instant::now()));
            }
            (Err(error), None) => {
                warn!(%site, %error, "save stopped; it continues on the next start");
            }
        }
        drop(failed_follows);
        let mut saves = self.0.sites.saves.lock().expect("poisoned");
        if saves.get(&site).is_some_and(|save| save.id == id) {
            saves.remove(&site);
        }
        drop(saves);
        self.0.sites.changed();
    }

    /// Records the progress of the save `id` of `site`.
    fn progress(&self, site: &Site, id: u64, done: u64, total: Option<u64>) {
        let mut saves = self.0.sites.saves.lock().expect("poisoned");
        if let Some(save) = saves.get_mut(site).filter(|save| save.id == id) {
            save.done = done;
            save.total = total;
        }
        drop(saves);
        self.0.sites.changed();
    }

    /// Finds the content to save for `site`, and tags it as `offline-next/`.
    ///
    /// Returns `None` if the site is available offline with that content,
    /// or if `start` only updates a site that is on and the site is off.
    async fn plan(
        &self,
        local: &Local,
        site: &Site,
        start: Start,
    ) -> Result<Option<Plan>, SiteError> {
        let (only_if_on, record) = match start {
            Start::User => (false, None),
            Start::Follow(record) => (true, Some(record)),
            Start::Resume => (true, None),
        };
        let (root, record) = match site {
            Site::Content(hash) => (*hash, None),
            Site::Name(key) => {
                let record = match record {
                    Some(record) => record,
                    None => pkarr_redirect::lookup(self, *key.as_bytes(), Lookup::Save)
                        .await
                        .map_err(fetch_failed)?,
                };
                let root =
                    pkarr_redirect::record_content(&record).ok_or(e!(SiteError::NotContent))?;
                (root, Some(record))
            }
        };
        // Held until the tag is set, so the site cannot turn off meanwhile.
        let _guard = self.lock_site(site).await;
        let tags = local.store().tags();
        let current = tags.get(offline_tag(site)).await.map_err(store_failed)?;
        let next = tags
            .get(offline_next_tag(site))
            .await
            .map_err(store_failed)?
            .map(|tag| tag.hash_and_format());
        if only_if_on && current.is_none() && next.is_none() {
            debug!(%site, "site is no longer available offline; not saving it");
            return Ok(None);
        }
        if current.is_some_and(|tag| tag.hash == root) {
            // The same content, perhaps under a newer record.
            if let (Site::Name(key), Some(record)) = (site, &record) {
                let key = key.as_bytes();
                let tag = offline_record_tag(key);
                let stored = local.record(&tag, key).await;
                if stored.is_none_or(|stored| stored.seq() < record.seq()) {
                    local.write_record(&tag, record).await;
                }
            }
            if next.is_some() {
                tags.delete(offline_next_tag(site))
                    .await
                    .map_err(store_failed)?;
            }
            return Ok(None);
        }
        let label = site.to_string();
        let content = match next {
            Some(next) if next.hash == root => next,
            _ => self.offline_content(local, root, &label).await?,
        };
        tags.set(offline_next_tag(site), content)
            .await
            .map_err(store_failed)?;
        Ok(Some(Plan { content, record }))
    }

    /// Makes the saved content of `site` the content it is served from offline.
    async fn commit(&self, local: &Local, site: &Site, plan: Plan) -> Result<(), SiteError> {
        // One step: the old content loses its tag as the new one gets it.
        local
            .store()
            .tags()
            .rename(offline_next_tag(site), offline_tag(site))
            .await
            .map_err(store_failed)?;
        // A stop before this leaves the older record, which the next lookup
        // that finds the newer one replaces.
        if let (Site::Name(key), Some(record)) = (site, &plan.record) {
            local
                .write_record(&offline_record_tag(key.as_bytes()), record)
                .await;
        }
        info!(%site, content = ?plan.content, "site available offline");
        Ok(())
    }

    /// Returns what saving the content at `root` tags: a collection or a blob.
    ///
    /// Reads the root and the name list into the store if needed. A root
    /// whose name list cannot be fetched is saved as a blob only if it is
    /// complete in the store: saved as a blob, a collection would never
    /// work offline.
    async fn offline_content(
        &self,
        local: &Local,
        root: Hash,
        group: &str,
    ) -> Result<HashAndFormat, SiteError> {
        match local.collection(root, Some(group)).await {
            Stored::Collection { .. } => return Ok(HashAndFormat::hash_seq(root)),
            Stored::Raw => return Ok(HashAndFormat::raw(root)),
            Stored::Unknown => {}
        }
        let ask = async {
            let connection = self.connection(root).await?;
            match self.read_collection_on(root, connection, Some(group)).await {
                Ok(_) => Ok(HashAndFormat::hash_seq(root)),
                Err(error) if error.not_collection => Ok(HashAndFormat::raw(root)),
                Err(error) => {
                    debug!(%root, %error, "cannot read the root");
                    Err(HttpError(
                        StatusCode::BAD_GATEWAY,
                        "cannot read the collection",
                    ))
                }
            }
        };
        let (_, complete) = local.local_bytes(HashAndFormat::raw(root)).await?;
        if !complete {
            return ask.await.map_err(fetch_failed);
        }
        // A complete root is saved as it is if no provider answers soon,
        // for example offline.
        match tokio::time::timeout(COLLECTION_PROBE_TIMEOUT, ask).await {
            Ok(Ok(content)) => Ok(content),
            Ok(Err(_)) | Err(_) => {
                debug!(%root, "root is complete in the store; saving it as a blob");
                Ok(HashAndFormat::raw(root))
            }
        }
    }
}

/// Returns the content at `root` as the store knows it, a blob if unknown.
async fn stored_content(local: &Local, root: Hash) -> HashAndFormat {
    match local.stored(root).await {
        Stored::Collection { .. } => HashAndFormat::hash_seq(root),
        Stored::Raw | Stored::Unknown => HashAndFormat::raw(root),
    }
}

#[cfg(test)]
mod tests {
    use iroh::{Endpoint, endpoint::presets};
    use iroh_blobs::store::mem::MemStore;
    use iroh_blobs_cache::{BlobCache, CacheConfig};
    use iroh_mainline_endpoint_discovery::BLAKE3_DOMAIN;
    use simple_dns::{
        CLASS, Packet, ResourceRecord,
        rdata::{HTTPS, RData, SVCB},
    };

    use super::*;

    /// Returns a record of `key` that points at the content `root`.
    fn record(
        key: &n0_mainline::SigningKey,
        root: Hash,
        sequence: i64,
    ) -> n0_mainline::MutableItem {
        let name = z32::encode(key.verifying_key().as_bytes());
        let target = format!("{}.{BLAKE3_DOMAIN}", z32::encode(root.as_bytes()));
        let mut packet = Packet::new_reply(0);
        packet.answers.push(ResourceRecord::new(
            name.as_str().try_into().unwrap(),
            CLASS::IN,
            300,
            RData::HTTPS(HTTPS(SVCB::new(0, target.as_str().try_into().unwrap()))),
        ));
        let bytes = packet.build_bytes_vec_compressed().unwrap();
        n0_mainline::MutableItem::new(key, &bytes, sequence, None)
    }

    #[tokio::test]
    async fn a_lookup_that_ends_after_turning_off_does_not_save_the_name() {
        tokio::time::timeout(Duration::from_secs(30), async {
            let store = MemStore::new();
            let cache = BlobCache::new(store.clone(), CacheConfig::new(1 << 20))
                .await
                .unwrap();
            let endpoint = Endpoint::builder(presets::Minimal).bind().await.unwrap();
            let gateway = Gateway::with_cache(endpoint.clone(), None, cache.clone());
            // A complete blob that cannot be a hash sequence needs no network.
            let root = store.blobs().add_bytes(vec![1; 100]).await.unwrap().hash;
            let key = n0_mainline::SigningKey::from_bytes(&[5; 32]);
            let site = Site::name(key.verifying_key().as_bytes()).unwrap();

            // The lookup started while the name was on, and ends now.
            gateway.follow(key.verifying_key().as_bytes(), record(&key, root, 2));
            while gateway
                .0
                .sites
                .saves
                .lock()
                .expect("poisoned")
                .contains_key(&site)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(gateway.site(&site).await.unwrap().offline, Offline::Off);
            let tags = store.tags();
            assert!(tags.get(offline_next_tag(&site)).await.unwrap().is_none());
            assert!(tags.get(offline_tag(&site)).await.unwrap().is_none());

            cache.shutdown().await.unwrap();
            endpoint.close().await;
        })
        .await
        .expect("test timed out");
    }

    #[test]
    fn labels_round_trip_and_reject_other_hosts() {
        let content = Site::Content(Hash::new(b"site"));
        assert_eq!(content.to_string().parse::<Site>().unwrap(), content);
        let key = iroh::SecretKey::from_bytes(&[3; 32]).public();
        let name = Site::Name(key);
        let label = name.to_string();
        assert_eq!(label, format!("{}.pkarr", z32::encode(key.as_bytes())));
        assert_eq!(label.parse::<Site>().unwrap(), name);
        for bad in [
            "",
            "x.blake3",
            "example.com",
            &label.replace(".pkarr", ".dns"),
        ] {
            assert!(bad.parse::<Site>().is_err(), "{bad}");
        }
    }
}
