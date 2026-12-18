//! Sites, and keeping them available offline.
//!
//! A site's host label is also its group in the cache. The README describes
//! the tags of sites available offline.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    str::FromStr,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use axum::http::StatusCode;
use iroh_blobs::{Hash, HashAndFormat, api::Tag};
use n0_error::{AnyError, e, stack_error};
use n0_future::{Stream, StreamExt, task::AbortOnDropHandle};
use tokio::sync::{OwnedMutexGuard, oneshot, watch};
use tracing::{debug, info, warn};

use crate::{
    COLLECTION_PROBE_TIMEOUT, ErrorKind, Gateway, HttpError, NoCollection, PkarrName,
    ReadCollectionError,
    local::{
        Local, OFFLINE_NEXT_PREFIX, OFFLINE_PREFIX, OFFLINE_RECORD_PREFIX, RECORD_PREFIX,
        offline_next_tag, offline_record_tag, offline_tag, record_tag,
    },
    parse_z32_bytes, pkarr_redirect,
};

/// Shortest pause between two items of [`Gateway::watch_site`].
const WATCH_INTERVAL: Duration = Duration::from_millis(250);
/// How long a failed update to a record is not tried again by the lookups that find it.
const FOLLOW_RETRY: Duration = Duration::from_secs(5 * 60);

/// A site: content named by its hash, or a Pkarr name.
///
/// It displays and parses as its host label, `<z32>.blake3`, `<z32>.pkarr`
/// or `<app>-<z32>.pkarr`, the subdomain of `localhost` the gateway serves
/// it on.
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
    Name(PkarrName),
}

impl fmt::Display for Site {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Content(hash) => write!(f, "{}.blake3", z32::encode(hash.as_bytes())),
            Self::Name(name) => write!(f, "{name}.pkarr"),
        }
    }
}

impl FromStr for Site {
    type Err = ParseSiteError;

    /// Parses a host label, `<z32>.blake3`, `<z32>.pkarr` or `<app>-<z32>.pkarr`.
    fn from_str(label: &str) -> Result<Self, Self::Err> {
        let (encoded, kind) = label.split_once('.').ok_or(e!(ParseSiteError))?;
        match kind {
            "blake3" => parse_z32_bytes(encoded)
                .map(|bytes| Self::Content(Hash::from_bytes(bytes)))
                .map_err(|_| e!(ParseSiteError)),
            "pkarr" => encoded
                .parse()
                .map(Self::Name)
                .map_err(|_| e!(ParseSiteError)),
            _ => Err(e!(ParseSiteError)),
        }
    }
}

/// Rejection of a string that is not a site's host label.
#[stack_error(derive, add_meta)]
#[error("expected <z32>.blake3, <z32>.pkarr or <app>-<z32>.pkarr")]
pub struct ParseSiteError {}

/// What the gateway stores for a site.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SiteInfo {
    /// The site.
    pub site: Site,
    /// The content the site points at now: for a name, that of the newest record seen.
    pub version: Option<Hash>,
    /// Whether the site is available offline.
    pub offline: Offline,
    /// Bytes in the store of the content served offline, else of [`Self::version`].
    pub bytes: u64,
    /// The last time the gateway served the site, while the cache has some of its blobs.
    pub last_used: Option<SystemTime>,
}

/// Whether a site is available offline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Offline {
    /// It is not.
    Off,
    /// It will be once its content is all in the store. A save that stopped continues later.
    Saving {
        /// Bytes of the content in the store.
        done: u64,
        /// Bytes of the whole content, or `None` while a size is unknown or no save runs.
        total: Option<u64>,
    },
    /// It is.
    On,
    /// It is, with an older version while a newer version of a name is saved.
    Updating {
        /// The root of the newer version.
        to: Hash,
        /// Bytes of the newer version in the store.
        done: u64,
        /// Bytes of the whole newer version, or `None` while a size is unknown or no save runs.
        total: Option<u64>,
    },
}

/// How much of the gateway's cache is in use, for a settings page.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Storage {
    /// Bytes of cached content, which count against the limit.
    pub cached: u64,
    /// Bytes of tagged content, outside the limit: mostly sites available offline.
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
    /// [`Gateway::shutdown`] ran.
    #[error("the gateway is shut down")]
    ShutDown,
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
    #[error("fetching from the provider failed: {reason}")]
    Fetch {
        /// What failed, as the gateway tells a client.
        reason: String,
    },
    /// The disk is nearly full. A save stopped by it continues on the next start.
    #[error("not enough free disk space")]
    NoSpace,
    /// The store did not carry out a request.
    #[error("store failed")]
    Store {
        /// The store's error.
        source: AnyError,
    },
}

/// Turns the answer to a request into a [`SiteError`].
pub(crate) fn fetch_failed(error: HttpError) -> SiteError {
    // A hash without a reachable provider answers 503, as a missing network does.
    if error.kind == ErrorKind::Unavailable {
        return e!(SiteError::NotFound);
    }
    match error.status {
        StatusCode::SERVICE_UNAVAILABLE => e!(SiteError::NotConnected),
        StatusCode::NOT_FOUND => e!(SiteError::NotFound),
        StatusCode::GATEWAY_TIMEOUT => e!(SiteError::TimedOut),
        StatusCode::UNPROCESSABLE_ENTITY => e!(SiteError::NotContent),
        _ => e!(SiteError::Fetch {
            reason: error.message.into_owned()
        }),
    }
}

/// Turns a failure of the store into a [`SiteError`].
pub(crate) fn store_failed(error: impl std::error::Error + Send + Sync + 'static) -> SiteError {
    e!(SiteError::Store, AnyError::from_std(error))
}

/// The gateway's saves of sites for offline use.
#[derive(Debug, Default)]
pub(crate) struct Sites {
    /// The running saves, at most one per site.
    saves: Mutex<HashMap<Site, Save>>,
    /// Whether names available offline wait for [`Gateway::set_offline`] to update.
    manual_updates: AtomicBool,
    /// Counts changes to sites, for [`Gateway::watch_site`].
    changes: watch::Sender<u64>,
    /// The id of the next save.
    next_id: AtomicU64,
    /// The task that continues saves after a start.
    resume: Mutex<Option<AbortOnDropHandle<()>>>,
    /// One lock per site, held while a save plans and while the site is turned off.
    locks: Mutex<HashMap<Site, Arc<tokio::sync::Mutex<()>>>>,
    /// The record sequence number and time of the last failed update of a name.
    failed_follows: Mutex<HashMap<Site, (i64, Instant)>>,
}

impl Sites {
    fn saves(&self) -> MutexGuard<'_, HashMap<Site, Save>> {
        self.saves.lock().expect("poisoned")
    }

    fn failed_follows(&self) -> MutexGuard<'_, HashMap<Site, (i64, Instant)>> {
        self.failed_follows.lock().expect("poisoned")
    }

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
    /// The user turned the site on.
    User,
    /// A lookup found this newer record of a name. Only updates a site that is on.
    Follow(n0_mainline::MutableItem),
    /// The gateway continues a save after a start. Only if the site is still on.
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
        let group = self.local()?.cache().group(&site.to_string());
        self.site_info(site, group.map(|group| group.last_used))
            .await
    }

    /// Returns what the gateway stores for `site`, last used at `last_used`.
    async fn site_info(
        &self,
        site: &Site,
        last_used: Option<SystemTime>,
    ) -> Result<SiteInfo, SiteError> {
        let local = self.local()?;
        let offline = tag(local, offline_tag(site)).await?;
        let next = tag(local, offline_next_tag(site)).await?;
        let version = match site {
            Site::Content(hash) => Some(*hash),
            Site::Name(name) => local
                .record(&record_tag(name.key.as_bytes()), name.key.as_bytes())
                .await
                .as_ref()
                .and_then(|record| pkarr_redirect::record_content(record, name)),
        };
        let running = self.0.sites.saves().get(site).map(|s| (s.done, s.total));
        let state = match (&offline, next) {
            (None, None) => Offline::Off,
            (Some(_), None) => Offline::On,
            (_, Some(next)) => {
                let (done, total) = match running {
                    Some(progress) => progress,
                    None => (local.local_bytes(next).await?.0, None),
                };
                match offline {
                    None => Offline::Saving { done, total },
                    Some(_) => Offline::Updating {
                        to: next.hash,
                        done,
                        total,
                    },
                }
            }
        };
        // Of the content served offline, else of the version a save is not fetching.
        let content = match (offline, version, &state) {
            (Some(content), ..) => Some(content),
            (None, Some(root), Offline::Off) => Some(
                local
                    .content(root)
                    .await
                    .unwrap_or(HashAndFormat::raw(root)),
            ),
            _ => None,
        };
        let bytes = match (content, &state) {
            (Some(content), _) => local.local_bytes(content).await?.0,
            (None, Offline::Saving { done, .. }) => *done,
            (None, _) => 0,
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
    /// Turning it on finds and tags the site's content, then returns, and
    /// fetches the rest in the background (see [`Self::watch_site`]). For a
    /// name that is on already, this checks for a newer record. Turning it
    /// off stops a save and removes the tags. Blobs served for the site stay
    /// cached.
    ///
    /// # Errors
    ///
    /// Returns [`SiteError::NoCache`] without a cache, and
    /// [`SiteError::Store`] if the store fails. Turning it on can also fail
    /// with [`SiteError::NotConnected`], [`SiteError::NotFound`],
    /// [`SiteError::NotContent`], [`SiteError::TimedOut`], or
    /// [`SiteError::Fetch`], if the site's root or record cannot be found,
    /// and with [`SiteError::NoSpace`] while the disk is nearly full.
    pub async fn set_offline(&self, site: &Site, offline: bool) -> Result<(), SiteError> {
        let local = self.local()?;
        if offline {
            if self.0.is_shut_down.load(Ordering::Relaxed) {
                return Err(e!(SiteError::ShutDown));
            }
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
        let record = match site {
            Site::Name(name) => Some(offline_record_tag(name)),
            Site::Content(_) => None,
        };
        for name in [offline_next_tag(site), offline_tag(site)]
            .into_iter()
            .chain(record)
        {
            tags.delete(name).await.map_err(store_failed)?;
        }
        self.0.sites.failed_follows().remove(site);
        self.0.sites.changed();
        Ok(guard)
    }

    /// Returns whether another name of `name`'s key has cached content or is available offline.
    async fn is_record_shared(&self, local: &Local, name: &PkarrName) -> Result<bool, SiteError> {
        let is_other = |site: &Site| match site {
            Site::Name(other) => other.key == name.key && other != name,
            Site::Content(_) => false,
        };
        let is_cached = local
            .cache()
            .groups()
            .iter()
            .any(|group| group.name.parse::<Site>().is_ok_and(|site| is_other(&site)));
        Ok(is_cached || self.offline_sites().await?.iter().any(is_other))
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
    /// The first item comes at once, and a new one, at most every 250 ms,
    /// whenever a save or a call here changes the site. Browsing does not.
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
    /// Turns offline availability off, and removes the cache entries that no
    /// other site used. For a name, it also removes the key's stored record,
    /// unless another name of the key has cached content or is available
    /// offline. Returns the bytes the removed entries counted as cached.
    ///
    /// # Errors
    ///
    /// Returns [`SiteError::NoCache`] without a cache, and
    /// [`SiteError::Store`] if the store fails.
    pub async fn forget(&self, site: &Site) -> Result<u64, SiteError> {
        let local = self.local()?;
        info!(%site, "forgetting site");
        let _guard = self.turn_off(local, site).await?;
        let group = site.to_string();
        if let Site::Name(name) = site {
            // All names of a key share its record. It serves their cached and
            // offline content without a network.
            if !self.is_record_shared(local, name).await? {
                local
                    .store()
                    .tags()
                    .delete(record_tag(name.key.as_bytes()))
                    .await
                    .map_err(store_failed)?;
            }
            self.0.pkarr.lock().expect("poisoned").remove(name, &group);
        }
        let bytes = local.cache().forget(&group).await.map_err(store_failed)?;
        info!(%site, bytes, "forgot site");
        self.0.sites.changed();
        Ok(bytes)
    }

    /// Removes all cached content, and the records of keys with no name available offline.
    ///
    /// The gateway's memory of providers and collections is cleared as well.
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
                Site::Name(name) => Some(*name.key.as_bytes()),
                Site::Content(_) => None,
            })
            .collect();
        for (name, key) in self.tags_under(RECORD_PREFIX).await? {
            if parse_z32_bytes(&key).is_ok_and(|key| offline.contains(&key)) {
                continue;
            }
            local
                .store()
                .tags()
                .delete(name)
                .await
                .map_err(store_failed)?;
        }
        *self.0.pkarr.lock().expect("poisoned") = pkarr_redirect::Cache::default();
        self.0.cache.lock().expect("poisoned").clear();
        self.0.collections.lock().expect("poisoned").clear();
        self.0.sizes.lock().expect("poisoned").clear();
        info!("cleared the gateway cache");
        self.0.sites.changed();
        Ok(())
    }

    /// Returns how much of the cache is in use after its last eviction pass, or zeros without one.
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
    /// name saves the new content in the background. When off,
    /// [`Self::set_offline`] updates a name.
    pub fn set_auto_update(&self, on: bool) {
        info!(on, "automatic updates of offline names");
        self.0.sites.manual_updates.store(!on, Ordering::Relaxed);
    }

    /// Starts saving each offline name of `key` whose offline record is older than `record`.
    pub(crate) async fn follow_key(&self, key: &[u8; 32], record: &n0_mainline::MutableItem) {
        let Some(local) = &self.0.local else {
            return;
        };
        if self.0.sites.manual_updates.load(Ordering::Relaxed) {
            return;
        }
        let labels = match self.tags_under(OFFLINE_RECORD_PREFIX).await {
            Ok(labels) => labels,
            Err(error) => {
                debug!(%error, "cannot list the offline names to update");
                return;
            }
        };
        for (_, label) in labels {
            let Ok(name) = label.parse::<PkarrName>() else {
                continue;
            };
            if name.key.as_bytes() != key {
                continue;
            }
            let offline = local.record(&offline_record_tag(&name), key).await;
            if offline.is_some_and(|offline| record.seq() > offline.seq()) {
                self.follow(name, record.clone());
            }
        }
    }

    /// Starts saving `name` at `record`, unless an update to it failed recently.
    pub(crate) fn follow(&self, name: PkarrName, record: n0_mainline::MutableItem) {
        if self.0.sites.manual_updates.load(Ordering::Relaxed) {
            return;
        }
        let site = Site::Name(name);
        let failed = self.0.sites.failed_follows().get(&site).copied();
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

    /// Continues the saves that stopped, in the background.
    pub(crate) fn resume_saves(&self) {
        if self.0.local.is_none() || self.0.is_shut_down.load(Ordering::Relaxed) {
            return;
        }
        let gateway = self.clone();
        let task = n0_future::task::spawn(async move {
            let sites = match gateway.tagged_sites(OFFLINE_NEXT_PREFIX).await {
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
        for site in self.tagged_sites(OFFLINE_NEXT_PREFIX).await? {
            if !sites.contains(&site) {
                sites.push(site);
            }
        }
        Ok(sites)
    }

    /// Returns the sites named by the tags under `prefix`.
    async fn tagged_sites(&self, prefix: &str) -> Result<Vec<Site>, SiteError> {
        let mut sites = Vec::new();
        for (tag, label) in self.tags_under(prefix).await? {
            match label.parse() {
                Ok(site) => sites.push(site),
                Err(_) => debug!(%tag, "ignoring tag that names no site"),
            }
        }
        Ok(sites)
    }

    /// Returns the tags under `prefix`, each with its name after the prefix.
    async fn tags_under(&self, prefix: &str) -> Result<Vec<(Tag, String)>, SiteError> {
        let tags = self.local()?.store().tags();
        let mut list = tags.list_prefix(prefix).await.map_err(store_failed)?;
        let mut names = Vec::new();
        while let Some(tag) = list.next().await {
            let name = tag.map_err(store_failed)?.name;
            let rest = String::from_utf8_lossy(&name.0[prefix.len()..]).into_owned();
            names.push((name, rest));
        }
        Ok(names)
    }

    /// Starts a save of `site` unless one runs, and returns the result of its first step.
    fn start_save(
        &self,
        site: Site,
        start: Start,
    ) -> Option<oneshot::Receiver<Result<(), SiteError>>> {
        let mut saves = self.0.sites.saves();
        // The flag is read under the lock, so `stop_saves` sees every save that starts.
        if self.0.is_shut_down.load(Ordering::Relaxed) {
            debug!(%site, "the gateway is shut down; not saving");
            return None;
        }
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

    /// Stops every save and the task continuing them, and waits until they have stopped.
    pub(crate) async fn stop_saves(&self) {
        let resume = self.0.sites.resume.lock().expect("poisoned").take();
        if let Some(resume) = resume {
            resume.abort();
            let _ = resume.await;
        }
        let sites: Vec<Site> = self.0.sites.saves().keys().copied().collect();
        for site in sites {
            self.stop_save(&site).await;
        }
        self.0.sites.changed();
    }

    /// Stops the save of `site`, if one runs, and waits until it has stopped.
    async fn stop_save(&self, site: &Site) {
        let save = self.0.sites.saves().remove(site);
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
        let result: Result<(), SiteError> = async {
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
        let mut failed_follows = self.0.sites.failed_follows();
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
        let mut saves = self.0.sites.saves();
        if saves.get(&site).is_some_and(|save| save.id == id) {
            saves.remove(&site);
        }
        drop(saves);
        self.0.sites.changed();
    }

    /// Records the progress of the save `id` of `site`.
    fn progress(&self, site: &Site, id: u64, done: u64, total: Option<u64>) {
        let mut saves = self.0.sites.saves();
        if let Some(save) = saves.get_mut(site).filter(|save| save.id == id) {
            save.done = done;
            save.total = total;
        }
        drop(saves);
        self.0.sites.changed();
    }

    /// Finds the content to save for `site`, and tags it as `offline-next/`.
    ///
    /// Returns `None` if there is nothing to save.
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
            Site::Name(name) => {
                let record = match record {
                    Some(record) => record,
                    None => self
                        .look_up_or_load_record(local, name)
                        .await
                        .map_err(fetch_failed)?,
                };
                let root = pkarr_redirect::record_content(&record, name)
                    .ok_or(e!(SiteError::NotContent))?;
                (root, Some(record))
            }
        };
        // Held until the tag is set, so the site cannot turn off meanwhile.
        let _guard = self.lock_site(site).await;
        let tags = local.store().tags();
        let current = tag(local, offline_tag(site)).await?;
        let next = tag(local, offline_next_tag(site)).await?;
        if only_if_on && current.is_none() && next.is_none() {
            debug!(%site, "site is no longer available offline; not saving it");
            return Ok(None);
        }
        let label = site.to_string();
        // A root saved as a blob while its name list was missing may be a
        // collection. Its files are then saved as well.
        let rechecked = if current == Some(HashAndFormat::raw(root))
            && !matches!(local.load_collection(root).await, Err(NoCollection::Raw))
        {
            Some(self.offline_content(local, root, &label).await?)
        } else {
            None
        };
        let is_saved = match rechecked {
            Some(content) => current == Some(content),
            None => current.is_some_and(|tag| tag.hash == root),
        };
        if is_saved {
            // The same content, perhaps under a newer record.
            if let (Site::Name(name), Some(record)) = (site, &record) {
                let tag = offline_record_tag(name);
                let stored = local.record(&tag, name.key.as_bytes()).await;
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
        if local.is_disk_low() {
            return Err(e!(SiteError::NoSpace));
        }
        let content = match (rechecked, next) {
            (Some(content), _) => content,
            (None, Some(next)) if next.hash == root => next,
            (None, _) => self.offline_content(local, root, &label).await?,
        };
        tags.set(offline_next_tag(site), content)
            .await
            .map_err(store_failed)?;
        Ok(Some(Plan { content, record }))
    }

    /// Looks up the newest record of `name`'s key, or uses the newest stored one if that fails.
    async fn look_up_or_load_record(
        &self,
        local: &Local,
        name: &PkarrName,
    ) -> Result<n0_mainline::MutableItem, HttpError> {
        let (newest, offline) = local.records(name).await;
        let error = match pkarr_redirect::wait_for_lookup(self, *name.key.as_bytes()).await {
            Ok(item) => return Ok(item),
            Err(error) => error,
        };
        let stored = [newest, offline]
            .into_iter()
            .flatten()
            .max_by_key(n0_mainline::MutableItem::seq);
        let Some(stored) = stored else {
            return Err(error);
        };
        debug!(
            %name,
            reason = %error.message,
            sequence = stored.seq(),
            "using a stored Pkarr record"
        );
        Ok(stored)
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
        if let (Site::Name(name), Some(record)) = (site, &plan.record) {
            local.write_record(&offline_record_tag(name), record).await;
        }
        info!(%site, content = ?plan.content, "site available offline");
        Ok(())
    }

    /// Returns what saving the content at `root` tags: a collection or a blob.
    ///
    /// Reads the root and the name list into the store if needed. A root
    /// whose name list cannot be fetched is saved as a blob only if it is
    /// complete in the store.
    async fn offline_content(
        &self,
        local: &Local,
        root: Hash,
        group: &str,
    ) -> Result<HashAndFormat, SiteError> {
        match local.collection(root, Some(group)).await {
            Ok(_) => return Ok(HashAndFormat::hash_seq(root)),
            Err(NoCollection::Raw) => return Ok(HashAndFormat::raw(root)),
            Err(NoCollection::Unknown) => {}
        }
        let ask = async {
            let connection = self.connection(root).await?;
            match self.read_collection_on(root, connection, Some(group)).await {
                Ok(_) => Ok(HashAndFormat::hash_seq(root)),
                Err(ReadCollectionError::NotCollection(_)) => Ok(HashAndFormat::raw(root)),
                Err(error) => {
                    debug!(%root, %error, "cannot read the root");
                    Err(HttpError::new(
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
        if !self.is_lookup_ready(root) {
            debug!(%root, "no provider is known; saving the complete root as a blob");
            return Ok(HashAndFormat::raw(root));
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

/// Returns the content of the tag `name`.
async fn tag(local: &Local, name: String) -> Result<Option<HashAndFormat>, SiteError> {
    let tag = local.store().tags().get(name).await.map_err(store_failed)?;
    Ok(tag.map(|tag| tag.hash_and_format()))
}

#[cfg(test)]
mod tests {
    use iroh::{
        Endpoint, address_lookup::memory::MemoryLookup, endpoint::presets, protocol::Router,
    };
    use iroh_blobs::{BlobsProtocol, format::collection::Collection, store::mem::MemStore};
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
            let name = PkarrName {
                key: iroh::PublicKey::from_bytes(key.verifying_key().as_bytes()).unwrap(),
                app: None,
            };
            let site = Site::Name(name);

            // The lookup started while the name was on, and ends now.
            gateway.follow(name, record(&key, root, 2));
            while gateway.0.sites.saves().contains_key(&site) {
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

    #[tokio::test]
    async fn shutdown_stops_saves_and_lookups_and_releases_the_gateway() {
        tokio::time::timeout(Duration::from_secs(30), async {
            let store = MemStore::new();
            let cache = BlobCache::new(store, CacheConfig::new(1 << 20))
                .await
                .unwrap();
            let endpoint = Endpoint::builder(presets::Minimal).bind().await.unwrap();
            let gateway = Gateway::with_cache(endpoint.clone(), None, cache.clone());
            // The gateway has no resolver, so the save and the lookup stay running.
            let site = Site::Content(Hash::new(b"nowhere"));
            let planned = gateway.start_save(site, Start::User).unwrap();
            let request = tokio::spawn({
                let gateway = gateway.clone();
                async move { pkarr_redirect::wait_for_lookup(&gateway, [7; 32]).await }
            });
            while gateway.0.lookups.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            request.abort();
            request.await.unwrap_err();

            gateway.shutdown().await;
            assert!(planned.await.is_err());
            assert_eq!(Arc::strong_count(&gateway.0), 1);
            assert!(gateway.start_save(site, Start::User).is_none());
            let error = gateway.set_offline(&site, true).await.unwrap_err();
            assert!(matches!(error, SiteError::ShutDown { .. }), "{error}");

            cache.shutdown().await.unwrap();
            endpoint.close().await;
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn turning_a_stopped_save_on_again_continues_it() {
        tokio::time::timeout(Duration::from_secs(30), async {
            let provider = MemStore::new();
            let provider_endpoint = Endpoint::builder(presets::Minimal)
                .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
                .unwrap()
                .bind()
                .await
                .unwrap();
            let router = Router::builder(provider_endpoint.clone())
                .accept(iroh_blobs::ALPN, BlobsProtocol::new(&provider, None))
                .spawn();
            let first = provider.add_bytes(vec![1; 100 * 1024]).await.unwrap();
            let second = vec![2; 100 * 1024];
            let files = [("a.bin", first.hash), ("b.bin", Hash::new(&second))];
            let root = Collection::from_iter(files).store(&provider).await.unwrap();
            let store = MemStore::new();
            let cache = BlobCache::new(store, CacheConfig::new(1 << 30))
                .await
                .unwrap();
            let lookup = MemoryLookup::from_endpoint_info([provider_endpoint.addr()]);
            let endpoint = Endpoint::builder(presets::Minimal)
                .address_lookup(lookup)
                .bind()
                .await
                .unwrap();
            let gateway = Gateway::with_cache(endpoint.clone(), None, cache.clone());
            let hint = format!(
                "provider={}",
                z32::encode(provider_endpoint.id().as_bytes())
            );
            gateway
                .0
                .hints
                .add_from_query(root.hash(), Some(&hint))
                .unwrap();
            let site = Site::Content(root.hash());

            // The provider lacks the second file, so the save stops.
            gateway.set_offline(&site, true).await.unwrap();
            while gateway.0.sites.saves().contains_key(&site) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let info = gateway.site(&site).await.unwrap();
            assert!(matches!(info.offline, Offline::Saving { .. }), "{info:?}");
            provider.add_bytes(second).await.unwrap();
            gateway.set_offline(&site, true).await.unwrap();
            while gateway.site(&site).await.unwrap().offline != Offline::On {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            gateway.shutdown().await;
            cache.shutdown().await.unwrap();
            endpoint.close().await;
            router.shutdown().await.unwrap();
        })
        .await
        .expect("test timed out");
    }

    #[test]
    fn a_failed_fetch_keeps_its_reason() {
        let closed = "the connection to the provider closed";
        let error = fetch_failed(HttpError::new(StatusCode::BAD_GATEWAY, closed));
        assert!(
            matches!(&error, SiteError::Fetch { reason, .. } if reason == closed),
            "{error}"
        );
        let error = fetch_failed(HttpError::new(StatusCode::GATEWAY_TIMEOUT, "slow"));
        assert!(matches!(error, SiteError::TimedOut { .. }), "{error}");
    }

    #[test]
    fn labels_round_trip_and_reject_other_hosts() {
        let content = Site::Content(Hash::new(b"site"));
        assert_eq!(content.to_string().parse::<Site>().unwrap(), content);
        let key = iroh::SecretKey::from_bytes(&[3; 32]).public();
        let encoded = z32::encode(key.as_bytes());
        let name = Site::Name(PkarrName { key, app: None });
        let label = name.to_string();
        assert_eq!(label, format!("{encoded}.pkarr"));
        assert_eq!(label.parse::<Site>().unwrap(), name);
        let app = Site::Name(PkarrName {
            key,
            app: Some("my-app".parse().unwrap()),
        });
        assert_eq!(app.to_string(), format!("my-app-{encoded}.pkarr"));
        assert_eq!(app.to_string().parse::<Site>().unwrap(), app);
        for bad in [
            "",
            "x.blake3",
            "example.com",
            &label.replace(".pkarr", ".dns"),
            &format!("Chat-{encoded}.pkarr"),
            &format!("app-{encoded}.blake3"),
        ] {
            assert!(bad.parse::<Site>().is_err(), "{bad}");
        }
    }
}
