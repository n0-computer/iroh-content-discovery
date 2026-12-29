//! Static sites: a folder published as a collection of blobs, named by the hash of its content.

use std::{
    collections::HashMap,
    future::Future,
    path::PathBuf,
    time::{Duration, SystemTime},
};

use iroh_blobs::{
    BlobFormat, Hash,
    api::{
        Store, TempTag,
        blobs::{AddPathOptions, ImportMode},
    },
    format::collection::Collection,
};
use iroh_mainline_endpoint_discovery::{PkarrPublisher, Publisher, Resolver, infohash_from_blake3};
use n0_error::{Result, StdResultExt, bail_any};
use n0_mainline::SigningKey;
use tracing::{info, warn};

use crate::files;

/// How long the DHT may take to find a new collection before the key names it anyway.
const FIND_TIMEOUT: Duration = Duration::from_secs(120);

/// How often a folder is looked at, and for how long a change must rest.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Watch {
    pub(crate) poll: Duration,
    pub(crate) quiet: Duration,
}

impl Default for Watch {
    fn default() -> Self {
        Watch {
            poll: Duration::from_secs(3),
            quiet: Duration::from_secs(2),
        }
    }
}

/// How an announcement treats visitors who follow the key at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Naming {
    /// The key names the collection at once, as at the start.
    Now,
    /// The key names it once the DHT finds this machine as its provider.
    WhenFound,
}

/// Where the collection of a site is announced, and named by its key.
pub(crate) trait Announce: Send + Sync + 'static {
    /// Announces `hash` as the content of the site named by `key`.
    fn announce(
        &self,
        key: &SigningKey,
        hash: Hash,
        naming: Naming,
    ) -> impl Future<Output = Result<()>> + Send;
}

/// The Mainline side: who provides a collection, and which collection a key names.
#[derive(Debug, Clone)]
pub(crate) struct Network {
    pub(crate) providers: Publisher,
    pub(crate) names: PkarrPublisher,
    pub(crate) resolver: Resolver,
}

impl Announce for Network {
    async fn announce(&self, key: &SigningKey, hash: Hash, naming: Naming) -> Result<()> {
        let infohash = infohash_from_blake3(&hash.into()).into();
        self.providers.add_infohash(infohash);
        if naming == Naming::WhenFound {
            // A key that named it before the DHT knows who has it would lead visitors to an error.
            let me = self.providers.id();
            let found = async {
                while !(self.resolver.resolve(infohash).await).is_ok_and(|all| all.contains(&me)) {
                    tokio::time::sleep(Watch::default().poll).await;
                }
            };
            if tokio::time::timeout(FIND_TIMEOUT, found).await.is_err() {
                warn!(%hash, "the DHT does not find the new content yet; naming it anyway");
            }
        }
        self.names.set_blake3(key, hash.as_bytes())
    }
}

/// The name, length and time of every file, to see a change without reading content.
type Stamp = Vec<(String, u64, Option<SystemTime>)>;

/// A folder published as a collection, with the blobs of its current files.
#[derive(Debug)]
pub(crate) struct Snapshot {
    dir: PathBuf,
    /// The tag of each imported file by name, with the length and time it had.
    files: HashMap<String, (u64, Option<SystemTime>, TempTag)>,
    current: Option<TempTag>,
    /// The collection before, for visitors whose record still names it.
    previous: Option<TempTag>,
}

impl Snapshot {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Snapshot {
            dir,
            files: HashMap::new(),
            current: None,
            previous: None,
        }
    }

    /// Returns the hash of the collection now published.
    pub(crate) fn hash(&self) -> Option<Hash> {
        self.current.as_ref().map(TempTag::hash)
    }

    fn stamp(&self) -> Result<Stamp> {
        let files = files::list(&self.dir).anyerr()?;
        Ok(files
            .into_iter()
            .map(|f| (f.name, f.len, f.modified))
            .collect())
    }

    /// Imports the folder into `store` and returns the new collection's hash, if it changed.
    ///
    /// A file whose length and time are unchanged is not read again.
    pub(crate) async fn import(&mut self, store: &Store) -> Result<Option<Hash>> {
        let entries = files::list(&self.dir).anyerr()?;
        if entries.is_empty() {
            bail_any!("{}: no files", self.dir.display());
        }
        let mut collection = Collection::default();
        let mut files = HashMap::new();
        for entry in entries {
            let stamp = (entry.len, entry.modified);
            let kept = self.files.remove(&entry.name);
            let kept = kept.filter(|(len, time, _)| time.is_some() && (*len, *time) == stamp);
            let tag = match kept {
                Some((_, _, tag)) => tag,
                None => {
                    // Referenced in place: copying a large site would write it all again.
                    let options = AddPathOptions {
                        path: entry.path,
                        format: BlobFormat::Raw,
                        mode: ImportMode::TryReference,
                    };
                    store.blobs().add_path_with_opts(options).temp_tag().await?
                }
            };
            collection.push(entry.name.clone(), tag.hash());
            files.insert(entry.name, (stamp.0, stamp.1, tag));
        }
        // Files that are gone no longer hold their blob.
        self.files = files;
        let root = collection.store(store).await?;
        if self.hash() == Some(root.hash()) {
            return Ok(None);
        }
        let hash = root.hash();
        self.previous = self.current.replace(root);
        Ok(Some(hash))
    }

    /// Imports and announces the folder again whenever it changed and then rested.
    ///
    /// Runs until dropped.
    pub(crate) async fn watch(
        mut self,
        name: String,
        key: SigningKey,
        store: Store,
        network: impl Announce,
        timing: Watch,
    ) {
        let mut seen = self.stamp().ok();
        loop {
            tokio::time::sleep(timing.poll).await;
            let Ok(mut now) = self.stamp() else { continue };
            if Some(&now) == seen.as_ref() {
                continue;
            }
            loop {
                tokio::time::sleep(timing.quiet).await;
                match self.stamp() {
                    Ok(next) if next != now => now = next,
                    _ => break,
                }
            }
            seen = Some(now);
            let republished = async {
                match self.import(&store).await? {
                    Some(hash) => network.announce(&key, hash, Naming::WhenFound).await,
                    None => Ok(()),
                }
            };
            match republished.await {
                Ok(()) => info!(site = %name, hash = ?self.hash(), "republished"),
                Err(err) => warn!(site = %name, %err, "republish failed"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use iroh_blobs::store::mem::MemStore;

    use super::*;

    /// An announcer that only notes what it was asked to announce.
    #[derive(Debug, Clone, Default)]
    struct Notes(Arc<Mutex<Vec<(Hash, Naming)>>>);

    impl Announce for Notes {
        async fn announce(&self, _key: &SigningKey, hash: Hash, naming: Naming) -> Result<()> {
            self.0.lock().unwrap().push((hash, naming));
            Ok(())
        }
    }

    const FAST: Watch = Watch {
        poll: Duration::from_millis(20),
        quiet: Duration::from_millis(20),
    };

    async fn wait_for(notes: &Notes, count: usize) -> Vec<(Hash, Naming)> {
        for _ in 0..200 {
            let seen = notes.0.lock().unwrap().clone();
            if seen.len() >= count {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no announcement");
    }

    #[tokio::test]
    async fn a_change_is_imported_and_announced() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("index.html"), "a").unwrap();
        let store = MemStore::new();
        let mut snapshot = Snapshot::new(dir.path().to_path_buf());
        let first = snapshot.import(&store).await.unwrap().unwrap();
        assert_eq!(snapshot.import(&store).await.unwrap(), None);
        let notes = Notes::default();
        let key = SigningKey::from_bytes(&[3; 32]);
        let watch = snapshot.watch("t".into(), key, (*store).clone(), notes.clone(), FAST);
        let task = tokio::spawn(watch);
        tokio::time::sleep(Duration::from_millis(50)).await;
        std::fs::write(dir.path().join("more.html"), "b").unwrap();
        let seen = wait_for(&notes, 1).await;
        assert_ne!(seen[0].0, first);
        assert_eq!(seen[0].1, Naming::WhenFound);
        let collection = Collection::load(seen[0].0, &*store).await.unwrap();
        let names: Vec<_> = collection.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["index.html", "more.html"]);
        std::fs::remove_file(dir.path().join("more.html")).unwrap();
        let seen = wait_for(&notes, 2).await;
        assert_eq!(seen[1].0, first);
        task.abort();
    }

    #[tokio::test]
    async fn a_touch_without_change_announces_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("index.html");
        std::fs::write(&file, "a").unwrap();
        let store = MemStore::new();
        let mut snapshot = Snapshot::new(dir.path().to_path_buf());
        snapshot.import(&store).await.unwrap();
        let notes = Notes::default();
        let key = SigningKey::from_bytes(&[3; 32]);
        let task =
            tokio::spawn(snapshot.watch("t".into(), key, (*store).clone(), notes.clone(), FAST));
        tokio::time::sleep(Duration::from_millis(50)).await;
        std::fs::write(&file, "a").unwrap();
        std::fs::write(dir.path().join("x.log"), "a log line").unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(notes.0.lock().unwrap().is_empty());
        task.abort();
    }
}
