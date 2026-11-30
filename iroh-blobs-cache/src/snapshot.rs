//! The use order on disk: a snapshot file in the state directory.
//!
//! The membership tags in the store say what is cached. The only state left
//! is the order: the last use and the number of uses of each entry. Losing
//! it is harmless, since entries without a saved use go first. So it is a
//! plain file, rewritten as a whole: `cache-state`, which holds a magic, a
//! version byte, and the uses in postcard. A file that cannot be read, or
//! has another version, is ignored with a warning.
//!
//! Earlier versions wrote the last uses to a file `recency`. It is read if
//! there is no `cache-state`, and deleted after the first save.

use std::{
    collections::HashMap,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

use iroh_blobs::Hash;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::state::State;

/// The snapshot file.
pub(crate) const FILE: &str = "cache-state";
/// The snapshot file while it is written.
const TEMP_FILE: &str = "cache-state.tmp";
/// The use order file of earlier versions.
const LEGACY_FILE: &str = "recency";
/// The first bytes of a snapshot file.
const MAGIC: &[u8; 4] = b"IBCS";
/// The format of what follows [`MAGIC`].
const VERSION: u8 = 1;

/// Saved uses: last use in milliseconds since the Unix epoch, and count.
pub(crate) type Uses = HashMap<Hash, (u64, u8)>;

/// What follows the magic and the version.
#[derive(Serialize, Deserialize)]
struct Contents {
    entries: Vec<([u8; 32], u64, u8)>,
}

/// The use order of earlier versions.
#[derive(Deserialize)]
struct Legacy {
    entries: Vec<([u8; 32], u64)>,
}

/// The snapshot file of one cache.
#[derive(Debug)]
pub(crate) struct Snapshot {
    dir: PathBuf,
    /// Lets one save run at a time, so that an older one never wins.
    saves: Mutex<()>,
}

impl Snapshot {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            saves: Mutex::new(()),
        }
    }

    /// Returns the path of the snapshot file.
    pub(crate) fn path(&self) -> PathBuf {
        self.dir.join(FILE)
    }

    /// Reads the saved uses, or the use order of an earlier version.
    ///
    /// Returns no uses if there is no file or it cannot be read. This
    /// blocks.
    pub(crate) fn load(&self) -> Uses {
        match std::fs::read(self.path()) {
            Ok(bytes) => decode(&bytes).unwrap_or_else(|| {
                warn!(path = %self.path().display(), "ignoring an unreadable cache state");
                Uses::new()
            }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => self.load_legacy(),
            Err(error) => {
                warn!(%error, path = %self.path().display(), "cannot read the cache state");
                Uses::new()
            }
        }
    }

    fn load_legacy(&self) -> Uses {
        let Ok(bytes) = std::fs::read(self.dir.join(LEGACY_FILE)) else {
            return Uses::new();
        };
        match postcard::from_bytes::<Legacy>(&bytes) {
            Ok(legacy) => legacy
                .entries
                .into_iter()
                .map(|(hash, used)| (Hash::from_bytes(hash), (used, 1)))
                .collect(),
            Err(error) => {
                warn!(%error, "ignoring the unreadable use order of an earlier version");
                Uses::new()
            }
        }
    }

    /// Writes the uses in `state` durably, replacing the last snapshot.
    ///
    /// It writes a new file, syncs it, and renames it over the old one, so a
    /// crash leaves one or the other. This blocks.
    pub(crate) fn save(&self, state: &Mutex<State>) -> io::Result<()> {
        let _save = self.saves.lock().expect("poisoned");
        // Taken under the save lock, so that saves happen in order.
        let uses = state.lock().expect("poisoned").uses();
        let contents = Contents {
            entries: uses
                .into_iter()
                .map(|(hash, used, count)| (*hash.as_bytes(), used, count))
                .collect(),
        };
        let mut bytes = Vec::with_capacity(5 + contents.entries.len() * 42);
        bytes.extend_from_slice(MAGIC);
        bytes.push(VERSION);
        let bytes = postcard::to_extend(&contents, bytes).map_err(io::Error::other)?;
        std::fs::create_dir_all(&self.dir)?;
        let temp = self.dir.join(TEMP_FILE);
        let mut file = std::fs::File::create(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, self.path())?;
        sync_dir(&self.dir);
        match std::fs::remove_file(self.dir.join(LEGACY_FILE)) {
            Ok(()) => info!("moved the use order of an earlier version into the cache state"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => warn!(%error, "cannot delete the use order of an earlier version"),
        }
        Ok(())
    }
}

/// Returns the uses in a snapshot file, or `None` if it is not one.
fn decode(bytes: &[u8]) -> Option<Uses> {
    let rest = bytes.strip_prefix(MAGIC)?;
    let (&version, rest) = rest.split_first()?;
    if version != VERSION {
        return None;
    }
    let contents: Contents = postcard::from_bytes(rest).ok()?;
    Some(
        contents
            .entries
            .into_iter()
            .map(|(hash, used, count)| (Hash::from_bytes(hash), (used, count)))
            .collect(),
    )
}

/// Makes a rename in `dir` durable, where the system needs that.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Err(error) = std::fs::File::open(dir).and_then(|dir| dir.sync_all()) {
        warn!(%error, "cannot sync the cache state directory");
    }
    #[cfg(not(unix))]
    let _ = dir;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with(hashes: &[Hash]) -> Mutex<State> {
        let mut state = State::default();
        for hash in hashes {
            state.touch(*hash, Some("group"));
        }
        Mutex::new(state)
    }

    #[test]
    fn uses_survive_a_save() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = Snapshot::new(dir.path().to_owned());
        assert!(snapshot.load().is_empty());
        let (a, b) = (Hash::new(b"a"), Hash::new(b"b"));
        let state = state_with(&[a, b, b]);
        snapshot.save(&state).unwrap();
        let uses = snapshot.load();
        let state = state.lock().unwrap();
        assert_eq!(uses[&a], (state.entries[&a].last_used_ms, 1));
        assert_eq!(uses[&b], (state.entries[&b].last_used_ms, 2));
        assert!(!dir.path().join(TEMP_FILE).exists());
    }

    #[test]
    fn an_unreadable_file_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = Snapshot::new(dir.path().to_owned());
        std::fs::write(snapshot.path(), [0xab; 100]).unwrap();
        assert!(snapshot.load().is_empty());
        let mut other_version = MAGIC.to_vec();
        other_version.push(VERSION + 1);
        std::fs::write(snapshot.path(), other_version).unwrap();
        assert!(snapshot.load().is_empty());
    }

    #[test]
    fn the_order_of_an_earlier_version_is_read_once() {
        #[derive(Serialize)]
        struct Written {
            entries: Vec<([u8; 32], u64)>,
        }
        let dir = tempfile::tempdir().unwrap();
        let hash = Hash::new(b"a");
        let written = Written {
            entries: vec![(*hash.as_bytes(), 42)],
        };
        let legacy = dir.path().join(LEGACY_FILE);
        std::fs::write(&legacy, postcard::to_stdvec(&written).unwrap()).unwrap();
        let snapshot = Snapshot::new(dir.path().to_owned());
        assert_eq!(snapshot.load()[&hash], (42, 1));
        snapshot.save(&state_with(&[])).unwrap();
        assert!(!legacy.exists());
        assert!(snapshot.load().is_empty());
    }
}
