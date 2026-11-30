//! The state database, `cache.redb`: entries, group names, and a schema version.
//!
//! Uses are written in batches. Most commits skip the fsync, and every
//! [`CacheConfig::save_interval`] and on shutdown one commit makes them
//! durable. A crash thus loses the last uses, never tags, which live in the
//! store.
//!
//! [`CacheConfig::save_interval`]: crate::CacheConfig::save_interval

use std::{collections::HashMap, io, path::Path, sync::Mutex};

use iroh_blobs::Hash;
use redb::{
    Database, DatabaseError, Durability, ReadableDatabase, ReadableTable, TableDefinition,
    TableError,
};
use tracing::{info, warn};

use crate::state::{Batch, Entry, State};

/// The version of the tables below. A file with another version is replaced.
const SCHEMA_VERSION: u64 = 1;
/// Key of the schema version in [`META`].
const SCHEMA_KEY: &str = "schema";

/// An entry as stored: last use, uses, group, bytes, and inline bytes.
type Row = (u64, u8, u32, u64, Option<u64>);

/// Entries by hash.
const ENTRIES: TableDefinition<[u8; 32], Row> = TableDefinition::new("entries");
/// Group names by id.
const GROUPS: TableDefinition<u32, &str> = TableDefinition::new("groups");
/// The schema version.
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");

/// How the state database was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    /// The file existed with the current schema.
    Existing,
    /// There was no file.
    Created,
    /// The file could not be read or had another schema, and was replaced.
    Replaced,
}

/// What the state database held when it was opened.
#[derive(Debug)]
pub(crate) struct Loaded {
    pub(crate) origin: Origin,
    pub(crate) entries: HashMap<Hash, Entry>,
    pub(crate) groups: Vec<(u32, String)>,
}

/// The open state database.
#[derive(Debug)]
pub(crate) struct Db {
    db: Database,
    /// Lets one write run at a time, in the order their batches were taken.
    ///
    /// Holds whether a commit since the last durable one skipped the fsync.
    writes: Mutex<bool>,
}

impl Db {
    /// Opens or creates the database at `path`, and reads it.
    ///
    /// A file that cannot be read, or that has another schema version, is
    /// replaced by an empty one. This blocks.
    pub(crate) fn open(path: &Path) -> Result<(Self, Loaded), redb::Error> {
        let existed = path.exists();
        let read = match Database::create(path) {
            Ok(db) => read(&db).map(|contents| (db, contents)),
            Err(DatabaseError::DatabaseAlreadyOpen) => {
                return Err(DatabaseError::DatabaseAlreadyOpen.into());
            }
            Err(error) => Err(error.into()),
        };
        let (db, origin, entries, groups) = match read {
            Ok((db, Some((entries, groups)))) => (db, Origin::Existing, entries, groups),
            Ok((db, None)) if !existed => (db, Origin::Created, HashMap::new(), Vec::new()),
            Ok((db, None)) => {
                warn!(path = %path.display(), "cache state has another schema; starting anew");
                drop(db);
                (replace(path)?, Origin::Replaced, HashMap::new(), Vec::new())
            }
            Err(error) => {
                warn!(%error, path = %path.display(), "cannot read the cache state; starting anew");
                (replace(path)?, Origin::Replaced, HashMap::new(), Vec::new())
            }
        };
        if origin != Origin::Existing {
            init(&db)?;
        }
        let db = Self {
            db,
            writes: Mutex::new(false),
        };
        Ok((
            db,
            Loaded {
                origin,
                entries,
                groups,
            },
        ))
    }

    /// Writes the changes in `state`, durably if `durable` is set.
    ///
    /// A durable write also makes earlier writes durable, so it commits
    /// even without changes if an earlier commit skipped the fsync. On
    /// failure the changes stay marked, and the next write takes them again.
    /// This blocks.
    pub(crate) fn write(&self, state: &Mutex<State>, durable: bool) -> Result<(), redb::Error> {
        let mut unsynced = self.writes.lock().expect("poisoned");
        // Taken under the write lock, so that batches commit in order and an
        // older batch never overwrites a newer one.
        let batch = state.lock().expect("poisoned").take_changes();
        if batch.is_empty() && !(durable && *unsynced) {
            return Ok(());
        }
        match self.commit(&batch, durable) {
            Ok(()) => {
                *unsynced = !durable;
                Ok(())
            }
            Err(error) => {
                state.lock().expect("poisoned").restore_changes(batch);
                Err(error)
            }
        }
    }

    fn commit(&self, batch: &Batch, durable: bool) -> Result<(), redb::Error> {
        let mut tx = self.db.begin_write()?;
        tx.set_durability(if durable {
            Durability::Immediate
        } else {
            Durability::None
        })?;
        {
            let mut entries = tx.open_table(ENTRIES)?;
            let mut groups = tx.open_table(GROUPS)?;
            if batch.cleared {
                entries.retain(|_, _| false)?;
                groups.retain(|_, _| false)?;
            }
            for (hash, entry) in &batch.entries {
                match entry {
                    Some(entry) => {
                        entries.insert(hash.as_bytes(), to_row(entry))?;
                    }
                    None => {
                        entries.remove(hash.as_bytes())?;
                    }
                }
            }
            for (id, name) in &batch.groups {
                match name {
                    Some(name) => {
                        groups.insert(id, name.as_str())?;
                    }
                    None => {
                        groups.remove(id)?;
                    }
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns whether a commit since the last durable one skipped the fsync.
    #[cfg(test)]
    fn lock_writes(&self) -> std::sync::MutexGuard<'_, bool> {
        self.writes.lock().expect("poisoned")
    }
}

/// Entries and groups read from a database.
type Contents = (HashMap<Hash, Entry>, Vec<(u32, String)>);

/// Reads every entry and group, or returns `None` if the schema is not ours.
fn read(db: &Database) -> Result<Option<Contents>, redb::Error> {
    let tx = db.begin_read()?;
    let meta = match tx.open_table(META) {
        Ok(meta) => meta,
        Err(TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if meta.get(SCHEMA_KEY)?.map(|version| version.value()) != Some(SCHEMA_VERSION) {
        return Ok(None);
    }
    let mut entries = HashMap::new();
    for row in tx.open_table(ENTRIES)?.iter()? {
        let (hash, row) = row?;
        entries.insert(Hash::from_bytes(hash.value()), from_row(row.value()));
    }
    let mut groups = Vec::new();
    for row in tx.open_table(GROUPS)?.iter()? {
        let (id, name) = row?;
        groups.push((id.value(), name.value().to_owned()));
    }
    Ok(Some((entries, groups)))
}

/// Creates the tables and writes the schema version.
fn init(db: &Database) -> Result<(), redb::Error> {
    let tx = db.begin_write()?;
    tx.open_table(ENTRIES)?;
    tx.open_table(GROUPS)?;
    tx.open_table(META)?.insert(SCHEMA_KEY, SCHEMA_VERSION)?;
    tx.commit()?;
    Ok(())
}

/// Deletes the file at `path` and creates an empty database there.
fn replace(path: &Path) -> Result<Database, redb::Error> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    info!(path = %path.display(), "created a new cache state");
    Ok(Database::create(path)?)
}

fn to_row(entry: &Entry) -> Row {
    (
        entry.last_used_ms,
        entry.uses,
        entry.group,
        entry.bytes,
        entry.inline,
    )
}

fn from_row((last_used_ms, uses, group, bytes, inline): Row) -> Entry {
    Entry {
        last_used_ms,
        uses,
        group,
        bytes,
        inline,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with(hashes: &[Hash]) -> Mutex<State> {
        let mut state = State::default();
        state.load(HashMap::new(), Vec::new(), []);
        for hash in hashes {
            state.touch(*hash, Some("group"));
        }
        Mutex::new(state)
    }

    #[test]
    fn entries_and_groups_survive_a_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.redb");
        let hashes = [Hash::new(b"a"), Hash::new(b"b")];
        let state = state_with(&hashes);
        let (db, loaded) = Db::open(&path).unwrap();
        assert_eq!(loaded.origin, Origin::Created);
        db.write(&state, false).unwrap();
        db.write(&state, true).unwrap();
        drop(db);

        let (_db, loaded) = Db::open(&path).unwrap();
        assert_eq!(loaded.origin, Origin::Existing);
        let state = state.lock().unwrap();
        assert_eq!(loaded.entries, state.entries);
        assert_eq!(loaded.groups.len(), 1);
    }

    #[test]
    fn use_counts_survive_a_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.redb");
        let hash = Hash::new(b"a");
        let state = state_with(&[hash, hash, hash]);
        let (db, _) = Db::open(&path).unwrap();
        db.write(&state, true).unwrap();
        drop(db);
        let (_db, loaded) = Db::open(&path).unwrap();
        assert_eq!(loaded.entries[&hash].uses, 3);
    }

    #[test]
    fn a_corrupt_file_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.redb");
        std::fs::write(&path, vec![0xab; 8192]).unwrap();
        let (_db, loaded) = Db::open(&path).unwrap();
        assert_eq!(loaded.origin, Origin::Replaced);
        assert!(loaded.entries.is_empty());
    }

    #[test]
    fn another_schema_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.redb");
        let db = Database::create(&path).unwrap();
        let tx = db.begin_write().unwrap();
        tx.open_table(META)
            .unwrap()
            .insert(SCHEMA_KEY, SCHEMA_VERSION + 1)
            .unwrap();
        tx.commit().unwrap();
        drop(db);
        let (db, loaded) = Db::open(&path).unwrap();
        assert_eq!(loaded.origin, Origin::Replaced);
        drop(db);
        let (_db, loaded) = Db::open(&path).unwrap();
        assert_eq!(loaded.origin, Origin::Existing);
    }

    #[test]
    fn a_clear_removes_what_was_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.redb");
        let state = state_with(&[Hash::new(b"a")]);
        let (db, _) = Db::open(&path).unwrap();
        db.write(&state, true).unwrap();
        state.lock().unwrap().clear();
        state.lock().unwrap().touch(Hash::new(b"b"), None);
        db.write(&state, true).unwrap();
        drop(db);
        let (_db, loaded) = Db::open(&path).unwrap();
        assert_eq!(
            loaded.entries.keys().collect::<Vec<_>>(),
            vec![&Hash::new(b"b")]
        );
        assert!(loaded.groups.is_empty());
    }

    #[test]
    fn a_durable_write_commits_earlier_fast_ones() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.redb");
        let state = state_with(&[Hash::new(b"a")]);
        let (db, _) = Db::open(&path).unwrap();
        db.write(&state, false).unwrap();
        assert!(*db.lock_writes());
        db.write(&state, true).unwrap();
        assert!(!*db.lock_writes());
    }
}
