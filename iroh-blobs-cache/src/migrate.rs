//! Takes over the state of earlier versions, which kept it in the store.
//!
//! Earlier versions marked every cached blob with a raw tag `cache/<hash>`,
//! and wrote the use order to a file `recency`. Both go once their content
//! is in `cache.redb`.

use std::{
    collections::{HashMap, hash_map},
    io,
    path::Path,
};

use iroh_blobs::{Hash, api::Store};
use n0_future::StreamExt;
use serde::Deserialize;
use tracing::{info, warn};

use crate::{CacheError, state::Entry, store_failed};

/// Tag prefix of cached blobs in earlier versions.
const CACHE_PREFIX: &str = "cache/";
/// File with the use order in earlier versions.
const RECENCY_FILE: &str = "recency";
/// Temporary file of a write of [`RECENCY_FILE`] that a crash cut short.
const RECENCY_TEMP_FILE: &str = "recency.tmp";

/// The use order, as earlier versions wrote it.
#[derive(Deserialize)]
struct Recency {
    entries: Vec<([u8; 32], u64)>,
}

/// Returns the blobs with a `cache/` tag, as entries in their old use order.
///
/// Tagged blobs that the old order does not list count as the oldest.
/// Returns `None` if there are no such tags and no old use order files.
pub(crate) async fn tagged(
    store: &Store,
    dir: &Path,
) -> Result<Option<HashMap<Hash, Entry>>, CacheError> {
    let mut tags = store
        .tags()
        .list_prefix(CACHE_PREFIX)
        .await
        .map_err(store_failed)?;
    let mut hashes = Vec::new();
    while let Some(tag) = tags.next().await {
        hashes.push(tag.map_err(store_failed)?.hash);
    }
    let dir = dir.to_owned();
    let (files, used) = tokio::task::spawn_blocking(move || {
        let files = [RECENCY_FILE, RECENCY_TEMP_FILE]
            .iter()
            .any(|name| dir.join(name).exists());
        (files, read_recency(&dir.join(RECENCY_FILE)))
    })
    .await
    .unwrap_or_default();
    if hashes.is_empty() && !files {
        return Ok(None);
    }
    Ok(Some(
        hashes
            .into_iter()
            .map(|hash| (hash, Entry::new(used.get(&hash).copied().unwrap_or(0))))
            .collect(),
    ))
}

/// Returns every blob in the store, as entries used at the start of time.
pub(crate) async fn all(store: &Store) -> Result<HashMap<Hash, Entry>, CacheError> {
    let mut blobs = store.blobs().list().stream().await.map_err(store_failed)?;
    let mut entries = HashMap::new();
    while let Some(hash) = blobs.next().await {
        entries.insert(hash.map_err(store_failed)?, Entry::new(0));
    }
    Ok(entries)
}

/// Deletes the `cache/` tags and the use order file.
///
/// Call it once the entries are durably in the state database.
pub(crate) async fn remove(store: &Store, dir: &Path) -> Result<(), CacheError> {
    let removed = store
        .tags()
        .delete_prefix(CACHE_PREFIX)
        .await
        .map_err(store_failed)?;
    let dir = dir.to_owned();
    tokio::task::spawn_blocking(move || {
        for name in [RECENCY_FILE, RECENCY_TEMP_FILE] {
            match std::fs::remove_file(dir.join(name)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => warn!(%error, name, "cannot delete the old use order"),
            }
        }
    })
    .await
    .ok();
    if removed > 0 {
        info!(tags = removed, "moved cache tags into the cache state");
    }
    Ok(())
}

/// Adds `entries` that are not in `state` yet, and returns their hashes.
pub(crate) fn merge(state: &mut HashMap<Hash, Entry>, entries: HashMap<Hash, Entry>) -> Vec<Hash> {
    let mut added = Vec::new();
    for (hash, entry) in entries {
        if let hash_map::Entry::Vacant(vacant) = state.entry(hash) {
            vacant.insert(entry);
            added.push(hash);
        }
    }
    added
}

/// Reads the old use order, or returns an empty one if it cannot.
fn read_recency(path: &Path) -> HashMap<Hash, u64> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return HashMap::new(),
        Err(error) => {
            warn!(%error, "cannot read the old use order; tagged blobs count as oldest");
            return HashMap::new();
        }
    };
    match postcard::from_bytes::<Recency>(&bytes) {
        Ok(recency) => recency
            .entries
            .into_iter()
            .map(|(hash, used)| (Hash::from_bytes(hash), used))
            .collect(),
        Err(error) => {
            warn!(%error, "cannot read the old use order; tagged blobs count as oldest");
            HashMap::new()
        }
    }
}
