//! Measures what the store's blobs take on disk.
//!
//! The file store keeps a blob larger than 16 KiB in files named after its
//! hash in `data/`: `.data`, `.obao4` for an outboard larger than 16 KiB, and
//! `.sizes4` and `.bitfield` while it is partial. Smaller blobs and outboards
//! live in `blobs.db`. Partial blobs are sparse files, so the measure is the
//! allocated size, not the length.

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
    collections::HashMap,
    fs::Metadata,
    io,
    path::{Path, PathBuf},
    str::FromStr,
};

use iroh_blobs::Hash;

use crate::{STATE_FILE, STORE_DB_FILE};

/// Size of a chunk group, the unit of the outboard.
const BLOCK_BYTES: u64 = 16 * 1024;
/// Size of one outboard entry: two hashes.
const OUTBOARD_ENTRY_BYTES: u64 = 64;

/// The store on disk, as one walk measured it.
#[derive(Debug)]
pub(crate) struct Disk {
    files: HashMap<Hash, Files>,
    /// Allocated bytes of `blobs.db` and `cache.redb`.
    pub(crate) overhead: u64,
    /// Free space on the disk, or why it could not be read.
    pub(crate) free: io::Result<u64>,
}

/// The files of one blob.
#[derive(Debug, Default, Clone, Copy)]
struct Files {
    /// Allocated bytes of all its files.
    allocated: u64,
    /// Length of the `.data` file.
    data_len: u64,
    /// Whether the outboard is a file.
    outboard: bool,
    /// Whether the blob is partial.
    partial: bool,
}

impl Disk {
    /// Returns the bytes that deleting `hash` frees, if it has files.
    ///
    /// A complete blob without an `.obao4` file has its outboard in the
    /// database, which is counted too.
    pub(crate) fn bytes(&self, hash: &Hash) -> Option<u64> {
        let files = self.files.get(hash)?;
        let inline_outboard = if files.outboard || files.partial {
            0
        } else {
            outboard_size(files.data_len)
        };
        Some(files.allocated + inline_outboard)
    }
}

/// Measures the store in `dir`. The walk runs on a blocking thread.
pub(crate) async fn measure(dir: PathBuf) -> io::Result<Disk> {
    tokio::task::spawn_blocking(move || measure_blocking(&dir))
        .await
        .map_err(io::Error::other)?
}

fn measure_blocking(dir: &Path) -> io::Result<Disk> {
    let files = walk(&dir.join("data"))?;
    let mut overhead = 0;
    for name in [STORE_DB_FILE, STATE_FILE] {
        match std::fs::metadata(dir.join(name)) {
            Ok(metadata) => overhead += allocated_size(&metadata),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    let free = fs4::available_space(dir);
    Ok(Disk {
        files,
        overhead,
        free,
    })
}

/// Returns the files in `data`, by blob.
///
/// Garbage collection deletes files while the walk runs. A file that is gone
/// is skipped, since its blob is gone too.
fn walk(data: &Path) -> io::Result<HashMap<Hash, Files>> {
    let mut blobs: HashMap<Hash, Files> = HashMap::new();
    let entries = match std::fs::read_dir(data) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(blobs),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let name = entry.file_name();
        let Some((hash, extension)) = name.to_str().and_then(|name| name.split_once('.')) else {
            continue;
        };
        let Ok(hash) = Hash::from_str(hash) else {
            continue;
        };
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if !metadata.is_file() {
            continue;
        }
        let files = blobs.entry(hash).or_default();
        files.allocated += allocated_size(&metadata);
        match extension {
            "data" => files.data_len = metadata.len(),
            "obao4" => files.outboard = true,
            "sizes4" | "bitfield" => files.partial = true,
            _ => {}
        }
    }
    Ok(blobs)
}

/// Returns the size of the outboard of a blob of `size` bytes.
///
/// It holds one entry for each pair of chunk groups below the root.
fn outboard_size(size: u64) -> u64 {
    (size.div_ceil(BLOCK_BYTES).max(1) - 1) * OUTBOARD_ENTRY_BYTES
}

/// Returns the disk space a file occupies.
///
/// That is less than its length if it is sparse.
#[cfg(unix)]
fn allocated_size(metadata: &Metadata) -> u64 {
    metadata.blocks() * 512
}

/// Returns the length of a file.
///
/// Partial blobs are sparse files, so on these systems they count with
/// their full length until they are complete.
#[cfg(not(unix))]
fn allocated_size(metadata: &Metadata) -> u64 {
    metadata.len()
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread,
    };

    use super::*;

    #[test]
    fn outboard_sizes() {
        assert_eq!(outboard_size(0), 0);
        assert_eq!(outboard_size(BLOCK_BYTES), 0);
        assert_eq!(outboard_size(BLOCK_BYTES + 1), 64);
        assert_eq!(outboard_size(1024 * 1024), 63 * 64);
    }

    #[test]
    fn files_are_grouped_by_blob() {
        let dir = tempfile::tempdir().unwrap();
        let complete = Hash::new(b"complete");
        let partial = Hash::new(b"partial");
        std::fs::write(dir.path().join(format!("{complete}.data")), vec![1; 20_000]).unwrap();
        std::fs::write(dir.path().join(format!("{partial}.data")), vec![1; 100]).unwrap();
        std::fs::write(dir.path().join(format!("{partial}.bitfield")), [1]).unwrap();
        std::fs::write(dir.path().join("unrelated"), [1]).unwrap();
        let disk = Disk {
            files: walk(dir.path()).unwrap(),
            overhead: 0,
            free: Ok(0),
        };
        assert_eq!(disk.files.len(), 2);
        // The outboard of 20,000 bytes is inline: two chunk groups, one entry.
        let allocated = disk.files[&complete].allocated;
        assert_eq!(disk.bytes(&complete), Some(allocated + 64));
        assert_eq!(disk.bytes(&partial), Some(disk.files[&partial].allocated));
        assert_eq!(disk.bytes(&Hash::new(b"other")), None);
    }

    #[test]
    fn a_missing_data_directory_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        assert!(walk(&dir.path().join("data")).unwrap().is_empty());
    }

    /// Deletes files while walks run, as garbage collection does.
    #[test]
    fn the_walk_skips_files_deleted_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_owned();
        let done = Arc::new(AtomicBool::new(false));
        let churn = {
            let path = path.clone();
            let done = done.clone();
            thread::spawn(move || {
                let mut round = 0u32;
                while !done.load(Ordering::Relaxed) {
                    for index in 0..200u32 {
                        let file = path.join(format!("{}.data", Hash::new(index.to_le_bytes())));
                        if round.is_multiple_of(2) {
                            std::fs::write(file, [1; 64]).unwrap();
                        } else {
                            std::fs::remove_file(file).unwrap();
                        }
                    }
                    round += 1;
                }
            })
        };
        for _ in 0..200 {
            walk(&path).unwrap();
        }
        done.store(true, Ordering::Relaxed);
        churn.join().unwrap();
    }
}
