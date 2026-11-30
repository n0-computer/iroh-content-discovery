//! Sizes of blobs, and what the store's files take on disk.
//!
//! The cache counts a blob by the store's API: the bytes its bitfield says
//! are present, plus its outboard. On disk, only the store's database and
//! the cache's state file are measured, and only when their directories are
//! configured.

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{fs::Metadata, io, path::PathBuf};

/// The store's database in a file store's directory.
const STORE_DB_FILE: &str = "blobs.db";
/// Size of a chunk group, the unit of the outboard.
const BLOCK_BYTES: u64 = 16 * 1024;
/// Size of one outboard entry: two hashes.
const OUTBOARD_ENTRY_BYTES: u64 = 64;

/// The files around the blobs, as one measure found them.
#[derive(Debug)]
pub(crate) struct Disk {
    /// Allocated bytes of the store's database and the cache's state file.
    pub(crate) overhead: u64,
    /// Free space on the store's disk, or why it could not be read.
    ///
    /// `None` if no store directory is configured.
    pub(crate) free: Option<io::Result<u64>>,
}

/// Measures the files around the blobs. It runs on a blocking thread.
///
/// `store_dir` is the directory of a file store, and `state_file` the
/// cache's state file.
pub(crate) async fn measure(
    store_dir: Option<PathBuf>,
    state_file: Option<PathBuf>,
) -> io::Result<Disk> {
    tokio::task::spawn_blocking(move || {
        let mut overhead = 0;
        let files = store_dir
            .iter()
            .map(|dir| dir.join(STORE_DB_FILE))
            .chain(state_file);
        for file in files {
            match std::fs::metadata(file) {
                Ok(metadata) => overhead += allocated_size(&metadata),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let free = store_dir.map(fs4::available_space);
        Ok(Disk { overhead, free })
    })
    .await
    .map_err(io::Error::other)?
}

/// Returns the bytes a blob takes: `present` bytes of data, and its outboard.
///
/// The outboard of a blob of `size` bytes holds one entry for each pair of
/// chunk groups below the root.
pub(crate) fn blob_bytes(present: u64, size: u64) -> u64 {
    present + (size.div_ceil(BLOCK_BYTES).max(1) - 1) * OUTBOARD_ENTRY_BYTES
}

/// Returns the disk space a file occupies.
///
/// That is less than its length if it is sparse.
#[cfg(unix)]
fn allocated_size(metadata: &Metadata) -> u64 {
    metadata.blocks() * 512
}

/// Returns the length of a file.
#[cfg(not(unix))]
fn allocated_size(metadata: &Metadata) -> u64 {
    metadata.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outboard_sizes() {
        assert_eq!(blob_bytes(0, 0), 0);
        assert_eq!(blob_bytes(BLOCK_BYTES, BLOCK_BYTES), BLOCK_BYTES);
        assert_eq!(
            blob_bytes(BLOCK_BYTES + 1, BLOCK_BYTES + 1),
            BLOCK_BYTES + 65
        );
        assert_eq!(blob_bytes(1024 * 1024, 1024 * 1024), 1024 * 1024 + 63 * 64);
        // A partial blob has the outboard of its whole size.
        assert_eq!(blob_bytes(0, 1024 * 1024), 63 * 64);
    }

    #[tokio::test]
    async fn overhead_counts_the_database_files() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("cache-state");
        let disk = measure(Some(dir.path().to_owned()), Some(state.clone()))
            .await
            .unwrap();
        assert_eq!(disk.overhead, 0);
        assert!(matches!(disk.free, Some(Ok(_))));
        std::fs::write(dir.path().join(STORE_DB_FILE), vec![1; 8192]).unwrap();
        std::fs::write(&state, vec![1; 8192]).unwrap();
        let disk = measure(Some(dir.path().to_owned()), Some(state))
            .await
            .unwrap();
        assert!(disk.overhead >= 16384, "{disk:?}");
        let disk = measure(None, None).await.unwrap();
        assert_eq!(disk.overhead, 0);
        assert!(disk.free.is_none());
    }
}
