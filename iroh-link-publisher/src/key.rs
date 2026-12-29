//! Key files: 32 secret bytes that only their owner may read.

use std::{fs, io::Write, path::Path};

use n0_error::{Result, StdResultExt, anyerr, ensure_any};

/// The length of a secret key.
const KEY_LEN: usize = 32;
/// The permission bits of the group and of others. A key file has none of them.
#[cfg(unix)]
const SHARED_BITS: u32 = 0o077;
/// The permission bits of owner, group and others, as `chmod` shows them.
#[cfg(unix)]
const PERMISSION_BITS: u32 = 0o777;
/// The permissions of a new key file.
#[cfg(unix)]
const PRIVATE_MODE: u32 = 0o600;

/// Reads the key in `path`, and refuses a file that others may read or write.
pub(crate) fn read(path: &Path) -> Result<[u8; KEY_LEN]> {
    let meta = fs::metadata(path).with_std_context(|_| format!("key file {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        ensure_any!(
            mode & SHARED_BITS == 0,
            "key file {} has mode {:o}: others may use it; run chmod 600 on it",
            path.display(),
            mode & PERMISSION_BITS
        );
    }
    ensure_any!(meta.is_file(), "key file {} is not a file", path.display());
    let bytes = fs::read(path).with_std_context(|_| format!("key file {}", path.display()))?;
    bytes.try_into().map_err(|_| {
        anyerr!(
            "key file {} must hold exactly {KEY_LEN} bytes",
            path.display()
        )
    })
}

/// Reads the key in `path`, or makes a new one there that only this user may read.
pub(crate) fn read_or_create(path: &Path) -> Result<[u8; KEY_LEN]> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).with_std_context(|_| format!("cannot create {}", dir.display()))?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, PRIVATE_MODE);
    match options.open(path) {
        Ok(mut file) => {
            let secret = iroh::SecretKey::generate().to_bytes();
            file.write_all(&secret).anyerr()?;
            file.sync_all().anyerr()?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(err).with_std_context(|_| format!("cannot create {}", path.display()));
        }
    }
    read(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_key_is_private_and_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys/site.key");
        let first = read_or_create(&path).unwrap();
        assert_eq!(read_or_create(&path).unwrap(), first);
        assert_eq!(read(&path).unwrap(), first);
    }

    #[cfg(unix)]
    #[test]
    fn a_key_others_may_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("site.key");
        read_or_create(&path).unwrap();
        for mode in [0o644, 0o640, 0o604, 0o660, 0o606] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let err = read(&path).unwrap_err().to_string();
            assert!(err.contains("chmod 600"), "{mode:o}: {err}");
            assert!(read_or_create(&path).is_err());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(read(&path).is_ok());
    }

    #[test]
    fn a_missing_or_short_key_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("site.key");
        assert!(read(&path).is_err());
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, PRIVATE_MODE);
        options.open(&path).unwrap().write_all(b"short").unwrap();
        assert!(read(&path).is_err());
    }
}
