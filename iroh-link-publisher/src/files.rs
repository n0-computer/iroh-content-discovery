//! The files of a site folder: which belong to the site, and which file a URL path names.

use std::{
    fs, io,
    path::{Path, PathBuf},
    time::SystemTime,
};

use percent_encoding::percent_decode_str;

/// The one hidden name that belongs to a site (RFC 8615).
const WELL_KNOWN: &str = ".well-known";
/// Endings of files that never belong to a site: logs and pids of a run, and keys.
const LEFT_OUT: [&str; 6] = [".log", ".pid", ".key", ".endpoint", ".pem", ".jks"];
/// The file a folder's URL serves.
pub(crate) const INDEX_FILE: &str = "index.html";

/// A single file of a site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The path below the folder, with `/` between names.
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    pub(crate) len: u64,
    pub(crate) modified: Option<SystemTime>,
}

/// Returns whether a file or folder called `name` may belong to a site.
///
/// Hidden names such as `.git` and `.env` do not, except `.well-known`.
fn is_public(name: &str) -> bool {
    match name.strip_prefix('.') {
        Some(_) => name == WELL_KNOWN,
        None => !LEFT_OUT.iter().any(|end| name.ends_with(end)),
    }
}

/// Returns every file of the site in `dir`, sorted by name.
///
/// Links are left out, since they could lead out of the folder, and so are
/// names that are not UTF-8, which have no URL.
pub(crate) fn list(dir: &Path) -> io::Result<Vec<Entry>> {
    let mut files = Vec::new();
    let mut todo = vec![(dir.to_path_buf(), String::new())];
    while let Some((next, prefix)) = todo.pop() {
        for entry in fs::read_dir(&next)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if !is_public(&name) {
                continue;
            }
            let kind = entry.file_type()?;
            let name = format!("{prefix}{name}");
            if kind.is_dir() {
                todo.push((entry.path(), format!("{name}/")));
            } else if kind.is_file() {
                let meta = entry.metadata()?;
                files.push(Entry {
                    name,
                    path: entry.path(),
                    len: meta.len(),
                    modified: meta.modified().ok(),
                });
            }
        }
    }
    files.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(files)
}

/// What a URL path names in a site folder.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Found {
    /// A file to send.
    File(PathBuf),
    /// A folder asked for without its final `/`, so its relative links would break.
    Folder,
}

/// Returns what the URL path `path` names in the site in `root`.
///
/// A folder names its `index.html`. A path through a link, a hidden name or a
/// left-out file names nothing.
pub(crate) fn resolve(root: &Path, path: &str) -> Option<Found> {
    let decoded = percent_decode_str(path).decode_utf8().ok()?;
    let mut file = root.to_path_buf();
    for name in decoded.split('/').filter(|name| !name.is_empty()) {
        let is_plain = !name.contains(['\\', '\0']) && name != "..";
        if !is_plain || !is_public(name) {
            return None;
        }
        file.push(name);
        if fs::symlink_metadata(&file).ok()?.file_type().is_symlink() {
            return None;
        }
    }
    let kind = fs::symlink_metadata(&file).ok()?.file_type();
    if kind.is_dir() {
        file.push(INDEX_FILE);
        let kind = fs::symlink_metadata(&file).ok()?.file_type();
        return match (kind.is_file(), path.ends_with('/')) {
            (false, _) => None,
            (true, false) => Some(Found::Folder),
            (true, true) => Some(Found::File(file)),
        };
    }
    kind.is_file().then_some(Found::File(file))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_site() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join(".well-known")).unwrap();
        for file in [
            "index.html",
            "a/b/c.css",
            "a/b/index.html",
            ".git/config",
            ".env",
            ".well-known/security.txt",
            "publish.log",
            "site.key",
            "site.key.endpoint",
        ] {
            fs::write(root.join(file), file).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc", root.join("etc")).unwrap();
        dir
    }

    #[test]
    fn only_public_files_are_listed() {
        let dir = setup_site();
        let names: Vec<_> = list(dir.path())
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(
            names,
            [
                ".well-known/security.txt",
                "a/b/c.css",
                "a/b/index.html",
                "index.html"
            ]
        );
    }

    #[test]
    fn paths_name_only_public_files() {
        let dir = setup_site();
        let root = dir.path();
        let at = |path: &str| match resolve(root, path) {
            Some(Found::File(file)) => Some(file),
            _ => None,
        };
        assert_eq!(at("/"), Some(root.join("index.html")));
        assert_eq!(at("/a/b/"), Some(root.join("a/b/index.html")));
        assert_eq!(resolve(root, "/a/b"), Some(Found::Folder));
        assert_eq!(at("/a/b/c.css"), Some(root.join("a/b/c.css")));
        assert_eq!(at("/a/%62/c.css"), Some(root.join("a/b/c.css")));
        assert_eq!(
            at("/.well-known/security.txt"),
            Some(root.join(".well-known/security.txt"))
        );
        for refused in [
            "/a",
            "/missing",
            "/.git/config",
            "/.env",
            "/publish.log",
            "/site.key",
            "/site.key.endpoint",
            "/etc/passwd",
            "/a/../index.html",
            "/a/%2e%2e/index.html",
            "/a%2f..%2findex.html",
        ] {
            assert_eq!(at(refused), None, "{refused}");
        }
    }
}
