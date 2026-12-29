//! Passwords of sites, as files that `htpasswd -B` writes too.

use std::{
    collections::{HashMap, HashSet},
    io::{IsTerminal, Write},
    path::Path,
    sync::Mutex,
};

use axum::http::HeaderValue;
use data_encoding::BASE64;
use n0_error::{Result, StdResultExt, bail_any, ensure_any};
use tokio::sync::Semaphore;

const BCRYPT_COST: u32 = 10;
/// Passwords checked at once, so that guessing cannot use the whole machine.
static CHECKS: Semaphore = Semaphore::const_new(2);

/// The users of one site.
#[derive(Debug)]
pub(crate) struct Users {
    hashes: HashMap<String, String>,
    /// Hashes of the headers that were right: bcrypt is slow, and browsers send them each time.
    known: Mutex<HashSet<blake3::Hash>>,
}

impl Users {
    /// Reads the file at `path`, or asks on the terminal and writes it if there is none.
    pub(crate) fn load_or_ask(site: &str, path: &Path) -> Result<Self> {
        if !path.exists() {
            ensure_any!(
                std::io::stdin().is_terminal(),
                "{} is missing: run with --setup in a terminal to choose the password of `{site}`",
                path.display()
            );
            let (user, password) = ask(site)?;
            save(path, &user, &password)?;
            println!("Saved {}", path.display());
        }
        let text = std::fs::read_to_string(path)
            .with_std_context(|_| format!("cannot read {}", path.display()))?;
        Self::parse(&text).with_std_context(|_| format!("in {}", path.display()))
    }

    fn parse(text: &str) -> Result<Self> {
        let mut hashes = HashMap::new();
        let lines = text.lines().map(str::trim);
        for line in lines.filter(|line| !line.is_empty() && !line.starts_with('#')) {
            let Some((user, hash)) = line.split_once(':') else {
                bail_any!("a line is not `user:hash`");
            };
            ensure_any!(
                hash.starts_with("$2"),
                "the password of `{user}` is not hashed with bcrypt, as `htpasswd -B` does"
            );
            hashes.insert(user.to_owned(), hash.to_owned());
        }
        ensure_any!(!hashes.is_empty(), "there is no user");
        Ok(Self {
            hashes,
            known: Mutex::default(),
        })
    }

    /// Returns whether an `Authorization` header names a user with the right password.
    pub(crate) async fn admit(&self, header: Option<&HeaderValue>) -> bool {
        let Some(header) = header else {
            return false;
        };
        let digest = blake3::hash(header.as_bytes());
        if self.known.lock().expect("poisoned").contains(&digest) {
            return true;
        }
        let Some((user, password)) = credentials(header) else {
            return false;
        };
        // An unknown user takes as long as a known one.
        let hash = self.hashes.get(&user);
        let is_known = hash.is_some();
        let Some(hash) = hash.or_else(|| self.hashes.values().next()).cloned() else {
            return false;
        };
        let Ok(_permit) = CHECKS.acquire().await else {
            return false;
        };
        let check = move || bcrypt::verify(password, &hash).unwrap_or(false);
        let is_right = tokio::task::spawn_blocking(check).await.unwrap_or(false) && is_known;
        if is_right {
            self.known.lock().expect("poisoned").insert(digest);
        }
        is_right
    }
}

fn credentials(header: &HeaderValue) -> Option<(String, String)> {
    let (scheme, value) = header.to_str().ok()?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let text = String::from_utf8(BASE64.decode(value.trim().as_bytes()).ok()?).ok()?;
    let (user, password) = text.split_once(':')?;
    Some((user.to_owned(), password.to_owned()))
}

fn ask(site: &str) -> Result<(String, String)> {
    print!("User for `{site}` [{site}]: ");
    std::io::stdout().flush()?;
    let mut user = String::new();
    std::io::stdin().read_line(&mut user)?;
    let user = match user.trim() {
        "" => site,
        user => user,
    };
    ensure_any!(!user.contains(':'), "a user name cannot hold a colon");
    loop {
        let password = rpassword::prompt_password(format!("Password for `{user}`: "))?;
        if password.is_empty() {
            println!("The password is empty, please try again.");
        } else if rpassword::prompt_password("The same again: ")? != password {
            println!("These were two different passwords, please try again.");
        } else {
            return Ok((user.to_owned(), password));
        }
    }
}

fn save(path: &Path, user: &str, password: &str) -> Result<()> {
    let hash = bcrypt::hash(password, BCRYPT_COST).anyerr()?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .with_std_context(|_| format!("cannot write {}", path.display()))?;
    writeln!(file, "{user}:{hash}")?;
    // Root may write it for the service, which owns the folder and has to read it.
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        use std::os::unix::fs::{MetadataExt, fchown};
        let (dir, own) = (dir.metadata()?, file.metadata()?);
        if (dir.uid(), dir.gid()) != (own.uid(), own.gid()) {
            fchown(&file, Some(dir.uid()), Some(dir.gid()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic(text: &str) -> HeaderValue {
        format!("Basic {}", BASE64.encode(text.as_bytes()))
            .try_into()
            .unwrap()
    }

    #[tokio::test]
    async fn only_the_right_password_is_admitted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("site.htpasswd");
        save(&path, "ada", "a:b c").unwrap();
        let users = Users::load_or_ask("site", &path).unwrap();
        // The second time it comes from memory.
        for _ in 0..2 {
            assert!(users.admit(Some(&basic("ada:a:b c"))).await);
            assert!(!users.admit(Some(&basic("ada:wrong"))).await);
            assert!(!users.admit(Some(&basic("bob:a:b c"))).await);
        }
        assert!(!users.admit(None).await);
        assert!(
            !users
                .admit(Some(&HeaderValue::from_static("Bearer x")))
                .await
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = path.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn a_file_without_bcrypt_is_refused() {
        assert!(Users::parse("ada:$apr1$x$y").is_err());
        assert!(Users::parse("# nobody\n").is_err());
        assert!(save(Path::new("/"), "a", "b").is_err());
    }
}
