//! The configuration file.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use iroh_link_proxy::Authority;
use n0_error::{AnyError, Result, StdResultExt, anyerr, bail_any, ensure_any};
use serde::Deserialize;
use url::Url;

/// The longest name of a site, as for a DNS label.
const MAX_NAME_LEN: usize = 63;

/// The configuration file. Paths in it are relative to its folder.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    /// Folder for the endpoint key and the content of static sites.
    #[serde(default = "default_state")]
    pub(crate) state: PathBuf,
    /// HTTP relays that get each signed record, in addition to Mainline.
    #[serde(default)]
    pub(crate) pkarr_relays: Vec<Url>,
    /// The sites by their short name. Only the log shows it.
    pub(crate) sites: BTreeMap<String, Site>,
}

impl Config {
    /// Reads and checks the file at `path`.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_std_context(|_| format!("cannot read {}", path.display()))?;
        let dir = path.parent().unwrap_or(Path::new(""));
        Self::parse(&text, dir).with_std_context(|_| format!("in {}", path.display()))
    }

    /// Parses `text`, with relative paths taken from `dir`.
    pub(crate) fn parse(text: &str, dir: &Path) -> Result<Self> {
        let mut config: Self = toml::from_str(text).anyerr()?;
        ensure_any!(!config.sites.is_empty(), "there is no [sites.<name>]");
        config.state = dir.join(&config.state);
        for (name, site) in &mut config.sites {
            ensure_any!(
                is_label(name),
                "`{name}` is not a name for a site: use a-z, 0-9 and -"
            );
            site.keyfile = dir.join(&site.keyfile);
            if let Source::Folder(path) | Source::Snapshot(path) = &mut site.source {
                *path = dir.join(&*path);
            }
        }
        Ok(config)
    }
}

/// A single site of the configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "SiteEntry")]
pub(crate) struct Site {
    /// File with the 32 secret bytes of the key that names the site.
    pub(crate) keyfile: PathBuf,
    /// Where the content comes from, and how visitors get it.
    pub(crate) source: Source,
}

impl TryFrom<SiteEntry> for Site {
    type Error = AnyError;

    fn try_from(entry: SiteEntry) -> Result<Self> {
        let source = match (entry.dir, entry.origin, entry.mode) {
            (Some(dir), None, None | Some(Mode::Live)) => Source::Folder(dir),
            (Some(dir), None, Some(Mode::Static)) => Source::Snapshot(dir),
            (None, Some(origin), None | Some(Mode::Live)) => Source::Origin(parse_origin(&origin)?),
            (None, Some(_), Some(Mode::Static)) => {
                bail_any!("`origin` is served live only; leave out `mode`")
            }
            _ => bail_any!("a site needs either `dir` or `origin`"),
        };
        Ok(Site {
            keyfile: entry.keyfile,
            source,
        })
    }
}

/// The content of a site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Source {
    /// A folder served live: each request reads the file as it is now.
    Folder(PathBuf),
    /// A folder published as a snapshot of its content, and again after each change.
    Snapshot(PathBuf),
    /// A server on this machine or its network, as `host:port`.
    Origin(Authority),
}

impl Source {
    /// Returns how the site is published, as the config file says it.
    pub(crate) fn mode(&self) -> &'static str {
        match self {
            Source::Folder(_) => "live",
            Source::Snapshot(_) => "static",
            Source::Origin(_) => "live origin",
        }
    }
}

/// How a folder's content reaches visitors.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    /// Requests go over iroh to this machine and are answered from the folder.
    #[default]
    Live,
    /// The key names the hash of the content. Any provider of the hash serves it.
    Static,
}

/// A site as written in the file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SiteEntry {
    dir: Option<PathBuf>,
    origin: Option<String>,
    keyfile: PathBuf,
    mode: Option<Mode>,
}

/// Parses `host:port` into an origin.
fn parse_origin(value: &str) -> Result<Authority> {
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| anyerr!("`origin` must be host:port, such as localhost:8080"))?;
    let port = port.parse().std_context("the port of `origin`")?;
    Ok(Authority::new(
        host.trim_matches(['[', ']']).to_owned(),
        port,
    ))
}

fn default_state() -> PathBuf {
    "state".into()
}

fn is_label(name: &str) -> bool {
    let is_char = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-';
    (1..=MAX_NAME_LEN).contains(&name.len())
        && name.bytes().all(is_char)
        && !name.starts_with('-')
        && !name.ends_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config> {
        Config::parse(text, Path::new("/etc/publisher"))
    }

    #[test]
    fn a_short_file_is_enough() {
        let config = parse(
            r#"
            [sites.docs]
            dir = "site"
            keyfile = "keys/docs.key"
            "#,
        )
        .unwrap();
        assert_eq!(config.state, Path::new("/etc/publisher/state"));
        assert!(config.pkarr_relays.is_empty());
        let docs = &config.sites["docs"];
        assert_eq!(docs.keyfile, Path::new("/etc/publisher/keys/docs.key"));
        assert_eq!(docs.source, Source::Folder("/etc/publisher/site".into()));
    }

    #[test]
    fn every_kind_of_site_parses() {
        let config = parse(
            r#"
            state = "/var/lib/publisher"
            pkarr_relays = ["https://relay.pkarr.org"]
            [sites.live]
            dir = "/srv/live"
            keyfile = "/k/live.key"
            mode = "live"
            [sites.apk]
            dir = "/srv/apk"
            keyfile = "/k/apk.key"
            mode = "static"
            [sites.app]
            origin = "localhost:8097"
            keyfile = "/k/app.key"
            "#,
        )
        .unwrap();
        assert_eq!(config.state, Path::new("/var/lib/publisher"));
        assert_eq!(config.pkarr_relays.len(), 1);
        assert_eq!(
            config.sites["live"].source,
            Source::Folder("/srv/live".into())
        );
        assert_eq!(
            config.sites["apk"].source,
            Source::Snapshot("/srv/apk".into())
        );
        let origin = Authority::new("localhost".to_owned(), 8097);
        assert_eq!(config.sites["app"].source, Source::Origin(origin));
    }

    #[test]
    fn mistakes_are_refused() {
        let site = |body: &str| parse(&format!("[sites.a]\nkeyfile = \"k\"\n{body}"));
        assert!(site("").is_err());
        assert!(site("dir = \"d\"\norigin = \"localhost:1\"").is_err());
        assert!(site("origin = \"localhost:1\"\nmode = \"static\"").is_err());
        assert!(site("origin = \"localhost\"").is_err());
        assert!(site("dir = \"d\"\nmode = \"fast\"").is_err());
        assert!(site("dir = \"d\"\nkey = \"k\"").is_err());
        assert!(parse("[sites.A]\ndir = \"d\"\nkeyfile = \"k\"").is_err());
        assert!(parse("state = \"s\"").is_err());
    }
}
