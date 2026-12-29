//! The configuration file.

use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

use iroh_link_gateway::{PkarrName, Site as SiteGroup, iroh_blobs_cache::CacheConfig};
use n0_error::{Result, StdResultExt, ensure_any};
use serde::Deserialize;

/// The configuration file. Paths in it are relative to its folder.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    /// The domain under which each site gets its subdomain.
    pub(crate) domain: String,
    /// Whether to serve HTTPS, or plain HTTP for a reverse proxy that does it.
    #[serde(default = "default_tls")]
    pub(crate) tls: bool,
    /// Whether `cert` and `key` hold a certificate for `*.domain`, instead of one from Let's Encrypt per site.
    #[serde(default)]
    pub(crate) wildcard: bool,
    /// PEM file with the wildcard certificate and its chain.
    pub(crate) cert: Option<PathBuf>,
    /// PEM file with the private key of `cert`.
    pub(crate) key: Option<PathBuf>,
    /// Whether to use the staging directory of Let's Encrypt, whose certificates browsers refuse.
    #[serde(default)]
    pub(crate) staging: bool,
    /// Address Let's Encrypt may write to.
    pub(crate) email: Option<String>,
    /// Folder for certificates and cached content.
    #[serde(default = "default_state")]
    pub(crate) state: PathBuf,
    /// Largest size of the cached content of all sites.
    #[serde(default = "default_cache_mib")]
    pub(crate) cache_mib: u64,
    /// HTTP relays to ask for Pkarr records, in addition to Mainline.
    #[serde(default)]
    pub(crate) pkarr_relays: Vec<String>,
    #[serde(default = "default_https")]
    pub(crate) https: SocketAddr,
    /// Address that redirects to HTTPS, or serves the sites without `tls`.
    http: Option<SocketAddr>,
    /// The sites by their short name, which is their subdomain.
    pub(crate) sites: BTreeMap<String, Site>,
}

/// One site of the configuration file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Site {
    /// The link of the site, such as `https://<key>.pkarr.net`.
    pub(crate) link: String,
    /// Who may see the site, or everybody if there is none.
    pub(crate) auth: Option<Auth>,
    /// Largest size of the site's cached content, within that of all sites.
    pub(crate) cache_mib: Option<u64>,
}

/// How visitors of a site prove who they are.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Auth {
    /// File with the users and the bcrypt hashes of their passwords.
    pub(crate) htpasswd: PathBuf,
}

fn default_state() -> PathBuf {
    "state".into()
}

fn default_cache_mib() -> u64 {
    4096
}

fn default_https() -> SocketAddr {
    (Ipv6Addr::UNSPECIFIED, 443).into()
}

fn default_tls() -> bool {
    true
}

impl Config {
    /// Returns the limits of the cache.
    pub(crate) fn cache(&self) -> Result<CacheConfig> {
        let bytes = |mib: u64| mib.saturating_mul(1024 * 1024);
        let mut cache = CacheConfig::new(bytes(self.cache_mib));
        for site in self.sites.values() {
            if let Some(mib) = site.cache_mib {
                let group = SiteGroup::Name(site.name()?).to_string();
                cache = cache.with_group_max_bytes(group, bytes(mib));
            }
        }
        Ok(cache)
    }

    /// Returns the address for plain HTTP.
    ///
    /// Without `tls` it is local by default: passwords would cross the network readable.
    pub(crate) fn http(&self) -> SocketAddr {
        self.http.unwrap_or_else(|| match self.tls {
            true => (Ipv6Addr::UNSPECIFIED, 80).into(),
            false => (Ipv4Addr::LOCALHOST, 8080).into(),
        })
    }

    /// Reads and checks the file at `path`.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_std_context(|_| format!("cannot read {}", path.display()))?;
        let dir = path.parent().unwrap_or(Path::new(""));
        Self::parse(&text, dir).with_std_context(|_| format!("in {}", path.display()))
    }

    fn parse(text: &str, dir: &Path) -> Result<Self> {
        let mut config: Self = toml::from_str(text).anyerr()?;
        config.domain.make_ascii_lowercase();
        ensure_any!(is_domain(&config.domain), "`domain` is not a domain name");
        ensure_any!(!config.sites.is_empty(), "there is no [sites.<name>]");
        ensure_any!(
            config.wildcard == (config.cert.is_some() && config.key.is_some()),
            "`wildcard = true` needs `cert` and `key`, and they need it"
        );
        ensure_any!(
            config.tls || !config.wildcard,
            "`wildcard` is for certificates, and `tls = false` uses none"
        );
        let paths = [
            Some(&mut config.state),
            config.cert.as_mut(),
            config.key.as_mut(),
        ];
        let auth = (config.sites.values_mut()).map(|site| Some(&mut site.auth.as_mut()?.htpasswd));
        for path in paths.into_iter().chain(auth).flatten() {
            *path = dir.join(&*path);
        }
        for (name, site) in &config.sites {
            ensure_any!(
                is_label(name),
                "`{name}` is not a name for a site: use a-z, 0-9 and -"
            );
            site.name()
                .with_std_context(|_| format!("the link of `{name}`"))?;
        }
        Ok(config)
    }
}

impl Site {
    /// Returns the Pkarr name in the link.
    pub(crate) fn name(&self) -> Result<PkarrName> {
        let link = self.link.trim();
        let rest = link.split_once("://").map_or(link, |(_, rest)| rest);
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let label = host.split('.').next().unwrap_or_default();
        label
            .to_ascii_lowercase()
            .parse()
            .std_context("does not name a Pkarr key")
    }
}

fn is_label(name: &str) -> bool {
    let is_char = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-';
    (1..=63).contains(&name.len())
        && name.bytes().all(is_char)
        && !name.starts_with('-')
        && !name.ends_with('-')
}

fn is_domain(name: &str) -> bool {
    name.len() <= 189 && name.split('.').all(is_label)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy";

    fn parse(text: &str) -> Result<Config> {
        Config::parse(&text.replace("KEY", KEY), Path::new("/etc/gateway"))
    }

    #[test]
    fn a_short_file_is_enough() {
        let config = parse(
            r#"
            domain = "sites.example.org"
            [sites.docs]
            link = "https://KEY.pkarr.net/start?x=1"
            [sites.team]
            link = "KEY"
            auth = { htpasswd = "team.htpasswd" }
            cache_mib = 100
            "#,
        )
        .unwrap();
        assert_eq!(config.sites["docs"].name().unwrap().to_string(), KEY);
        assert_eq!(config.sites["team"].name().unwrap().to_string(), KEY);
        assert!(config.sites["docs"].auth.is_none());
        let auth = config.sites["team"]
            .auth
            .as_ref()
            .map(|auth| &*auth.htpasswd);
        assert_eq!(auth, Some(Path::new("/etc/gateway/team.htpasswd")));
        let cache = config.cache().unwrap();
        assert_eq!(cache.max_bytes, 4 << 30);
        assert_eq!(cache.group_max_bytes[&format!("{KEY}.pkarr")], 100 << 20);
        assert_eq!(config.state, Path::new("/etc/gateway/state"));
        assert_eq!((config.https.port(), config.http().port()), (443, 80));
    }

    #[test]
    fn without_tls_it_is_local_unless_told_otherwise() {
        let site = "[sites.docs]\nlink = \"KEY\"";
        let config = parse(&format!("domain = \"a.b\"\ntls = false\n{site}")).unwrap();
        assert_eq!(config.http().to_string(), "127.0.0.1:8080");
        let http = "http = \"0.0.0.0:81\"";
        let config = parse(&format!("domain = \"a.b\"\ntls = false\n{http}\n{site}")).unwrap();
        assert_eq!(config.http().to_string(), "0.0.0.0:81");
    }

    #[test]
    fn mistakes_are_refused() {
        let site = "[sites.docs]\nlink = \"https://KEY.pkarr.net\"";
        for (wrong, says) in [
            (format!("domain = \"\"\n{site}"), "domain name"),
            ("domain = \"a.b\"\n[sites]".to_owned(), "no [sites"),
            (
                format!("domain = \"a.b\"\nwildcard = true\n{site}"),
                "`cert`",
            ),
            (
                format!("domain = \"a.b\"\nwildcrad = true\n{site}"),
                "wildcrad",
            ),
            (
                "domain = \"a.b\"\n[sites.\"a.b\"]\nlink = \"KEY\"".to_owned(),
                "not a name",
            ),
            (
                "domain = \"a.b\"\n[sites.a]\nlink = \"https://a.b\"".to_owned(),
                "link of `a`",
            ),
        ] {
            let error = format!("{:#}", parse(&wrong).unwrap_err());
            assert!(error.contains(says), "{error}");
        }
    }
}
