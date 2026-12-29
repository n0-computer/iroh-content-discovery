//! `iroh-link-publisher`: publishes the sites of a config file, each under its pkarr key.

mod config;
mod files;
mod key;
mod live;
mod relays;
mod snapshot;

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use clap::{Parser, Subcommand};
use iroh::{
    Endpoint, EndpointId, SecretKey,
    endpoint::{QuicTransportConfig, presets},
    protocol::Router,
};
use iroh_blobs::{
    BlobsProtocol,
    api::Store,
    store::{
        GcConfig,
        fs::{FsStore, options::Options},
    },
};
use iroh_link_proxy::ProxyRecord;
use iroh_mainline_endpoint_discovery::{
    AddrIndex, PKARR_DOMAIN, PkarrPublisher, Publisher, Resolver, pkarr_name,
};
use n0_daemon::{Daemon, DaemonCommand, DaemonCtx, Scope};
use n0_error::{Result, StdResultExt, ensure_any};
use n0_future::task::AbortOnDropHandle;
use n0_mainline::{Dht, SigningKey};
use tracing::{info, warn};

use crate::{
    config::{Config, Source},
    snapshot::{Announce, Naming, Network, Snapshot, Watch},
};

/// The name of the service, the binary and its directories.
const NAME: &str = "iroh-link-publisher";
/// The name users see, as in the Windows startup entry.
const DISPLAY_NAME: &str = "Iroh Link Publisher";
/// The reverse-DNS identifier of the launchd job.
const IDENTIFIER: &str = "computer.n0.iroh-link-publisher";
/// The file in the config directory the service reads without `--config`.
const CONFIG_FILE: &str = "publisher.toml";
/// The file in the state folder with the endpoint's secret key.
const ENDPOINT_KEY_FILE: &str = "endpoint.key";
/// The folder in the state folder with the blobs of static sites.
const STORE_DIR: &str = "store";
/// How often blobs of replaced collections are freed.
const STORE_GC_INTERVAL: Duration = Duration::from_secs(60);
/// How many requests one connection may have open. A gateway waits with the others.
const REQUESTS: u32 = 32;
/// The first port of the range the Mainline port comes from (the dynamic ports).
const DHT_PORT_BASE: u16 = 49152;
/// The number of ports in that range.
const DHT_PORT_SPAN: u16 = 16384;

#[derive(Parser)]
#[command(about = "Publish folders and local servers as https://<key>.pkarr.net sites")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Publish every site of the config file until stopped, as the service does.
    Run(ConfigArg),
    /// Check the config file and its key files, and print the link of each site.
    Check(ConfigArg),
    /// Print the link of a key file, and make the key first if the file is missing.
    Key {
        /// The file with the 32 secret bytes, made with mode 0600.
        file: PathBuf,
    },
    /// Install and control the service: install, status, restart, logs.
    #[command(subcommand)]
    Daemon(DaemonCommand<ConfigArg>),
}

/// Where the config file is.
#[derive(Debug, Clone, clap::Args)]
struct ConfigArg {
    /// The config file. Default: `publisher.toml` in the service's config directory.
    #[arg(long)]
    config: Option<PathBuf>,
}

impl ConfigArg {
    /// Returns the config file, in the service's directories when none is given.
    fn path(&self, ctx: Option<&DaemonCtx>) -> Result<PathBuf> {
        if let Some(path) = &self.config {
            return Ok(path.clone());
        }
        let dirs = match ctx.and_then(DaemonCtx::dirs) {
            Some(dirs) => dirs.clone(),
            None => daemon(None)?.dirs(Scope::User)?,
        };
        Ok(dirs.config.join(CONFIG_FILE))
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    match Cli::parse().command {
        Command::Daemon(command) => {
            let config = command.install_args().and_then(|args| args.config.clone());
            let outcome = command.run(&daemon(config.as_deref())?)?;
            std::process::exit(outcome.exit_code());
        }
        Command::Key { file } => {
            let key = SigningKey::from_bytes(&key::read_or_create(&file)?);
            println!("{}", link(&key));
            Ok(())
        }
        Command::Check(config) => {
            for site in Prepared::load(&Config::load(&config.path(None)?)?)? {
                println!("{}: {} {}", site.name, site.source.mode(), link(&site.key));
            }
            Ok(())
        }
        Command::Run(config) => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .anyerr()?;
            runtime.block_on(daemon(None)?.serve(move |ctx| run(config, ctx)))
        }
    }
}

/// Returns the service. It runs `run` with the config file `config`, if one is given.
fn daemon(config: Option<&Path>) -> Result<Daemon> {
    let mut daemon = Daemon::new(NAME)
        .identifier(IDENTIFIER)
        .display_name(DISPLAY_NAME)
        .description("Publishes folders and local servers as pkarr.net sites")
        .version(env!("CARGO_PKG_VERSION"))
        .start_record(true)
        .default_scope(Scope::User)
        .arg("run");
    if let Some(config) = config {
        let config = std::path::absolute(config).anyerr()?;
        daemon = daemon.arg("--config").arg(config.to_string_lossy());
    }
    Ok(daemon)
}

/// Returns the public link of the site named by `key`.
fn link(key: &SigningKey) -> String {
    let name = pkarr_name(&key.verifying_key().to_bytes());
    format!("https://{name}.{PKARR_DOMAIN}/")
}

/// A site with its key read and its folder checked.
struct Prepared {
    name: String,
    key: SigningKey,
    source: Source,
}

impl Prepared {
    /// Reads every key and checks every site of `config`.
    ///
    /// # Errors
    ///
    /// If a key file is missing or others may read it, if two sites share a
    /// key, or if a folder holds a key file or the state folder.
    fn load(config: &Config) -> Result<Vec<Self>> {
        let mut sites: Vec<Self> = Vec::new();
        for (name, site) in &config.sites {
            let key = SigningKey::from_bytes(&key::read(&site.keyfile)?);
            let public = key.verifying_key();
            let shared = sites
                .iter()
                .find(|other| other.key.verifying_key() == public);
            if let Some(other) = shared {
                n0_error::bail_any!(
                    "{name} and {} have the same key: one record names one site",
                    other.name
                );
            }
            if let Source::Folder(dir) | Source::Snapshot(dir) = &site.source {
                ensure_any!(dir.is_dir(), "{name}: {} is not a folder", dir.display());
                for inner in [&site.keyfile, &config.state] {
                    ensure_any!(
                        lie_apart(dir, inner),
                        "{name}: {} and {} must lie apart",
                        dir.display(),
                        inner.display()
                    );
                }
            }
            sites.push(Prepared {
                name: name.clone(),
                key,
                source: site.source.clone(),
            });
        }
        Ok(sites)
    }
}

/// Returns whether `a` and `b` lie apart: neither is inside the other.
fn lie_apart(a: &Path, b: &Path) -> bool {
    let canonical = |p: &Path| p.canonicalize().or_else(|_| std::path::absolute(p));
    let (Ok(a), Ok(b)) = (canonical(a), canonical(b)) else {
        return false;
    };
    !a.starts_with(&b) && !b.starts_with(&a)
}

/// Returns the Mainline UDP port of an endpoint.
fn dht_port(id: &EndpointId) -> u16 {
    // The n0 address index servers keep one record per public socket for an hour, at most 16
    // per IP. A port that follows the key lets a restart refresh its own record.
    let [a, b, ..] = *id.as_bytes();
    DHT_PORT_BASE + u16::from_le_bytes([a, b]) % DHT_PORT_SPAN
}

/// Returns a Mainline client on `port`, or on a random port if that one is taken.
fn dht_client(port: u16) -> Result<Dht> {
    match Dht::builder().port(port).build() {
        Ok(dht) => Ok(dht),
        Err(err) => {
            warn!(port, %err, "the Mainline port is taken; using a random port");
            Dht::client().std_context("mainline client")
        }
    }
}

/// Opens a store under `root` that frees every blob no tag holds.
///
/// A store left by an earlier run is removed first, since each start imports again.
async fn gc_store(root: &Path) -> Result<FsStore> {
    std::fs::remove_dir_all(root).ok();
    std::fs::create_dir_all(root).anyerr()?;
    let mut options = Options::new(root);
    options.gc = Some(GcConfig {
        interval: STORE_GC_INTERVAL,
        add_protected: None,
    });
    let store = FsStore::load_with_opts(root.join("blobs.db"), options).await;
    store.anyerr()
}

/// Publishes the sites of the config file until the service stops.
async fn run(config: ConfigArg, ctx: DaemonCtx) -> Result<()> {
    let path = config.path(Some(&ctx))?;
    let config = Config::load(&path)?;
    let sites = Prepared::load(&config)?;
    let secret = key::read_or_create(&config.state.join(ENDPOINT_KEY_FILE))?;
    let transport = QuicTransportConfig::builder().max_concurrent_bidi_streams(REQUESTS.into());
    let endpoint = Endpoint::builder(presets::N0)
        .transport_config(transport.build())
        .secret_key(SecretKey::from_bytes(&secret))
        .bind()
        .await?;
    info!(endpoint = %endpoint.id(), config = %path.display(), "started");
    let dht = dht_client(dht_port(&endpoint.id()))?;
    let names = PkarrPublisher::new(dht.clone());
    let stop = ctx.shutdown_token().child_token();
    let _relays = (!config.pkarr_relays.is_empty()).then(|| {
        let mirror = relays::mirror(names.clone(), config.pkarr_relays.clone(), endpoint.clone());
        AbortOnDropHandle::new(tokio::spawn(mirror))
    });

    let mut router = Router::builder(endpoint.clone());
    let mut origins = Vec::new();
    for site in &sites {
        let origin = match &site.source {
            Source::Folder(dir) => live::serve_folder(dir.clone(), stop.clone()).await?,
            Source::Origin(origin) => origin.clone(),
            Source::Snapshot(_) => continue,
        };
        let public = site.key.verifying_key().to_bytes();
        let record = ProxyRecord::new(public, endpoint.id());
        names.set_raw(&site.key, &record.to_packet().anyerr()?)?;
        origins.push((public, origin));
        info!(site = %site.name, link = %link(&site.key), "live");
    }
    if !origins.is_empty() {
        router = router.accept(iroh_link_proxy::ALPN, live::proxy(origins)?);
    }
    let snapshots: Vec<_> = sites
        .iter()
        .filter_map(|site| match &site.source {
            Source::Snapshot(dir) => Some((site, dir)),
            _ => None,
        })
        .collect();
    let fs_store = match snapshots.is_empty() {
        true => None,
        false => Some(gc_store(&config.state.join(STORE_DIR)).await?),
    };
    if let Some(store) = &fs_store {
        router = router.accept(iroh_blobs::ALPN, BlobsProtocol::new(store, None));
    }
    let router = router.spawn();

    let mut watchers = Vec::new();
    if let Some(fs_store) = &fs_store {
        let store: Store = (**fs_store).clone();
        let index = AddrIndex::builder(dht.clone())
            .n0_defaults()
            .build()
            .await?;
        let network = Network {
            providers: Publisher::new(endpoint.secret_key().clone(), dht.clone(), index.clone()),
            names: names.clone(),
            resolver: Resolver::new(dht, index),
        };
        for (site, dir) in snapshots {
            let mut snapshot = Snapshot::new(dir.clone());
            if let Some(hash) = snapshot.import(&store).await? {
                network.announce(&site.key, hash, Naming::Now).await?;
                info!(site = %site.name, link = %link(&site.key), %hash, "static");
            }
            let watch = snapshot.watch(
                site.name.clone(),
                site.key.clone(),
                store.clone(),
                network.clone(),
                Watch::default(),
            );
            watchers.push(AbortOnDropHandle::new(tokio::spawn(watch)));
        }
    }

    ctx.shutdown_token().cancelled().await;
    info!("stopping");
    stop.cancel();
    drop(watchers);
    router.shutdown().await.anyerr()?;
    if let Some(store) = fs_store {
        store.shutdown().await.ok();
        std::fs::remove_dir_all(config.state.join(STORE_DIR)).ok();
    }
    Ok(())
}
