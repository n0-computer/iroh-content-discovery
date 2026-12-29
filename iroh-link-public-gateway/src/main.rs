//! Serves chosen iroh sites to ordinary browsers, under a domain of yours.
//!
//! See the README for the configuration file.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use clap::Parser;
use iroh::endpoint::presets;
use iroh_link_gateway::{Gateway, PkarrRelays, iroh_blobs_cache::CacheConfig, open_cache};
use iroh_mainline_endpoint_discovery::{AddrIndex, Resolver};
use n0_daemon::{Daemon, DaemonCommand, DaemonCtx, Scope};
use n0_error::{Result, StdResultExt};
use n0_mainline::Dht;
use tokio::net::TcpListener;
use tracing::{info, warn};

use crate::{auth::Users, config::Config, serve::Site, tls::Tls};

mod auth;
mod config;
mod serve;
mod tls;

const NAME: &str = "iroh-link-public-gateway";
const CONFIG: &str = "gateway.toml";
const STORE_GC_INTERVAL: Duration = Duration::from_secs(600);
const INDEX_RETRY: Duration = Duration::from_secs(20);

/// Serves chosen iroh sites to ordinary browsers, under a domain of yours.
#[derive(Debug, Parser)]
#[command(version, args_conflicts_with_subcommands = true)]
struct Args {
    /// The configuration file.
    ///
    /// Default: `gateway.toml` in this folder, or in the data folder of the service.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Check the file, ask for the missing passwords and stop.
    #[arg(long)]
    setup: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, clap::Subcommand)]
enum Command {
    /// Install and control the gateway as a service.
    #[command(subcommand)]
    Daemon(DaemonCommand),
}

fn main() -> Result<()> {
    let args = Args::parse();
    if let Some(Command::Daemon(command)) = args.command {
        let outcome = command.run(&daemon())?;
        std::process::exit(outcome.exit_code());
    }
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        "info,iroh=warn,n0_mainline=warn,iroh_link_public_gateway=info,iroh_link_gateway=info"
            .into()
    });
    tracing_subscriber::fmt().with_env_filter(filter).init();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(daemon().serve(move |ctx| start(args.config, args.setup, ctx)))
}

/// Returns the service, which needs no root and keeps all its files in its data folder.
fn daemon() -> Daemon {
    Daemon::new(NAME)
        .identifier("computer.n0.iroh-link-public-gateway")
        .description("Serves iroh sites to ordinary browsers")
        .version(env!("CARGO_PKG_VERSION"))
        .default_scope(Scope::System)
        .start_record(true)
        .sandbox(true)
        .dynamic_user(true)
}

async fn start(path: Option<PathBuf>, is_setup: bool, ctx: DaemonCtx) -> Result<()> {
    let path = path.unwrap_or_else(|| match ctx.dirs().filter(|_| ctx.scope().is_some()) {
        Some(dirs) => dirs.data.join(CONFIG),
        None => CONFIG.into(),
    });
    let config = Config::load(&path)?;
    let mut sites = HashMap::new();
    for (name, site) in &config.sites {
        let key = site.name()?;
        let users = site.auth.as_ref();
        let users = users
            .map(|auth| Users::load_or_ask(name, &auth.htpasswd))
            .transpose()?;
        let site = Site {
            name: name.clone(),
            inner_host: format!("{key}.pkarr.localhost"),
            public_host: format!("{key}.pkarr.net"),
            users,
        };
        sites.insert(format!("{name}.{}", config.domain), site);
    }
    if is_setup {
        println!("{} is fine: {} sites", path.display(), sites.len());
        return Ok(());
    }
    run(config, Arc::new(sites), ctx).await
}

async fn run(config: Config, sites: serve::Sites, ctx: DaemonCtx) -> Result<()> {
    let http = bind(config.http()).await?;
    let https = match config.tls {
        true => Some(bind(config.https).await?),
        false => None,
    };
    let endpoint = iroh::Endpoint::bind(presets::N0).await?;
    let cache = CacheConfig::new(config.cache_mib.saturating_mul(1024 * 1024));
    let cache = open_cache(&config.state.join("cache"), cache, STORE_GC_INTERVAL).await?;
    let mut gateway = Gateway::with_cache(endpoint.clone(), None, cache.clone());
    if !config.pkarr_relays.is_empty() {
        gateway = gateway.with_pkarr_relays(PkarrRelays::new(&config.pkarr_relays)?);
    }
    for (host, site) in sites.iter() {
        let is_open = site.users.is_none();
        info!(is_open, "{host} serves {}", site.public_host);
    }
    let router = serve::router(sites.clone(), gateway.router());
    let serving = async {
        let Some(https) = https else {
            tls::serve(http, None, router).await;
            return Ok::<_, n0_error::AnyError>(());
        };
        let tls = Tls::new(&config, sites.keys().cloned().collect())?;
        let redirect = serve::redirect_router(sites);
        tokio::join!(
            tls::serve(https, Some(tls), router),
            tls::serve(http, None, redirect)
        );
        Ok(())
    };
    tokio::select! {
        result = serving => result?,
        result = discover(&gateway) => result?,
        () = ctx.shutdown_token().cancelled() => info!("stopping"),
    }
    endpoint.close().await;
    if let Err(error) = cache.shutdown().await {
        warn!(%error, "cannot shut the cache down");
    }
    if let Err(error) = cache.store().shutdown().await {
        warn!(%error, "cannot shut the store down");
    }
    Ok(())
}

/// Finds the servers that names and content are looked up with, and then waits forever.
async fn discover(gateway: &Gateway) -> Result<()> {
    let dht = Dht::builder().build()?;
    let builder = AddrIndex::builder(dht.clone()).n0_defaults();
    let index = loop {
        match builder.clone().build().await {
            Ok(index) => break index,
            Err(error) => warn!(%error, "no index server found; trying again soon"),
        }
        tokio::time::sleep(INDEX_RETRY).await;
    };
    gateway.set_resolver(Resolver::new(dht, index));
    info!("ready to look up sites");
    std::future::pending().await
}

/// Listens on `addr`, or on IPv4 only if `addr` is `[::]` and the machine has no IPv6.
async fn bind(addr: SocketAddr) -> Result<TcpListener> {
    let mut listener = TcpListener::bind(addr).await;
    if listener.is_err() && addr.is_ipv6() && addr.ip().is_unspecified() {
        listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, addr.port())).await;
    }
    listener.with_std_context(|_| format!("cannot listen on {addr}"))
}
