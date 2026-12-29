//! Serves chosen iroh sites to ordinary browsers, under a domain of yours.
//!
//! See the README for the configuration file.

use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Duration};

use clap::Parser;
use iroh::endpoint::presets;
use iroh_link_gateway::{Gateway, PkarrRelays, iroh_blobs_cache::CacheConfig, open_cache};
use iroh_mainline_endpoint_discovery::{AddrIndex, Resolver};
use n0_error::{Result, StdResultExt};
use n0_mainline::Dht;
use tokio::net::TcpListener;
use tracing::{info, warn};

use crate::{auth::Users, config::Config, serve::Site, tls::Tls};

mod auth;
mod config;
mod serve;
mod tls;

const STORE_GC_INTERVAL: Duration = Duration::from_secs(600);
const INDEX_RETRY: Duration = Duration::from_secs(20);

/// Serves chosen iroh sites to ordinary browsers, under a domain of yours.
#[derive(Debug, Parser)]
#[command(version)]
struct Args {
    /// The configuration file.
    #[arg(default_value = "gateway.toml")]
    config: PathBuf,
    /// Check the file, ask for the missing passwords and stop.
    #[arg(long)]
    setup: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        "info,iroh=warn,n0_mainline=warn,iroh_link_public_gateway=info,iroh_link_gateway=info"
            .into()
    });
    tracing_subscriber::fmt().with_env_filter(filter).init();
    let config = Config::load(&args.config)?;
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
    if args.setup {
        println!("{} is fine: {} sites", args.config.display(), sites.len());
        return Ok(());
    }
    run(config, Arc::new(sites)).await
}

async fn run(config: Config, sites: serve::Sites) -> Result<()> {
    let bind = async |addr| {
        let listener = TcpListener::bind(addr).await;
        listener.with_std_context(|_| format!("cannot listen on {addr}"))
    };
    let (https, http) = (bind(config.https).await?, bind(config.http).await?);
    let endpoint = iroh::Endpoint::bind(presets::N0).await?;
    let cache = CacheConfig::new(config.cache_mib.saturating_mul(1024 * 1024));
    let cache = open_cache(&config.state.join("cache"), cache, STORE_GC_INTERVAL).await?;
    let mut gateway = Gateway::with_cache(endpoint.clone(), None, cache.clone());
    if !config.pkarr_relays.is_empty() {
        gateway = gateway.with_pkarr_relays(PkarrRelays::new(&config.pkarr_relays)?);
    }
    let tls = Tls::new(&config, sites.keys().cloned().collect())?;
    for (host, site) in sites.iter() {
        let is_open = site.users.is_none();
        info!(is_open, "https://{host} serves {}", site.public_host);
    }
    let router = serve::router(sites.clone(), gateway.router());
    tokio::select! {
        () = tls::serve(https, Some(tls), router) => {}
        () = tls::serve(http, None, serve::redirect_router(sites)) => {}
        result = discover(&gateway) => result?,
        () = shutdown() => info!("stopping"),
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

async fn shutdown() {
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut signal) => drop(signal.recv().await),
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = terminate => {}
    }
}
