//! Publishes a local website over iroh under a Pkarr key.

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

use clap::Parser;
use iroh::{Endpoint, SecretKey, endpoint::presets, protocol::Router};
use iroh_link_proxy::{ALPN, Authority, OriginHost, Origins, ProxyRecord, UpstreamProxy};
use iroh_mainline_endpoint_discovery::{PKARR_DOMAIN, PkarrPublisher, pkarr_name};
use n0_error::{Result, StdResultExt, anyerr};
use n0_mainline::{Dht, SigningKey};

/// Context for deriving the endpoint's key from the Pkarr key.
const ENDPOINT_KEY_CONTEXT: &str = "iroh-link-proxy publish example 2026-12-19 endpoint key";

/// Time an upload may stall between chunks before the proxy cuts it off.
const REQUEST_BODY_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Parser)]
#[command(about = "Publish a local website over iroh on pkarr.net until Ctrl-C")]
struct Args {
    /// Website to publish: a port or host:port.
    origin: String,
    /// Secret-key file to read or create, to keep the same public-key URL.
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// Sends the site's public name, `<key>.pkarr.net`, as `Host`.
    #[arg(long)]
    public_host: bool,
    /// Serves the site at `iroh-<endpoint id>.localhost`, publishing no record.
    #[arg(long)]
    no_record: bool,
}

/// Parses `3000` or `localhost:3000` into an origin.
fn parse_origin(value: &str) -> Result<Authority> {
    match value.parse() {
        Ok(port) => Ok(Authority::new("localhost".to_owned(), port)),
        Err(_) => Authority::from_authority_str(value),
    }
}

/// Reads the secret in `path`, creating it first if it does not exist.
fn load_secret(path: &Path) -> Result<[u8; 32]> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    if let Ok(mut file) = options.open(path) {
        file.write_all(&rand::random::<[u8; 32]>()).anyerr()?;
    }
    let secret = std::fs::read(path).anyerr()?;
    secret
        .try_into()
        .map_err(|_| anyerr!("key file {} must hold exactly 32 bytes", path.display()))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();
    let origin = parse_origin(&args.origin)?;
    if let Err(error) = tokio::net::TcpStream::connect((origin.host.as_str(), origin.port)).await {
        println!("Warning: {origin} is not reachable yet: {error}");
    }
    let secret = match &args.key_file {
        Some(path) => load_secret(path)?,
        None => rand::random(),
    };
    let key = SigningKey::from_bytes(&secret);
    // The endpoint gets a key of its own, since iroh publishes its addresses
    // under its key. Deriving it keeps the endpoint id across restarts.
    let endpoint_key = SecretKey::from_bytes(&blake3::derive_key(ENDPOINT_KEY_CONTEXT, &secret));
    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(endpoint_key)
        .bind()
        .await?;
    let public_key = key.verifying_key().to_bytes();
    let origins = match (args.no_record, args.public_host) {
        (true, _) => Origins::default().with_endpoint_site(endpoint.id(), None, origin.clone()),
        (false, false) => Origins::new([(public_key, origin.clone())]),
        (false, true) => Origins::new([(public_key, origin.clone())]).with_host(OriginHost::Public),
    };
    let proxy = UpstreamProxy::new(origins)?.with_request_body_timeout(Some(REQUEST_BODY_TIMEOUT));
    let router = Router::builder(endpoint.clone())
        .accept(ALPN, proxy)
        .spawn();
    let record = ProxyRecord::new(public_key, endpoint.id());

    let dht = Dht::builder()
        .port(0)
        .build()
        .std_context("failed to bind the Mainline socket")?;
    let publisher = PkarrPublisher::new(dht);
    if !args.no_record {
        publisher.set_raw(&key, &record.to_packet()?)?;
    }
    let name = pkarr_name(&public_key);
    println!("Publishing http://{origin}/");
    println!("Endpoint: {}", endpoint.id());
    println!("Public key: {name}");
    if args.key_file.is_none() {
        println!("Temporary identity. Use --key-file to keep the name across runs.");
    }
    let publish = async {
        endpoint.online().await;
        if args.no_record {
            let id = endpoint.id().to_z32();
            println!("Local gateway: http://iroh-{id}.localhost:45475/");
        } else {
            publisher.publish_all().await?;
            println!("Published: https://{name}.{PKARR_DOMAIN}/");
            println!("Local gateway: http://{name}.pkarr.localhost:45475/");
            println!("Republishing every ten minutes. Press Ctrl-C to stop.");
        }
        std::future::pending::<Result<()>>().await
    };
    let result = tokio::select! {
        result = publish => result,
        result = tokio::signal::ctrl_c() => result.anyerr(),
    };
    router.shutdown().await.anyerr()?;
    result
}
