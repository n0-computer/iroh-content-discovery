//! Local HTTP gateway command line interface.

use std::{
    ffi::OsString,
    io,
    net::{SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
    time::Duration,
};

use clap::{Parser, Subcommand};
use data_encoding::HEXLOWER_PERMISSIVE;
use iroh::endpoint::presets;
use iroh_link_gateway::{Gateway, validate_listen_addr};
use iroh_mainline_endpoint_discovery::{
    AddrIndex, AddrIndexBuilder, Resolver, decode_signed_packet, encode_signed_packet,
};
use n0_daemon::{Daemon, DaemonCommand, DaemonCtx};
use n0_error::{Result, StdResultExt};
use n0_mainline::{Dht, MutableItem};
use tracing::{info, warn};

/// The name of the gateway's service, binary and directories.
const NAME: &str = "iroh-link-gateway";

/// The name users see, as in the Windows startup entry.
const DISPLAY_NAME: &str = "Iroh Link Gateway";

/// The launchd label, and the identifier of the macOS app bundle.
const LABEL: &str = "computer.n0.iroh-link-gateway";

/// The file in the state directory with extra gateway arguments, as a JSON array.
const ARGUMENTS_FILE: &str = "arguments.json";

/// The variable a systemd drop-in can set to pass extra arguments to the service.
const ARGUMENTS_ENV: &str = "IROH_GATEWAY_ARGS";

#[derive(Parser)]
#[command(
    about = "Serve local content at /blake3/<z32> and Pkarr redirects at /pkarr/<key>",
    args_conflicts_with_subcommands = true,
    args_override_self = true
)]
struct Cli {
    #[command(flatten)]
    args: Args,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Install and control the service, to start the gateway at login or boot.
    #[command(subcommand)]
    Daemon(DaemonCommand),
}

#[derive(clap::Args)]
struct Args {
    /// Directory for the gateway's state, such as the last signed index list.
    ///
    /// The service uses its data directory.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Loopback HTTP listen address (plaintext).
    #[arg(long, default_value = "127.0.0.1:45475")]
    listen: SocketAddr,
    /// Address index server to use instead of discovering one.
    #[arg(long, env = "IROH_ADDR_INDEX")]
    index_server: Option<SocketAddrV4>,
    /// Pkarr public key of the trusted server list, as z-base-32 or 64 hex digits;
    /// defaults to the list maintained by n0.
    #[arg(long, env = "IROH_ADDR_INDEX_LIST_KEY", value_parser = parse_list_key)]
    index_list_key: Option<[u8; 32]>,
    /// Untrusted rendezvous hash as 40 hex digits, tried when the signed list yields nothing.
    #[arg(long, env = "IROH_ADDR_INDEX_RENDEZVOUS", value_parser = parse_hex::<20>)]
    rendezvous_hash: Option<[u8; 20]>,
    /// Local Mainline UDP port; zero selects an available port.
    #[arg(long, default_value_t = 0)]
    dht_port: u16,
}

impl Args {
    /// Configures index discovery from the command line.
    fn index(&self, dht: Dht) -> AddrIndexBuilder {
        let mut builder = AddrIndex::builder(dht).n0_defaults();
        if let Some(server) = self.index_server {
            builder = builder.server(server);
        }
        if let Some(key) = self.index_list_key {
            builder = builder.list_key(key);
        }
        if let Some(hash) = self.rendezvous_hash {
            builder = builder.rendezvous_hash(hash);
        }
        builder
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Some(Command::Daemon(command)) = cli.command {
        let outcome = command.run(&gateway_daemon())?;
        std::process::exit(outcome.exit_code());
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let args = cli.args;
    runtime.block_on(gateway_daemon().serve(move |ctx| run(args, ctx)))
}

/// Returns the gateway's service.
fn gateway_daemon() -> Daemon {
    Daemon::new(NAME)
        .label(LABEL)
        .bundle_identifier(LABEL)
        .display_name(DISPLAY_NAME)
        .description(DISPLAY_NAME)
        .version(env!("CARGO_PKG_VERSION"))
        .start_record(true)
        .sandbox(true)
        .dynamic_user(true)
        // The services of 0.2.1 and older all pass --state-dir, and upgrades from them
        // need this. Remove it a few releases after the switch to n0-daemon.
        .legacy_marker("--state-dir")
}

/// Runs the gateway until the service stops, or until Ctrl-C in a terminal.
async fn run(args: Args, ctx: DaemonCtx) -> Result<()> {
    #[cfg(target_os = "macos")]
    if ctx.scope().is_none() && is_app_launch() {
        return tokio::task::spawn_blocking(start_from_app).await.anyerr()?;
    }
    let is_service = ctx.scope().is_some();
    let state = (args.state_dir.clone()).or_else(|| ctx.dirs().map(|dirs| dirs.data.clone()));
    let args = match &state {
        Some(state) => add_saved_arguments(args, state, is_service)?,
        None => args,
    };
    validate_listen_addr(args.listen)?;
    // Bind before discovery so an occupied port fails promptly, even offline.
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    let endpoint = iroh::Endpoint::bind(presets::N0).await?;
    let dht = Dht::builder().port(args.dht_port).build()?;
    let result = tokio::select! {
        result = serve(args, state, listener, endpoint.clone(), dht) => result,
        () = ctx.shutdown_token().cancelled() => Ok(()),
    };
    endpoint.close().await;
    result
}

/// Returns `args` with the extra arguments saved in `state`, and for the service in
/// [`ARGUMENTS_ENV`].
///
/// The service creates an empty arguments file, so the user finds where to add
/// arguments. Arguments on the command line win over saved ones.
fn add_saved_arguments(args: Args, state: &Path, is_service: bool) -> Result<Args> {
    let path = state.join(ARGUMENTS_FILE);
    if is_service && !path.exists() {
        std::fs::write(&path, "[]\n")?;
    }
    let saved: Vec<String> = match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .std_context("arguments.json must be a JSON array of gateway arguments")?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(err) => return Err(err.into()),
    };
    let from_env = is_service
        .then(|| std::env::var(ARGUMENTS_ENV).ok())
        .flatten();
    if saved.is_empty()
        && from_env
            .as_deref()
            .is_none_or(|words| words.trim().is_empty())
    {
        return Ok(args);
    }
    merge_arguments(std::env::args_os(), saved, from_env.as_deref())
}

/// Parses `command_line` with the `saved` arguments and the words of `from_env`
/// before the user's own.
fn merge_arguments(
    command_line: impl IntoIterator<Item = OsString>,
    saved: Vec<String>,
    from_env: Option<&str>,
) -> Result<Args> {
    let mut command_line = command_line.into_iter();
    let extra = saved
        .into_iter()
        .chain(
            from_env
                .into_iter()
                .flat_map(str::split_whitespace)
                .map(String::from),
        )
        .map(OsString::from);
    let line = command_line
        .next()
        .into_iter()
        .chain(extra)
        .chain(command_line);
    let cli = Cli::try_parse_from(line).std_context("invalid saved gateway arguments")?;
    Ok(cli.args)
}

/// Returns whether macOS opened the app bundle, as when the user double-clicks it.
#[cfg(target_os = "macos")]
fn is_app_launch() -> bool {
    std::env::args_os().len() == 1
        && std::env::var_os("__CFBundleIdentifier").is_some_and(|id| id == LABEL)
}

/// Starts the installed user service, or installs it in place if there is none.
#[cfg(target_os = "macos")]
fn start_from_app() -> Result<()> {
    use n0_daemon::{RunState, Scope};

    let daemon = gateway_daemon().in_place(true);
    let status = daemon.status(Scope::User);
    if !status.is_installed() {
        daemon.install_plan(Scope::User)?.apply()?;
    } else if status.state != RunState::Running {
        daemon.start(Scope::User)?;
    }
    Ok(())
}

async fn serve(
    args: Args,
    state: Option<PathBuf>,
    listener: tokio::net::TcpListener,
    endpoint: iroh::Endpoint,
    dht: Dht,
) -> Result<()> {
    let mut builder = args.index(dht.clone());
    if let Some(item) = state.as_deref().and_then(load_index_list) {
        builder = builder.fallback_list(item);
    }
    info!("finding index servers");
    let index = loop {
        match builder.clone().build().await {
            Ok(index) => break index,
            Err(error) if state.is_some() => {
                warn!(%error, "index discovery failed; retrying in 20 seconds");
                tokio::time::sleep(Duration::from_secs(20)).await;
            }
            Err(error) => return Err(error.into()),
        }
    };
    if let Some(state) = &state
        && let Some(item) = index.signed_list().await
        && let Err(error) = store_index_list(state, &item)
    {
        warn!(%error, "cannot store the signed index list");
    }
    let resolver = Resolver::new(dht, index);
    let gateway = Gateway::new(endpoint, resolver);
    info!(listen = %listener.local_addr()?, "gateway ready");
    Ok(gateway.serve(listener, std::future::pending()).await?)
}

/// Signed index list from the last successful discovery, used when the
/// Pkarr record does not resolve.
///
/// Stored as a Pkarr signed packet and verified again when read.
const INDEX_LIST_FILE: &str = "index-list.pkarr";

fn load_index_list(state: &Path) -> Option<MutableItem> {
    let bytes = std::fs::read(state.join(INDEX_LIST_FILE)).ok()?;
    let item = decode_signed_packet(&bytes);
    if item.is_none() {
        warn!("ignoring stored index list that does not verify");
    }
    item
}

fn store_index_list(state: &Path, item: &MutableItem) -> Result<()> {
    // Write beside the file and rename, so a crash never leaves half a list.
    let path = state.join(INDEX_LIST_FILE);
    let temporary = path.with_extension("tmp");
    let bytes = encode_signed_packet(item).std_context("index list is not a Pkarr packet")?;
    std::fs::write(&temporary, bytes)?;
    std::fs::rename(temporary, path)?;
    Ok(())
}

fn parse_hex<const N: usize>(value: &str) -> Result<[u8; N], String> {
    let invalid = || format!("expected {} hex digits", N * 2);
    HEXLOWER_PERMISSIVE
        .decode(value.as_bytes())
        .map_err(|_| invalid())?
        .try_into()
        .map_err(|_| invalid())
}

fn parse_list_key(value: &str) -> Result<[u8; 32], String> {
    if value.len() == 64 {
        return parse_hex(value);
    }
    let invalid = || "expected a z-base-32 Pkarr public key or 64 hex digits".to_owned();
    let bytes: [u8; 32] = z32::decode(value.as_bytes())
        .map_err(|_| invalid())?
        .try_into()
        .map_err(|_| invalid())?;
    if z32::encode(&bytes) != value {
        return Err(invalid());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, FromArgMatches};

    use super::*;

    #[test]
    fn defaults_to_the_signed_list_and_preserves_explicit_sources() {
        // Environment-backed options are covered by Clap; test discovery defaults
        // with those bindings removed so the caller's environment cannot affect it.
        let parse = |args: Vec<&str>| {
            let cmd = Cli::command()
                .mut_arg("index_server", |arg| arg.env(None::<&str>))
                .mut_arg("index_list_key", |arg| arg.env(None::<&str>))
                .mut_arg("rendezvous_hash", |arg| arg.env(None::<&str>));
            cmd.try_get_matches_from(args)
                .and_then(|matches| Args::from_arg_matches(&matches))
        };
        let key = z32::encode(&[42; 32]);
        let hash = "01".repeat(20);
        let default = parse(vec!["gateway"]).unwrap();
        assert!(default.index_list_key.is_none());
        assert!(default.rendezvous_hash.is_none());
        let curated = parse(vec!["gateway", "--index-list-key", &key]).unwrap();
        assert_eq!(curated.index_list_key, Some([42; 32]));
        let custom = parse(vec!["gateway", "--rendezvous-hash", &hash]).unwrap();
        assert!(custom.index_list_key.is_none());
        assert_eq!(custom.rendezvous_hash, Some([1; 20]));
        let both = parse(vec![
            "gateway",
            "--index-list-key",
            &key,
            "--rendezvous-hash",
            &hash,
        ])
        .unwrap();
        assert_eq!(both.index_list_key, Some([42; 32]));
        assert_eq!(both.rendezvous_hash, Some([1; 20]));
        let direct = parse(vec!["gateway", "--index-server", "127.0.0.1:60125"]).unwrap();
        assert_eq!(
            direct.index_server,
            Some("127.0.0.1:60125".parse().unwrap())
        );
        assert!(direct.rendezvous_hash.is_none());
    }

    #[test]
    fn saved_arguments_come_before_the_command_line() {
        let line = ["gateway", "--listen", "127.0.0.1:1"].map(OsString::from);
        let saved = ["--listen", "127.0.0.1:2", "--dht-port", "7"].map(String::from);

        let args = merge_arguments(line, saved.to_vec(), Some(" --dht-port  8 ")).unwrap();

        assert_eq!(args.listen, "127.0.0.1:1".parse().unwrap());
        assert_eq!(args.dht_port, 8);
    }

    #[test]
    fn a_state_dir_without_saved_arguments_keeps_the_arguments() {
        let state = tempfile::tempdir().unwrap();
        let args = Args::from_arg_matches(&Cli::command().get_matches_from([
            "gateway",
            "--dht-port",
            "9",
        ]))
        .unwrap();

        let args = add_saved_arguments(args, state.path(), false).unwrap();

        assert_eq!(args.dht_port, 9);
        assert!(!state.path().join(ARGUMENTS_FILE).exists());
    }

    #[test]
    fn stored_index_list_roundtrips() {
        let state = tempfile::tempdir().unwrap();
        assert!(load_index_list(state.path()).is_none());
        let key = n0_mainline::SigningKey::from_bytes(&[42; 32]);
        let item = MutableItem::new(&key, b"list", 7, None);
        store_index_list(state.path(), &item).unwrap();
        assert_eq!(load_index_list(state.path()), Some(item));
        let path = state.path().join(INDEX_LIST_FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(load_index_list(state.path()).is_none());
    }

    #[test]
    fn accepts_pkarr_and_hex_list_keys() {
        let key = [42; 32];
        assert_eq!(parse_list_key(&z32::encode(&key)).unwrap(), key);
        assert_eq!(parse_list_key(&"2a".repeat(32)).unwrap(), key);
        assert!(parse_list_key("invalid").is_err());
        assert!(parse_list_key(&"0".repeat(63)).is_err());
    }
}
