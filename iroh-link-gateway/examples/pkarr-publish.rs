//! Publishes the HTTPS records of a Pkarr key, and keeps them alive on Mainline.
//!
//! A Pkarr name is an ed25519 public key. Its owner signs a small DNS packet
//! and stores it in the Mainline DHT, where anyone can look the key up and
//! check the signature. No registrar or DNS server is involved.
//!
//! The packet holds an `HTTPS` record for the key's apex. It says where the
//! name points, and the gateway reads it when a browser opens
//! `https://<key>.pkarr.net/`:
//!
//! - A target `<hash>.blake3.net` names content by its BLAKE3 hash. The
//!   gateway fetches that content and serves it under the key's own URL.
//! - Any other hostname, such as `example.com`, makes the gateway redirect
//!   the browser to `https://example.com/`.
//!
//! With `--subdomain chat=<target>`, the packet also holds a record for the
//! subdomain `chat` of the key, linked as `https://chat-<key>.pkarr.net/`.
//! Each subdomain has an origin of its own, and `--subdomain` can repeat.
//!
//! Run it next to a gateway, and for a content target next to a provider of
//! the content, then open one of the printed links:
//!
//! ```sh
//! cargo run -p iroh-link-gateway --example pkarr-publish -- example.com
//! cargo run -p iroh-link-gateway --example pkarr-publish -- <hash>.blake3.net --key-file /tmp/pkarr-test.key
//! cargo run -p iroh-link-gateway --example pkarr-publish -- <hash>.blake3.net --subdomain chat=<hash>.blake3.net
//! ```

use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use clap::Parser;
use iroh_mainline_endpoint_discovery::{
    InvalidSubdomain, PKARR_DOMAIN, PkarrName, PkarrPublisher, Subdomain, pkarr_name,
};
use n0_error::{Result, StackResultExt, StdResultExt, anyerr};
use n0_mainline::{Dht, SigningKey};

/// Port the gateway listens on by default, see `iroh-link-gateway --help`.
const GATEWAY_PORT: u16 = 45475;

#[derive(Parser)]
#[command(about = "Publish Pkarr HTTPS targets and republish every ten minutes until Ctrl-C")]
struct Args {
    /// Target hostname of the apex, e.g. example.com or <hash>.blake3.net (no scheme or path).
    ///
    /// A `<hash>.blake3.net` target is content the gateway serves itself.
    /// Any other hostname is a redirect.
    target: String,
    /// Secret-key file to read or create, to keep the same public-key URL.
    ///
    /// Without this option, a temporary identity is generated for this run.
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// Also publish a subdomain of the key, as `<subdomain>=<target>`.
    ///
    /// Its link is `https://<subdomain>-<key>.pkarr.net/`. A subdomain is 1
    /// to 10 lowercase letters and digits, in groups joined by single hyphens.
    #[arg(long = "subdomain", value_parser = parse_subdomain)]
    subdomains: Vec<(Subdomain, String)>,
}

/// Parses `<subdomain>=<target>`.
fn parse_subdomain(value: &str) -> Result<(Subdomain, String), String> {
    let (subdomain, target) = value
        .split_once('=')
        .ok_or("expected <subdomain>=<target>")?;
    let subdomain = subdomain
        .parse()
        .map_err(|error: InvalidSubdomain| error.to_string())?;
    Ok((subdomain, target.to_owned()))
}

/// Returns the signing key stored at `path`, creating the file if it is missing.
///
/// Without a path, returns a new random key. The key is the name: whoever
/// holds the secret can change where the name points, and a new key is a
/// new URL.
fn load_key(path: Option<&Path>) -> Result<SigningKey> {
    let Some(path) = path else {
        return Ok(SigningKey::from_bytes(&rand::random()));
    };
    // `create_new` fails if the file exists, so a key is never overwritten,
    // and two runs that start at once cannot both write one.
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    // The file holds a secret, so only its owner may read it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            let secret: [u8; 32] = rand::random();
            file.write_all(&secret).anyerr()?;
            // The key must be on disk before the name is published, or a
            // crash would lose a name that is already out there.
            file.sync_all().anyerr()?;
            Ok(SigningKey::from_bytes(&secret))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            // The read takes one byte more than a key, so a longer file fails
            // as not a key file.
            let mut secret = Vec::new();
            File::open(path)
                .anyerr()?
                .take(33)
                .read_to_end(&mut secret)
                .anyerr()?;
            let secret: [u8; 32] = secret
                .try_into()
                .map_err(|_| anyerr!("key file must contain exactly 32 bytes"))?;
            Ok(SigningKey::from_bytes(&secret))
        }
        Err(error) => Err(anyerr!(error)),
    }
    .with_context(|_| format!("key file {}", path.display()))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let key = load_key(args.key_file.as_deref())?;

    // The names as the gateway parses them from a URL: the key, and for a
    // subdomain, the subdomain before it in the same DNS label,
    // `<subdomain>-<key>`.
    let public_key = iroh::PublicKey::from_bytes(key.verifying_key().as_bytes()).anyerr()?;
    let subdomains = args
        .subdomains
        .iter()
        .map(|(subdomain, target)| (Some(*subdomain), target.as_str()));
    let names: Vec<(PkarrName, &str)> = [(None, args.target.as_str())]
        .into_iter()
        .chain(subdomains)
        .map(|(subdomain, target)| {
            (
                PkarrName {
                    key: public_key,
                    subdomain,
                },
                target,
            )
        })
        .collect();

    // A Mainline node of our own, on a random UDP port. It joins the public
    // DHT through its default bootstrap nodes.
    let dht = Dht::builder()
        .port(0)
        .build()
        .std_context("failed to bind the Mainline socket")?;

    // The publisher holds one signed packet per key, and republishes it every
    // ten minutes. Mainline nodes drop a packet some hours after its last
    // refresh, so the names outlive this process only by that time.
    let publisher = PkarrPublisher::new(dht);

    // Each call sets the `HTTPS` record named `<key>`, or `<subdomain>.<key>`
    // for a subdomain, and keeps the others. The publisher starts empty on each run,
    // so the packet holds only these records and replaces every record the
    // key published before. The publisher checks the target and the packet
    // size here, before anything goes out.
    for (name, target) in &names {
        publisher.set_https(&key, name.subdomain.as_ref(), target)?;
    }

    println!("Publishing on the public Mainline DHT...");
    println!("Public key: {}", pkarr_name(public_key.as_bytes()));
    for (name, target) in &names {
        println!("Record {} points at {target}", name.record_name());
    }
    if args.key_file.is_none() {
        println!("Temporary identity; use --key-file to reuse a key across runs.");
    }

    let publish = async {
        // The publisher's own task publishes in the background and only logs
        // its failures. Publishing once here instead reports a failure, such
        // as no network, before the links are printed.
        publisher.publish_all().await?;

        // `https://<name>.pkarr.net/` needs the browser extension to reach the
        // local gateway. The local origin and the path work with the gateway
        // alone. The debug page shows the packet as Mainline nodes return it.
        let key = pkarr_name(public_key.as_bytes());
        for (name, _) in &names {
            let host = match name.subdomain {
                Some(subdomain) => format!("{subdomain}.pkarr-{key}.localhost"),
                None => format!("pkarr-{key}.localhost"),
            };
            println!("Published: https://{name}.{PKARR_DOMAIN}/");
            println!("  Local origin: http://{host}:{GATEWAY_PORT}/");
            println!("  Path: http://localhost:{GATEWAY_PORT}/pkarr/{name}/");
            println!("  Debug page: http://localhost:{GATEWAY_PORT}/pkarr/{name}/?debug");
        }
        println!("Republishing every ten minutes. Press Ctrl-C to stop.");

        // From here on the publisher's task keeps the names alive.
        std::future::pending().await
    };

    // Stopping does not delete the names. Mainline nodes keep the last packet
    // until they expire it, usually within a few hours, and the links work
    // until then.
    tokio::select! {
        result = publish => result,
        result = tokio::signal::ctrl_c() => { result.anyerr()?; Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuses_a_key_file() -> Result<()> {
        let dir = tempfile::tempdir().anyerr()?;
        let path = dir.path().join("key");
        let key = load_key(Some(&path))?;
        assert_eq!(key.verifying_key(), load_key(Some(&path))?.verifying_key());
        // Without a file each run is a new identity.
        assert_ne!(
            load_key(None)?.verifying_key(),
            load_key(None)?.verifying_key()
        );
        Ok(())
    }
}
