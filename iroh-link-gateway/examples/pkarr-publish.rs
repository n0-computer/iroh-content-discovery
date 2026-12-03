//! Publishes an HTTPS record of a key, at its apex or as an app, and keeps it alive on Mainline.

use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use clap::Parser;
use iroh_mainline_endpoint_discovery::{AppName, PKARR_DOMAIN, PkarrPublisher, pkarr_name};
use n0_error::{Result, StackResultExt, StdResultExt, anyerr};
use n0_mainline::{Dht, SigningKey};

#[derive(Parser)]
#[command(about = "Publish a Pkarr HTTPS target and republish every ten minutes until Ctrl-C")]
struct Args {
    /// Target hostname, e.g. example.com or <hash>.blake3.net (no scheme or path).
    target: String,
    /// Secret-key file to read or create, to keep the same public-key URL.
    ///
    /// Without this option, a temporary identity is generated for this run.
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// Publish the target as this app of the key, at `<app>-<key>.pkarr.net`.
    ///
    /// 1 to 10 lowercase letters and digits, in groups joined by single hyphens.
    #[arg(long)]
    app: Option<AppName>,
}

fn load_key(path: Option<&Path>) -> Result<SigningKey> {
    let Some(path) = path else {
        return Ok(SigningKey::from_bytes(&rand::random()));
    };
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            let secret: [u8; 32] = rand::random();
            file.write_all(&secret).anyerr()?;
            file.sync_all().anyerr()?;
            Ok(SigningKey::from_bytes(&secret))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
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
    let dht = Dht::builder()
        .port(0)
        .build()
        .std_context("failed to bind the Mainline socket")?;
    let publisher = PkarrPublisher::new(dht);
    let app = args.app.map_or(String::new(), |app| app.to_string());
    publisher.set_https(&key, &app, &args.target)?;
    let public_key = pkarr_name(&key.verifying_key().to_bytes());
    let label = match args.app {
        Some(app) => format!("{app}-{public_key}"),
        None => public_key.clone(),
    };
    println!(
        "Publishing HTTPS target {} on the public Mainline DHT...",
        args.target
    );
    println!("Public key: {public_key}");
    if args.key_file.is_none() {
        println!("Temporary identity; use --key-file to reuse a key across runs.");
    }
    let publish = async {
        // The first publish reports failures; the publisher's own task then
        // keeps the name alive.
        publisher.publish_all().await?;
        println!("Published: https://{label}.{PKARR_DOMAIN}/");
        println!("Local origin: http://{label}.pkarr.localhost:45475/");
        println!("Republishing every ten minutes. Press Ctrl-C to stop.");
        std::future::pending().await
    };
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
