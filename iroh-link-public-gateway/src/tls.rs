//! Certificates, and connections of browsers.

use std::{collections::HashMap, io, sync::Arc, time::Duration};

use axum::Router;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
    service::TowerToHyperService,
};
use n0_error::{Result, StdResultExt};
use n0_future::StreamExt;
use rustls::{
    ServerConfig,
    crypto::ring,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{Acceptor, ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use tokio::{net::TcpListener, sync::Semaphore};
use tokio_rustls::{LazyConfigAcceptor, server::TlsStream};
use tokio_rustls_acme::{AcmeConfig, caches::DirCache};
use tracing::{debug, info, warn};

use crate::config::Config;

const ACME_ALPN: &[u8] = b"acme-tls/1";
/// Longest time for a TLS handshake, and for the head of a request.
const HEAD_TIMEOUT: Duration = Duration::from_secs(15);
/// Pause after a failure to accept, which repeats at once while no file descriptor is free.
const ACCEPT_PAUSE: Duration = Duration::from_millis(200);
const MAX_CONNECTIONS: usize = 4096;

/// The TLS settings for browsers, and those for the checks of Let's Encrypt.
#[derive(Clone, Debug)]
pub(crate) struct Tls {
    config: Arc<ServerConfig>,
    acme: Arc<ServerConfig>,
}

/// The certificate of each host.
#[derive(Debug)]
struct ByHost(HashMap<String, Arc<dyn ResolvesServerCert>>);

impl ResolvesServerCert for ByHost {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = hello.server_name()?.to_ascii_lowercase();
        self.0.get(&host)?.resolve(hello)
    }
}

/// One certificate for every host.
#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

impl Tls {
    /// Reads the wildcard certificate, or starts to get one for each of `hosts` and to renew it.
    pub(crate) fn new(config: &Config, hosts: Vec<String>) -> Result<Self> {
        let resolver: Arc<dyn ResolvesServerCert> = match (&config.cert, &config.key) {
            (Some(cert), Some(key)) => {
                let chain = CertificateDer::pem_file_iter(cert)
                    .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
                    .with_std_context(|_| format!("cannot read {}", cert.display()))?;
                let key = PrivateKeyDer::from_pem_file(key)
                    .with_std_context(|_| format!("cannot read {}", key.display()))?;
                let provider = ring::default_provider();
                let key = CertifiedKey::from_der(chain, key, &provider).anyerr()?;
                Arc::new(Fixed(Arc::new(key)))
            }
            _ => {
                let certs = hosts
                    .into_iter()
                    .map(|host| (host.clone(), order(config, host)));
                Arc::new(ByHost(certs.collect()))
            }
        };
        let with_alpn = |protocols: &[&[u8]]| -> Result<_> {
            let provider = Arc::new(ring::default_provider());
            let mut config = ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .anyerr()?
                .with_no_client_auth()
                .with_cert_resolver(resolver.clone());
            config.alpn_protocols = protocols.iter().map(|name| name.to_vec()).collect();
            Ok(Arc::new(config))
        };
        Ok(Self {
            config: with_alpn(&[b"h2", b"http/1.1"])?,
            acme: with_alpn(&[ACME_ALPN])?,
        })
    }

    /// Returns the connection of a browser, or `None` after a check of Let's Encrypt.
    async fn accept(
        self,
        tcp: tokio::net::TcpStream,
    ) -> io::Result<Option<TlsStream<tokio::net::TcpStream>>> {
        let start = LazyConfigAcceptor::new(Acceptor::default(), tcp).await?;
        let is_check = (start.client_hello().alpn()).is_some_and(|names| names.eq([ACME_ALPN]));
        if is_check {
            start.into_stream(self.acme).await?;
            return Ok(None);
        }
        start.into_stream(self.config).await.map(Some)
    }
}

/// Orders a certificate for `host` in the background, so that a wrong DNS entry stops no other site.
fn order(config: &Config, host: String) -> Arc<dyn ResolvesServerCert> {
    let contact = config.email.iter().map(|email| format!("mailto:{email}"));
    let mut state = AcmeConfig::new([&host])
        .contact(contact)
        .cache(DirCache::new(config.state.join("certs")))
        .directory_lets_encrypt(!config.staging)
        .state();
    let resolver = state.resolver();
    tokio::spawn(async move {
        while let Some(event) = state.next().await {
            match event {
                Ok(event) => info!(host, ?event, "certificate"),
                Err(error) => warn!(host, ?error, "no certificate; does the name point here?"),
            }
        }
    });
    resolver
}

/// Serves `router` on `listener`, over TLS if there is `tls`.
pub(crate) async fn serve(listener: TcpListener, tls: Option<Tls>, router: Router) {
    let free = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(permit) = free.clone().acquire_owned().await else {
            return;
        };
        let tcp = match listener.accept().await {
            Ok((tcp, _)) => tcp,
            Err(error) => {
                debug!(%error, "cannot accept a connection");
                tokio::time::sleep(ACCEPT_PAUSE).await;
                continue;
            }
        };
        // Without it, small responses wait about 40 ms for delayed ACKs.
        tcp.set_nodelay(true).ok();
        let (tls, router) = (tls.clone(), router.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let Some(tls) = tls else {
                return http(tcp, router).await;
            };
            match tokio::time::timeout(HEAD_TIMEOUT, tls.accept(tcp)).await {
                Ok(Ok(Some(stream))) => http(stream, router).await,
                Ok(Ok(None)) => debug!("answered a check of Let's Encrypt"),
                Ok(Err(error)) => debug!(%error, "TLS handshake failed"),
                Err(_) => debug!("TLS handshake timed out"),
            }
        });
    }
}

async fn http<IO>(io: IO, router: Router)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEAD_TIMEOUT);
    builder.http2().timer(TokioTimer::new());
    let service = TowerToHyperService::new(router);
    let served = builder.serve_connection_with_upgrades(TokioIo::new(io), service);
    if let Err(error) = served.await {
        debug!(error, "connection failed");
    }
}
