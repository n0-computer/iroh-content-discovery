//! Asks HTTP Pkarr relays for the packet of a key.
//!
//! A relay is only a transport: what it returns must carry a valid signature
//! for the requested key, as on Mainline.

use std::{sync::Arc, time::Duration};

use iroh_mainline_endpoint_discovery::decode_signed_packet;
use n0_error::{Result, StdResultExt, anyerr, ensure_any};
use n0_future::{FuturesUnordered, StreamExt};
use n0_mainline::MutableItem;
use reqwest::Url;
use tracing::{debug, info, warn};

/// How long one relay gets to answer.
const RELAY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the other relays get once one has a packet.
const RELAY_GRACE: Duration = Duration::from_millis(300);
/// Largest relay answer: signature, sequence, and a BEP 44 value of 1000 bytes.
const MAX_ANSWER: usize = 64 + 8 + 1000;

/// HTTP Pkarr relays that a [`Gateway`] asks together with Mainline.
///
/// A relay learns every key that it is asked for. A packet from a relay must
/// verify like one from Mainline, so a relay cannot forge a record. It can
/// only answer with an older one, or with none. The gateway thus lets the
/// first Mainline lookup replace a relay's packet with a newer one.
///
/// [`Gateway`]: crate::Gateway
#[derive(Debug, Clone)]
pub struct PkarrRelays {
    client: reqwest::Client,
    urls: Arc<[Url]>,
}

impl PkarrRelays {
    /// Creates a client for the relays at the base URLs `urls`.
    ///
    /// A request for a key appends the key to the base URL as a path segment,
    /// as in `https://relay.pkarr.org/<key>`.
    ///
    /// # Errors
    ///
    /// Returns an error if a URL does not parse, if its scheme is not `http`
    /// or `https`, or if the HTTP client cannot be built.
    pub fn new(urls: impl IntoIterator<Item = impl AsRef<str>>) -> Result<Self> {
        let urls = urls
            .into_iter()
            .map(|url| parse_url(url.as_ref()))
            .collect::<Result<Arc<[Url]>>>()?;
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .std_context("TLS configuration")?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .timeout(RELAY_TIMEOUT)
            .build()
            .std_context("HTTP client")?;
        Ok(Self { client, urls })
    }

    /// Returns what the relays answer for `key`.
    ///
    /// Asks all relays at the same time. Once one has a packet, the others
    /// get [`RELAY_GRACE`] to answer with a newer one.
    pub(crate) async fn resolve(&self, key: &[u8; 32]) -> Relayed {
        let name = z32::encode(key);
        let mut answers: FuturesUnordered<_> = self
            .urls
            .iter()
            .map(|url| self.ask(url, &name, key))
            .collect();
        let mut relayed = Relayed::default();
        let mut deadline = tokio::time::Instant::now() + RELAY_TIMEOUT;
        while let Ok(Some(answer)) = tokio::time::timeout_at(deadline, answers.next()).await {
            let Ok(answer) = answer else {
                continue;
            };
            relayed.answered = true;
            if answer.is_some() {
                deadline = deadline.min(tokio::time::Instant::now() + RELAY_GRACE);
            }
            if let Some(item) = answer
                && relayed
                    .newest
                    .as_ref()
                    .is_none_or(|newest| item.seq() > newest.seq())
            {
                relayed.newest = Some(item);
            }
        }
        relayed
    }

    /// Asks the relay at `url`, and logs the outcome.
    ///
    /// Returns `Err` if the relay did not answer.
    async fn ask(&self, url: &Url, name: &str, key: &[u8; 32]) -> Result<Option<MutableItem>> {
        let answer = self.fetch(url, name, key).await;
        match &answer {
            Ok(Some(item)) => {
                debug!(relay = %url, sequence = item.seq(), "Pkarr relay answered");
            }
            Ok(None) => debug!(relay = %url, "Pkarr relay has no packet"),
            Err(error) => info!(relay = %url, %error, "Pkarr relay failed"),
        }
        answer
    }

    async fn fetch(&self, url: &Url, name: &str, key: &[u8; 32]) -> Result<Option<MutableItem>> {
        let url = format!("{}/{name}", url.as_str().trim_end_matches('/'));
        let mut response = self.client.get(url).send().await.std_context("request")?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        response.error_for_status_ref().std_context("status")?;
        // A relay answers without the key, which the signature covers.
        let mut body = key.to_vec();
        while let Some(chunk) = response.chunk().await.std_context("body")? {
            ensure_any!(
                body.len() + chunk.len() <= key.len() + MAX_ANSWER,
                "answer too large"
            );
            body.extend_from_slice(&chunk);
        }
        decode_signed_packet(&body)
            .map(Some)
            .ok_or_else(|| anyerr!("packet does not verify"))
    }
}

/// What the relays answered for a key.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Relayed {
    /// The newest verified packet of any relay.
    pub(crate) newest: Option<MutableItem>,
    /// Whether any relay answered, with a packet or without one.
    pub(crate) answered: bool,
}

/// Parses a relay base URL, which must use HTTP or HTTPS.
fn parse_url(url: &str) -> Result<Url> {
    let parsed = Url::parse(url).std_context(format!("invalid Pkarr relay URL {url:?}"))?;
    match parsed.scheme() {
        "https" => {}
        "http" => warn!(
            relay = url,
            "Pkarr relay uses plain HTTP. A network observer can see each key that is resolved."
        ),
        scheme => {
            return Err(anyerr!(
                "Pkarr relay URL {url:?} has scheme {scheme:?}. Use http or https."
            ));
        }
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_mainline_endpoint_discovery::encode_signed_packet;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Serves `body` once over plain HTTP and returns the base URL.
    async fn serve_once(status: &'static str, body: Vec<u8>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let _ = socket.read(&mut request).await.unwrap();
            let head = format!(
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            socket.write_all(head.as_bytes()).await.unwrap();
            socket.write_all(&body).await.unwrap();
        });
        format!("http://{addr}")
    }

    /// Returns a signed item with `sequence`, and the answer a relay gives for it.
    fn signed(sequence: i64) -> (MutableItem, Vec<u8>) {
        let key = n0_mainline::SigningKey::from_bytes(&[5; 32]);
        let item = MutableItem::new(&key, b"packet", sequence, None);
        // Relays answer without the leading key.
        let answer = encode_signed_packet(&item).unwrap()[32..].to_vec();
        (item, answer)
    }

    #[tokio::test]
    async fn a_valid_answer_is_used() {
        let (item, answer) = signed(7);
        let relays = PkarrRelays::new([serve_once("200 OK", answer).await]).unwrap();
        let relayed = relays.resolve(item.key()).await;
        assert_eq!(relayed.newest, Some(item));
        assert!(relayed.answered);
    }

    #[tokio::test]
    async fn a_forged_answer_is_rejected() {
        let (item, mut answer) = signed(7);
        *answer.last_mut().unwrap() ^= 1;
        let relays = PkarrRelays::new([serve_once("200 OK", answer).await]).unwrap();
        assert_eq!(relays.resolve(item.key()).await, Relayed::default());
    }

    #[tokio::test]
    async fn not_found_is_no_packet() {
        let (item, _) = signed(7);
        let relays = PkarrRelays::new([serve_once("404 Not Found", Vec::new()).await]).unwrap();
        let relayed = relays.resolve(item.key()).await;
        assert_eq!(relayed.newest, None);
        // A relay that has no packet still answered.
        assert!(relayed.answered);
    }

    #[tokio::test]
    async fn the_newest_answer_wins() {
        let (old, old_answer) = signed(7);
        let (new, new_answer) = signed(8);
        let relays = PkarrRelays::new([
            serve_once("200 OK", new_answer).await,
            serve_once("200 OK", old_answer).await,
        ])
        .unwrap();
        assert_eq!(relays.resolve(old.key()).await.newest, Some(new));
    }

    #[test]
    fn urls_must_be_http() {
        assert!(PkarrRelays::new(["https://relay.pkarr.org"]).is_ok());
        assert!(PkarrRelays::new(["relay.pkarr.org"]).is_err());
        assert!(PkarrRelays::new(["ftp://relay.pkarr.org"]).is_err());
    }
}
