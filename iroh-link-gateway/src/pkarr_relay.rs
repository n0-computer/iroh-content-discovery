//! Asks HTTP Pkarr relays for the packet of a key.

use std::{sync::Arc, time::Duration};

use iroh_mainline_endpoint_discovery::decode_signed_packet;
use n0_error::{Result, StdResultExt, anyerr, ensure_any};
use n0_future::{FuturesUnordered, Stream, StreamExt};
use n0_mainline::MutableItem;
use reqwest::Url;
use throttled_tracing::warn_every;
use tokio::time::Instant;
use tracing::{debug, warn};

/// How long one relay gets to answer.
const RELAY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait for more relays once Mainline or a relay found a packet.
pub(crate) const RELAY_GRACE: Duration = Duration::from_millis(300);
/// Largest relay answer: signature, sequence, and a BEP 44 value of 1000 bytes.
const MAX_ANSWER: usize = 64 + 8 + 1000;
/// Shortest time between two warnings about failing relays.
const WARN_INTERVAL: Duration = Duration::from_secs(60);

/// HTTP servers a [`Gateway`] asks for Pkarr packets, together with Mainline.
///
/// A relay learns every key it is asked for. Its packets must verify like
/// those from Mainline, so a relay cannot forge a record. It can only answer
/// with an older one, or with none.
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

    /// Asks all relays for `key` at the same time, and yields each answer as it arrives.
    ///
    /// An answer is `Err` if the relay did not answer.
    pub(crate) fn resolve(
        &self,
        key: &[u8; 32],
    ) -> impl Stream<Item = Result<Option<MutableItem>>> {
        self.urls
            .iter()
            .map(|url| self.ask(url, key))
            .collect::<FuturesUnordered<_>>()
    }

    /// Asks the relay at `url`, and logs the outcome.
    ///
    /// Returns `Err` if the relay did not answer.
    async fn ask(&self, url: &Url, key: &[u8; 32]) -> Result<Option<MutableItem>> {
        let name = z32::encode(key);
        let answer = self.fetch(url, &name, key).await;
        match &answer {
            Ok(Some(item)) => {
                debug!(relay = %url, key = name, sequence = item.seq(), "Pkarr relay answered");
            }
            Ok(None) => debug!(relay = %url, key = name, "Pkarr relay has no packet"),
            Err(error) => warn_every!(
                WARN_INTERVAL,
                relay = %url,
                error = %format_args!("{error:#}"),
                "Pkarr relay failed"
            ),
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
        // A relay leaves out the key. The decoder expects it in front, and the
        // signature covers it.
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
#[derive(Debug, Default)]
pub(crate) struct RelayAnswers {
    /// The newest verified packet of any relay.
    pub(crate) newest: Option<MutableItem>,
    /// Whether any relay answered, with a packet or without one.
    pub(crate) did_answer: bool,
    /// The end of the grace, once Mainline or a relay found a packet.
    deadline: Option<Instant>,
}

impl RelayAnswers {
    /// Adds the answer of a single relay.
    pub(crate) fn add(&mut self, answer: Result<Option<MutableItem>>) {
        let Ok(answer) = answer else {
            return;
        };
        self.did_answer = true;
        let Some(item) = answer else {
            return;
        };
        self.start_grace();
        if self
            .newest
            .as_ref()
            .is_none_or(|newest| item.seq() > newest.seq())
        {
            self.newest = Some(item);
        }
    }

    /// Gives the relays [`RELAY_GRACE`] more time, unless a packet already set the deadline.
    pub(crate) fn start_grace(&mut self) {
        self.deadline
            .get_or_insert_with(|| Instant::now() + RELAY_GRACE);
    }

    /// Adds `answers` until all are in, or until the grace ends.
    pub(crate) async fn collect(
        &mut self,
        answers: impl Stream<Item = Result<Option<MutableItem>>>,
    ) {
        tokio::pin!(answers);
        loop {
            let next = answers.next();
            let answer = match self.deadline {
                None => next.await,
                Some(deadline) => tokio::time::timeout_at(deadline, next).await.ok().flatten(),
            };
            let Some(answer) = answer else {
                return;
            };
            self.add(answer);
        }
    }
}

/// Parses a relay base URL with an HTTP or HTTPS scheme.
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
    use n0_future::stream;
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

    /// Returns a signed item with `sequence`, and a relay's answer for that item.
    fn item_and_answer(sequence: i64) -> (MutableItem, Vec<u8>) {
        let key = n0_mainline::SigningKey::from_bytes(&[5; 32]);
        let item = MutableItem::new(&key, b"packet", sequence, None);
        // Relays answer without the leading key.
        let answer = encode_signed_packet(&item).unwrap()[32..].to_vec();
        (item, answer)
    }

    #[tokio::test]
    async fn a_valid_answer_is_used() {
        let (item, answer) = item_and_answer(7);
        let relays = PkarrRelays::new([serve_once("200 OK", answer).await]).unwrap();
        let mut answers = RelayAnswers::default();
        answers.collect(relays.resolve(item.key())).await;
        assert_eq!(answers.newest, Some(item));
        assert!(answers.did_answer);
    }

    #[tokio::test]
    async fn a_forged_answer_is_rejected() {
        let (item, mut answer) = item_and_answer(7);
        *answer.last_mut().unwrap() ^= 1;
        let relays = PkarrRelays::new([serve_once("200 OK", answer).await]).unwrap();
        let mut answers = RelayAnswers::default();
        answers.collect(relays.resolve(item.key())).await;
        assert_eq!(answers.newest, None);
        assert!(!answers.did_answer);
    }

    #[tokio::test]
    async fn not_found_is_no_packet() {
        let (item, _) = item_and_answer(7);
        let relays = PkarrRelays::new([serve_once("404 Not Found", Vec::new()).await]).unwrap();
        let mut answers = RelayAnswers::default();
        answers.collect(relays.resolve(item.key())).await;
        assert_eq!(answers.newest, None);
        assert!(answers.did_answer);
    }

    #[tokio::test(start_paused = true)]
    async fn the_newest_answer_wins() {
        let (old, _) = item_and_answer(7);
        let (new, _) = item_and_answer(8);
        let answers = stream::iter([
            Ok(Some(old)),
            Err(anyerr!("relay failed")),
            Ok(Some(new.clone())),
            Ok(None),
        ]);
        let mut collected = RelayAnswers::default();
        collected.collect(answers).await;
        assert_eq!(collected.newest, Some(new));
        assert!(collected.did_answer);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_relay_does_not_hold_back_a_packet() {
        let (item, _) = item_and_answer(7);
        let started = tokio::time::Instant::now();
        let answers = stream::iter([Ok(Some(item.clone()))]).chain(stream::pending());
        let mut collected = RelayAnswers::default();
        collected.collect(answers).await;
        assert_eq!(collected.newest, Some(item));
        assert_eq!(started.elapsed(), RELAY_GRACE);
    }

    #[test]
    fn urls_must_be_http() {
        assert!(PkarrRelays::new(["https://relay.pkarr.org"]).is_ok());
        assert!(PkarrRelays::new(["relay.pkarr.org"]).is_err());
        assert!(PkarrRelays::new(["ftp://relay.pkarr.org"]).is_err());
    }
}
