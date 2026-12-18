//! Resolves and caches signed Pkarr records through the gateway's shared DHT.

use lru::LruCache;
use std::{
    num::NonZeroUsize,
    time::{Duration, Instant},
};

use axum::{
    Extension,
    extract::{OriginalUri, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use n0_future::StreamExt;
use simple_dns::{
    CLASS, Packet,
    rdata::{RData, SVCB, SVCParam},
};

use percent_encoding::percent_decode_str;

use crate::{
    Caching, Gateway, HttpError, LOOKUP_TIMEOUT, Root, Subdomain,
    error_page::RETRY_SOON,
    mainline::{self, NOT_CONNECTED, Outcome, WARN_INTERVAL},
    parse_hash, parse_z32_bytes,
    pkarr_relay::{RELAY_GRACE, RelayAnswers},
    serve_path, serve_root,
};

/// Targets under this domain name content this gateway can serve itself.
use iroh_mainline_endpoint_discovery::{BLAKE3_DOMAIN, is_hostname};
use n0_mainline::{Dht, MutableItem};
use throttled_tracing::warn_every;
use tracing::{debug, warn};

// Bound both memory use and how long changed names can remain stale.
const MAX_CACHE_TTL: Duration = Duration::from_secs(30);

/// How long to keep reading answers after the first one arrives.
///
/// Any node may answer with an older packet that still verifies, so taking the
/// first answer lets one stale node roll a name back. Waiting for the whole
/// lookup would cost seconds, so we take the newest answer within this window.
const NEWEST_GRACE: Duration = Duration::from_millis(300);

/// Mainline lookups per request while they end without an answer.
const QUERY_ATTEMPTS: u32 = 3;

/// Pause before the second lookup. It doubles before each later lookup.
const QUERY_BACKOFF: Duration = Duration::from_secs(1);

/// Verified packets kept between requests for the same key.
const PACKET_SLOTS: NonZeroUsize = NonZeroUsize::new(1024).expect("nonzero");

pub(crate) struct Cache(LruCache<[u8; 32], (Instant, n0_mainline::MutableItem)>);

impl Default for Cache {
    fn default() -> Self {
        Self(LruCache::new(PACKET_SLOTS))
    }
}

impl Cache {
    fn get(&mut self, key: &[u8; 32], now: Instant) -> Option<n0_mainline::MutableItem> {
        if self.0.peek(key).is_some_and(|(expires, _)| *expires <= now) {
            self.0.pop(key);
        }
        self.0.get(key).map(|(_, item)| item.clone())
    }

    fn insert(
        &mut self,
        key: [u8; 32],
        item: n0_mainline::MutableItem,
        packet: &Packet<'_>,
        now: Instant,
    ) {
        // Using the minimum answer TTL is conservative when a packet contains
        // multiple records. Zero TTL explicitly disables caching.
        let ttl = Duration::from_secs(
            packet
                .answers
                .iter()
                .map(|rr| rr.ttl)
                .min()
                .unwrap_or(0)
                .into(),
        )
        .min(MAX_CACHE_TTL);
        if !ttl.is_zero() {
            self.0.put(key, (now + ttl, item));
        }
    }
}

pub(crate) async fn redirect(
    State(gateway): State<Gateway>,
    OriginalUri(uri): OriginalUri,
    subdomain: Option<Extension<Subdomain>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, HttpError> {
    // Keep the original escaping, including encoded slashes and query values.
    let rest = uri
        .path()
        .strip_prefix("/pkarr/")
        .expect("routed under /pkarr/");
    let (encoded, path) = rest
        .split_once('/')
        .map_or((rest, "/".to_owned()), |(key, path)| {
            (key, format!("/{path}"))
        });
    let key = parse_key(encoded)?;
    if crate::has_flag(uri.query(), "debug") {
        let host = subdomain
            .as_ref()
            .and_then(|_| headers.get(header::HOST)?.to_str().ok());
        return Ok(crate::debug_page::pkarr(&gateway, &key, encoded, host).await);
    }
    let started = std::time::Instant::now();
    debug!(key = encoded, "resolving Pkarr record");
    let cached = gateway
        .0
        .pkarr
        .lock()
        .expect("poisoned")
        .get(&key, Instant::now());
    let cache_hit = cached.is_some();
    let item = if let Some(item) = cached {
        debug!(key = encoded, "Pkarr cache hit");
        item
    } else {
        tokio::time::timeout(LOOKUP_TIMEOUT, resolve(&gateway, &key))
            .await
            .map_err(|_| {
                warn_every!(
                    WARN_INTERVAL,
                    key = encoded,
                    elapsed_ms = started.elapsed().as_millis(),
                    "Pkarr lookup timed out"
                );
                HttpError::transient(
                    StatusCode::GATEWAY_TIMEOUT,
                    "Pkarr lookup timed out",
                    RETRY_SOON,
                )
            })??
    };
    let packet = Packet::parse(item.value()).map_err(|error| {
        warn!(%error, "invalid Pkarr DNS packet");
        HttpError::new(StatusCode::BAD_GATEWAY, "invalid Pkarr DNS packet")
    })?;
    debug!(
        key = encoded,
        sequence = item.seq(),
        answers = packet.answers.len(),
        elapsed_ms = started.elapsed().as_millis(),
        "Pkarr DNS packet decoded"
    );
    if !cache_hit {
        gateway.0.pkarr.lock().expect("poisoned").insert(
            key,
            item.clone(),
            &packet,
            Instant::now(),
        );
    }
    let authority = target(&packet, encoded).ok_or_else(|| {
        debug!(key = encoded, "Pkarr packet has no usable target");
        HttpError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "the Pkarr packet for this key has no usable target: no supported apex HTTPS record",
        )
    })?;
    // A content-addressed target is served here instead of being handed back
    // to the browser, so the key stays in the address bar and the bytes stay
    // verified.
    if let Some(hash) = content_hash(&authority) {
        let base = match subdomain {
            Some(_) => String::new(),
            None => format!("/pkarr/{encoded}"),
        };
        // The key names content that changes, so responses must revalidate.
        let root = Root::at(encoded.to_owned(), base, Caching::Revalidate);
        let query = uri.query().map(str::to_owned);
        let path = percent_decode_str(path.trim_start_matches('/'))
            .decode_utf8()
            .map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, "path is not valid UTF-8"))?
            .into_owned();
        return if path.is_empty() {
            // `/pkarr/{key}` has no slash; a subdomain's root is always `/`.
            let slash = subdomain.is_some() || rest.contains('/');
            serve_root(&gateway, root, hash, slash, query, method, headers).await
        } else {
            serve_path(gateway, root, hash, path, query, method, headers).await
        };
    }
    let mut location = format!("https://{authority}{path}");
    if let Some(query) = uri.query() {
        location.push('?');
        location.push_str(query);
    }
    debug!(key = encoded, %location, "redirecting Pkarr request");
    Ok((
        StatusCode::TEMPORARY_REDIRECT,
        [
            (header::LOCATION, location),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
    )
        .into_response())
}

/// Returns the hash when a target names content, as `<z32>.blake3.net`.
pub(crate) fn content_hash(authority: &str) -> Option<iroh_blobs::Hash> {
    let label = authority.strip_suffix(BLAKE3_DOMAIN)?.strip_suffix('.')?;
    parse_hash(label).ok()
}

fn parse_key(encoded: &str) -> Result<[u8; 32], HttpError> {
    parse_z32_bytes(encoded).map_err(|_| {
        HttpError::new(
            StatusCode::BAD_REQUEST,
            "invalid z-base-32 Pkarr public key",
        )
    })
}

/// Finds the newest packet for `key` on Mainline and on the relays, if any.
async fn resolve(gateway: &Gateway, key: &[u8; 32]) -> Result<MutableItem, HttpError> {
    let dht = gateway.0.resolver.dht();
    let relays = gateway.0.pkarr_relays.lock().expect("poisoned").clone();
    let outcome = match relays {
        Some(relays) => with_relays(relays.resolve(key), || lookup(dht, key)).await?,
        None => retry(|| lookup(dht, key)).await?,
    };
    match outcome {
        Outcome::Found(item) => Ok(item),
        Outcome::NotFound => {
            debug!(
                key = %z32::encode(key),
                lookups = QUERY_ATTEMPTS,
                "no Pkarr packet found"
            );
            Err(HttpError::new(
                StatusCode::NOT_FOUND,
                format!(
                    "no Pkarr packet found for this key after {QUERY_ATTEMPTS} lookups. \
                     The publisher may be offline, or its record may have expired."
                ),
            ))
        }
        Outcome::NotConnected => {
            warn_every!(
                WARN_INTERVAL,
                "no Mainline node answered a Pkarr lookup. Outbound UDP may be blocked, \
                 the network may be IPv6 only, or it may have changed."
            );
            Err(NOT_CONNECTED)
        }
    }
}

/// Asks Mainline with [`retry`] and the relays at the same time, and keeps the newest packet.
///
/// A relay packet waits for the first Mainline lookup to end, then skips the
/// retries. Once Mainline found a packet, the relays get [`RELAY_GRACE`] more.
/// If a relay answered without a packet, the key is not found, even if no
/// Mainline node answered.
async fn with_relays<F>(
    relays: impl Future<Output = RelayAnswers>,
    mut lookup: impl FnMut() -> F,
) -> Result<Outcome<MutableItem>, HttpError>
where
    F: Future<Output = Result<Outcome<MutableItem>, HttpError>>,
{
    let first = lookup();
    tokio::pin!(first, relays);
    let mut answers = None;
    let first = loop {
        tokio::select! {
            first = &mut first => break first,
            answered = &mut relays, if answers.is_none() => answers = Some(answered),
        }
    };
    let has_packet = answers
        .as_ref()
        .is_some_and(|answers: &RelayAnswers| answers.newest.is_some());
    let mainline = match first {
        Ok(empty @ (Outcome::NotFound | Outcome::NotConnected)) if !has_packet => {
            let retries = retry_after(empty, lookup);
            tokio::pin!(retries);
            loop {
                tokio::select! {
                    outcome = &mut retries => break outcome,
                    answered = &mut relays, if answers.is_none() => {
                        if let Some(newest) = answered.newest {
                            return Ok(Outcome::Found(newest));
                        }
                        answers = Some(answered);
                    }
                }
            }
        }
        first => first,
    };
    let answers = match answers {
        Some(answers) => answers,
        None if matches!(mainline, Ok(Outcome::Found(_))) => {
            tokio::time::timeout(RELAY_GRACE, relays)
                .await
                .unwrap_or_default()
        }
        None => relays.await,
    };
    merge(mainline, answers)
}

/// Keeps the newer packet of `mainline` and `answers`.
///
/// A relay that answered without a packet turns [`Outcome::NotConnected`]
/// into [`Outcome::NotFound`].
fn merge(
    mainline: Result<Outcome<MutableItem>, HttpError>,
    answers: RelayAnswers,
) -> Result<Outcome<MutableItem>, HttpError> {
    match (mainline, answers.newest) {
        (Ok(Outcome::Found(item)), Some(newest)) if newest.seq() > item.seq() => {
            Ok(Outcome::Found(newest))
        }
        (Ok(found @ Outcome::Found(_)), _) => Ok(found),
        (_, Some(newest)) => Ok(Outcome::Found(newest)),
        (Ok(Outcome::NotConnected), None) if answers.did_answer => Ok(Outcome::NotFound),
        (mainline, None) => mainline,
    }
}

/// Repeats `lookup` with backoff while it finds nothing.
///
/// Returns [`Outcome::NotFound`] if a node answered any of the lookups.
async fn retry<T, F>(mut lookup: impl FnMut() -> F) -> Result<Outcome<T>, HttpError>
where
    F: Future<Output = Result<Outcome<T>, HttpError>>,
{
    let first = lookup().await?;
    retry_after(first, lookup).await
}

/// Continues [`retry`] after a first lookup that ended with `first`.
async fn retry_after<T, F>(
    first: Outcome<T>,
    mut lookup: impl FnMut() -> F,
) -> Result<Outcome<T>, HttpError>
where
    F: Future<Output = Result<Outcome<T>, HttpError>>,
{
    let mut backoff = QUERY_BACKOFF;
    let mut did_answer = false;
    let mut attempt = 1;
    let mut outcome = first;
    loop {
        match outcome {
            found @ Outcome::Found(_) => return Ok(found),
            Outcome::NotFound => did_answer = true,
            Outcome::NotConnected => {}
        }
        debug!(attempt, did_answer, "Mainline lookup found no Pkarr packet");
        if attempt == QUERY_ATTEMPTS {
            break;
        }
        tokio::time::sleep(backoff).await;
        backoff *= 2;
        attempt += 1;
        outcome = lookup().await?;
    }
    if did_answer {
        Ok(Outcome::NotFound)
    } else {
        Ok(Outcome::NotConnected)
    }
}

/// Asks Mainline once, and reports whether any node answered.
async fn lookup(dht: &Dht, key: &[u8; 32]) -> Result<Outcome<MutableItem>, HttpError> {
    let mut items = dht.get_mutable(key, None, None).await?;
    // This query joins the running `get_mutable` lookup, and returns the nodes
    // answering it. The routing table may hold only departed nodes.
    let responders = dht.get_closest_nodes(MutableItem::target_from_key(key, None));
    let search = async {
        newest_verified(&mut items, key)
            .await
            .map_or(Outcome::NotConnected, Outcome::Found)
    };
    mainline::classify(search, responders).await
}

/// Takes the newest answer, waiting [`NEWEST_GRACE`] after the first one.
///
/// Every answer is signature-checked by `get_mutable`, but an old packet
/// verifies just as well as a current one, so the sequence number decides.
/// Returns `None` if the lookup ends without a well-formed answer.
async fn newest_verified(
    items: &mut (impl n0_future::Stream<Item = MutableItem> + Unpin),
    key: &[u8; 32],
) -> Option<MutableItem> {
    let mut items = items.filter(|item| is_well_formed(item, key));
    let mut newest = items.next().await?;
    let deadline = tokio::time::sleep(NEWEST_GRACE);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            () = &mut deadline => break,
            item = items.next() => {
                let Some(item) = item else { break };
                if item.seq() > newest.seq() {
                    newest = item;
                }
            }
        }
    }
    debug!(
        sequence = newest.seq(),
        bytes = newest.value().len(),
        "using newest verified Pkarr item"
    );
    Some(newest)
}

/// Returns whether `item` is a well-formed answer for `key`, and logs it if not.
fn is_well_formed(item: &MutableItem, key: &[u8; 32]) -> bool {
    // get_mutable verifies BEP44 signatures and binds each item to the requested
    // key. Its value is the DNS wire packet; no Pkarr envelope is needed.
    let is_well_formed = item.seq() >= 0 && item.key() == key;
    if !is_well_formed {
        debug!(sequence = item.seq(), "skipping a malformed Pkarr answer");
    }
    is_well_formed
}

pub(crate) fn target(packet: &Packet<'_>, key: &str) -> Option<String> {
    packet
        .answers
        .iter()
        .filter(|record| {
            record.class == CLASS::IN && record.name.to_string().eq_ignore_ascii_case(key)
        })
        .filter_map(|record| {
            let RData::HTTPS(https) = &record.rdata else {
                return None;
            };
            authority(&https.0).map(|target| (https.0.priority, target))
        })
        .min()
        .map(|(_, target)| target)
}

fn authority(svcb: &SVCB<'_>) -> Option<String> {
    let name = svcb.target.to_string();
    let name = name.trim_end_matches('.');
    // Redirects require a conventional hostname. Root targets and bare Pkarr
    // keys require endpoint resolution rather than an HTTP redirect. The
    // publisher applies the same test, or it would accept names we refuse.
    if !is_hostname(name) {
        return None;
    }
    let mut target = name.to_owned();
    if svcb.priority != 0 {
        for param in svcb.iter_params() {
            match param {
                // A browser redirect cannot convey mandatory SVCB parameters.
                SVCParam::Mandatory(_) | SVCParam::NoDefaultAlpn | SVCParam::Port(0) => {
                    return None;
                }
                SVCParam::Port(port) if *port != 443 => target.push_str(&format!(":{port}")),
                _ => {}
            }
        }
    }
    Some(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use simple_dns::{ResourceRecord, rdata::HTTPS};

    fn signed_packet(ttl: u32) -> (n0_mainline::MutableItem, Vec<u8>) {
        signed_packet_with_sequence(ttl, 1)
    }

    fn signed_packet_with_sequence(ttl: u32, sequence: i64) -> (n0_mainline::MutableItem, Vec<u8>) {
        let key = n0_mainline::SigningKey::from_bytes(&[9; 32]);
        let mut packet = Packet::new_reply(0);
        packet.answers.push(ResourceRecord::new(
            "example.com".try_into().unwrap(),
            CLASS::IN,
            ttl,
            RData::HTTPS(HTTPS(SVCB::new(0, "target.example".try_into().unwrap()))),
        ));
        let bytes = packet.build_bytes_vec_compressed().unwrap();
        (
            n0_mainline::MutableItem::new(&key, &bytes, sequence, None),
            bytes,
        )
    }

    #[tokio::test]
    async fn lookup_does_not_wait_for_completion() {
        let (item, _) = signed_packet(300);
        let key = *item.key();
        let stream = async_stream::stream! {
            yield item;
            std::future::pending::<()>().await;
        };
        let mut stream = Box::pin(stream);
        let result = tokio::time::timeout(
            NEWEST_GRACE + Duration::from_millis(200),
            newest_verified(&mut stream, &key),
        )
        .await;
        assert!(result.is_ok_and(|item| item.is_some()));
    }

    #[tokio::test]
    async fn a_stale_answer_does_not_win_the_race() {
        // A node answering first with an old packet would otherwise roll the
        // name back for as long as the cache holds it.
        let (stale, _) = signed_packet_with_sequence(300, 100);
        let (current, _) = signed_packet_with_sequence(300, 200);
        let key = *stale.key();
        let stream = async_stream::stream! {
            yield stale;
            yield current;
            std::future::pending::<()>().await;
        };
        let mut stream = Box::pin(stream);
        let newest = newest_verified(&mut stream, &key).await.unwrap();
        assert_eq!(newest.seq(), 200);
    }

    #[tokio::test]
    async fn a_malformed_answer_is_skipped() {
        let (malformed, _) = signed_packet_with_sequence(300, -1);
        let (valid, _) = signed_packet_with_sequence(300, 1);
        let key = *valid.key();
        let mut stream = Box::pin(n0_future::stream::iter([malformed, valid]));
        let newest = newest_verified(&mut stream, &key).await.unwrap();
        assert_eq!(newest.seq(), 1);
    }

    #[tokio::test]
    async fn a_lookup_without_answers_is_no_packet() {
        let mut stream = Box::pin(n0_future::stream::empty());
        assert!(newest_verified(&mut stream, &[1; 32]).await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_relay_does_not_hold_back_a_mainline_packet() {
        let (item, _) = signed_packet(300);
        let started = tokio::time::Instant::now();
        let mut item = Some(item);
        let result = with_relays(std::future::pending(), || {
            let outcome = item.take().map_or(Outcome::NotFound, Outcome::Found);
            async move { Ok(outcome) }
        })
        .await;
        assert!(matches!(result, Ok(Outcome::Found(_))));
        assert_eq!(started.elapsed(), RELAY_GRACE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_newer_relay_packet_within_the_grace_wins() {
        let (old, _) = signed_packet_with_sequence(300, 1);
        let (new, _) = signed_packet_with_sequence(300, 2);
        let relays = async move {
            tokio::time::sleep(RELAY_GRACE / 2).await;
            RelayAnswers {
                newest: Some(new),
                did_answer: true,
            }
        };
        let mut old = Some(old);
        let result = with_relays(relays, || {
            let outcome = old.take().map_or(Outcome::NotFound, Outcome::Found);
            async move { Ok(outcome) }
        })
        .await;
        assert!(matches!(result, Ok(Outcome::Found(item)) if item.seq() == 2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_packet_skips_the_retries() {
        let (item, _) = signed_packet(300);
        let started = tokio::time::Instant::now();
        let relays = std::future::ready(RelayAnswers {
            newest: Some(item),
            did_answer: true,
        });
        let mut lookups = 0;
        let result = with_relays(relays, || {
            lookups += 1;
            async { Ok(Outcome::NotConnected) }
        })
        .await;
        assert!(matches!(result, Ok(Outcome::Found(_))));
        assert_eq!(lookups, 1);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_packet_covers_a_shut_down_node() {
        let shut_down = || async {
            Err(HttpError::new(
                StatusCode::BAD_GATEWAY,
                "the Mainline node has shut down",
            ))
        };
        let (item, _) = signed_packet(300);
        let relays = std::future::ready(RelayAnswers {
            newest: Some(item),
            did_answer: true,
        });
        let result = with_relays(relays, shut_down).await;
        assert!(matches!(result, Ok(Outcome::Found(_))));
        let result = with_relays(std::future::ready(RelayAnswers::default()), shut_down).await;
        assert!(matches!(result, Err(error) if error.status == StatusCode::BAD_GATEWAY));
    }

    #[tokio::test(start_paused = true)]
    async fn relays_that_fail_leave_a_lookup_not_connected() {
        let mut lookups = 0;
        let result = with_relays(std::future::ready(RelayAnswers::default()), || {
            lookups += 1;
            async { Ok(Outcome::NotConnected) }
        })
        .await;
        assert!(matches!(result, Ok(Outcome::NotConnected)));
        assert_eq!(lookups, QUERY_ATTEMPTS);
    }

    #[tokio::test(start_paused = true)]
    async fn the_retries_do_not_wait_for_a_slow_relay() {
        let (item, _) = signed_packet(300);
        let started = tokio::time::Instant::now();
        let mut outcomes = [Outcome::NotFound, Outcome::Found(item)].into_iter();
        let mut starts = Vec::new();
        let result = with_relays(std::future::pending(), || {
            starts.push(started.elapsed());
            let outcome = outcomes.next().expect("no more lookups than outcomes");
            async move { Ok(outcome) }
        })
        .await;
        assert!(matches!(result, Ok(Outcome::Found(_))));
        assert_eq!(starts, [Duration::ZERO, QUERY_BACKOFF]);
        assert_eq!(started.elapsed(), QUERY_BACKOFF + RELAY_GRACE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_packet_during_the_retries_ends_them() {
        let (item, _) = signed_packet(300);
        let started = tokio::time::Instant::now();
        let relays = async move {
            tokio::time::sleep(QUERY_BACKOFF * 2).await;
            RelayAnswers {
                newest: Some(item),
                did_answer: true,
            }
        };
        let mut lookups = 0;
        let result = with_relays(relays, || {
            lookups += 1;
            async { Ok(Outcome::NotConnected) }
        })
        .await;
        assert!(matches!(result, Ok(Outcome::Found(_))));
        assert_eq!(lookups, 2);
        assert_eq!(started.elapsed(), QUERY_BACKOFF * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_without_the_packet_makes_the_key_not_found() {
        let relays = std::future::ready(RelayAnswers {
            newest: None,
            did_answer: true,
        });
        let mut lookups = 0;
        let result = with_relays(relays, || {
            lookups += 1;
            async { Ok(Outcome::NotConnected) }
        })
        .await;
        assert!(matches!(result, Ok(Outcome::NotFound)));
        assert_eq!(lookups, QUERY_ATTEMPTS);
    }

    /// Runs [`retry`] over `outcomes`, one per lookup, and returns when each lookup started.
    async fn retry_over(
        outcomes: Vec<Outcome<MutableItem>>,
    ) -> (Result<Outcome<MutableItem>, HttpError>, Vec<u64>) {
        let started = tokio::time::Instant::now();
        let mut outcomes = outcomes.into_iter();
        let mut starts = Vec::new();
        let result = retry(|| {
            starts.push(started.elapsed().as_secs());
            let outcome = outcomes.next().expect("no more lookups than outcomes");
            async move { Ok(outcome) }
        })
        .await;
        (result, starts)
    }

    #[tokio::test(start_paused = true)]
    async fn a_packet_published_after_the_first_lookup_is_found() {
        let (item, _) = signed_packet(300);
        let (result, starts) = retry_over(vec![Outcome::NotFound, Outcome::Found(item)]).await;
        assert!(matches!(result, Ok(Outcome::Found(_))));
        assert_eq!(starts, [0, 1]);
    }

    #[tokio::test(start_paused = true)]
    async fn lookups_that_nodes_answer_end_as_no_packet() {
        let (result, starts) = retry_over(vec![
            Outcome::NotConnected,
            Outcome::NotFound,
            Outcome::NotConnected,
        ])
        .await;
        assert!(matches!(result, Ok(Outcome::NotFound)));
        assert_eq!(starts, [0, 1, 3]);
    }

    #[tokio::test(start_paused = true)]
    async fn lookups_that_no_node_answers_are_not_connected() {
        let (result, starts) = retry_over(vec![
            Outcome::NotConnected,
            Outcome::NotConnected,
            Outcome::NotConnected,
        ])
        .await;
        assert!(matches!(result, Ok(Outcome::NotConnected)));
        assert_eq!(starts, [0, 1, 3]);
    }

    #[test]
    fn a_shut_down_node_is_a_bad_gateway() {
        // The node's actor stops with its runtime.
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let dht = runtime
            .block_on(async { Dht::builder().no_bootstrap().port(0).build() })
            .unwrap();
        drop(runtime);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let error = runtime.block_on(lookup(&dht, &[1; 32])).unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn cache_expires_without_sliding_and_respects_dns_ttl() {
        let now = Instant::now();
        for (ttl, expires) in [(300, 30), (2, 2)] {
            let (item, bytes) = signed_packet(ttl);
            let key = *item.key();
            let packet = Packet::parse(&bytes).unwrap();
            let mut cache = Cache::default();
            cache.insert(key, item, &packet, now);
            assert!(
                cache
                    .get(&key, now + Duration::from_secs(expires - 1))
                    .is_some()
            );
            assert!(
                cache
                    .get(&key, now + Duration::from_secs(expires))
                    .is_none()
            );
        }
        let (item, bytes) = signed_packet(0);
        let key = *item.key();
        let mut cache = Cache::default();
        cache.insert(key, item, &Packet::parse(&bytes).unwrap(), now);
        assert!(cache.get(&key, now).is_none());
    }

    #[test]
    fn dns_targets_and_validation() {
        use simple_dns::{ResourceRecord, rdata::HTTPS};

        let key = z32::encode(&[7; 32]);
        let mut preferred = SVCB::new(1, "example.com".try_into().unwrap());
        preferred.set_port(8443);
        let mut packet = Packet::new_reply(0);
        for (name, svcb) in [
            (
                key.as_str(),
                SVCB::new(2, "other.example".try_into().unwrap()),
            ),
            (key.as_str(), preferred),
            (
                "unrelated",
                SVCB::new(0, "wrong.example".try_into().unwrap()),
            ),
        ] {
            packet.answers.push(ResourceRecord::new(
                name.try_into().unwrap(),
                CLASS::IN,
                60,
                RData::HTTPS(HTTPS(svcb)),
            ));
        }
        let bytes = packet.build_bytes_vec_compressed().unwrap();
        let packet = Packet::parse(&bytes).unwrap();
        assert_eq!(target(&packet, &key).as_deref(), Some("example.com:8443"));
        assert!(target(&packet, &z32::encode(&[8; 32])).is_none());
        assert!(parse_key(&key).is_ok());
        assert!(parse_key("invalid").is_err());
        let noncanonical = format!("{}b", "y".repeat(51));
        assert!(parse_key(&noncanonical).is_err());
        for name in [
            ".",
            "user@example.com",
            "bad.example/path",
            "bad.example:443",
        ] {
            if let Ok(name) = name.try_into() {
                assert!(authority(&SVCB::new(1, name)).is_none());
            }
        }
    }
}
