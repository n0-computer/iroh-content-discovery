//! Resolves and caches signed Pkarr records through the gateway's shared DHT.

use lru::LruCache;
use std::{
    collections::HashMap,
    num::NonZeroUsize,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use axum::{
    Extension,
    extract::{OriginalUri, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use n0_future::{StreamExt, task::AbortOnDropHandle};
use simple_dns::{
    CLASS, Packet,
    rdata::{RData, SVCB, SVCParam},
};

use percent_encoding::percent_decode_str;
use tokio::sync::watch;

use crate::{
    Caching, Gateway, HttpError, LOOKUP_TIMEOUT, RequestParts, Root, Subdomain,
    error_page::RETRY_SOON,
    mainline::{self, NOT_CONNECTED, Outcome, WARN_INTERVAL},
    parse_hash, parse_z32_bytes, serve_path, serve_root,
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

/// How long a lookup may take before a stored record answers a request.
const KEPT_RECORD_WAIT: Duration = Duration::from_secs(3);

/// Mainline lookups of a key while they end without an answer.
const QUERY_ATTEMPTS: u32 = 3;

/// Pause before the second lookup. It doubles before each later lookup.
const QUERY_BACKOFF: Duration = Duration::from_secs(1);

/// The most lookups in the background at once. A request beyond these looks up alone.
const MAX_LOOKUPS: usize = 64;

/// Verified packets kept between requests for the same key.
const PACKET_SLOTS: NonZeroUsize = NonZeroUsize::new(1024).expect("nonzero");

pub(crate) struct Cache(LruCache<[u8; 32], (Instant, n0_mainline::MutableItem)>);

impl Default for Cache {
    fn default() -> Self {
        Self(LruCache::new(PACKET_SLOTS))
    }
}

impl Cache {
    /// Forgets the record of `key`.
    pub(crate) fn remove(&mut self, key: &[u8; 32]) {
        self.0.pop(key);
    }

    fn get(&mut self, key: &[u8; 32], now: Instant) -> Option<n0_mainline::MutableItem> {
        if self.0.peek(key).is_some_and(|(expires, _)| *expires <= now) {
            self.remove(key);
        }
        self.0.get(key).map(|(_, item)| item.clone())
    }

    /// Caches `item` unless an unexpired packet with a higher sequence number is cached.
    fn insert(
        &mut self,
        key: [u8; 32],
        item: n0_mainline::MutableItem,
        packet: &Packet<'_>,
        now: Instant,
    ) {
        // Lookups of a key can end in any order, and one that reached only
        // stale nodes ends with an older packet.
        if self
            .0
            .peek(&key)
            .is_some_and(|(expires, cached)| *expires > now && cached.seq() > item.seq())
        {
            return;
        }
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
    let item = if let Some(item) = cached {
        debug!(key = encoded, "Pkarr cache hit");
        item
    } else {
        find_record(&gateway, key).await?
    };
    debug!(
        key = encoded,
        elapsed_ms = started.elapsed().as_millis(),
        "Pkarr record ready"
    );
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
        let request = RequestParts {
            query: uri.query().map(str::to_owned),
            method,
            headers,
        };
        let path = percent_decode_str(path.trim_start_matches('/'))
            .decode_utf8()
            .map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, "path is not valid UTF-8"))?
            .into_owned();
        return if path.is_empty() {
            // `/pkarr/{key}` has no slash; a subdomain's root is always `/`.
            let slash = subdomain.is_some() || rest.contains('/');
            serve_root(&gateway, root, hash, slash, request).await
        } else {
            serve_path(gateway, root, hash, path, request).await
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

/// The spawned Mainline searches, at most one per key.
pub(crate) type Lookups = HashMap<[u8; 32], BackgroundLookup>;

/// A spawned Mainline search for a single key, and its result once it ends.
pub(crate) struct BackgroundLookup {
    result: watch::Receiver<Option<Result<MutableItem, HttpError>>>,
    task: AbortOnDropHandle<()>,
}

impl BackgroundLookup {
    fn is_done(&self) -> bool {
        self.result.borrow().is_some()
    }

    /// Stops the search, and waits until its task ends.
    pub(crate) async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

/// Looks up the newest record of `key`, or after [`KEPT_RECORD_WAIT`] uses a stored one.
///
/// The stored record is the newest whose content is complete, else the
/// newest. The lookup goes on in the background after the request ends, so
/// a later request finds its result in the packet cache.
async fn find_record(gateway: &Gateway, key: [u8; 32]) -> Result<MutableItem, HttpError> {
    let (newest, offline) = match &gateway.0.local {
        Some(local) => local.records(&key).await,
        None => (None, None),
    };
    let lookup = wait_for_lookup(gateway, key, offline.as_ref().map(MutableItem::seq));
    let mut records: Vec<_> = [newest, offline].into_iter().flatten().collect();
    records.sort_by_key(|item| std::cmp::Reverse(item.seq()));
    let Some(mut stored) = records.first().cloned() else {
        return lookup.await;
    };
    let reason = match tokio::time::timeout(KEPT_RECORD_WAIT, lookup).await {
        Ok(Ok(item)) => return Ok(item),
        Ok(Err(error)) => error.message,
        Err(_) => "Pkarr lookup is slow".into(),
    };
    if let Some(local) = &gateway.0.local {
        for item in &records {
            if let Some(root) = record_content(item)
                && local.complete(root).await
            {
                stored = item.clone();
                break;
            }
        }
    }
    debug!(
        key = %z32::encode(&key),
        %reason,
        sequence = stored.seq(),
        "using a stored Pkarr record"
    );
    cache_record(gateway, key, &stored);
    Ok(stored)
}

/// Waits for the lookup of `key`, with one search for all its requests and saves.
///
/// A record newer than `offline`, the sequence number of an offline name's
/// record, starts an update of the name.
pub(crate) async fn wait_for_lookup(
    gateway: &Gateway,
    key: [u8; 32],
    offline: Option<i64>,
) -> Result<MutableItem, HttpError> {
    let Some(mut result) = join_or_start_lookup(gateway, key, offline) else {
        return resolve_and_cache(gateway, key, offline).await;
    };
    let found = result
        .wait_for(Option::is_some)
        .await
        .ok()
        .and_then(|found| (*found).clone());
    found.unwrap_or_else(|| {
        Err(HttpError::new(
            StatusCode::BAD_GATEWAY,
            "Pkarr lookup stopped",
        ))
    })
}

/// Returns the running lookup of `key`, or starts one in the background.
///
/// Returns `None` while [`MAX_LOOKUPS`] run, and after [`Gateway::shutdown`].
fn join_or_start_lookup(
    gateway: &Gateway,
    key: [u8; 32],
    offline: Option<i64>,
) -> Option<watch::Receiver<Option<Result<MutableItem, HttpError>>>> {
    let mut lookups = gateway.0.lookups.lock().expect("poisoned");
    if let Some(running) = lookups.get(&key)
        && !running.is_done()
    {
        debug!(key = %z32::encode(&key), "joining the running Pkarr lookup");
        return Some(running.result.clone());
    }
    if gateway.0.is_shut_down.load(Ordering::Relaxed) {
        return None;
    }
    lookups.retain(|_, lookup| !lookup.is_done());
    // Each distinct key a page asks for would otherwise leave a lookup
    // running for up to a minute.
    if lookups.len() >= MAX_LOOKUPS {
        debug!(key = %z32::encode(&key), "too many Pkarr lookups in the background");
        return None;
    }
    let (sender, receiver) = watch::channel(None);
    let task = n0_future::task::spawn({
        let gateway = gateway.clone();
        async move {
            let result = resolve_and_cache(&gateway, key, offline).await;
            sender.send_replace(Some(result));
        }
    });
    lookups.insert(
        key,
        BackgroundLookup {
            result: receiver.clone(),
            task: AbortOnDropHandle::new(task),
        },
    );
    Some(receiver)
}

/// Looks `key` up with its retries, then stores and caches the record.
///
/// A record newer than `offline` starts an update of the offline name.
async fn resolve_and_cache(
    gateway: &Gateway,
    key: [u8; 32],
    offline: Option<i64>,
) -> Result<MutableItem, HttpError> {
    let resolver = gateway.resolver().await?;
    let started = Instant::now();
    let found = tokio::time::timeout(LOOKUP_TIMEOUT, resolve(resolver.dht(), &key))
        .await
        .map_err(|_| {
            warn_every!(
                WARN_INTERVAL,
                key = %z32::encode(&key),
                elapsed_ms = started.elapsed().as_millis(),
                "Pkarr lookup timed out"
            );
            HttpError::transient(
                StatusCode::GATEWAY_TIMEOUT,
                "Pkarr lookup timed out",
                RETRY_SOON,
            )
        })??;
    let item = match &gateway.0.local {
        Some(local) => local.keep_record(&key, &found).await,
        None => found,
    };
    if offline.is_some_and(|offline| item.seq() > offline) {
        gateway.follow(&key, item.clone());
    }
    cache_record(gateway, key, &item);
    Ok(item)
}

/// Caches `item` for its TTL, if its packet parses.
fn cache_record(gateway: &Gateway, key: [u8; 32], item: &MutableItem) {
    if let Ok(packet) = Packet::parse(item.value()) {
        gateway.0.pkarr.lock().expect("poisoned").insert(
            key,
            item.clone(),
            &packet,
            Instant::now(),
        );
    }
}

/// Returns the content a Pkarr record points at, if it points at content.
pub(crate) fn record_content(item: &MutableItem) -> Option<iroh_blobs::Hash> {
    let packet = Packet::parse(item.value()).ok()?;
    target(&packet, &z32::encode(item.key()))
        .as_deref()
        .and_then(content_hash)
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

/// Finds the newest packet for `key` on Mainline.
async fn resolve(dht: &Dht, key: &[u8; 32]) -> Result<MutableItem, HttpError> {
    match retry(|| lookup(dht, key)).await? {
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

/// Repeats `lookup` with backoff while it finds nothing.
///
/// Returns [`Outcome::NotFound`] if a node answered any of the lookups.
async fn retry<T, F>(mut lookup: impl FnMut() -> F) -> Result<Outcome<T>, HttpError>
where
    F: Future<Output = Result<Outcome<T>, HttpError>>,
{
    let mut backoff = QUERY_BACKOFF;
    let mut did_answer = false;
    let mut attempt = 1;
    let mut outcome = lookup().await?;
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
    use iroh::{Endpoint, endpoint::presets};
    use iroh_mainline_endpoint_discovery::{AddrIndex, Resolver, UdpClient};
    use simple_dns::{ResourceRecord, rdata::HTTPS};

    async fn setup_gateway() -> (Gateway, Endpoint) {
        let dht = Dht::builder().no_bootstrap().port(0).build().unwrap();
        let index = AddrIndex::from_udp(UdpClient::attach(dht.clone()).await.unwrap());
        let endpoint = Endpoint::builder(presets::Minimal).bind().await.unwrap();
        let gateway = Gateway::new(endpoint.clone(), Resolver::new(dht, index));
        (gateway, endpoint)
    }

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

    #[tokio::test]
    async fn requests_for_a_key_share_its_lookup_up_to_a_limit() {
        let (gateway, endpoint) = setup_gateway().await;
        // The lookups cannot end before the test awaits.
        let first = join_or_start_lookup(&gateway, [0; 32], None).unwrap();
        let again = join_or_start_lookup(&gateway, [0; 32], None).unwrap();
        assert!(first.same_channel(&again));
        for index in 1..MAX_LOOKUPS {
            let key = [u8::try_from(index).unwrap(); 32];
            assert!(join_or_start_lookup(&gateway, key, None).is_some());
        }
        assert!(join_or_start_lookup(&gateway, [u8::MAX; 32], None).is_none());
        assert!(join_or_start_lookup(&gateway, [0; 32], None).is_some());
        assert_eq!(gateway.0.lookups.lock().unwrap().len(), MAX_LOOKUPS);
        endpoint.close().await;
    }

    #[tokio::test]
    async fn shutdown_stops_the_lookups_in_the_background() {
        let (gateway, endpoint) = setup_gateway().await;
        let mut result = join_or_start_lookup(&gateway, [0; 32], None).unwrap();
        gateway.shutdown().await;
        assert!(gateway.0.lookups.lock().unwrap().is_empty());
        assert!(result.wait_for(Option::is_some).await.is_err());
        assert!(join_or_start_lookup(&gateway, [1; 32], None).is_none());
        endpoint.close().await;
    }

    #[tokio::test]
    async fn a_lookup_goes_on_after_its_request_ends() {
        let network = n0_mainline::Testnet::new(3).await.unwrap();
        let node = || {
            Dht::builder()
                .bootstrap(&network.bootstrap)
                .port(0)
                .build()
                .unwrap()
        };
        let (item, _) = signed_packet(300);
        let key = *item.key();
        let publisher = node();
        publisher.put_mutable(item, None).await.unwrap();
        let dht = node();
        let index = AddrIndex::from_udp(UdpClient::attach(dht.clone()).await.unwrap());
        let endpoint = Endpoint::builder(presets::Minimal).bind().await.unwrap();
        let gateway = Gateway::new(endpoint.clone(), Resolver::new(dht, index));
        let request = n0_future::future::poll_once(find_record(&gateway, key)).await;
        assert!(request.is_none());
        let mut result = gateway.0.lookups.lock().unwrap()[&key].result.clone();
        let done = tokio::time::timeout(Duration::from_secs(30), result.wait_for(Option::is_some));
        assert!(matches!(done.await.unwrap().unwrap().as_ref(), Some(Ok(_))));
        let cached = gateway.0.pkarr.lock().unwrap().get(&key, Instant::now());
        assert!(cached.is_some());
        endpoint.close().await;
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
    fn cache_keeps_an_unexpired_packet_with_a_higher_sequence() {
        let now = Instant::now();
        let (current, bytes) = signed_packet_with_sequence(300, 200);
        let (stale, _) = signed_packet_with_sequence(300, 100);
        let (next, _) = signed_packet_with_sequence(300, 300);
        let packet = Packet::parse(&bytes).unwrap();
        let key = *current.key();
        let mut cache = Cache::default();
        cache.insert(key, current, &packet, now);
        cache.insert(key, stale.clone(), &packet, now);
        assert_eq!(cache.get(&key, now).map(|item| item.seq()), Some(200));
        cache.insert(key, next, &packet, now);
        assert_eq!(cache.get(&key, now).map(|item| item.seq()), Some(300));
        let expired = now + MAX_CACHE_TTL;
        cache.insert(key, stale, &packet, expired);
        assert_eq!(cache.get(&key, expired).map(|item| item.seq()), Some(100));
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
