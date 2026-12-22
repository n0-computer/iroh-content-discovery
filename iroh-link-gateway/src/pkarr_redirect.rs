//! Resolves and caches signed Pkarr records through the gateway's shared DHT.

use lru::LruCache;
use std::{borrow::Cow, num::NonZeroUsize, sync::Mutex, time::Duration};

use axum::{
    Extension,
    extract::{OriginalUri, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use n0_future::StreamExt;
use simple_dns::{
    Packet,
    rdata::{SVCB, SVCParam},
};
use tokio::time::Instant;

use percent_encoding::percent_decode_str;

use crate::{
    Caching, ErrorKind, Gateway, HttpError, LOOKUP_TIMEOUT, OwnOrigin, PkarrName, Root,
    error_page::RETRY_SOON,
    mainline::{self, NOT_CONNECTED, Outcome, WARN_INTERVAL},
    parse_hash, serve_path, serve_root,
};

/// Targets under this domain name content this gateway can serve itself.
use iroh_mainline_endpoint_discovery::{BLAKE3_DOMAIN, is_hostname};
use n0_mainline::{Dht, MutableItem};
use throttled_tracing::warn_every;
use tracing::{debug, warn};

// Bound both memory use and how long changed names can remain stale.
const MAX_CACHE_TTL: Duration = Duration::from_secs(30);

// Any page can request random names of a cached key, so a name missing from
// the cached packet looks the key up again at most this often.
const REFRESH_INTERVAL: Duration = Duration::from_secs(10);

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

const NO_TARGET: HttpError = HttpError {
    status: StatusCode::UNPROCESSABLE_ENTITY,
    message: Cow::Borrowed(
        "the Pkarr packet for this key has no usable target: \
         no supported HTTPS record for this name",
    ),
    retry: None,
    kind: ErrorKind::General,
};

pub(crate) struct Cache(LruCache<[u8; 32], Entry>);

impl Default for Cache {
    fn default() -> Self {
        Self(LruCache::new(PACKET_SLOTS))
    }
}

impl Cache {
    fn get(&mut self, key: &[u8; 32], now: Instant) -> Option<MutableItem> {
        if self.0.peek(key).is_some_and(|entry| entry.expires <= now) {
            self.0.pop(key);
        }
        self.0.get(key).map(|entry| entry.item.clone())
    }

    /// Claims a lookup of a cached key, at most once per [`REFRESH_INTERVAL`].
    fn claim_refresh(&mut self, key: &[u8; 32], now: Instant) -> bool {
        let Some(entry) = self.0.peek_mut(key) else {
            return true;
        };
        if now.duration_since(entry.looked_up) < REFRESH_INTERVAL {
            return false;
        }
        entry.looked_up = now;
        true
    }

    /// Caches `item`, or returns the cached packet if it is newer.
    fn insert(
        &mut self,
        key: [u8; 32],
        item: MutableItem,
        packet: &Packet<'_>,
        now: Instant,
    ) -> Option<MutableItem> {
        // An older packet still verifies, so it must not roll the name back.
        // Equal sequences keep the larger value, as the signed index list does.
        if let Some(entry) = self.0.peek(&key)
            && (entry.item.seq(), entry.item.value()) > (item.seq(), item.value())
        {
            return Some(entry.item.clone());
        }
        // Using the minimum answer TTL is conservative when a packet contains
        // multiple records. Zero TTL disables caching and drops an older entry.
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
        if ttl.is_zero() {
            self.0.pop(&key);
        } else {
            self.0.put(
                key,
                Entry {
                    item,
                    expires: now + ttl,
                    looked_up: now,
                },
            );
        }
        None
    }
}

struct Entry {
    item: MutableItem,
    expires: Instant,
    looked_up: Instant,
}

pub(crate) async fn redirect(
    State(gateway): State<Gateway>,
    OriginalUri(uri): OriginalUri,
    own_origin: Option<Extension<OwnOrigin>>,
    name: Option<Extension<PkarrName>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, HttpError> {
    // Keep the original escaping, including encoded slashes and query values.
    let rest = uri
        .path()
        .strip_prefix("/pkarr/")
        .ok_or_else(|| HttpError::new(StatusCode::NOT_FOUND, "invalid Pkarr route"))?;
    let (encoded, path) = rest
        .split_once('/')
        .map_or((rest, "/".to_owned()), |(key, path)| {
            (key, format!("/{path}"))
        });
    let name = match name {
        Some(Extension(name)) => name,
        None => parse_name(encoded)?,
    };
    let key = *name.key.as_bytes();
    if crate::has_flag(uri.query(), "debug") {
        let origin = own_origin.map(|Extension(origin)| origin);
        return Ok(crate::debug_page::pkarr(&gateway, &name, origin).await);
    }
    let started = Instant::now();
    debug!(name = encoded, "resolving Pkarr record");
    let lookup = async {
        tokio::time::timeout(LOOKUP_TIMEOUT, resolve(gateway.0.resolver.dht(), &key))
            .await
            .map_err(|_| {
                warn_every!(
                    WARN_INTERVAL,
                    name = encoded,
                    elapsed_ms = started.elapsed().as_millis(),
                    "Pkarr lookup timed out"
                );
                HttpError::transient(
                    StatusCode::GATEWAY_TIMEOUT,
                    "Pkarr lookup timed out",
                    RETRY_SOON,
                )
            })?
    };
    let authority = find_target(&gateway.0.pkarr, &name, encoded, started, lookup).await?;
    // A content-addressed target is served here instead of being handed back
    // to the browser, so the key stays in the address bar and the bytes stay
    // verified.
    if let Some(hash) = content_hash(&authority) {
        let base = match own_origin {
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
            // `/pkarr/{key}` has no slash, and the root of the name's own
            // origin is always `/`.
            let slash = own_origin.is_some() || rest.contains('/');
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
    debug!(name = encoded, %location, "redirecting Pkarr request");
    Ok((
        StatusCode::TEMPORARY_REDIRECT,
        [
            (header::LOCATION, location),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
    )
        .into_response())
}

/// Returns the target of `name` from the cached packet, or from `lookup`.
async fn find_target(
    cache: &Mutex<Cache>,
    name: &PkarrName,
    encoded: &str,
    started: Instant,
    lookup: impl Future<Output = Result<MutableItem, HttpError>>,
) -> Result<String, HttpError> {
    let key = *name.key.as_bytes();
    let cached = cache.lock().expect("poisoned").get(&key, Instant::now());
    if let Some(item) = &cached {
        debug!(name = encoded, "Pkarr cache hit");
        if let Some(target) = target(&parse_packet(item, encoded, started)?, name) {
            return Ok(target);
        }
        // A packet cached before a name was published lacks the name.
        let is_claimed = cache
            .lock()
            .expect("poisoned")
            .claim_refresh(&key, Instant::now());
        if !is_claimed {
            debug!(name = encoded, "cached Pkarr packet has no usable target");
            return Err(NO_TARGET);
        }
    }
    let item = lookup.await?;
    let packet = parse_packet(&item, encoded, started)?;
    let newer = cache
        .lock()
        .expect("poisoned")
        .insert(key, item.clone(), &packet, Instant::now());
    let packet = match &newer {
        Some(newer) => parse_packet(newer, encoded, started)?,
        None => packet,
    };
    target(&packet, name).ok_or_else(|| {
        debug!(name = encoded, "Pkarr packet has no usable target");
        NO_TARGET
    })
}

/// Returns the hash when a target names content, as `<z32>.blake3.net`.
pub(crate) fn content_hash(authority: &str) -> Option<iroh_blobs::Hash> {
    let label = authority.strip_suffix(BLAKE3_DOMAIN)?.strip_suffix('.')?;
    parse_hash(label).ok()
}

fn parse_packet<'a>(
    item: &'a MutableItem,
    encoded: &str,
    started: Instant,
) -> Result<Packet<'a>, HttpError> {
    let packet = Packet::parse(item.value()).map_err(|error| {
        warn!(%error, "invalid Pkarr DNS packet");
        HttpError::new(StatusCode::BAD_GATEWAY, "invalid Pkarr DNS packet")
    })?;
    debug!(
        name = encoded,
        sequence = item.seq(),
        answers = packet.answers.len(),
        elapsed_ms = started.elapsed().as_millis(),
        "Pkarr DNS packet decoded"
    );
    Ok(packet)
}

fn parse_name(encoded: &str) -> Result<PkarrName, HttpError> {
    encoded.parse().map_err(|_| {
        HttpError::new(
            StatusCode::BAD_REQUEST,
            "invalid Pkarr name: expected a z-base-32 key, or <subdomain>-<key>",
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

/// Returns the supported HTTPS target with the smallest priority value.
pub(crate) fn target(packet: &Packet<'_>, name: &PkarrName) -> Option<String> {
    packet
        .answers
        .iter()
        .filter_map(|record| name.match_https(record))
        .filter_map(|https| authority(https).map(|target| (https.priority, target)))
        .min()
        .map(|(_, target)| target)
}

fn authority(svcb: &SVCB<'_>) -> Option<String> {
    if !svcb.target.is_valid() {
        return None;
    }
    let mut target = svcb.target.to_string().to_ascii_lowercase();
    // Redirects require a conventional hostname. Root targets and bare Pkarr
    // keys require endpoint resolution rather than an HTTP redirect. The
    // publisher applies the same test, or it would accept names we refuse.
    if !is_hostname(&target) {
        return None;
    }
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
    use simple_dns::{
        CLASS, ResourceRecord,
        rdata::{HTTPS, RData},
    };
    use std::cell::Cell;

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

    fn site_name(subdomain: Option<&str>) -> PkarrName {
        PkarrName {
            key: iroh::SecretKey::from_bytes(&[8; 32]).public(),
            subdomain: subdomain.map(|subdomain| subdomain.parse().unwrap()),
        }
    }

    fn site_packet(sequence: i64, records: &[(Option<&str>, &str)]) -> MutableItem {
        let names: Vec<String> = records
            .iter()
            .map(|(subdomain, _)| site_name(*subdomain).record_name())
            .collect();
        let mut packet = Packet::new_reply(0);
        for (name, (_, target)) in names.iter().zip(records) {
            packet.answers.push(ResourceRecord::new(
                name.as_str().try_into().unwrap(),
                CLASS::IN,
                300,
                RData::HTTPS(HTTPS(SVCB::new(0, (*target).try_into().unwrap()))),
            ));
        }
        let bytes = packet.build_bytes_vec_compressed().unwrap();
        let key = n0_mainline::SigningKey::from_bytes(&[8; 32]);
        MutableItem::new(&key, &bytes, sequence, None)
    }

    async fn find_and_count(
        cache: &Mutex<Cache>,
        name: Option<&str>,
        fresh: &MutableItem,
        lookups: &Cell<usize>,
    ) -> Result<String, StatusCode> {
        let lookup = async {
            lookups.set(lookups.get() + 1);
            Ok(fresh.clone())
        };
        find_target(cache, &site_name(name), "site", Instant::now(), lookup)
            .await
            .map_err(|error| error.status)
    }

    #[tokio::test(start_paused = true)]
    async fn a_missing_name_looks_the_key_up_once_per_interval() {
        let cache = Mutex::new(Cache::default());
        let lookups = Cell::new(0);
        let apex = site_packet(1, &[(None, "apex.example")]);
        let found = find_and_count(&cache, None, &apex, &lookups).await;
        assert_eq!(found.as_deref(), Ok("apex.example"));
        for name in ["missing", "other", "missing"] {
            let found = find_and_count(&cache, Some(name), &apex, &lookups).await;
            assert_eq!(found, Err(StatusCode::UNPROCESSABLE_ENTITY));
        }
        assert_eq!(lookups.get(), 1);
        tokio::time::advance(REFRESH_INTERVAL).await;
        let published = site_packet(2, &[(None, "apex.example"), (Some("chat"), "chat.example")]);
        let found = find_and_count(&cache, Some("chat"), &published, &lookups).await;
        assert_eq!(found.as_deref(), Ok("chat.example"));
        let found = find_and_count(&cache, Some("missing"), &published, &lookups).await;
        assert_eq!(found, Err(StatusCode::UNPROCESSABLE_ENTITY));
        assert_eq!(lookups.get(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn an_older_answer_does_not_replace_a_newer_cached_packet() {
        let cache = Mutex::new(Cache::default());
        let lookups = Cell::new(0);
        let current = site_packet(2, &[(None, "current.example")]);
        let found = find_and_count(&cache, None, &current, &lookups).await;
        assert_eq!(found.as_deref(), Ok("current.example"));
        tokio::time::advance(REFRESH_INTERVAL).await;
        let stale = site_packet(
            1,
            &[(None, "stale.example"), (Some("chat"), "chat.example")],
        );
        let found = find_and_count(&cache, Some("chat"), &stale, &lookups).await;
        assert_eq!(found, Err(StatusCode::UNPROCESSABLE_ENTITY));
        let found = find_and_count(&cache, None, &stale, &lookups).await;
        assert_eq!(found.as_deref(), Ok("current.example"));
        assert_eq!(lookups.get(), 2);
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
        let (cached, bytes) = signed_packet(300);
        let key = *cached.key();
        let mut cache = Cache::default();
        cache.insert(key, cached, &Packet::parse(&bytes).unwrap(), now);
        let (item, bytes) = signed_packet_with_sequence(0, 2);
        cache.insert(key, item, &Packet::parse(&bytes).unwrap(), now);
        assert!(cache.get(&key, now).is_none());
    }

    #[test]
    fn dns_targets_and_validation() {
        let apex = PkarrName {
            key: iroh::SecretKey::from_bytes(&[7; 32]).public(),
            subdomain: None,
        };
        let chat = PkarrName {
            subdomain: Some("chat".parse().unwrap()),
            ..apex
        };
        let key = z32::encode(apex.key.as_bytes());
        let chat_record = chat.record_name();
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
                chat_record.as_str(),
                SVCB::new(0, "chat.example".try_into().unwrap()),
            ),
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
        assert_eq!(target(&packet, &apex).as_deref(), Some("example.com:8443"));
        assert_eq!(target(&packet, &chat).as_deref(), Some("chat.example"));
        let missing = PkarrName {
            subdomain: Some("missing".parse().unwrap()),
            ..apex
        };
        assert!(target(&packet, &missing).is_none());
        let mut packet = packet;
        packet
            .answers
            .retain(|record| chat.match_https(record).is_none());
        let label = simple_dns::Label::new_unchecked(chat_record.as_bytes());
        packet.answers.push(ResourceRecord::new(
            simple_dns::Name::new_with_labels(&[label]),
            CLASS::IN,
            60,
            RData::HTTPS(HTTPS(SVCB::new(0, "wrong.example".try_into().unwrap()))),
        ));
        let bytes = packet.build_bytes_vec_compressed().unwrap();
        assert!(target(&Packet::parse(&bytes).unwrap(), &chat).is_none());
        assert_eq!(parse_name(&key).unwrap(), apex);
        assert_eq!(parse_name(&format!("chat-{key}")).unwrap(), chat);
        assert!(parse_name("invalid").is_err());
        assert!(parse_name(&format!("chat.{key}")).is_err());
        let noncanonical = format!("{}b", "y".repeat(51));
        assert!(parse_name(&noncanonical).is_err());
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
