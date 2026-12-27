//! Resolves and caches signed Pkarr records through the gateway's shared DHT.

use lru::LruCache;
use std::{
    collections::HashMap,
    num::NonZeroUsize,
    time::{Duration, Instant},
};

use axum::{
    Extension,
    extract::{OriginalUri, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use iroh_blobs::Hash;
use iroh_link_proxy::ProxyRecord;
use n0_future::{StreamExt, task::AbortOnDropHandle};
use simple_dns::{
    CLASS, Packet,
    rdata::{RData, SVCB, SVCParam},
};

use percent_encoding::percent_decode_str;

use tokio::sync::{OnceCell, watch};

use crate::{
    Caching, DISCOVERY_TIMEOUT, Gateway, HttpError, Incoming, LOOKUP_TIMEOUT, NOT_CONNECTED,
    PATH_NOT_FOUND, PkarrName, Root, Subdomain, collection_entry, collection_file,
    error_page::RETRY_SOON,
    local::{Stored, offline_record_tag, record_tag},
    parse_hash,
    pkarr_relay::Relayed,
    proxy, serve_path, serve_root,
};

/// Targets under this domain name content this gateway can serve itself.
use iroh_mainline_endpoint_discovery::{BLAKE3_DOMAIN, is_hostname};
use n0_mainline::{Dht, MutableItem};
use throttled_tracing::warn_every;
use tracing::{debug, info, warn};

// Bound both memory use and how long changed names can remain stale.
const MAX_CACHE_TTL: Duration = Duration::from_secs(30);

/// How long to keep reading answers after the first one arrives.
///
/// Any node may answer with an older packet that still verifies, so taking the
/// first answer lets one stale node roll a name back. Waiting for the whole
/// lookup would cost seconds, so we take the newest answer within this window.
const NEWEST_GRACE: Duration = Duration::from_millis(300);

/// How long a lookup may take before a stored record is used instead.
const KEPT_RECORD_WAIT: Duration = Duration::from_secs(3);

/// Mainline lookups per request while they end without an answer.
const QUERY_ATTEMPTS: u32 = 3;

/// Pause before the second lookup. It doubles before each later lookup.
const QUERY_BACKOFF: Duration = Duration::from_secs(1);

/// Shortest time between two warnings about the same Mainline failure.
pub(crate) const WARN_INTERVAL: Duration = Duration::from_secs(60);

/// When a browser tries again after Mainline had no packet.
const RETRY_NOT_FOUND: Duration = Duration::from_secs(30);

/// Verified packets kept between requests for the same key.
const PACKET_SLOTS: NonZeroUsize = NonZeroUsize::new(1024).expect("nonzero");

/// Number of earlier contents kept per key, besides the current one.
const PREVIOUS_TARGETS: usize = 3;

/// How long after a fetch of an earlier content starts it may start again.
///
/// Content that no provider has then costs one lookup per interval.
const PREVIOUS_RETRY: Duration = Duration::from_secs(120);

/// Earlier contents whose last fetch is remembered.
const FETCH_SLOTS: NonZeroUsize = NonZeroUsize::new(64).expect("nonzero");

/// Marks a response served from content the key named before.
const VERSION_HEADER: HeaderName = HeaderName::from_static("iroh-link-version");

pub(crate) struct Cache {
    packets: LruCache<[u8; 32], (Instant, n0_mainline::MutableItem)>,
    /// Content served for each name, newest first.
    ///
    /// Per name, not per key: a page of one app must not get files from
    /// the content of another app of the same key.
    served: LruCache<PkarrName, Vec<Hash>>,
    /// Background fetches of earlier contents, with the time each started.
    fetches: LruCache<Hash, (Instant, AbortOnDropHandle<()>)>,
}

impl Default for Cache {
    fn default() -> Self {
        Self {
            packets: LruCache::new(PACKET_SLOTS),
            served: LruCache::new(PACKET_SLOTS),
            fetches: LruCache::new(FETCH_SLOTS),
        }
    }
}

impl Cache {
    /// Forgets the record of the key of `name`, the content `name` served, and its fetches.
    pub(crate) fn remove(&mut self, name: &PkarrName) {
        self.packets.pop(name.key.as_bytes());
        for hash in self.served.pop(name).unwrap_or_default() {
            self.fetches.pop(&hash);
        }
    }

    fn get(&mut self, key: &[u8; 32], now: Instant) -> Option<n0_mainline::MutableItem> {
        if self
            .packets
            .peek(key)
            .is_some_and(|(expires, _)| *expires <= now)
        {
            self.packets.pop(key);
        }
        self.packets.get(key).map(|(_, item)| item.clone())
    }

    /// Records that `name` serves `hash`, and returns what it served before.
    fn observe(&mut self, name: PkarrName, hash: Hash) -> Vec<Hash> {
        let served = self.served.get_or_insert_mut(name, Vec::new);
        served.retain(|served| *served != hash);
        served.insert(0, hash);
        served.truncate(PREVIOUS_TARGETS + 1);
        served[1..].to_vec()
    }

    /// Returns the content `name` served before the latest, newest first.
    pub(crate) fn previous(&self, name: &PkarrName) -> Vec<Hash> {
        self.served
            .peek(name)
            .map(|served| served[1..].to_vec())
            .unwrap_or_default()
    }

    /// Starts `fetch` for `hash` unless one started within [`PREVIOUS_RETRY`].
    fn start_fetch(
        &mut self,
        hash: Hash,
        now: Instant,
        fetch: impl FnOnce() -> AbortOnDropHandle<()>,
    ) -> bool {
        if self
            .fetches
            .peek(&hash)
            .is_some_and(|(started, _)| now.saturating_duration_since(*started) < PREVIOUS_RETRY)
        {
            return false;
        }
        self.fetches.put(hash, (now, fetch()));
        true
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
            self.packets.put(key, (now + ttl, item));
        }
    }
}

pub(crate) async fn redirect(
    State(gateway): State<Gateway>,
    OriginalUri(uri): OriginalUri,
    subdomain: Option<Extension<Subdomain>>,
    request: Request,
) -> Result<Response, HttpError> {
    let (method, headers) = (request.method().clone(), request.headers().clone());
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
    let name = parse_name(encoded)?;
    let key = *name.key.as_bytes();
    if crate::has_flag(uri.query(), "debug") {
        let host = subdomain
            .as_ref()
            .and_then(|_| headers.get(header::HOST)?.to_str().ok());
        return Ok(crate::debug_page::pkarr(&gateway, &name, encoded, host, &headers).await);
    }
    let started = std::time::Instant::now();
    debug!(key = encoded, "resolving Pkarr record");
    // `Cache-Control: no-cache`, as a hard reload sends it, asks for the name
    // as it is now rather than as it was up to MAX_CACHE_TTL ago.
    let fresh = headers
        .get(header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("no-cache"));
    let cached = if fresh {
        None
    } else {
        gateway
            .0
            .pkarr
            .lock()
            .expect("poisoned")
            .get(&key, Instant::now())
    };
    let cache_hit = cached.is_some();
    let item = if let Some(item) = cached {
        debug!(key = encoded, "Pkarr cache hit");
        item
    } else {
        lookup(&gateway, name, Lookup::Serve).await?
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
    if !cache_hit {
        gateway.0.pkarr.lock().expect("poisoned").insert(
            key,
            item.clone(),
            &packet,
            Instant::now(),
        );
    }
    // A site served over iroh takes precedence, so a publisher can keep an
    // HTTPS target for gateways that cannot forward. It needs an origin of
    // its own, so a request by path goes to the key's host.
    let site = name
        .app
        .is_none()
        .then(|| ProxyRecord::from_packet(&packet, &key));
    if let Some(record) = site.flatten() {
        let target = match uri.query() {
            Some(query) => format!("{path}?{query}"),
            None => path,
        };
        if subdomain.is_none() {
            let port = headers
                .get(header::HOST)
                .and_then(|host| host.to_str().ok()?.rsplit_once(':')?.1.parse::<u16>().ok())
                .map_or(String::new(), |port| format!(":{port}"));
            let location = format!("http://{encoded}.pkarr.localhost{port}{target}");
            let no_store = (header::CACHE_CONTROL, "no-store".to_owned());
            let headers = [(header::LOCATION, location), no_store];
            return Ok((StatusCode::TEMPORARY_REDIRECT, headers).into_response());
        }
        let (site, public_host) = (record.endpoint_authority(), record.public_host());
        return Ok(proxy::forward(&gateway, &site, &public_host, &target, request).await);
    }
    if method != Method::GET && method != Method::HEAD {
        let allow = [(header::ALLOW, "GET, HEAD")];
        return Ok((StatusCode::METHOD_NOT_ALLOWED, allow).into_response());
    }
    let authority = target(&packet, &name.record_name()).ok_or_else(|| {
        info!(%name, "Pkarr packet has no usable target for this name");
        HttpError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "the Pkarr packet has no usable target for this name: no supported HTTPS record",
        )
    })?;
    // A content-addressed target is served here instead of being handed back
    // to the browser, so the key stays in the address bar and the bytes stay
    // verified.
    if let Some(hash) = content_hash(&authority) {
        let previous = gateway
            .0
            .pkarr
            .lock()
            .expect("poisoned")
            .observe(name, hash);
        let base = match subdomain {
            Some(_) => String::new(),
            None => format!("/pkarr/{encoded}"),
        };
        // The key names content that changes, so responses must revalidate.
        let root = Root::at(encoded.to_owned(), base, Caching::Revalidate);
        let incoming = Incoming {
            query: uri.query().map(str::to_owned),
            method,
            headers,
        };
        let path = percent_decode_str(path.trim_start_matches('/'))
            .decode_utf8()
            .map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, "path is not valid UTF-8"))?
            .into_owned();
        if path.is_empty() {
            // `/pkarr/{key}` has no slash; a subdomain's root is always `/`.
            let slash = subdomain.is_some() || rest.contains('/');
            return serve_root(&gateway, root, hash, slash, incoming).await;
        }
        // A page shown before the name moved may ask for a file only its own
        // version has, such as a lazily loaded chunk with a hashed name.
        let retry = (!previous.is_empty() && from_own_page(&incoming.headers))
            .then(|| (path.clone(), root.clone(), incoming.clone()));
        let served = serve_path(gateway.clone(), root, hash, path, incoming).await;
        return match (served, retry) {
            (Err(error), Some((path, root, incoming))) if error == PATH_NOT_FOUND => {
                serve_previous(&gateway, &root, &previous, &path, &incoming)
                    .await?
                    .ok_or(error)
            }
            (served, _) => served,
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

/// Returns whether a request is for a file that a page of the key uses.
///
/// Not for navigations, and only `same-origin`, so other sites cannot read
/// files the key no longer names. A request without these headers counts.
fn from_own_page(headers: &HeaderMap) -> bool {
    let navigation = headers
        .get("sec-fetch-mode")
        .is_some_and(|mode| mode == "navigate");
    let other_site = headers
        .get("sec-fetch-site")
        .is_some_and(|site| site != "same-origin");
    !navigation && !other_site
}

/// Serves the file at `path` from content the key named before, newest first.
///
/// Only collections in memory or the store are asked, so a miss needs no
/// network. The newest is fetched in the background if it is missing.
async fn serve_previous(
    gateway: &Gateway,
    root: &Root,
    previous: &[Hash],
    path: &str,
    incoming: &Incoming,
) -> Result<Option<Response>, HttpError> {
    let path = path.strip_prefix('/').unwrap_or(path);
    let url_path = format!("/{path}");
    for (index, &hash) in previous.iter().enumerate() {
        let collection = match gateway.known_collection(hash, Some(&root.group)).await {
            Ok(collection) => collection,
            Err(Stored::Raw) => continue,
            Err(Stored::Unknown | Stored::Collection { .. }) => {
                debug!(%hash, "content the key named before is not here");
                if index == 0 {
                    fetch_previous(gateway, hash, &root.group);
                }
                continue;
            }
        };
        if collection_file(&collection.collection, path).is_none() {
            continue;
        }
        let started = Instant::now();
        match collection_entry(gateway, root, hash, collection, &url_path, incoming).await {
            Ok(mut response) => {
                debug!(%hash, path, "serving a file from content the key named before");
                let version = HeaderValue::from_str(&z32::encode(hash.as_bytes()))
                    .expect("z-base-32 is a valid header value");
                response.headers_mut().insert(VERSION_HEADER, version);
                return Ok(Some(response));
            }
            Err(error) => {
                debug!(
                    %hash,
                    path,
                    status = %error.status,
                    reason = %error.message,
                    elapsed_ms = started.elapsed().as_millis(),
                    "content the key named before has the file but cannot serve it"
                );
                return Err(error);
            }
        }
    }
    Ok(None)
}

/// Fetches the collection at `hash` in the background, for later requests.
fn fetch_previous(gateway: &Gateway, hash: Hash, group: &str) {
    let fetch = || {
        let gateway = gateway.clone();
        let group = group.to_owned();
        AbortOnDropHandle::new(n0_future::task::spawn(async move {
            let started = Instant::now();
            let fetched =
                tokio::time::timeout(LOOKUP_TIMEOUT, gateway.collection(hash, Some(&group))).await;
            let elapsed_ms = started.elapsed().as_millis();
            match fetched {
                Ok(Ok(_)) => debug!(%hash, elapsed_ms, "fetched content the key named before"),
                Ok(Err(error)) => debug!(
                    %hash,
                    elapsed_ms,
                    reason = %error.message,
                    "cannot fetch content the key named before"
                ),
                Err(_) => {
                    debug!(%hash, elapsed_ms, "fetch of content the key named before timed out")
                }
            }
        }))
    };
    let started =
        gateway
            .0
            .pkarr
            .lock()
            .expect("poisoned")
            .start_fetch(hash, Instant::now(), fetch);
    if started {
        debug!(%hash, "fetching content the key named before in the background");
    }
}

/// What a lookup is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lookup {
    /// A request: after [`KEPT_RECORD_WAIT`], a stored record answers.
    ///
    /// That is the newest whose content is complete. The lookup goes on in
    /// the background for later requests.
    Serve,
    /// A save: waits for the whole lookup, and uses the newest stored record if it fails.
    Save,
}

/// The lookups that run, one per key.
pub(crate) type Lookups = HashMap<[u8; 32], InFlight>;

/// A lookup that runs in the background, and its result once it is done.
pub(crate) struct InFlight {
    result: watch::Receiver<Option<Result<n0_mainline::MutableItem, HttpError>>>,
    _task: AbortOnDropHandle<()>,
}

impl InFlight {
    fn done(&self) -> bool {
        self.result.borrow().is_some()
    }
}

/// Looks up the newest record of the key of `name` on Mainline, or uses a stored one, see [`Lookup`].
///
/// Requests for the same key while a lookup runs share it, also for other
/// apps of the key. The stored records it can fall back to are those of
/// `name`.
pub(crate) async fn lookup(
    gateway: &Gateway,
    name: PkarrName,
    purpose: Lookup,
) -> Result<n0_mainline::MutableItem, HttpError> {
    let key = *name.key.as_bytes();
    let (newest, offline) = match &gateway.0.local {
        Some(local) => (
            local.record(&record_tag(&key), &key).await,
            local.record(&offline_record_tag(&name), &key).await,
        ),
        None => (None, None),
    };
    let mut result = in_flight(
        gateway,
        name,
        offline.as_ref().map(n0_mainline::MutableItem::seq),
    );
    let wait = async move {
        match result.wait_for(Option::is_some).await {
            Ok(result) => result.clone().expect("checked by wait_for"),
            Err(_) => Err(HttpError::new(
                StatusCode::BAD_GATEWAY,
                "Pkarr lookup stopped",
            )),
        }
    };
    if newest.is_none() && offline.is_none() {
        return wait.await;
    }
    let limit = match purpose {
        Lookup::Serve => KEPT_RECORD_WAIT,
        // The lookup waits for a resolver, and then has its own timeout.
        Lookup::Save => DISCOVERY_TIMEOUT + LOOKUP_TIMEOUT + KEPT_RECORD_WAIT,
    };
    let reason = match tokio::time::timeout(limit, wait).await {
        Ok(Ok(item)) => return Ok(item),
        Ok(Err(error)) => error.message,
        // The lookup goes on, for later requests.
        Err(_) => "Pkarr lookup is slow".into(),
    };
    // The newest record, or to serve, the newest whose content is complete.
    let mut records: Vec<_> = [newest, offline].into_iter().flatten().collect();
    records.sort_by_key(|item| std::cmp::Reverse(item.seq()));
    let mut stored = records[0].clone();
    if purpose == Lookup::Serve
        && let Some(local) = &gateway.0.local
    {
        for item in &records {
            if let Some(root) = record_content(item, &name)
                && local.complete(root).await
            {
                stored = item.clone();
                break;
            }
        }
    }
    debug!(
        %name,
        %reason,
        sequence = stored.seq(),
        "using a stored Pkarr record"
    );
    Ok(stored)
}

/// Returns the lookup of the key of `name` that runs, or starts one.
///
/// A record newer than `offline`, the sequence number of the record `name`
/// is served from offline, starts an update of `name`. A lookup that another
/// name of the key started updates only that name.
fn in_flight(
    gateway: &Gateway,
    name: PkarrName,
    offline: Option<i64>,
) -> watch::Receiver<Option<Result<n0_mainline::MutableItem, HttpError>>> {
    let key = *name.key.as_bytes();
    let mut lookups = gateway.0.lookups.lock().expect("poisoned");
    if let Some(running) = lookups.get(&key)
        && !running.done()
    {
        return running.result.clone();
    }
    lookups.retain(|_, lookup| !lookup.done());
    let (sender, receiver) = watch::channel(None);
    let task = n0_future::task::spawn({
        let gateway = gateway.clone();
        async move {
            let result = resolve_and_store(&gateway, name, offline).await;
            sender.send_replace(Some(result));
        }
    });
    lookups.insert(
        key,
        InFlight {
            result: receiver.clone(),
            _task: AbortOnDropHandle::new(task),
        },
    );
    receiver
}

/// Looks the key of `name` up, stores the record, and starts an update of `name` if it moved.
///
/// A relay's record that names the endpoint of a site is used at once, also
/// before the gateway has joined Mainline. An old one leads to an endpoint
/// that is gone, not to old content. Mainline is still asked, and replaces it
/// if it has a newer one.
async fn resolve_and_store(
    gateway: &Gateway,
    name: PkarrName,
    offline: Option<i64>,
) -> Result<MutableItem, HttpError> {
    let key = *name.key.as_bytes();
    let relays = gateway.0.pkarr_relays.lock().expect("poisoned").clone();
    let relayed = OnceCell::new();
    let ask_relays = || async {
        let relays = relays.as_ref()?;
        Some(relayed.get_or_init(|| relays.resolve(&key)).await)
    };
    let site_on_relay = async {
        let item = ask_relays().await?.newest.clone()?;
        let packet = Packet::parse(item.value()).ok()?;
        ProxyRecord::from_packet(&packet, &key)?;
        Some(item.clone())
    };
    let found = tokio::select! {
        found = resolve(gateway, &key, ask_relays) => found?,
        Some(item) = site_on_relay => {
            debug!(%name, sequence = item.seq(), "a relay names the site's endpoint");
            let (gateway, first) = (gateway.clone(), item.seq());
            n0_future::task::spawn(async move {
                let newest = resolve(&gateway, &key, || async { None }).await;
                if let Ok(item) = newest && item.seq() > first {
                    store(&gateway, &key, item).await;
                }
            });
            item
        }
    };
    let item = store(gateway, &key, found).await;
    if offline.is_some_and(|offline| item.seq() > offline) {
        gateway.follow(name, item.clone());
    }
    Ok(item)
}

/// Stores the record `found` of `key`, and returns the newest one stored.
async fn store(gateway: &Gateway, key: &[u8; 32], found: MutableItem) -> MutableItem {
    let item = match &gateway.0.local {
        Some(local) => local.keep_record(key, &found).await,
        None => found,
    };
    if let Ok(packet) = Packet::parse(item.value()) {
        gateway.0.pkarr.lock().expect("poisoned").insert(
            *key,
            item.clone(),
            &packet,
            Instant::now(),
        );
    }
    item
}

/// Returns the content the record of `name` points at, if it points at content.
pub(crate) fn record_content(item: &n0_mainline::MutableItem, name: &PkarrName) -> Option<Hash> {
    let packet = Packet::parse(item.value()).ok()?;
    target(&packet, &name.record_name())
        .as_deref()
        .and_then(content_hash)
}

/// Returns the hash when a target names content, as `<z32>.blake3.net`.
pub(crate) fn content_hash(authority: &str) -> Option<Hash> {
    let label = authority.strip_suffix(BLAKE3_DOMAIN)?.strip_suffix('.')?;
    parse_hash(label).ok()
}

fn parse_name(encoded: &str) -> Result<PkarrName, HttpError> {
    encoded.parse().map_err(|_| {
        HttpError::new(
            StatusCode::BAD_REQUEST,
            "invalid Pkarr name: expected a z-base-32 key, or <app>-<key>",
        )
    })
}

/// Finds the newest packet for `key` on Mainline and on the relays, within [`LOOKUP_TIMEOUT`].
///
/// Waits for the gateway's resolver first, see [`Gateway::resolver`].
async fn resolve<'a, F>(
    gateway: &Gateway,
    key: &[u8; 32],
    ask_relays: impl FnOnce() -> F,
) -> Result<MutableItem, HttpError>
where
    F: Future<Output = Option<&'a Relayed>>,
{
    let resolver = gateway.resolver().await?;
    let started = Instant::now();
    let found = newest_of_both(resolver.dht(), key, ask_relays());
    tokio::time::timeout(LOOKUP_TIMEOUT, found)
        .await
        .map_err(|_| {
            warn_every!(
                WARN_INTERVAL,
                key = z32::encode(key),
                elapsed_ms = started.elapsed().as_millis(),
                "Pkarr lookup timed out"
            );
            HttpError::transient(
                StatusCode::GATEWAY_TIMEOUT,
                "Pkarr lookup timed out",
                RETRY_SOON,
            )
        })?
}

/// Finds the newest packet for `key` on Mainline and on the relays, if any.
///
/// The relays and the first Mainline lookup run at the same time, and the
/// newest packet of both wins. A relay may hold an older packet, so its
/// answer waits for that lookup. Relays also help when Mainline is out of
/// reach, as with UDP blocked. If neither has a packet, Mainline tries
/// again alone. If a relay answered without a packet, the key is not found,
/// even if no Mainline node answered.
async fn newest_of_both<'a>(
    dht: &Dht,
    key: &[u8; 32],
    relays: impl Future<Output = Option<&'a Relayed>>,
) -> Result<MutableItem, HttpError> {
    let encoded = z32::encode(key);
    let (first, relayed) = tokio::join!(query(dht, key), relays);
    let newest = relayed.and_then(|relayed| relayed.newest.clone());
    if let Some(item) = &newest {
        debug!(
            key = encoded,
            sequence = item.seq(),
            "Pkarr packet found on a relay"
        );
    }
    let first = match first {
        Ok(first) => first,
        Err(error) => return newest.ok_or(error),
    };
    let first = match first {
        Query::Found(item) => {
            return Ok(match newest {
                Some(relayed) if relayed.seq() > item.seq() => relayed,
                _ => item,
            });
        }
        empty => empty,
    };
    if let Some(item) = newest {
        return Ok(item);
    }
    let answered = relayed.is_some_and(|relayed| relayed.answered);
    match retry_after(first, || query(dht, key)).await {
        Ok(Some(item)) => Ok(item),
        Ok(None) => Err(not_found(&encoded)),
        Err(error) if answered && error == NOT_CONNECTED => Err(not_found(&encoded)),
        Err(error) => Err(error),
    }
}

/// Returns the error for a key that no node or relay has a packet for.
fn not_found(encoded: &str) -> HttpError {
    info!(
        key = encoded,
        lookups = QUERY_ATTEMPTS,
        "no Pkarr packet found"
    );
    HttpError::transient(
        StatusCode::NOT_FOUND,
        format!(
            "no Pkarr packet found for this key after {QUERY_ATTEMPTS} lookups. \
             The publisher may be offline, or its record may have expired."
        ),
        RETRY_NOT_FOUND,
    )
}

/// The outcome of one Mainline query.
#[derive(Debug)]
enum Query {
    Found(MutableItem),
    /// Nodes answered, but none had a packet.
    Empty,
    /// No node answered.
    NoAnswer,
}

/// Repeats `lookup` with backoff while it finds nothing, after a first one that ended with `first`.
///
/// Makes up to [`QUERY_ATTEMPTS`] lookups in all. Returns `Ok(None)` if nodes
/// answered but none had a packet, and [`NOT_CONNECTED`] if no node answered
/// any lookup.
async fn retry_after<F>(
    first: Query,
    mut lookup: impl FnMut() -> F,
) -> Result<Option<MutableItem>, HttpError>
where
    F: Future<Output = Result<Query, HttpError>>,
{
    let mut backoff = QUERY_BACKOFF;
    let mut answered = false;
    let mut attempt = 1;
    let mut outcome = first;
    loop {
        match outcome {
            Query::Found(item) => return Ok(Some(item)),
            Query::Empty => answered = true,
            Query::NoAnswer => {}
        }
        debug!(attempt, answered, "Mainline lookup found no Pkarr packet");
        if attempt == QUERY_ATTEMPTS {
            break;
        }
        tokio::time::sleep(backoff).await;
        backoff *= 2;
        attempt += 1;
        outcome = lookup().await?;
    }
    if answered {
        return Ok(None);
    }
    warn_every!(
        WARN_INTERVAL,
        "no Mainline node answered a Pkarr lookup. Outbound UDP may be blocked, \
         the network may be IPv6 only, or it may have changed."
    );
    Err(NOT_CONNECTED)
}

/// Asks Mainline once, and reports whether any node answered.
async fn query(dht: &Dht, key: &[u8; 32]) -> Result<Query, HttpError> {
    let shutdown = |_| {
        warn_every!(WARN_INTERVAL, "the Mainline node has shut down");
        HttpError::new(StatusCode::BAD_GATEWAY, "the Mainline node has shut down")
    };
    let mut items = dht.get_mutable(key, None, None).await.map_err(shutdown)?;
    // The same request joins the lookup that `get_mutable` started, and
    // returns the nodes that answered it once it ends. A routing table can be
    // full of nodes that went away, as after a sleep or a network change, so
    // its size says nothing about whether nodes answer.
    let responders = dht.get_closest_nodes(MutableItem::target_from_key(key, None));
    let found = newest_verified(&mut items, key);
    tokio::pin!(responders, found);
    let mut nodes = None;
    let found = loop {
        tokio::select! {
            found = &mut found => break found?,
            result = &mut responders, if nodes.is_none() => nodes = Some(result),
        }
    };
    if let Some(item) = found {
        return Ok(Query::Found(item));
    }
    let nodes = match nodes {
        Some(nodes) => nodes,
        None => responders.await,
    };
    if nodes.map_err(shutdown)?.is_empty() {
        Ok(Query::NoAnswer)
    } else {
        Ok(Query::Empty)
    }
}

/// Takes the newest answer, waiting [`NEWEST_GRACE`] after the first one.
///
/// Every answer is signature-checked by `get_mutable`, but an old packet
/// verifies just as well as a current one, so the sequence number decides.
/// Returns `None` if the lookup ends without an answer.
async fn newest_verified(
    items: &mut (impl n0_future::Stream<Item = MutableItem> + Unpin),
    key: &[u8; 32],
) -> Result<Option<MutableItem>, HttpError> {
    let Some(first) = items.next().await else {
        return Ok(None);
    };
    let mut newest = verified(first, key)?;
    let deadline = tokio::time::sleep(NEWEST_GRACE);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            () = &mut deadline => break,
            item = items.next() => {
                let Some(item) = item else { break };
                let item = verified(item, key)?;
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
    Ok(Some(newest))
}

/// Rejects an item that is not a well-formed answer for `key`.
fn verified(
    item: n0_mainline::MutableItem,
    key: &[u8; 32],
) -> Result<n0_mainline::MutableItem, HttpError> {
    // get_mutable verifies BEP44 signatures and binds each item to the requested
    // key. Its value is the DNS wire packet; no Pkarr envelope is needed.
    if item.seq() < 0 || item.key() != key {
        return Err(HttpError::new(
            StatusCode::BAD_GATEWAY,
            "invalid Pkarr key or timestamp",
        ));
    }
    Ok(item)
}

/// Returns the target of the `HTTPS` record named `name`, with the lowest priority.
///
/// `name` is the key, or `<app>.<key>` for an app, see [`PkarrName::record_name`].
pub(crate) fn target(packet: &Packet<'_>, name: &str) -> Option<String> {
    packet
        .answers
        .iter()
        .filter(|record| {
            record.class == CLASS::IN && record.name.to_string().eq_ignore_ascii_case(name)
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
        assert!(result.is_ok_and(|item| item.is_ok_and(|item| item.is_some())));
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
        let Ok(Some(newest)) = newest_verified(&mut stream, &key).await else {
            panic!("newest lookup failed")
        };
        assert_eq!(newest.seq(), 200);
    }

    #[tokio::test]
    async fn a_lookup_without_answers_is_no_packet() {
        let mut stream = Box::pin(n0_future::stream::empty());
        assert!(matches!(
            newest_verified(&mut stream, &[1; 32]).await,
            Ok(None)
        ));
    }

    /// Runs [`retry_after`] over `outcomes`, one per lookup, in paused time.
    async fn retry_over(outcomes: Vec<Query>) -> (Result<Option<MutableItem>, HttpError>, usize) {
        let mut outcomes = outcomes.into_iter();
        let first = outcomes.next().expect("a first outcome");
        let mut lookups = 1;
        let result = retry_after(first, || {
            lookups += 1;
            let outcome = outcomes.next().expect("no more lookups than outcomes");
            async move { Ok(outcome) }
        })
        .await;
        (result, lookups)
    }

    #[tokio::test(start_paused = true)]
    async fn a_packet_published_after_the_first_lookup_is_found() {
        let (item, _) = signed_packet(300);
        let (result, lookups) = retry_over(vec![Query::Empty, Query::Found(item)]).await;
        assert!(matches!(result, Ok(Some(_))));
        assert_eq!(lookups, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn lookups_that_nodes_answer_end_as_no_packet() {
        let (result, lookups) =
            retry_over(vec![Query::NoAnswer, Query::Empty, Query::NoAnswer]).await;
        assert!(matches!(result, Ok(None)));
        assert_eq!(lookups, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn lookups_that_no_node_answers_are_not_connected() {
        let (result, _) = retry_over(vec![Query::NoAnswer, Query::NoAnswer, Query::NoAnswer]).await;
        let error = result.unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error.message, NOT_CONNECTED.message);
    }

    #[test]
    fn a_shut_down_node_is_a_bad_gateway() {
        // Dropping its runtime stops the node's actor.
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let dht = runtime
            .block_on(async { Dht::builder().no_bootstrap().port(0).build() })
            .unwrap();
        drop(runtime);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let error = runtime.block_on(query(&dht, &[1; 32])).unwrap_err();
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

    /// Returns the apex of a key made from `n`, or its app `app`.
    fn name(n: u8, app: Option<&str>) -> PkarrName {
        PkarrName {
            key: iroh::SecretKey::from_bytes(&[n; 32]).public(),
            app: app.map(|app| app.parse().unwrap()),
        }
    }

    #[test]
    fn previous_targets_are_newest_first_unique_and_bounded() {
        let hash = |n: u8| Hash::from_bytes([n; 32]);
        let key = name(1, None);
        let mut cache = Cache::default();
        assert!(cache.observe(key, hash(1)).is_empty());
        // Serving the same content again does not make it previous.
        assert!(cache.observe(key, hash(1)).is_empty());
        assert_eq!(cache.observe(key, hash(2)), [hash(1)]);
        // Going back moves the old content to the front, without a copy.
        assert_eq!(cache.observe(key, hash(1)), [hash(2)]);
        assert_eq!(cache.observe(key, hash(3)), [hash(1), hash(2)]);
        assert_eq!(cache.observe(key, hash(4)), [hash(3), hash(1), hash(2)]);
        assert_eq!(cache.observe(key, hash(5)), [hash(4), hash(3), hash(1)]);
        assert_eq!(cache.previous(&key), [hash(4), hash(3), hash(1)]);
        // Each key, and each app of a key, has its own history.
        assert!(cache.observe(name(2, None), hash(5)).is_empty());
        assert!(cache.observe(name(1, Some("app")), hash(6)).is_empty());
        assert!(cache.previous(&name(3, None)).is_empty());
        assert!(cache.previous(&name(1, Some("app"))).is_empty());
    }

    #[tokio::test]
    async fn remove_forgets_the_content_a_key_served() {
        let hash = |n: u8| Hash::from_bytes([n; 32]);
        let (key, other) = (name(1, None), name(1, Some("app")));
        let now = Instant::now();
        let mut cache = Cache::default();
        let task = || AbortOnDropHandle::new(n0_future::task::spawn(async {}));
        cache.observe(key, hash(1));
        cache.observe(key, hash(2));
        cache.observe(other, hash(3));
        cache.observe(other, hash(4));
        assert!(cache.start_fetch(hash(1), now, task));
        assert!(cache.start_fetch(hash(3), now, task));
        cache.remove(&key);
        assert!(cache.previous(&key).is_empty());
        // The first content is no longer served, so it does not fall back.
        assert!(cache.observe(key, hash(5)).is_empty());
        // Its fetch stopped, and can start again at once.
        assert!(cache.start_fetch(hash(1), now, task));
        // Other names of the key keep their history and their fetches.
        assert_eq!(cache.previous(&other), [hash(3)]);
        assert!(!cache.start_fetch(hash(3), now, task));
    }

    #[tokio::test]
    async fn an_earlier_content_is_fetched_again_only_after_the_retry_interval() {
        let hash = Hash::from_bytes([1; 32]);
        let now = Instant::now();
        let mut cache = Cache::default();
        let task = || AbortOnDropHandle::new(n0_future::task::spawn(async {}));
        assert!(cache.start_fetch(hash, now, task));
        // A fetch that runs, or failed a moment ago, is not started again.
        assert!(!cache.start_fetch(hash, now + PREVIOUS_RETRY / 2, task));
        assert!(cache.start_fetch(Hash::from_bytes([2; 32]), now, task));
        assert!(cache.start_fetch(hash, now + PREVIOUS_RETRY, task));
    }

    #[test]
    fn only_requests_from_the_own_page_fall_back() {
        let headers = |pairs: &[(&'static str, &'static str)]| {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.insert(*name, HeaderValue::from_static(value));
            }
            headers
        };
        assert!(from_own_page(&headers(&[])));
        assert!(from_own_page(&headers(&[
            ("sec-fetch-mode", "no-cors"),
            ("sec-fetch-site", "same-origin"),
        ])));
        assert!(!from_own_page(&headers(&[("sec-fetch-mode", "navigate")])));
        for site in ["same-site", "cross-site", "none"] {
            assert!(!from_own_page(&headers(&[
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-site", site),
            ])));
        }
    }

    #[test]
    fn dns_targets_and_validation() {
        use simple_dns::{ResourceRecord, rdata::HTTPS};

        let (apex, app) = (name(7, None), name(7, Some("app")));
        let key = z32::encode(apex.key.as_bytes());
        let app_record = app.record_name();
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
                app_record.as_str(),
                SVCB::new(0, "app.example".try_into().unwrap()),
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
        assert_eq!(target(&packet, &key).as_deref(), Some("example.com:8443"));
        assert_eq!(
            target(&packet, &app.record_name()).as_deref(),
            Some("app.example")
        );
        assert!(target(&packet, &z32::encode(&[8; 32])).is_none());
        assert_eq!(parse_name(&key).unwrap(), apex);
        assert_eq!(parse_name(&format!("app-{key}")).unwrap(), app);
        assert!(parse_name("invalid").is_err());
        assert!(parse_name(&format!("app.{key}")).is_err());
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
