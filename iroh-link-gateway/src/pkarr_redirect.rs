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
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use iroh_blobs::Hash;
use n0_future::{StreamExt, task::AbortOnDropHandle};
use simple_dns::{
    CLASS, Packet,
    rdata::{RData, SVCB, SVCParam},
};

use percent_encoding::percent_decode_str;
use tokio::sync::watch;

use crate::{
    Caching, Gateway, HttpError, LOOKUP_TIMEOUT, NoCollection, PATH_NOT_FOUND, PkarrName,
    RequestParts, Root, Subdomain, collection_entry, collection_file,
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

/// Previous contents kept per name, besides the current one.
const MAX_PREVIOUS_CONTENTS: usize = 3;

/// How long after a fetch of a previous content starts it may start again.
///
/// Content that no provider has then costs one lookup per interval.
const PREVIOUS_RETRY: Duration = Duration::from_secs(120);

/// Previous contents whose last fetch is remembered.
const FETCH_SLOTS: NonZeroUsize = NonZeroUsize::new(64).expect("nonzero");

/// Marks a response served from a previous content.
const VERSION_HEADER: HeaderName = HeaderName::from_static("iroh-link-version");

/// `Sec-Fetch-Dest` values of the requests served from previous contents.
const SUBRESOURCES: [&str; 5] = ["script", "style", "font", "image", "worker"];

pub(crate) struct Cache {
    packets: LruCache<[u8; 32], (Instant, MutableItem)>,
    /// Contents served for each name, latest first.
    ///
    /// A stored record can serve older content after a newer one, so the order
    /// can differ from that of the sequence numbers. A page of one app must
    /// not get files of another app of the key.
    served: LruCache<PkarrName, Vec<Hash>>,
    /// Background fetches of previous contents, with the time each started and its cache group.
    fetches: LruCache<Hash, (Instant, String, AbortOnDropHandle<()>)>,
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
    /// Forgets the packet of the key of `name` and the contents `name` served.
    ///
    /// Stops the fetches into `group`.
    #[cfg(feature = "cache")]
    pub(crate) fn remove(&mut self, name: &PkarrName, group: &str) {
        self.packets.pop(name.key.as_bytes());
        self.served.pop(name);
        let stopped: Vec<Hash> = self
            .fetches
            .iter()
            .filter(|(_, (_, fetch_group, _))| fetch_group == group)
            .map(|(hash, _)| *hash)
            .collect();
        for hash in stopped {
            self.fetches.pop(&hash);
        }
    }

    fn get(&mut self, key: &[u8; 32], now: Instant) -> Option<MutableItem> {
        if self
            .packets
            .peek(key)
            .is_some_and(|(expires, _)| *expires <= now)
        {
            self.packets.pop(key);
        }
        self.packets.get(key).map(|(_, item)| item.clone())
    }

    /// Records that `name` serves `hash`, and returns what it served before, latest first.
    fn observe(&mut self, name: PkarrName, hash: Hash) -> Vec<Hash> {
        let served = self.served.get_or_insert_mut(name, Vec::new);
        served.retain(|served| *served != hash);
        served.insert(0, hash);
        served.truncate(MAX_PREVIOUS_CONTENTS + 1);
        served.iter().skip(1).copied().collect()
    }

    /// Returns the contents `name` served before its current one, latest first.
    pub(crate) fn previous_contents(&self, name: &PkarrName) -> Vec<Hash> {
        self.served
            .peek(name)
            .map(|served| served.iter().skip(1).copied().collect())
            .unwrap_or_default()
    }

    /// Starts `fetch` for `hash` into `group` unless one started within [`PREVIOUS_RETRY`].
    fn start_fetch(
        &mut self,
        hash: Hash,
        group: &str,
        now: Instant,
        fetch: impl FnOnce() -> AbortOnDropHandle<()>,
    ) -> bool {
        if self
            .fetches
            .peek(&hash)
            .is_some_and(|(started, _, _)| now.saturating_duration_since(*started) < PREVIOUS_RETRY)
        {
            return false;
        }
        self.fetches.put(hash, (now, group.to_owned(), fetch()));
        true
    }

    /// Caches `item` unless an unexpired packet with a higher sequence number is cached.
    fn insert(&mut self, key: [u8; 32], item: MutableItem, packet: &Packet<'_>, now: Instant) {
        // Lookups of a key can end in any order, and one that reached only
        // stale nodes ends with an older packet.
        if self
            .packets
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
            self.packets.put(key, (now + ttl, item));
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
    let name = parse_name(encoded)?;
    let key = *name.key.as_bytes();
    if crate::has_flag(uri.query(), "debug") {
        let host = subdomain
            .as_ref()
            .and_then(|_| headers.get(header::HOST)?.to_str().ok());
        return Ok(crate::debug_page::pkarr(&gateway, &name, host, &headers).await);
    }
    let started = std::time::Instant::now();
    debug!(name = encoded, "resolving Pkarr record");
    let cached = gateway
        .0
        .pkarr
        .lock()
        .expect("poisoned")
        .get(&key, Instant::now());
    let item = if let Some(item) = cached {
        debug!(name = encoded, "Pkarr cache hit");
        item
    } else {
        find_record(&gateway, name).await?
    };
    debug!(
        name = encoded,
        elapsed_ms = started.elapsed().as_millis(),
        "Pkarr record ready"
    );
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
    let authority = target(&packet, &name.record_name()).ok_or_else(|| {
        debug!(name = encoded, "Pkarr packet has no usable target");
        HttpError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "the Pkarr packet for this key has no usable target: \
             no supported HTTPS record for this name",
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
        let request = RequestParts {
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
            return serve_root(&gateway, root, hash, slash, request).await;
        }
        return match serve_path(&gateway, &root, hash, &path, &request).await? {
            Some(response) => Ok(response),
            // A page shown before the name moved may ask for a file only its
            // own version has, such as a lazily loaded chunk with a hashed name.
            None if !previous.is_empty() && is_own_subresource(&request.headers) => {
                serve_previous(&gateway, &root, &previous, &path, &request)
                    .await?
                    .ok_or(PATH_NOT_FOUND)
            }
            None => Err(PATH_NOT_FOUND),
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

/// Returns whether a page of the name loads the request as one of the [`SUBRESOURCES`].
///
/// Each fetch metadata header of the request must allow it. A request without
/// them counts.
fn is_own_subresource(headers: &HeaderMap) -> bool {
    // Browsers send fetch metadata, so other sites cannot read files the name
    // no longer points at. A document, such as a page of the current version,
    // must not get old files. The Android app's WebView passes subresource
    // requests on without fetch metadata, and those must fall back.
    let site = headers.get("sec-fetch-site");
    let dest = headers.get("sec-fetch-dest");
    let mode = headers.get("sec-fetch-mode");
    site.is_none_or(|site| site == "same-origin")
        && dest.is_none_or(|dest| SUBRESOURCES.iter().any(|known| dest == known))
        && mode.is_none_or(|mode| mode != "navigate")
}

/// Serves the file at `path` from the latest of the `previous` contents that has it.
///
/// Only collections in memory or the store are asked, so a miss needs no
/// network. Only the collection serving the file records a use.
async fn serve_previous(
    gateway: &Gateway,
    root: &Root,
    previous: &[Hash],
    path: &str,
    request: &RequestParts,
) -> Result<Option<Response>, HttpError> {
    let path = path.strip_prefix('/').unwrap_or(path);
    let url_path = format!("/{path}");
    for (index, &hash) in previous.iter().enumerate() {
        let collection = match gateway.peek_collection(hash).await {
            Ok(collection) => collection,
            Err(NoCollection::Raw) => continue,
            Err(_) => {
                debug!(%hash, "previous content is not here");
                // The fetch records a use of the root and the name list, so
                // misses keep the latest previous content in the store.
                if index == 0 {
                    fetch_previous(gateway, hash, &root.group);
                }
                continue;
            }
        };
        if collection_file(&collection.collection, path).is_none() {
            continue;
        }
        gateway
            .touch_collection(hash, collection.names, Some(&root.group))
            .await;
        let started = Instant::now();
        match collection_entry(gateway, root, hash, collection, &url_path, request).await {
            Ok(None) => continue,
            Ok(Some(mut response)) => {
                debug!(%hash, path, "serving a file from a previous content");
                if let Ok(version) = HeaderValue::from_str(&z32::encode(hash.as_bytes())) {
                    response.headers_mut().insert(VERSION_HEADER, version);
                }
                return Ok(Some(response));
            }
            Err(error) => {
                debug!(
                    %hash,
                    path,
                    status = %error.status,
                    reason = %error.message,
                    elapsed_ms = started.elapsed().as_millis(),
                    "previous content has the file but cannot serve it"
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
                Ok(Ok(_)) => debug!(%hash, elapsed_ms, "fetched a previous content"),
                Ok(Err(error)) => debug!(
                    %hash,
                    elapsed_ms,
                    reason = %error.message,
                    "cannot fetch a previous content"
                ),
                Err(_) => {
                    debug!(%hash, elapsed_ms, "fetch of a previous content timed out")
                }
            }
        }))
    };
    let mut cache = gateway.0.pkarr.lock().expect("poisoned");
    // The flag is read under the lock, so `stop_fetches` sees every fetch that starts.
    if gateway.0.is_shut_down.load(Ordering::Relaxed) {
        return;
    }
    if cache.start_fetch(hash, group, Instant::now(), fetch) {
        debug!(%hash, "fetching a previous content in the background");
    }
}

/// Stops the fetches of previous contents, and waits until they have stopped.
pub(crate) async fn stop_fetches(gateway: &Gateway) {
    let fetches = std::mem::replace(
        &mut gateway.0.pkarr.lock().expect("poisoned").fetches,
        LruCache::new(FETCH_SLOTS),
    );
    for (_, (_, _, fetch)) in fetches {
        fetch.abort();
        let _ = fetch.await;
    }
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

/// Looks up the newest record of `name`'s key, or after [`KEPT_RECORD_WAIT`] uses a stored one.
///
/// The stored record is the newest whose content for `name` is complete,
/// else the newest. The lookup goes on in the background after the request
/// ends, so a later request finds its result in the packet cache.
async fn find_record(gateway: &Gateway, name: PkarrName) -> Result<MutableItem, HttpError> {
    let key = *name.key.as_bytes();
    let (newest, offline) = match &gateway.0.local {
        Some(local) => local.records(&name).await,
        None => (None, None),
    };
    let lookup = wait_for_lookup(gateway, key);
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
    cache_record(gateway, key, &stored);
    Ok(stored)
}

/// Waits for the lookup of `key`, with one search for all requests and saves of its names.
pub(crate) async fn wait_for_lookup(
    gateway: &Gateway,
    key: [u8; 32],
) -> Result<MutableItem, HttpError> {
    let Some(mut result) = join_or_start_lookup(gateway, key) else {
        return resolve_and_cache(gateway, key).await;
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
            let result = resolve_and_cache(&gateway, key).await;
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
/// The record starts an update of each offline name of the key it is newer for.
async fn resolve_and_cache(gateway: &Gateway, key: [u8; 32]) -> Result<MutableItem, HttpError> {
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
    cache_record(gateway, key, &item);
    // Other names of the key reuse this lookup or its packet, so all of them update here.
    gateway.follow_key(&key, &item).await;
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

/// Returns the content the record of `name` points at, if it points at content.
pub(crate) fn record_content(item: &MutableItem, name: &PkarrName) -> Option<Hash> {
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

/// Returns the target with the lowest priority of the `HTTPS` records named `name`.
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

    /// Returns the apex of a key made from `n`, or its app `app`.
    fn name(n: u8, app: Option<&str>) -> PkarrName {
        PkarrName {
            key: iroh::SecretKey::from_bytes(&[n; 32]).public(),
            app: app.map(|app| app.parse().unwrap()),
        }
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
        let first = join_or_start_lookup(&gateway, [0; 32]).unwrap();
        let again = join_or_start_lookup(&gateway, [0; 32]).unwrap();
        assert!(first.same_channel(&again));
        for index in 1..MAX_LOOKUPS {
            let key = [u8::try_from(index).unwrap(); 32];
            assert!(join_or_start_lookup(&gateway, key).is_some());
        }
        assert!(join_or_start_lookup(&gateway, [u8::MAX; 32]).is_none());
        assert!(join_or_start_lookup(&gateway, [0; 32]).is_some());
        assert_eq!(gateway.0.lookups.lock().unwrap().len(), MAX_LOOKUPS);
        endpoint.close().await;
    }

    #[tokio::test]
    async fn shutdown_stops_the_lookups_in_the_background() {
        let (gateway, endpoint) = setup_gateway().await;
        let mut result = join_or_start_lookup(&gateway, [0; 32]).unwrap();
        gateway.shutdown().await;
        assert!(gateway.0.lookups.lock().unwrap().is_empty());
        assert!(result.wait_for(Option::is_some).await.is_err());
        assert!(join_or_start_lookup(&gateway, [1; 32]).is_none());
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
        let name = PkarrName {
            key: iroh::PublicKey::from_bytes(&key).unwrap(),
            app: None,
        };
        let request = n0_future::future::poll_once(find_record(&gateway, name)).await;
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
    fn previous_contents_are_latest_first_unique_and_at_most_three() {
        let hash = |n: u8| Hash::from_bytes([n; 32]);
        let key = name(1, None);
        let mut cache = Cache::default();
        assert_eq!(cache.observe(key, hash(1)), []);
        assert_eq!(cache.observe(key, hash(1)), []);
        assert_eq!(cache.observe(key, hash(2)), [hash(1)]);
        assert_eq!(cache.observe(key, hash(1)), [hash(2)]);
        assert_eq!(cache.observe(key, hash(3)), [hash(1), hash(2)]);
        assert_eq!(cache.observe(key, hash(4)), [hash(3), hash(1), hash(2)]);
        assert_eq!(cache.observe(key, hash(5)), [hash(4), hash(3), hash(1)]);
        assert_eq!(cache.previous_contents(&key), [hash(4), hash(3), hash(1)]);
        assert_eq!(cache.observe(name(2, None), hash(5)), []);
        assert_eq!(cache.observe(name(1, Some("app")), hash(6)), []);
        assert_eq!(cache.previous_contents(&name(3, None)), []);
        assert_eq!(cache.previous_contents(&name(1, Some("app"))), []);
    }

    #[cfg(feature = "cache")]
    #[tokio::test]
    async fn remove_forgets_the_contents_of_a_name_and_stops_its_fetches() {
        let hash = |n: u8| Hash::from_bytes([n; 32]);
        let (key, other) = (name(1, None), name(1, Some("app")));
        let now = Instant::now();
        let mut cache = Cache::default();
        let task = || AbortOnDropHandle::new(n0_future::task::spawn(async {}));
        cache.observe(key, hash(1));
        cache.observe(key, hash(2));
        cache.observe(key, hash(4));
        cache.observe(other, hash(1));
        cache.observe(other, hash(4));
        cache.observe(other, hash(3));
        assert!(cache.start_fetch(hash(1), "other", now, task));
        assert!(cache.start_fetch(hash(2), "key", now, task));
        assert!(cache.start_fetch(hash(4), "key", now, task));
        cache.remove(&key, "key");
        assert_eq!(cache.previous_contents(&key), []);
        assert_eq!(cache.observe(key, hash(5)), []);
        assert!(cache.start_fetch(hash(2), "key", now, task));
        assert!(cache.start_fetch(hash(4), "other", now, task));
        assert_eq!(cache.previous_contents(&other), [hash(4), hash(1)]);
        assert!(!cache.start_fetch(hash(1), "other", now, task));
    }

    #[tokio::test]
    async fn a_previous_content_is_fetched_again_only_after_the_retry_interval() {
        let hash = Hash::from_bytes([1; 32]);
        let now = Instant::now();
        let mut cache = Cache::default();
        let task = || AbortOnDropHandle::new(n0_future::task::spawn(async {}));
        assert!(cache.start_fetch(hash, "group", now, task));
        assert!(!cache.start_fetch(hash, "group", now + PREVIOUS_RETRY / 2, task));
        assert!(cache.start_fetch(Hash::from_bytes([2; 32]), "group", now, task));
        assert!(cache.start_fetch(hash, "group", now + PREVIOUS_RETRY, task));
    }

    #[tokio::test]
    async fn shutdown_stops_fetches_of_previous_contents() {
        let endpoint = Endpoint::builder(presets::Minimal).bind().await.unwrap();
        // The gateway has no resolver, so the fetch stays running.
        let gateway = Gateway::build(endpoint.clone(), None, None);
        fetch_previous(&gateway, Hash::from_bytes([1; 32]), "group");
        assert_eq!(gateway.0.pkarr.lock().unwrap().fetches.len(), 1);
        gateway.shutdown().await;
        assert_eq!(std::sync::Arc::strong_count(&gateway.0), 1);
        fetch_previous(&gateway, Hash::from_bytes([2; 32]), "group");
        assert_eq!(gateway.0.pkarr.lock().unwrap().fetches.len(), 0);
        endpoint.close().await;
    }

    #[cfg(feature = "cache")]
    #[tokio::test]
    async fn only_the_previous_content_serving_a_file_records_a_use() {
        use crate::local::Local;
        use iroh_blobs::{format::collection::Collection, store::mem::MemStore};
        use iroh_blobs_cache::{BlobCache, CacheConfig};

        let cache = BlobCache::new(MemStore::new(), CacheConfig::new(1 << 20))
            .await
            .unwrap();
        let blobs = cache.store().blobs();
        let file = blobs.add_bytes(&b"a of one"[..]).await.unwrap().hash;
        let one = Collection::from_iter([("a.js", file)])
            .store(cache.store())
            .await
            .unwrap()
            .hash();
        let endpoint = Endpoint::builder(presets::Minimal).bind().await.unwrap();
        let gateway = Gateway::build(endpoint.clone(), None, Some(Local::new(cache.clone())));
        let root = Root::at("key".to_owned(), String::new(), Caching::Revalidate);
        let request = RequestParts {
            query: None,
            method: Method::GET,
            headers: HeaderMap::new(),
        };

        let missing = serve_previous(&gateway, &root, &[one], "b.js", &request).await;
        assert!(missing.unwrap().is_none());
        assert!(cache.group(&root.group).is_none());
        let found = serve_previous(&gateway, &root, &[one], "a.js", &request).await;
        assert!(found.unwrap().is_some());
        let group = cache.group(&root.group).map(|group| group.entries);
        assert_eq!(group, Some(3));

        cache.shutdown().await.unwrap();
        endpoint.close().await;
    }

    #[test]
    fn fetch_metadata_limits_the_fallback_to_own_subresources() {
        let headers = |pairs: &[(&'static str, &'static str)]| {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.insert(*name, HeaderValue::from_static(value));
            }
            headers
        };
        for dest in SUBRESOURCES {
            assert!(is_own_subresource(&headers(&[
                ("sec-fetch-dest", dest),
                ("sec-fetch-site", "same-origin"),
            ])));
        }
        assert!(is_own_subresource(&headers(&[])));
        assert!(is_own_subresource(&headers(&[(
            "sec-fetch-dest",
            "script"
        )])));
        assert!(is_own_subresource(&headers(&[(
            "sec-fetch-site",
            "same-origin"
        )])));
        // The Android app marks only the navigations of its WebView.
        assert!(!is_own_subresource(&headers(&[
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ])));
        assert!(!is_own_subresource(&headers(&[(
            "sec-fetch-mode",
            "navigate"
        )])));
        for dest in ["document", "iframe", "empty"] {
            assert!(!is_own_subresource(&headers(&[
                ("sec-fetch-dest", dest),
                ("sec-fetch-site", "same-origin"),
            ])));
        }
        for site in ["same-site", "cross-site", "none"] {
            assert!(!is_own_subresource(&headers(&[
                ("sec-fetch-dest", "script"),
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
        assert_eq!(target(&packet, &app_record).as_deref(), Some("app.example"));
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
