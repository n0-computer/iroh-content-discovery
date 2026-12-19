//! Local HTTP delivery of Bao-verified blobs discovered through Mainline.
//!
//! Adapted from the streaming approach in `iroh-examples/iroh-gateway`.
//! Each content lookup validates providers before choosing an endpoint. Data is streamed directly
//! from that provider, without downloading a whole blob into memory or a store, unless the gateway
//! has a cache. The `cache` feature adds `Gateway::with_cache` and sites available offline.

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap},
    net::SocketAddr,
    num::NonZeroUsize,
    ops::Range,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Extension, Router,
    body::Body,
    extract::{Path, RawQuery, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{Next, from_fn, map_request},
    response::{IntoResponse, Response},
    routing::get,
};
use bao_tree::{ChunkNum, ChunkRanges, io::fsm::BaoContentItem};
use bytes::Bytes;
use iroh::{Endpoint, endpoint::Connection};
use iroh_blobs::{
    Hash,
    format::collection::{Collection, CollectionMeta},
    get::fsm::{
        self, AtBlobContent, AtBlobHeader, AtEndBlob, BlobContentNext, ConnectedNext, EndBlobNext,
    },
    hashseq::HashSeq,
    protocol::{ChunkRangesExt, ChunkRangesSeq, GetRequest},
};
use iroh_mainline_endpoint_discovery::{Resolver, infohash_from_blake3};
use lru::LruCache;
use mainline::Outcome;
use mime_classifier::MimeClassifier;
use n0_error::{StdResultExt, anyerr, bail_any, e, ensure, ensure_any};
use n0_future::{BufferedStreamExt, StreamExt, stream};
use n0_mainline::{ActorShutdown, Node};
use percent_encoding::{AsciiSet, CONTROLS, NON_ALPHANUMERIC, utf8_percent_encode};
use throttled_tracing::warn_every;
use tower_http::cors::{Any, CorsLayer};
use tracing::{Instrument, debug, debug_span, warn};

mod debug_page;
mod error_page;
mod hints;
// Without the `cache` feature, `Local` has no values, so a gateway never has a store.
#[cfg_attr(not(feature = "cache"), path = "no_cache.rs")]
mod local;
mod mainline;
mod pkarr_redirect;
mod provider_cache;
mod providers;
mod ranges;
#[cfg(feature = "cache")]
mod site;
/// The cache crate behind [`Gateway::with_cache`].
#[cfg(feature = "cache")]
pub use iroh_blobs_cache;
pub use iroh_mainline_endpoint_discovery::{AppName, InvalidAppName, InvalidPkarrName, PkarrName};
#[cfg(feature = "cache")]
pub use local::{STORE_GC_INTERVAL, open_cache};
pub use providers::filter_verified_providers;
use ranges::Selection;
#[cfg(feature = "cache")]
pub use site::{Offline, ParseSiteError, Site, SiteError, SiteInfo, Storage};

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(60);
/// Deadline for finding a verified provider.
///
/// Shorter than [`LOOKUP_TIMEOUT`], which also covers reading from the
/// provider, so a lookup that runs out of time is recorded as such before the
/// request as a whole is abandoned.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(45);
/// How long providers named by links get before Mainline is asked.
///
/// A provider that answers in time is used without a Mainline lookup, so the
/// hash's interest is not shown to the DHT at all. One that answers later
/// still usually wins, since Mainline peers need DHT round trips and probes of
/// their own.
const HINT_HEAD_START: Duration = Duration::from_secs(1);
/// Time after the first provider lookup started in which a new one may start.
const PROVIDER_RETRY: Duration = Duration::from_secs(10);
/// Pause before the second provider lookup. It doubles before each later one.
const PROVIDER_BACKOFF: Duration = Duration::from_secs(2);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const SNIFF_BYTES: u64 = 8192;
/// Maximum HashSeq size: one metadata hash and at most 32,767 file hashes.
const MAX_COLLECTION_ROOT_BYTES: u64 = 1024 * 1024;
/// Name-list budget per file, excluding serialization overhead.
const MAX_COLLECTION_NAME_BYTES: usize = 256;
const COLLECTION_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Characters RFC 8187 allows unescaped in a `filename*` parameter.
///
/// `attr-char` is a short allow list, so everything else is percent-encoded.
/// Encoding only the URL-unsafe set would leave `;` and `=` in place, which
/// end the parameter early and make the header unparseable.
const ATTR_CHAR: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'!')
    .remove(b'#')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b'-')
    .remove(b'.')
    .remove(b'^')
    .remove(b'_')
    .remove(b'`')
    .remove(b'|')
    .remove(b'~');

const PATH_SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'%')
    .add(b'#')
    .add(b'?')
    .add(b'/')
    // Browsers read `\` as `/` in http URLs.
    .add(b'\\')
    .add(b'<')
    .add(b'>')
    .add(b'"')
    .add(b'\'')
    .add(b'&');

/// The answer when a collection has nothing at the requested path.
const PATH_NOT_FOUND: HttpError = HttpError {
    status: StatusCode::NOT_FOUND,
    message: Cow::Borrowed("path not found in collection"),
    retry: None,
    kind: ErrorKind::MissingPath,
};

/// Providers kept for repeated seeks, and collections kept for repeated paths.
const SOURCE_SLOTS: NonZeroUsize = NonZeroUsize::new(128).expect("nonzero");
/// Verified sizes kept for listings, which are cheap to hold and slow to fetch.
const SIZE_SLOTS: NonZeroUsize = NonZeroUsize::new(4096).expect("nonzero");

/// Concurrent size requests per collection listing.
const SIZE_REQUESTS: usize = 16;
const LISTING_CSS: &str = include_str!("listing.css");
/// The file a directory serves instead of its listing.
const INDEX_FILE: &str = "index.html";
/// Path separator in listing headings; `<wbr>` lets long paths wrap after it.
const SEPARATOR: &str = "&nbsp;/&nbsp;<wbr>";

/// An HTTP gateway using a caller-owned iroh endpoint and content resolver.
#[derive(Clone)]
pub struct Gateway(Arc<Inner>);

struct Inner {
    endpoint: Endpoint,
    /// `None` until the caller has one, see `Gateway::set_resolver`.
    resolver: tokio::sync::watch::Sender<Option<Resolver>>,
    classifier: MimeClassifier,
    pkarr: Mutex<pkarr_redirect::Cache>,
    /// Recently verified providers and recently failed lookups, per hash.
    providers: Arc<provider_cache::ProviderCache>,
    /// Providers that links named, per hash, asked before Mainline.
    hints: hints::Hints,
    // Reuse one provider for repeated video seeks, with bounded metadata memory.
    cache: Mutex<LruCache<Hash, Source>>,
    collections: Mutex<LruCache<Hash, CollectionSource>>,
    sizes: Mutex<LruCache<Hash, u64>>,
    /// Stores verified content and Pkarr records, if set.
    local: Option<local::Local>,
    lookups: Mutex<pkarr_redirect::Lookups>,
    /// Saves of sites for offline use.
    #[cfg(feature = "cache")]
    sites: site::Sites,
    /// Whether [`Gateway::shutdown`] ran. No save or lookup starts in the background after it.
    is_shut_down: AtomicBool,
}

#[derive(Clone)]
struct Source {
    /// The provider, or `None` when the store has what is needed so far.
    connection: Option<Connection>,
    size: u64,
    mime: String,
}

#[derive(Clone)]
struct CollectionSource {
    /// The provider, or `None` when the collection came from the store.
    connection: Option<Connection>,
    collection: Collection,
    /// The hash of the collection's name list.
    names: Hash,
}

/// Returns whether a source with `connection` can still be used: always if from the store.
fn usable(connection: Option<&Connection>) -> bool {
    connection.is_none_or(|connection| connection.close_reason().is_none())
}

impl Gateway {
    /// Constructs a gateway.
    ///
    /// The endpoint is used to dial resolved endpoint IDs.
    pub fn new(endpoint: Endpoint, resolver: Resolver) -> Self {
        Self::build(endpoint, Some(resolver), None)
    }

    /// Stops the Pkarr lookups and fetches and the offline saves, and waits until they end.
    ///
    /// None starts in the background afterwards. A running lookup or fetch
    /// keeps the gateway in use for up to a minute, also after the app drops
    /// it. With a cache, call it before shutting the cache down: a running
    /// save keeps the gateway and its cache in use.
    pub async fn shutdown(&self) {
        self.0.is_shut_down.store(true, Ordering::Relaxed);
        self.stop_saves().await;
        let lookups = std::mem::take(&mut *self.0.lookups.lock().expect("poisoned"));
        for lookup in lookups.into_values() {
            lookup.stop().await;
        }
        pkarr_redirect::stop_fetches(self).await;
    }

    /// Returns the resolver, if there is one yet.
    pub(crate) fn resolver_now(&self) -> Option<Resolver> {
        self.0.resolver.borrow().clone()
    }

    /// Returns the resolver, waiting up to [`DISCOVERY_TIMEOUT`] for one.
    pub(crate) async fn resolver(&self) -> Result<Resolver, HttpError> {
        let mut resolver = self.0.resolver.subscribe();
        let found = tokio::time::timeout(DISCOVERY_TIMEOUT, resolver.wait_for(Option::is_some));
        match found.await {
            Ok(Ok(resolver)) => resolver.clone().ok_or(mainline::NOT_CONNECTED),
            _ => Err(mainline::NOT_CONNECTED),
        }
    }

    fn build(endpoint: Endpoint, resolver: Option<Resolver>, local: Option<local::Local>) -> Self {
        Self(Arc::new(Inner {
            endpoint,
            resolver: tokio::sync::watch::Sender::new(resolver),
            classifier: MimeClassifier::new(),
            pkarr: Mutex::new(pkarr_redirect::Cache::default()),
            providers: Arc::default(),
            hints: hints::Hints::default(),
            cache: Mutex::new(LruCache::new(SOURCE_SLOTS)),
            collections: Mutex::new(LruCache::new(SOURCE_SLOTS)),
            sizes: Mutex::new(LruCache::new(SIZE_SLOTS)),
            local,
            lookups: Mutex::default(),
            #[cfg(feature = "cache")]
            sites: site::Sites::default(),
            is_shut_down: AtomicBool::new(false),
        }))
    }

    /// Returns the routes for blobs and paths inside collections, plus CORS preflight.
    ///
    /// `/blake3/{hash}` serves a blob, or the top level of a detected
    /// collection. `/blake3/{hash}/{path}` serves a file of a collection or a
    /// directory, where directories are the `/`-separated prefixes of names.
    /// A directory serves its `index.html` if it has one, and is listed
    /// otherwise or with `?listing`. Listings show file sizes with `?sizes`.
    ///
    /// `?provider={endpoint-id}`, which may repeat, names providers to ask
    /// before Mainline. The gateway remembers them for the hash in memory, so
    /// requests without the query, like a page's subresources, use them too.
    ///
    /// `/pkarr/{key}` resolves a signed HTTPS target. It serves a
    /// `{z32}.blake3.net` target inline, and redirects to any other.
    /// `/pkarr/{app}-{key}` does the same for an app of the key.
    ///
    /// Requests to `http://{z32}.blake3.localhost/{path}`,
    /// `http://{z32}.pkarr.localhost/{path}` and
    /// `http://{app}-{z32}.pkarr.localhost/{path}` are handled like the
    /// matching path, giving each hash, key and app its own browser origin.
    /// Responses to the paths themselves are sandboxed, since they all share
    /// one origin.
    pub fn router(&self) -> Router {
        let routes = Router::new()
            .route("/pkarr/{key}", get(pkarr_redirect::redirect))
            .route("/pkarr/{key}/", get(pkarr_redirect::redirect))
            .route("/pkarr/{key}/{*path}", get(pkarr_redirect::redirect))
            .route("/blake3/{hash}", get(blob))
            .route("/blake3/{hash}/", get(collection_root))
            .route("/blake3/{hash}/{*path}", get(collection_path))
            .route("/debug/cache", get(cache_page))
            .with_state(self.clone());
        // The rewrite has to happen before routing, so it wraps the routes as
        // the fallback of an otherwise empty router.
        Router::new()
            .fallback_service(routes)
            // Inside the rewrite, so it sees which requests came by subdomain.
            .layer(from_fn(sandbox_path_routes))
            // Error pages sit outside the sandbox, since it would stop their
            // reload script.
            .layer(from_fn(error_page::render_failures))
            .layer(map_request(rewrite_subdomain))
            .layer(
                CorsLayer::new()
                    .allow_origin(Any)
                    .allow_methods([Method::GET, Method::HEAD, Method::OPTIONS])
                    .allow_headers([header::RANGE, header::IF_RANGE, header::IF_NONE_MATCH])
                    .expose_headers([
                        header::ACCEPT_RANGES,
                        header::CONTENT_RANGE,
                        header::CONTENT_LENGTH,
                        header::ETAG,
                    ]),
            )
            // Outside the CORS layer, to remove what it adds.
            .layer(from_fn(without_cors_for_private))
            .layer(axum::middleware::from_fn(log_request))
    }

    /// Serves plaintext HTTP on a loopback socket until `shutdown` resolves.
    ///
    /// # Errors
    ///
    /// Returns [`ServeError::ListenAddr`] if the listener is not bound to a
    /// loopback address, and [`ServeError::Io`] if its address cannot be read
    /// or the HTTP server stops with an IO failure.
    pub async fn serve(
        &self,
        listener: tokio::net::TcpListener,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), ServeError> {
        validate_listen_addr(listener.local_addr()?)?;
        debug!(address = %listener.local_addr()?, endpoint = %self.0.endpoint.id(), "gateway listening");
        axum::serve(listener, self.router())
            .with_graceful_shutdown(shutdown)
            .await?;
        Ok(())
    }

    async fn source(&self, hash: Hash) -> Result<Source, HttpError> {
        let cached = self.0.cache.lock().expect("poisoned").get(&hash).cloned();
        if let Some(source) = cached
            && usable(source.connection.as_ref())
        {
            debug!(%hash, size = source.size, "reusing cached blob source");
            return Ok(source);
        }
        debug!(%hash, "blob source cache miss or closed connection");
        let source = self.file_source(None, hash, hash, None).await?;
        self.0
            .cache
            .lock()
            .expect("poisoned")
            .put(hash, source.clone());
        Ok(source)
    }

    /// Returns whether a provider of `hash` can be found without waiting for a resolver.
    fn is_lookup_ready(&self, hash: Hash) -> bool {
        self.resolver_now().is_some()
            || !self.0.hints.get(hash).is_empty()
            || !self.0.providers.providers(hash).is_empty()
    }

    #[tracing::instrument(level = "debug", skip(self), fields(hash = %hash))]
    async fn connection(&self, hash: Hash) -> Result<Connection, HttpError> {
        use provider_cache::Miss;
        use providers::{Provenance, verified_providers};

        // A page asking for the same unavailable hash many times costs one
        // round of lookups. Other failures, like a blob that is not a
        // collection, are not remembered, so they cannot poison valid requests.
        let hinted = self.0.hints.get(hash);
        // A lookup that failed before a link named a provider must not block it.
        match hinted
            .is_empty()
            .then(|| self.0.providers.missing(hash))
            .flatten()
        {
            Some(Miss::NotFound) => {
                debug!("no provider found recently; not looking again yet");
                return Err(HttpError::no_provider(hash));
            }
            Some(Miss::TimedOut) => {
                debug!("provider lookup timed out recently; not looking again yet");
                return Err(HttpError::transient(
                    StatusCode::GATEWAY_TIMEOUT,
                    "provider lookup timed out",
                    error_page::RETRY_SOON,
                ));
            }
            None => {}
        }
        let infohash = infohash_from_blake3(&blake3::Hash::from_bytes(*hash.as_bytes()));
        let started = Instant::now();
        // Providers named by links go first and get a head start: if one
        // answers in time, the lookup ends before Mainline is asked.
        let head_start = if hinted.is_empty() {
            Duration::ZERO
        } else {
            HINT_HEAD_START
        };
        // The query returns only the nodes answering it.
        let gateway = self.clone();
        let responders = move || async move {
            match gateway.resolver_now() {
                Some(resolver) => resolver.dht().get_closest_nodes(infohash.into()).await,
                None => Ok(Box::default()),
            }
        };
        let lookup = |attempt: u32| {
            // Recent providers of this hash go first, so their probes start before
            // Mainline answers. A failed probe removes a provider from this list.
            let known = self.0.providers.providers(hash);
            debug!(
                infohash = %iroh_mainline_endpoint_discovery::infohash_hex(&infohash),
                attempt,
                hinted = hinted.len(),
                known = known.len(),
                "looking up content provider"
            );
            // Hinted and known providers need no resolver, so their probes
            // start at once. Only the Mainline lookup waits for one.
            let gateway = self.clone();
            // A provider named by Mainline shows that nodes answered, even if its
            // probe fails.
            let has_peer = Arc::new(AtomicBool::new(false));
            let discovered = stream::once_future(async move {
                tokio::time::sleep(head_start).await;
                gateway.resolver().await.ok()
            })
            .flat_map(move |resolver| {
                stream::iter(resolver).flat_map(move |resolver| {
                    resolver
                        .resolve_stream(infohash.into())
                        .map(|provider| (provider, Provenance::Discovered))
                })
            })
            .inspect({
                let has_peer = has_peer.clone();
                move |_| has_peer.store(true, Ordering::Relaxed)
            });
            let candidates = stream::iter(
                hinted
                    .clone()
                    .into_iter()
                    .map(|provider| (provider, Provenance::Linked)),
            )
            .chain(stream::iter(known.into_iter().map(|(provider, probed)| {
                (provider, Provenance::Verified(probed))
            })))
            .chain(discovered);
            let mut verified = verified_providers(
                self.0.endpoint.clone(),
                hash,
                candidates,
                Some(self.0.providers.clone()),
            );
            async move {
                match verified.next().await {
                    Some(provider) => Outcome::Found(provider),
                    None if has_peer.load(Ordering::Relaxed) => Outcome::NotFound,
                    None => Outcome::NotConnected,
                }
            }
        };
        let search = find_provider(lookup, responders);
        let provider = match tokio::time::timeout(DISCOVERY_TIMEOUT, search).await {
            Ok(Ok(Outcome::Found(provider))) => {
                // Only a provider that passed its probe renews its hint.
                self.0.hints.confirm(hash, provider);
                provider
            }
            // Without a resolver, nobody was asked who has it.
            Ok(Ok(Outcome::NotConnected)) | Err(_) if self.resolver_now().is_none() => {
                debug!("no provider verified, and no resolver yet");
                return Err(mainline::NOT_CONNECTED);
            }
            Ok(Ok(Outcome::NotFound)) => {
                debug!(%hash, elapsed_ms = started.elapsed().as_millis(), "no verified provider found");
                self.0.providers.record_missing(hash, Miss::NotFound);
                return Err(HttpError::no_provider(hash));
            }
            // A remembered miss would answer "no provider" to the next
            // request, even once the gateway is connected.
            Ok(Ok(Outcome::NotConnected)) => {
                warn_every!(
                    mainline::WARN_INTERVAL,
                    "no Mainline node answered a provider lookup. Outbound UDP may be blocked, \
                     the network may be IPv6 only, or it may have changed."
                );
                return Err(mainline::NOT_CONNECTED);
            }
            Ok(Err(error)) => return Err(error),
            Err(elapsed) => {
                debug!(%hash, "provider lookup timed out");
                self.0.providers.record_missing(hash, Miss::TimedOut);
                return Err(HttpError::timeout(elapsed));
            }
        };
        debug!(%provider, elapsed_ms = started.elapsed().as_millis(), "provider lookup complete; connecting");
        let started = Instant::now();
        let connection = self.0
            .endpoint
            .connect(provider, iroh_blobs::ALPN)
            .await
            .map_err(|error| {
                debug!(%provider, ?error, elapsed_ms = started.elapsed().as_millis(), "provider connection failed");
                HttpError::upstream(error)
            })?;
        debug!(%provider, elapsed_ms = started.elapsed().as_millis(), "provider connected");
        Ok(connection)
    }

    /// Returns the size and MIME type of `hash`, a file of `root`, from the store or a provider.
    async fn file_source(
        &self,
        connection: Option<Connection>,
        root: Hash,
        hash: Hash,
        name: Option<&str>,
    ) -> Result<Source, HttpError> {
        let started = Instant::now();
        let local = match &self.0.local {
            Some(local) => local.prefix(hash, SNIFF_BYTES).await,
            None => None,
        };
        let (connection, (size, prefix)) = match local {
            Some(found) => {
                debug!(%hash, "blob size and MIME prefix from the store");
                (connection, found)
            }
            None => {
                let connection = match connection {
                    Some(connection) => connection,
                    None => self.connection(root).await?,
                };
                debug!(%hash, provider = %connection.remote_id(), "reading blob size and MIME prefix");
                let found = sniff(&connection, hash).await.map_err(|error| {
                    debug!(%hash, ?error, elapsed_ms = started.elapsed().as_millis(), "blob metadata read failed");
                    HttpError::upstream(error)
                })?;
                (Some(connection), found)
            }
        };
        let supplied_type = name
            .and_then(|name| std::path::Path::new(name).extension())
            .and_then(|extension| extension.to_str())
            .and_then(|extension| mime_guess::from_ext(extension).first());
        let mime = self
            .0
            .classifier
            .classify(
                mime_classifier::LoadContext::Browsing,
                if supplied_type.is_some() {
                    mime_classifier::NoSniffFlag::On
                } else {
                    mime_classifier::NoSniffFlag::Off
                },
                mime_classifier::ApacheBugFlag::Off,
                &supplied_type,
                &prefix,
            )
            .to_string();
        debug!(%hash, size, %mime, elapsed_ms = started.elapsed().as_millis(), "blob metadata ready");
        let source = Source {
            connection,
            size,
            mime: with_charset(mime, &prefix),
        };
        Ok(source)
    }

    /// Returns the verified size of `hash`, from memory, the store, or `connection`.
    async fn size(&self, hash: Hash, connection: Option<&Connection>) -> n0_error::Result<u64> {
        if let Some(source) = self.0.cache.lock().expect("poisoned").peek(&hash) {
            return Ok(source.size);
        }
        if let Some(size) = self.0.sizes.lock().expect("poisoned").get(&hash) {
            return Ok(*size);
        }
        if let Some(local) = &self.0.local
            && let Some(size) = local.size(hash).await
        {
            return Ok(size);
        }
        let Some(connection) = connection else {
            bail_any!("size not in the store and no provider");
        };
        let size = verified_size(connection, hash).await?;
        self.0.sizes.lock().expect("poisoned").put(hash, size);
        Ok(size)
    }

    /// Returns the sizes of `hashes`, fetching up to [`SIZE_REQUESTS`] at a time.
    ///
    /// Hashes whose size could not be fetched are missing from the result.
    async fn sizes(&self, hashes: Vec<Hash>, connection: Option<Connection>) -> HashMap<Hash, u64> {
        n0_future::stream::iter(hashes)
            .map(|hash| {
                let gateway = self.clone();
                let connection = connection.clone();
                async move {
                    match gateway.size(hash, connection.as_ref()).await {
                        Ok(size) => Some((hash, size)),
                        Err(error) => {
                            debug!(%error, %hash, "fetch size");
                            None
                        }
                    }
                }
            })
            .buffered_unordered(SIZE_REQUESTS)
            .filter_map(|entry| entry)
            .collect()
            .await
    }

    /// Returns the collection at `hash`, from memory, the store, or a provider, and records a use.
    async fn collection(
        &self,
        hash: Hash,
        group: Option<&str>,
    ) -> Result<CollectionSource, HttpError> {
        if let Ok(source) = self.known_collection(hash, group).await {
            return Ok(source);
        }
        let connection = self.connection(hash).await?;
        self.collection_on_connection(hash, connection, group).await
    }

    /// Returns the collection at `hash` if memory or the store has it, and records a use.
    ///
    /// Otherwise returns what the store knows about the root.
    async fn known_collection(
        &self,
        hash: Hash,
        group: Option<&str>,
    ) -> Result<CollectionSource, NoCollection> {
        let source = self.peek_collection(hash).await?;
        self.touch_collection(hash, source.names, group).await;
        Ok(source)
    }

    /// Returns the collection at `hash` if memory or the store has it, without recording a use.
    ///
    /// Otherwise returns what the store knows about the root.
    async fn peek_collection(&self, hash: Hash) -> Result<CollectionSource, NoCollection> {
        let cached = self
            .0
            .collections
            .lock()
            .expect("poisoned")
            .peek(&hash)
            .cloned();
        if let Some(source) = cached
            && usable(source.connection.as_ref())
        {
            debug!(%hash, "reusing cached collection");
            return Ok(source);
        }
        let Some(local) = &self.0.local else {
            return Err(NoCollection::Unknown);
        };
        let (collection, names) = local.load_collection(hash).await?;
        debug!(%hash, "collection from the store");
        let source = CollectionSource {
            connection: None,
            collection,
            names,
        };
        self.0
            .collections
            .lock()
            .expect("poisoned")
            .put(hash, source.clone());
        Ok(source)
    }

    /// Records a use of the collection at `hash`, in memory and in the store.
    async fn touch_collection(&self, hash: Hash, names: Hash, group: Option<&str>) {
        self.0.collections.lock().expect("poisoned").promote(&hash);
        if let Some(local) = &self.0.local {
            local.touch_collection(hash, names, group).await;
        }
    }

    /// Reads the collection at `hash` over `connection`, and stores it.
    async fn collection_on_connection(
        &self,
        hash: Hash,
        connection: Connection,
        group: Option<&str>,
    ) -> Result<CollectionSource, HttpError> {
        self.read_collection_on(hash, connection.clone(), group)
            .await
            .map_err(|error| classify_collection_error(&connection, hash, error))
    }

    /// Reads the collection at `hash` over `connection`, stores it, and records a use.
    async fn read_collection_on(
        &self,
        hash: Hash,
        connection: Connection,
        group: Option<&str>,
    ) -> Result<CollectionSource, ReadCollectionError> {
        debug!(%hash, "reading collection");
        let collection = read_collection(&connection, hash).await?;
        debug!(%hash, entries = collection.iter().count(), "collection ready");
        let names = names_hash(&collection).ok_or_else(|| {
            ReadCollectionError::NotCollection(anyerr!("collection without a name list"))
        })?;
        if let Some(local) = &self.0.local {
            local.keep_collection(hash, names, &collection, group).await;
        }
        let source = CollectionSource {
            connection: Some(connection),
            collection,
            names,
        };
        self.0
            .collections
            .lock()
            .expect("poisoned")
            .put(hash, source.clone());
        Ok(source)
    }
}

async fn cache_page(State(gateway): State<Gateway>, headers: HeaderMap) -> Response {
    let mut response = debug_page::cache(&gateway, &headers);
    response.extensions_mut().insert(Private);
    response
}

/// Marks a response that pages of other origins must not read.
#[derive(Debug, Clone, Copy)]
struct Private;

/// Removes the CORS headers from responses marked [`Private`].
///
/// Without them a browser does not let a page of another origin read the
/// response, whatever headers the request had.
async fn without_cors_for_private(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    if response.extensions().get::<Private>().is_some() {
        let headers = response.headers_mut();
        headers.remove(header::ACCESS_CONTROL_ALLOW_ORIGIN);
        headers.remove(header::ACCESS_CONTROL_EXPOSE_HEADERS);
        headers.remove(header::ACCESS_CONTROL_ALLOW_CREDENTIALS);
    }
    response
}

async fn log_request(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let span = debug_span!("http_request", method = %request.method(), path = request.uri().path());
    async move {
        let started = Instant::now();
        debug!(range = ?request.headers().get(header::RANGE), "request received");
        let response = next.run(request).await;
        debug!(status = %response.status(), elapsed_ms = started.elapsed().as_millis(), "response headers ready");
        response
    }.instrument(span).await
}

/// Rejects HTTP listeners that are not bound to a loopback address.
///
/// # Errors
///
/// Returns an error for any address outside `127.0.0.0/8` and `::1`. The
/// gateway speaks plaintext HTTP and serves anything it can reach, so binding
/// it to a routable address would expose it to the local network.
pub fn validate_listen_addr(addr: SocketAddr) -> Result<(), ListenAddrError> {
    ensure!(addr.ip().is_loopback(), ListenAddrError);
    Ok(())
}

/// Parses a canonical, lowercase z-base-32 encoded 32-byte BLAKE3 hash.
///
/// # Errors
///
/// Fails like [`parse_z32_bytes`], which decides what a valid encoding is.
pub fn parse_hash(value: &str) -> Result<Hash, Z32Error> {
    Ok(Hash::from_bytes(parse_z32_bytes(value)?))
}

/// Parses 32 bytes from canonical, lowercase z-base-32.
///
/// Hashes and Pkarr public keys share this encoding, so a label alone does
/// not say which one it is.
///
/// # Errors
///
/// Fails unless `value` is 52 characters of the z-base-32 alphabet and is the
/// one encoding those 32 bytes have. Rejecting aliases keeps a hash or key to
/// a single URL, and therefore to a single origin.
pub fn parse_z32_bytes(value: &str) -> Result<[u8; 32], Z32Error> {
    ensure!(value.len() == 52, Z32Error);
    let decoded = z32::decode(value.as_bytes()).map_err(|_| e!(Z32Error))?;
    let bytes: [u8; 32] = decoded.try_into().map_err(|_| e!(Z32Error))?;
    ensure!(z32::encode(&bytes) == value, Z32Error);
    Ok(bytes)
}

/// Rejection of a listen address that is not on loopback.
#[n0_error::stack_error(derive, add_meta)]
#[error("HTTP gateway must bind a loopback address")]
pub struct ListenAddrError {}

/// Rejection of a string that is not canonical z-base-32 for 32 bytes.
///
/// The length, the alphabet and the canonical form are one condition to a
/// caller: every one of them means the label is not a hash or a key, and every
/// one of them is answered the same way.
#[n0_error::stack_error(derive, add_meta)]
#[error("expected 52 characters of canonical z-base-32")]
pub struct Z32Error {}

/// Failure of [`Gateway::serve`].
#[n0_error::stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum ServeError {
    /// The listener is not bound to a loopback address.
    #[error(transparent)]
    ListenAddr {
        /// Why the address was rejected.
        #[error(from, source)]
        source: ListenAddrError,
    },
    /// The listener could not be inspected, or the HTTP server stopped.
    #[error(transparent)]
    Io {
        /// The underlying IO failure.
        #[error(from, std_err, source)]
        source: std::io::Error,
    },
}

/// Repeats `lookup` with backoff while it finds nothing, see [`PROVIDER_RETRY`].
///
/// `lookup` gets the number of the attempt, starting at 1. Returns
/// [`Outcome::NotFound`] if any of the lookups did.
async fn retry_providers<T, F>(mut lookup: impl FnMut(u32) -> F) -> Outcome<T>
where
    F: Future<Output = Outcome<T>>,
{
    let started = tokio::time::Instant::now();
    let mut backoff = PROVIDER_BACKOFF;
    let mut attempt = 1;
    let mut did_answer = false;
    loop {
        match lookup(attempt).await {
            found @ Outcome::Found(_) => return found,
            Outcome::NotFound => did_answer = true,
            Outcome::NotConnected => {}
        }
        if started.elapsed() + backoff > PROVIDER_RETRY {
            break;
        }
        debug!(
            attempt,
            ?backoff,
            "no verified provider found. Looking again after the pause."
        );
        tokio::time::sleep(backoff).await;
        backoff *= 2;
        attempt += 1;
    }
    if did_answer {
        Outcome::NotFound
    } else {
        Outcome::NotConnected
    }
}

/// Runs [`retry_providers`], and calls `responders` if the first lookup ends as not connected.
async fn find_provider<T, F, R>(
    mut lookup: impl FnMut(u32) -> F,
    responders: impl FnOnce() -> R,
) -> Result<Outcome<T>, HttpError>
where
    F: Future<Output = Outcome<T>>,
    R: Future<Output = Result<Box<[Node]>, ActorShutdown>>,
{
    let (first_missed, missed) = tokio::sync::oneshot::channel();
    let mut first_missed = Some(first_missed);
    // A restarted publisher may not have announced itself yet, and a single
    // Mainline lookup can miss a provider.
    let lookups = retry_providers(|attempt| {
        let first_missed = first_missed.take();
        let outcome = lookup(attempt);
        async move {
            let outcome = outcome.await;
            if let (Outcome::NotConnected, Some(first_missed)) = (&outcome, first_missed) {
                first_missed.send(()).ok();
            }
            outcome
        }
    });
    let responders = async move {
        match missed.await {
            Ok(()) => responders().await,
            // The first lookup found a provider, or nodes answered it, so the
            // round never ends as not connected and nobody waits for this.
            Err(_) => std::future::pending().await,
        }
    };
    mainline::classify(lookups, responders).await
}

/// A failed request, with the reason given to the client.
#[derive(Debug, Clone)]
struct HttpError {
    status: StatusCode,
    message: Cow<'static, str>,
    /// How long a client waits before it tries again, if the failure passes by itself.
    retry: Option<Duration>,
    /// What failed, for the headline of an error page.
    kind: ErrorKind,
}

impl HttpError {
    fn new(status: StatusCode, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            status,
            message: message.into(),
            retry: None,
            kind: ErrorKind::General,
        }
    }

    /// Creates a transient failure, for clients to retry after `retry`.
    fn transient(
        status: StatusCode,
        message: impl Into<Cow<'static, str>>,
        retry: Duration,
    ) -> Self {
        debug_assert!(
            status.is_server_error(),
            "a client error does not pass by itself"
        );
        Self {
            status,
            message: message.into(),
            retry: Some(retry),
            kind: ErrorKind::General,
        }
    }

    /// Returns the failure for a hash without a reachable provider.
    fn no_provider(hash: Hash) -> Self {
        Self {
            kind: ErrorKind::Unavailable,
            ..Self::transient(
                StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    "no provider for BLAKE3 hash {} right now. \
                     The publisher may be offline or restarting.",
                    z32::encode(hash.as_bytes())
                ),
                error_page::RETRY_SOON,
            )
        }
    }

    fn upstream(error: impl std::fmt::Display + std::fmt::Debug) -> Self {
        debug!(?error, "gateway upstream error details");
        warn!(%error, "gateway upstream failed");
        Self::transient(
            StatusCode::BAD_GATEWAY,
            "provider lookup or transfer failed",
            error_page::RETRY_SOON,
        )
    }

    fn timeout(_: tokio::time::error::Elapsed) -> Self {
        debug!("gateway operation deadline exceeded");
        Self::transient(
            StatusCode::GATEWAY_TIMEOUT,
            "provider lookup or transfer timed out",
            error_page::RETRY_SOON,
        )
    }
}

impl From<HttpError> for std::io::Error {
    fn from(error: HttpError) -> Self {
        std::io::Error::other(error.message.into_owned())
    }
}

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        debug!(status = %self.status, reason = %self.message, "returning gateway error");
        let mut response = (
            self.status,
            [(header::CACHE_CONTROL, "no-store")],
            self.message.clone().into_owned(),
        )
            .into_response();
        if let Some(retry) = self.retry {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, retry.as_secs().into());
        }
        // Browsers get the failure as a page, see `error_page::render_failures`.
        response.extensions_mut().insert(self);
        response
    }
}

/// What failed, for the headline of an error page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ErrorKind {
    /// Any other failure. The status picks the headline.
    General,
    /// A collection has nothing at the requested path.
    MissingPath,
    /// No provider of the content is reachable right now.
    Unavailable,
}

/// Marks a request that named its hash or key as a subdomain of `localhost`.
#[derive(Debug, Clone, Copy)]
struct Subdomain;

/// Subdomain suffixes and the route each one is served by.
const SUBDOMAIN_ROUTES: [(&str, &str); 2] = [
    (".blake3.localhost", "blake3"),
    (".pkarr.localhost", "pkarr"),
];

/// Rewrites a per-hash subdomain to the path that serves it.
///
/// `{z32}.blake3.localhost` becomes `/blake3/{z32}`, `{z32}.pkarr.localhost`
/// becomes `/pkarr/{z32}`, and `{app}-{z32}.pkarr.localhost` becomes
/// `/pkarr/{app}-{z32}`.
async fn rewrite_subdomain(mut request: Request) -> Request {
    let host = request.uri().host().map(str::to_owned).or_else(|| {
        let host = request.headers().get(header::HOST)?.to_str().ok()?;
        Some(
            host.rsplit_once(':')
                .map_or(host, |(host, _)| host)
                .to_owned(),
        )
    });
    // Host names are case-insensitive, so compare in lower case. The label is
    // then canonical z-base-32, which is lower case by definition.
    let host = host.map(|host| host.to_ascii_lowercase());
    let Some((label, route)) = host.as_deref().and_then(|host| {
        SUBDOMAIN_ROUTES.iter().find_map(|(suffix, route)| {
            let label = host.strip_suffix(suffix)?;
            // Hashes and keys are both 32 bytes in z-base-32. A Pkarr key
            // may have an app before it, as `<app>-<key>`.
            let is_valid = match *route {
                "pkarr" => label.parse::<PkarrName>().is_ok(),
                _ => parse_z32_bytes(label).is_ok(),
            };
            is_valid.then_some((label, route))
        })
    }) else {
        return request;
    };
    let path_and_query = request
        .uri()
        .path_and_query()
        .map_or("/", |value| value.as_str());
    // `/` maps to the bare route, which also detects collections.
    let rest = path_and_query.strip_prefix('/').unwrap_or(path_and_query);
    let rewritten = if rest.is_empty() || rest.starts_with('?') {
        format!("/{route}/{label}{rest}")
    } else {
        format!("/{route}/{label}/{rest}")
    };
    if let Ok(uri) = rewritten.parse::<Uri>() {
        // The outer router records the original URI before this runs, so
        // handlers reading it see the path they were routed by.
        request
            .extensions_mut()
            .insert(axum::extract::OriginalUri(uri.clone()));
        *request.uri_mut() = uri;
        request.extensions_mut().insert(Subdomain);
    }
    request
}

/// Policy for responses to requests that did not come by subdomain.
///
/// Downloads stay allowed so listings' `?download` links keep working.
const PATH_SANDBOX: HeaderValue = HeaderValue::from_static("sandbox allow-downloads");

/// Sandboxes responses to requests that did not come by subdomain.
///
/// The `/blake3` and `/pkarr` paths serve every hash and key from one origin,
/// where pages would share storage and could script each other. The paths
/// stay for downloads and tools like wget, which cannot resolve subdomains of
/// `localhost` everywhere; pages that need scripts get their own origin.
async fn sandbox_path_routes(request: Request, next: Next) -> Response {
    let subdomain = request.extensions().get::<Subdomain>().is_some();
    let mut response = next.run(request).await;
    if !subdomain {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, PATH_SANDBOX);
    }
    response
}

/// Adds a charset to textual content types that carry none.
///
/// Without it browsers decode text with a locale-dependent fallback, which
/// renders UTF-8 wrongly. UTF-8 is assumed unless a byte order mark says the
/// content is UTF-16.
fn with_charset(mime: String, prefix: &[u8]) -> String {
    if !mime.starts_with("text/") || mime.contains("charset=") {
        return mime;
    }
    let charset = match prefix {
        [0xff, 0xfe, ..] => "utf-16le",
        [0xfe, 0xff, ..] => "utf-16be",
        _ => "utf-8",
    };
    format!("{mime}; charset={charset}")
}

/// Returns whether a request with `headers` is a navigation that saves a response of type `mime`.
///
/// Browsers send `Sec-Fetch-Dest: empty` on the navigation of a link with
/// a `download` attribute. They save the response of any other navigation
/// whose type they do not show.
fn is_download(headers: &HeaderMap, mime: &str) -> bool {
    let value = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    if value("sec-fetch-mode") != Some("navigate") {
        return false;
    }
    match value("sec-fetch-dest") {
        Some("empty") => true,
        Some("document") => !is_shown(mime),
        _ => false,
    }
}

/// Returns whether browsers show a response of type `mime`, rather than save it.
///
/// Browsers save types they do not know, so this lists the ones they show.
fn is_shown(mime: &str) -> bool {
    let essence = mime.split(';').next().unwrap_or_default();
    let essence = essence.trim().to_ascii_lowercase();
    let Some((kind, subtype)) = essence.split_once('/') else {
        return false;
    };
    matches!(kind, "text" | "image" | "audio" | "video")
        || subtype.ends_with("+xml")
        || subtype.ends_with("+json")
        || (kind == "application"
            && matches!(subtype, "pdf" | "json" | "xml" | "wasm" | "javascript"))
}

/// Returns whether the query string sets `name`, as `?name` or `?name=...`.
fn has_flag(query: Option<&str>, name: &str) -> bool {
    query.is_some_and(|query| {
        query.split('&').any(|pair| {
            pair.strip_prefix(name)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
        })
    })
}

/// Returns a `Content-Disposition` value that saves the body as `filename`.
///
/// Sends both the plain and the RFC 6266 extended form, since the plain one
/// cannot express non-ASCII names.
fn attachment(filename: &str) -> String {
    let ascii: String = filename
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' | ' ' => c,
            _ => '_',
        })
        .collect();
    let encoded = utf8_percent_encode(filename, ATTR_CHAR);
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
}

/// How long a response may be reused, which depends on what its URL names.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Caching {
    /// The URL names the bytes, so the response can never change.
    Immutable,
    /// The URL names a Pkarr key, whose content changes, so revalidate.
    Revalidate,
}

impl Caching {
    fn header(self) -> &'static str {
        match self {
            Self::Immutable => "public, max-age=31536000, immutable",
            Self::Revalidate => "public, no-cache",
        }
    }

    /// Status for a redirect: permanent only when the content cannot change.
    ///
    /// A Pkarr key can later point at content where the redirect is wrong, so
    /// it gets a temporary one rather than relying on `no-cache` being honored
    /// for a permanent redirect.
    fn redirect_status(self) -> StatusCode {
        match self {
            Self::Immutable => StatusCode::MOVED_PERMANENTLY,
            Self::Revalidate => StatusCode::FOUND,
        }
    }
}

/// The collection a listing belongs to, and the path its links start with.
struct Root {
    encoded: String,
    /// `/blake3/{z32}`, or empty when the hash is the request's subdomain.
    base: String,
    caching: Caching,
    /// The site's host label, which is the group its blobs are cached in.
    group: String,
}

impl Root {
    fn new(encoded: String, subdomain: Option<Extension<Subdomain>>) -> Self {
        let base = match subdomain {
            Some(_) => String::new(),
            None => format!("/blake3/{encoded}"),
        };
        let group = format!("{encoded}.blake3");
        Self {
            encoded,
            base,
            caching: Caching::Immutable,
            group,
        }
    }

    /// Creates a listing shown under another route, such as a Pkarr key.
    ///
    /// `encoded` is the label of a Pkarr name, `<key>` or `<app>-<key>`,
    /// whose host label is the site's group.
    pub(crate) fn at(encoded: String, base: String, caching: Caching) -> Self {
        let group = format!("{encoded}.pkarr");
        Self {
            encoded,
            base,
            caching,
            group,
        }
    }

    /// Returns the URL path of `path` in the collection, percent-encoded.
    fn link(&self, path: &str) -> String {
        let path = path
            .split('/')
            .map(|segment| utf8_percent_encode(segment, PATH_SEGMENT).to_string())
            .collect::<Vec<_>>()
            .join("/");
        let link = format!("{}/{path}", self.base);
        // A name with an empty first segment would make `//host/...`, which
        // names another host; `/.` keeps it a path on this one.
        if link.starts_with("//") {
            format!("/.{link}")
        } else {
            link
        }
    }
}

/// Parses a hash from a path segment, reporting a bad request if invalid.
fn parse_path_hash(encoded: &str) -> Result<Hash, HttpError> {
    parse_hash(encoded)
        .map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, "invalid z-base-32 BLAKE3 hash"))
}

/// The query, method and headers of an HTTP request for content.
pub(crate) struct RequestParts {
    pub(crate) query: Option<String>,
    pub(crate) method: Method,
    pub(crate) headers: HeaderMap,
}

async fn blob(
    State(gateway): State<Gateway>,
    Path(encoded): Path<String>,
    RawQuery(query): RawQuery,
    subdomain: Option<Extension<Subdomain>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, HttpError> {
    let hash = parse_path_hash(&encoded)?;
    // A subdomain's root is `/`, which the rewrite routes here without a slash.
    let slash = subdomain.is_some();
    let root = Root::new(encoded, subdomain);
    let request = RequestParts {
        query,
        method,
        headers,
    };
    serve_root(&gateway, root, hash, slash, request).await
}

/// Serves the root of `hash`: a blob, or the top directory if it is a collection.
///
/// `slash` says whether the requested URL ends with `/`, as a directory URL
/// must before an `index.html` with relative links can be served from it.
pub(crate) async fn serve_root(
    gateway: &Gateway,
    mut root: Root,
    hash: Hash,
    slash: bool,
    request: RequestParts,
) -> Result<Response, HttpError> {
    let query = &request.query;
    gateway.0.hints.add_from_query(hash, query.as_deref())?;
    if has_flag(query.as_deref(), "debug") {
        return Ok(debug_page::providers(gateway, hash).await);
    }
    let url_path = if slash { "/" } else { "" };
    let download = has_flag(query.as_deref(), "download");
    // `?tree` skips automatic detection, but still enforces collection limits.
    // `?download` wins, and asks for the bytes.
    if !download && has_flag(query.as_deref(), "tree") {
        let collection =
            tokio::time::timeout(LOOKUP_TIMEOUT, gateway.collection(hash, Some(&root.group)))
                .await
                .map_err(HttpError::timeout)??;
        return collection_entry(gateway, &root, hash, collection, url_path, &request)
            .await?
            .ok_or(PATH_NOT_FOUND);
    }
    let source = tokio::time::timeout(LOOKUP_TIMEOUT, gateway.source(hash))
        .await
        .map_err(HttpError::timeout)??;
    // `?download` saves a collection root as the hash sequence it is.
    if !download && could_be_hash_seq(source.size) {
        match probe_collection(gateway, hash, source.connection.clone(), &root.group).await {
            Ok(collection) => {
                return collection_entry(gateway, &root, hash, collection, url_path, &request)
                    .await?
                    .ok_or(PATH_NOT_FOUND);
            }
            Err(NoCollection::Raw) => {}
            // The browser must not keep a possible collection as bytes.
            Err(NoCollection::Unknown) => root.caching = Caching::Revalidate,
        }
    }
    let download = download.then(|| z32::encode(hash.as_bytes()));
    serve_blob(gateway, &root, hash, source, hash, download, &request).await
}

async fn collection_root(
    state: State<Gateway>,
    Path(encoded): Path<String>,
    query: RawQuery,
    subdomain: Option<Extension<Subdomain>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, HttpError> {
    collection_path(
        state,
        Path((encoded, String::new())),
        query,
        subdomain,
        method,
        headers,
    )
    .await
}

async fn collection_path(
    State(gateway): State<Gateway>,
    Path((encoded, path)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    subdomain: Option<Extension<Subdomain>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, HttpError> {
    let hash = parse_path_hash(&encoded)?;
    let root = Root::new(encoded, subdomain);
    let request = RequestParts {
        query,
        method,
        headers,
    };
    serve_path(&gateway, &root, hash, &path, &request)
        .await?
        .ok_or(PATH_NOT_FOUND)
}

/// Serves `path` inside the collection rooted at `hash`, or returns `None` if nothing is there.
pub(crate) async fn serve_path(
    gateway: &Gateway,
    root: &Root,
    hash: Hash,
    path: &str,
    request: &RequestParts,
) -> Result<Option<Response>, HttpError> {
    let query = &request.query;
    gateway.0.hints.add_from_query(hash, query.as_deref())?;
    // Providers are per root hash, so `?debug` shows the same page on any path.
    if has_flag(query.as_deref(), "debug") {
        return Ok(Some(debug_page::providers(gateway, hash).await));
    }
    let collection =
        tokio::time::timeout(LOOKUP_TIMEOUT, gateway.collection(hash, Some(&root.group)))
            .await
            .map_err(HttpError::timeout)??;
    let url_path = format!("/{}", path.strip_prefix('/').unwrap_or(path));
    collection_entry(gateway, root, hash, collection, &url_path, request).await
}

/// Returns the file that [`collection_entry`] serves at `path`, if it serves one.
fn collection_file(collection: &Collection, path: &str) -> Option<Hash> {
    // A name can be both a file and the prefix of other names. The directory
    // wins then, so its entries stay reachable.
    let prefix = format!("{path}/");
    if collection.iter().any(|(name, _)| name.starts_with(&prefix)) {
        return None;
    }
    collection
        .iter()
        .find(|(name, _)| name == path)
        .map(|(_, hash)| *hash)
}

/// Returns the collection at `hash` if it is one, or else what is known about the root.
///
/// Memory and the store answer first. If the store has the root but not its
/// name list, a provider is asked, over `connection` or a new one: served as
/// raw bytes, the collection would not work. Without an answer, the root is
/// [`NoCollection::Unknown`].
async fn probe_collection(
    gateway: &Gateway,
    hash: Hash,
    connection: Option<Connection>,
    group: &str,
) -> Result<CollectionSource, NoCollection> {
    match gateway.known_collection(hash, Some(group)).await {
        Ok(source) => return Ok(source),
        Err(NoCollection::Raw) => return Err(NoCollection::Raw),
        Err(NoCollection::Unknown) => {}
    }
    let connection = match connection {
        Some(connection) => connection,
        // Without a resolver or a known provider, every load would wait out the dial's timeout.
        None if !gateway.is_lookup_ready(hash) => return Err(NoCollection::Unknown),
        None => {
            debug!(%hash, "root in the store without its name list; asking a provider");
            match tokio::time::timeout(COLLECTION_PROBE_TIMEOUT, gateway.connection(hash)).await {
                Ok(Ok(connection)) => connection,
                _ => return Err(NoCollection::Unknown),
            }
        }
    };
    let read = tokio::time::timeout(
        COLLECTION_PROBE_TIMEOUT,
        gateway.read_collection_on(hash, connection, Some(group)),
    );
    match read.await {
        Ok(Ok(source)) => Ok(source),
        Ok(Err(ReadCollectionError::NotCollection(_))) => Err(NoCollection::Raw),
        Ok(Err(error)) => {
            debug!(%hash, %error, "cannot tell whether the root is a collection");
            Err(NoCollection::Unknown)
        }
        Err(_) => Err(NoCollection::Unknown),
    }
}

/// Why no collection is at hand for a root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoCollection {
    /// The root is a raw blob.
    Raw,
    /// Nobody can tell yet: the root, or the name list it names, is missing.
    Unknown,
}

/// Returns whether a blob of `size` bytes can be a collection root.
fn could_be_hash_seq(size: u64) -> bool {
    size >= 32 && size.is_multiple_of(32) && size <= MAX_COLLECTION_ROOT_BYTES
}

/// Returns the hash of the name list of `collection`, the first blob it stores.
fn names_hash(collection: &Collection) -> Option<Hash> {
    collection.to_blobs().next().map(Hash::new)
}

/// Serves the file at `url_path` in a collection, or the directory there.
///
/// `url_path` is the requested URL path after the root's base: empty for the
/// bare root, then `/`, `/dir`, `/dir/`, or `/dir/file`. A directory serves
/// its `index.html` unless `?listing` asks for its listing, or it has none.
/// Returns `None` if the collection has neither a file nor a directory there.
async fn collection_entry(
    gateway: &Gateway,
    root: &Root,
    root_hash: Hash,
    source: CollectionSource,
    url_path: &str,
    request: &RequestParts,
) -> Result<Option<Response>, HttpError> {
    let query = &request.query;
    let CollectionSource {
        collection,
        connection,
        ..
    } = source;
    // A page's relative links resolve against its directory only when the URL
    // ends with a slash.
    let slash = url_path.ends_with('/');
    let path = url_path.strip_prefix('/').unwrap_or(url_path).to_owned();
    if let Some(hash) = collection_file(&collection, &path) {
        let source = tokio::time::timeout(
            LOOKUP_TIMEOUT,
            gateway.file_source(connection, root_hash, hash, Some(&path)),
        )
        .await
        .map_err(HttpError::timeout)??;
        // Save under the file's own name, not the hash.
        let download = has_flag(query.as_deref(), "download").then(|| {
            path.rsplit_once('/')
                .map_or(path.as_str(), |(_, file)| file)
                .to_owned()
        });
        return serve_blob(gateway, root, root_hash, source, hash, download, request)
            .await
            .map(Some);
    }
    let dir = if path.is_empty() || path.ends_with('/') {
        path
    } else {
        format!("{path}/")
    };
    let Some(entries) = Entries::new(&dir, &collection) else {
        return Ok(None);
    };
    let listing_flag = has_flag(query.as_deref(), "listing");
    if !listing_flag
        && let Some(&(_, hash)) = entries.files.iter().find(|(name, _)| *name == INDEX_FILE)
    {
        if !slash {
            let mut location = root.link(&dir);
            if let Some(query) = query {
                location.push('?');
                location.push_str(query);
            }
            let redirect = Response::builder()
                .status(root.caching.redirect_status())
                .header(header::LOCATION, location)
                .header(header::CACHE_CONTROL, root.caching.header())
                .body(Body::empty())
                .expect("valid response");
            return Ok(Some(redirect));
        }
        let name = format!("{dir}{INDEX_FILE}");
        let source = tokio::time::timeout(
            LOOKUP_TIMEOUT,
            gateway.file_source(connection, root_hash, hash, Some(&name)),
        )
        .await
        .map_err(HttpError::timeout)??;
        let download = has_flag(query.as_deref(), "download").then(|| INDEX_FILE.to_owned());
        return serve_blob(gateway, root, root_hash, source, hash, download, request)
            .await
            .map(Some);
    }
    let with_sizes = has_flag(query.as_deref(), "sizes");
    let sizes = if with_sizes {
        let hashes = entries.files.iter().map(|(_, hash)| *hash).collect();
        Some(
            tokio::time::timeout(LOOKUP_TIMEOUT, gateway.sizes(hashes, connection))
                .await
                .map_err(HttpError::timeout)?,
        )
    } else {
        None
    };
    let listing = Response::builder()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        // The collection is immutable, but its HTML presentation and size
        // availability can change between requests.
        .header(header::CACHE_CONTROL, "public, no-cache")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from(listing(
            root,
            &dir,
            &entries,
            sizes.as_ref(),
            listing_flag,
        )))
        .expect("valid response");
    Ok(Some(listing))
}

/// The subdirectories and files directly inside one directory of a collection.
struct Entries<'a> {
    dirs: BTreeSet<&'a str>,
    files: Vec<(&'a str, Hash)>,
}

impl<'a> Entries<'a> {
    /// Collects the entries directly inside `dir`.
    ///
    /// `dir` is empty for the top level and otherwise ends with `/`. Returns
    /// `None` if no name starts with `dir`.
    fn new(dir: &str, collection: &'a Collection) -> Option<Self> {
        let mut dirs = BTreeSet::new();
        let mut files = Vec::new();
        for (name, hash) in collection.iter() {
            let Some(rest) = name.strip_prefix(dir) else {
                continue;
            };
            match rest.split_once('/') {
                Some((sub, _)) => {
                    dirs.insert(sub);
                }
                None => files.push((rest, *hash)),
            }
        }
        if !dir.is_empty() && dirs.is_empty() && files.is_empty() {
            return None;
        }
        Some(Self { dirs, files })
    }
}

/// Renders the HTML listing of `dir` in the collection at `root`.
///
/// With `sizes`, file sizes are shown and directory links keep `?sizes`.
/// Without, the page links to the same listing with sizes. With
/// `listing_flag`, links to directories and to fetch sizes keep `?listing`,
/// so directories with an `index.html` are listed too.
fn listing(
    root: &Root,
    dir: &str,
    entries: &Entries<'_>,
    sizes: Option<&HashMap<Hash, u64>>,
    listing_flag: bool,
) -> String {
    let link = |path: &str| html_escape(&root.link(path));
    let root = &root.encoded;
    let title = html_escape(&format!("{root}/{dir}"));
    let query = match (sizes.is_some(), listing_flag) {
        (false, false) => "",
        (true, false) => "?sizes",
        (false, true) => "?listing",
        (true, true) => "?sizes&amp;listing",
    };
    // Breadcrumbs: every ancestor links to its listing, the current directory
    // is plain text.
    let segments: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
    let mut heading = if segments.is_empty() {
        root.to_string()
    } else {
        format!("<a href=\"{}{query}\">{root}</a>", link(""))
    };
    let mut path = String::new();
    for (index, segment) in segments.iter().enumerate() {
        path.push_str(segment);
        path.push('/');
        heading.push_str(SEPARATOR);
        if index + 1 == segments.len() {
            heading.push_str(&html_escape(segment));
        } else {
            heading.push_str(&format!(
                "<a href=\"{}{query}\">{}</a>",
                link(&path),
                html_escape(segment)
            ));
        }
    }
    heading.push_str(SEPARATOR);
    let mut html = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<meta charset=\"utf-8\">\n\
         <meta name=\"color-scheme\" content=\"light dark\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title}</title>\n<style>{LISTING_CSS}</style>\n\
         <h1>{heading}</h1>\n"
    );
    if sizes.is_none() {
        let fetch = if listing_flag {
            "?sizes&amp;listing"
        } else {
            "?sizes"
        };
        html.push_str(&format!(
            "<p class=\"meta\"><a href=\"{fetch}\">Fetch sizes</a></p>\n"
        ));
    }
    html.push_str("<table>\n");
    if let Some(trimmed) = dir.strip_suffix('/') {
        let parent = trimmed.rsplit_once('/').map_or("", |(parent, _)| parent);
        let parent = if parent.is_empty() {
            String::new()
        } else {
            format!("{parent}/")
        };
        html.push_str(&format!(
            "<tr><td><a href=\"{}{query}\">../</a></td><td class=\"size\"></td><td class=\"hash\"></td><td class=\"download\"></td></tr>\n",
            link(&parent)
        ));
    }
    for sub in &entries.dirs {
        html.push_str(&format!(
            "<tr><td><a href=\"{}{query}\">{}/</a></td><td class=\"size\"></td><td class=\"hash\"></td><td class=\"download\"></td></tr>\n",
            link(&format!("{dir}{sub}/")),
            html_escape(sub),
        ));
    }
    for (file, hash) in &entries.files {
        let encoded_hash = z32::encode(hash.as_bytes());
        let size = match sizes {
            Some(sizes) => sizes
                .get(hash)
                .map_or("?".to_string(), |size| format_size(*size)),
            None => String::new(),
        };
        html.push_str(&format!(
            "<tr><td><a href=\"{}\">{}</a></td><td class=\"size\">{size}</td><td class=\"hash\"><span title=\"{encoded_hash}\">{encoded_hash}</span></td>\
             <td class=\"download\"><a href=\"{}?download\">Download</a></td></tr>\n",
            link(&format!("{dir}{file}")),
            html_escape(file),
            link(&format!("{dir}{file}")),
        ));
    }
    html.push_str("</table>\n");
    html
}

/// Formats a byte count with binary units, e.g. `1.5 MiB`.
fn format_size(size: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = size as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{size} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn format_age(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds} s"),
        60..3600 => format!("{} min", seconds / 60),
        _ => format!("{} h", seconds / 3600),
    }
}

fn html_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Serves `hash`, a file of `root_hash`, or as a download named `download`.
///
/// Downloads are not cached, and neither are navigations that browsers
/// save, nor blobs that the cache does not admit, unless the site is saved
/// offline. Garbage collection deletes what they fetched.
async fn serve_blob(
    gateway: &Gateway,
    root: &Root,
    root_hash: Hash,
    source: Source,
    hash: Hash,
    download: Option<String>,
    request: &RequestParts,
) -> Result<Response, HttpError> {
    let RequestParts {
        method, headers, ..
    } = request;
    let caching = root.caching;
    // A download is not a use of the site. Decided before the first read,
    // which touches the blob before it fetches anything.
    let mut group =
        (download.is_none() && !is_download(headers, &source.mime)).then(|| root.group.clone());
    if let (Some(name), Some(local)) = (&group, &gateway.0.local)
        && !local.caches(name, source.size).await
    {
        debug!(%hash, size = source.size, "not caching a blob the cache does not admit");
        group = None;
    }
    let etag = format!("\"{}\"", z32::encode(hash.as_bytes()));
    let builder = Response::builder()
        .header(header::CONTENT_TYPE, &source.mime)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::ETAG, &etag)
        .header(header::CACHE_CONTROL, caching.header())
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    let builder = match &download {
        Some(filename) => builder.header(header::CONTENT_DISPOSITION, attachment(filename)),
        None => builder,
    };
    if headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|h| h.split(','))
        .any(|h| h.trim() == "*" || h.trim().strip_prefix("W/").unwrap_or(h.trim()) == etag)
    {
        return Ok(builder
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .expect("valid response"));
    }
    let selection = if method == Method::HEAD
        || headers
            .get(header::IF_RANGE)
            .is_some_and(|value| value.as_bytes() != etag.as_bytes())
    {
        Selection::Full
    } else {
        // Duplicate Range headers are ignored like multipart requests.
        let range = if headers.get_all(header::RANGE).iter().count() == 1 {
            headers.get(header::RANGE).and_then(|h| h.to_str().ok())
        } else {
            None
        };
        ranges::select(range, source.size)
    };
    let (range, builder) = match selection {
        Selection::Unsatisfiable => {
            return Ok(Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{}", source.size))
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::empty())
                .expect("valid response"));
        }
        Selection::Full => (0..source.size, builder.status(StatusCode::OK)),
        Selection::Partial(ranges) if ranges.len() > 1 => {
            let mut builder = builder;
            builder
                .headers_mut()
                .expect("valid response")
                .remove(header::CONTENT_TYPE);
            let boundary = format!("iroh-{:032x}", rand::random::<u128>());
            let length = multipart_length(&source, &ranges, &boundary).ok_or(HttpError::new(
                StatusCode::BAD_REQUEST,
                "multipart response too large",
            ))?;
            return Ok(builder
                .status(StatusCode::PARTIAL_CONTENT)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/byteranges; boundary={boundary}"),
                )
                .header(header::CONTENT_LENGTH, length)
                .body(Body::from_stream(multipart_content(
                    gateway.clone(),
                    source,
                    root_hash,
                    hash,
                    ranges,
                    boundary,
                    group,
                )))
                .expect("valid response"));
        }
        Selection::Partial(mut ranges) => {
            let range = ranges.pop().expect("nonempty selection");
            let builder = builder.status(StatusCode::PARTIAL_CONTENT).header(
                header::CONTENT_RANGE,
                format!("bytes {}-{}/{}", range.start, range.end - 1, source.size),
            );
            (range, builder)
        }
    };
    let builder = builder.header(header::CONTENT_LENGTH, range.end - range.start);
    let body = if method == Method::HEAD || range.is_empty() {
        Body::empty()
    } else {
        let data = open_range(gateway, &source, root_hash, hash, range, group.as_deref());
        Body::from_stream(data.await?)
    };
    Ok(builder.body(body).expect("valid response"))
}

fn part_header(source: &Source, range: &Range<u64>, boundary: &str) -> String {
    format!(
        "--{boundary}\r\nContent-Type: {}\r\nContent-Range: bytes {}-{}/{}\r\n\r\n",
        source.mime,
        range.start,
        range.end - 1,
        source.size
    )
}

fn multipart_length(source: &Source, ranges: &[Range<u64>], boundary: &str) -> Option<u64> {
    ranges.iter().try_fold(
        format!("--{boundary}--\r\n").len() as u64,
        |total, range| {
            total
                .checked_add(part_header(source, range, boundary).len() as u64)?
                .checked_add(range.end - range.start)?
                .checked_add(2)
        },
    )
}

/// Streams the parts of a multipart response.
fn multipart_content(
    gateway: Gateway,
    source: Source,
    root: Hash,
    hash: Hash,
    ranges: Vec<Range<u64>>,
    boundary: String,
    group: Option<String>,
) -> impl n0_future::Stream<Item = std::io::Result<Bytes>> + Send {
    async_stream::try_stream! {
        for range in ranges {
            let data = open_range(&gateway, &source, root, hash, range.clone(), group.as_deref());
            let mut data = data.await?;
            yield Bytes::from(part_header(&source, &range, &boundary));
            while let Some(bytes) = data.next().await { yield bytes?; }
            yield Bytes::from_static(b"\r\n");
        }
        yield Bytes::from(format!("--{boundary}--\r\n"));
    }
}

/// Opens `range` of `hash`, a file of `root`, from the store, or else from the provider.
///
/// `group` is the site to record the read in, `None` for a download or a
/// blob the cache does not keep. Such a read streams from the provider as
/// the bytes arrive, unless the store has the range already. Through the
/// store, each window would arrive only once it is complete, and clients
/// like Android's download manager give up after 20 s without a byte.
async fn open_range(
    gateway: &Gateway,
    source: &Source,
    root: Hash,
    hash: Hash,
    range: Range<u64>,
    group: Option<&str>,
) -> Result<n0_future::boxed::BoxStream<std::io::Result<Bytes>>, HttpError> {
    let connection = source.connection.clone();
    if let Some(local) = gateway.0.local.clone()
        && (group.is_some() || local.has(hash, &range).await)
    {
        return local
            .read(gateway.clone(), root, hash, connection, range, group)
            .await;
    }
    let connection = match connection {
        Some(connection) if usable(Some(&connection)) => connection,
        // The source came from the store, or its provider went away.
        _ => tokio::time::timeout(READ_TIMEOUT, gateway.connection(root))
            .await
            .map_err(HttpError::timeout)??,
    };
    let (content, size) =
        tokio::time::timeout(READ_TIMEOUT, start(&connection, hash, chunks_for(&range)))
            .await
            .map_err(HttpError::timeout)?
            .map_err(HttpError::upstream)?;
    if size != source.size {
        return Err(HttpError::new(
            StatusCode::BAD_GATEWAY,
            "provider changed blob size",
        ));
    }
    Ok(Box::pin(stream_content(content, connection, range, hash)))
}

/// Returns the chunks that cover the byte range `range`.
///
/// Bao verifies whole chunks, so a request has to start at the chunk the range
/// starts in and end at the chunk it ends in.
fn chunks_for(range: &Range<u64>) -> ChunkRanges {
    ChunkRanges::from(ChunkNum::full_chunks(range.start)..ChunkNum::chunks(range.end))
}

#[tracing::instrument(level = "debug", skip(connection, ranges), fields(hash = %hash))]
async fn start(
    connection: &Connection,
    hash: Hash,
    ranges: ChunkRanges,
) -> n0_error::Result<(AtBlobContent, u64)> {
    debug!(provider = %connection.remote_id(), ?ranges, "requesting blob ranges");
    let request = GetRequest::new(hash, ChunkRangesSeq::from_ranges([ranges]));
    let connected = fsm::start(connection.clone(), request, Default::default())
        .next()
        .await?;
    let ConnectedNext::StartRoot(root) = connected.next().await? else {
        bail_any!("expected blob root");
    };
    let result = root.next().next().await?;
    debug!(size = result.1, "blob response started");
    Ok(result)
}

/// Returns the failure for a read of the collection `hash` that failed with `error`.
///
/// A root read as no collection is a client error. Any other failure says
/// nothing about the blob, so it passes by itself.
fn classify_collection_error(
    connection: &Connection,
    hash: Hash,
    error: ReadCollectionError,
) -> HttpError {
    debug!(%hash, %error, "read collection failed");
    if let ReadCollectionError::NotCollection(_) = error {
        return HttpError::new(StatusCode::UNPROCESSABLE_ENTITY, "not a collection");
    }
    let message = if connection.close_reason().is_some() {
        "the connection to the provider closed"
    } else {
        "cannot read the collection"
    };
    HttpError::transient(StatusCode::BAD_GATEWAY, message, error_page::RETRY_SOON)
}

/// Why a collection could not be read.
#[derive(Debug)]
enum ReadCollectionError {
    /// The root was read, or its size seen, and it is no collection.
    NotCollection(n0_error::AnyError),
    /// The root or its name list could not be read, so it may be a collection.
    Unreadable(n0_error::AnyError),
}

impl std::fmt::Display for ReadCollectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCollection(error) | Self::Unreadable(error) => write!(f, "{error:#}"),
        }
    }
}

/// Reads the collection at `hash` over `connection`.
///
/// A root the provider sends is no collection if it does not parse, or if
/// the read of its metadata fails on an open connection. Any other failure
/// leaves the root unreadable.
async fn read_collection(
    connection: &Connection,
    hash: Hash,
) -> Result<Collection, ReadCollectionError> {
    let request = GetRequest::new(
        hash,
        ChunkRangesSeq::from_ranges([ChunkRanges::all(), ChunkRanges::all()]),
    );
    let read = async {
        let connected = fsm::start(connection.clone(), request, Default::default())
            .next()
            .await?;
        let ConnectedNext::StartRoot(root) = connected.next().await? else {
            bail_any!("expected collection root");
        };
        let (content, size) = root.next().next().await?;
        if size > MAX_COLLECTION_ROOT_BYTES || !size.is_multiple_of(32) {
            return Ok(Err(root_size_error(size)));
        }
        read_blob_content(content, size, MAX_COLLECTION_ROOT_BYTES)
            .await
            .map(Ok)
    };
    let (end, links) = match read.await {
        Ok(root) => root.map_err(ReadCollectionError::NotCollection)?,
        // A provider without the metadata may reset the stream before the root
        // arrives. If it then sends the root alone, the root is no collection.
        Err(error) => {
            return Err(match read_blob_root(connection, hash).await {
                Ok(()) => ReadCollectionError::NotCollection(error),
                Err(root_error @ ReadCollectionError::NotCollection(_)) => root_error,
                Err(ReadCollectionError::Unreadable(_)) => ReadCollectionError::Unreadable(error),
            });
        }
    };
    // After the connection closed, a failed read does not show that the root is no collection.
    parse_collection(end, links).await.map_err(|error| {
        if connection.close_reason().is_some() {
            ReadCollectionError::Unreadable(error)
        } else {
            ReadCollectionError::NotCollection(error)
        }
    })
}

/// Returns the error for a root of `size` bytes that is no collection root.
fn root_size_error(size: u64) -> n0_error::AnyError {
    anyerr!(
        "collection root is {size} bytes, no hash sequence within its {MAX_COLLECTION_ROOT_BYTES} byte limit"
    )
}

/// Reads the blob `hash`, and fails as no collection if it is above a root's size limit.
async fn read_blob_root(connection: &Connection, hash: Hash) -> Result<(), ReadCollectionError> {
    let read = async {
        let (content, size) = start(connection, hash, ChunkRanges::all()).await?;
        if size > MAX_COLLECTION_ROOT_BYTES {
            return Ok(Err(root_size_error(size)));
        }
        let (end, _) = read_blob_content(content, size, MAX_COLLECTION_ROOT_BYTES).await?;
        let EndBlobNext::Closing(closing) = end.next() else {
            bail_any!("unexpected child blob");
        };
        closing.next().await?;
        Ok(Ok(()))
    };
    match read.await {
        Ok(result) => result.map_err(ReadCollectionError::NotCollection),
        Err(error) => Err(ReadCollectionError::Unreadable(error)),
    }
}

/// Reads the rest of a collection whose root, `links`, has been read.
async fn parse_collection(end: AtEndBlob, links: Vec<u8>) -> n0_error::Result<Collection> {
    let mut links = HashSeq::new(links.into()).ok_or_else(|| anyerr!("invalid hash sequence"))?;
    let meta_hash = links
        .pop_front()
        .ok_or_else(|| anyerr!("missing metadata hash"))?;
    let EndBlobNext::MoreChildren(meta) = end.next() else {
        bail_any!("expected collection metadata");
    };
    // Allow ten bytes for each postcard length prefix (u64 varint), including
    // the name count. The budget uses the actual file count, not the root cap.
    let names_limit =
        Collection::HEADER.len() + 10 + links.len() * (MAX_COLLECTION_NAME_BYTES + 10);
    let (end, names) = read_collection_blob(meta.next(meta_hash), names_limit as u64).await?;
    // Check the encoded count before deserializing the Vec<String>, so many
    // empty names cannot turn a small byte buffer into a huge allocation.
    let ((_, count), _) = postcard::take_from_bytes::<([u8; 13], usize)>(&names).anyerr()?;
    ensure_any!(count == links.len(), "names and links length mismatch");
    let mut names: CollectionMeta = postcard::from_bytes(&names).anyerr()?;
    ensure_any!(names.check_header(), "invalid collection metadata header");
    let collection = names.names_mut().drain(..).zip(links).collect();
    let EndBlobNext::Closing(closing) = end.next() else {
        bail_any!("unexpected collection child");
    };
    closing.next().await?;
    Ok(collection)
}

/// Reads a complete collection component without buffering more than its limit.
async fn read_collection_blob(
    header: AtBlobHeader,
    limit: u64,
) -> n0_error::Result<(AtEndBlob, Vec<u8>)> {
    let (content, size) = header.next().await?;
    // The size header is untrusted: use it only to reject oversized responses,
    // and enforce the limit again while collecting Bao-verified bytes.
    ensure_any!(
        size <= limit,
        "collection component is {size} bytes, above its {limit} byte limit"
    );
    read_blob_content(content, size, limit).await
}

/// Collects the Bao-verified bytes of a blob of `size`, at most `limit`.
async fn read_blob_content(
    mut content: AtBlobContent,
    size: u64,
    limit: u64,
) -> n0_error::Result<(AtEndBlob, Vec<u8>)> {
    let mut bytes = Vec::new();
    loop {
        match content.next().await {
            BlobContentNext::More((next, item)) => {
                if let BaoContentItem::Leaf(leaf) = item? {
                    ensure_any!(
                        leaf.offset == bytes.len() as u64,
                        "noncontiguous collection component"
                    );
                    ensure_any!(
                        leaf.data.len() as u64 <= limit - bytes.len() as u64,
                        "collection component exceeds its {limit} byte limit"
                    );
                    bytes.extend_from_slice(&leaf.data);
                }
                content = next;
            }
            BlobContentNext::Done(end) => {
                ensure_any!(
                    bytes.len() as u64 == size,
                    "incomplete collection component"
                );
                return Ok((end, bytes));
            }
        }
    }
}

/// Returns the size of `hash`, authenticated by fetching only its last chunk.
async fn verified_size(connection: &Connection, hash: Hash) -> n0_error::Result<u64> {
    let (mut content, size) = start(connection, hash, ChunkRanges::last_chunk()).await?;
    let end = loop {
        match content.next().await {
            BlobContentNext::More((next, item)) => {
                item?;
                content = next;
            }
            BlobContentNext::Done(end) => break end,
        }
    };
    let EndBlobNext::Closing(closing) = end.next() else {
        bail_any!("unexpected child blob");
    };
    closing.next().await?;
    Ok(size)
}

async fn sniff(connection: &Connection, hash: Hash) -> n0_error::Result<(u64, Vec<u8>)> {
    // Include the last chunk to authenticate the size as well as the prefix.
    let ranges = ChunkRanges::from(..ChunkNum::chunks(SNIFF_BYTES)) | ChunkRanges::last_chunk();
    let (mut content, size) = start(connection, hash, ranges).await?;
    let mut prefix = Vec::with_capacity(SNIFF_BYTES as usize);
    let end = loop {
        match content.next().await {
            BlobContentNext::More((next, item)) => {
                if let BaoContentItem::Leaf(leaf) = item? {
                    let end =
                        (SNIFF_BYTES.saturating_sub(leaf.offset) as usize).min(leaf.data.len());
                    if end > 0 {
                        ensure_any!(leaf.offset == prefix.len() as u64, "noncontiguous prefix");
                        prefix.extend_from_slice(&leaf.data[..end]);
                    }
                }
                content = next;
            }
            BlobContentNext::Done(end) => break end,
        }
    };
    let EndBlobNext::Closing(closing) = end.next() else {
        bail_any!("unexpected child blob");
    };
    closing.next().await?;
    ensure_any!(
        prefix.len() as u64 == size.min(SNIFF_BYTES),
        "incomplete prefix"
    );
    Ok((size, prefix))
}

fn stream_content(
    mut content: AtBlobContent,
    connection: Connection,
    range: Range<u64>,
    hash: Hash,
) -> impl n0_future::Stream<Item = std::io::Result<Bytes>> + Send {
    let provider = connection.remote_id();
    let started = Instant::now();
    let stream = async_stream::try_stream! {
        debug!(%hash, %provider, ?range, "streaming blob body");
        // Keep the connection alive until the HTTP body is consumed or dropped.
        let _connection = connection;
        let mut offset = range.start;
        let end = loop {
            match tokio::time::timeout(READ_TIMEOUT, content.next()).await.map_err(std::io::Error::other)? {
                BlobContentNext::More((next, item)) => {
                    if let BaoContentItem::Leaf(leaf) = item.map_err(std::io::Error::other)? {
                        let start = leaf.offset.max(range.start);
                        let end = (leaf.offset + leaf.data.len() as u64).min(range.end);
                        if start < end {
                            if start != offset { Err(std::io::Error::other("noncontiguous blob data"))?; }
                            offset = end;
                            if offset == range.end {
                                debug!(%hash, %provider, bytes = range.end - range.start, elapsed_ms = started.elapsed().as_millis(), "blob body bytes ready");
                            }
                            yield leaf.data.slice((start - leaf.offset) as usize..(end - leaf.offset) as usize);
                        }
                    }
                    content = next;
                }
                BlobContentNext::Done(end) => break end,
            }
        };
        if offset != range.end { Err(std::io::Error::other("incomplete blob data"))?; }
        let closing = match end.next() {
            EndBlobNext::Closing(closing) => closing,
            _ => Err(std::io::Error::other("unexpected child blob"))?,
        };
        tokio::time::timeout(READ_TIMEOUT, closing.next()).await
            .map_err(std::io::Error::other)?.map_err(std::io::Error::other)?;
        debug!(%hash, %provider, bytes = range.end - range.start, elapsed_ms = started.elapsed().as_millis(), "blob body complete");
    };
    stream.map(move |result: std::io::Result<Bytes>| {
        if let Err(error) = &result {
            debug!(%hash, %provider, ?error, elapsed_ms = started.elapsed().as_millis(), "blob body failed");
        }
        result
    })
}

#[cfg(test)]
mod tests {
    use iroh::endpoint::presets;
    use iroh_blobs::{
        BlobsProtocol,
        provider::events::{EventMask, EventSender, ProviderMessage, ThrottleMode},
        store::mem::MemStore,
    };
    use iroh_mainline_endpoint_discovery::{AddrIndex, UdpClient};
    use n0_mainline::Dht;

    use super::*;

    /// Runs [`retry_providers`] with lookups that take `took` each, and finds on `found_at`.
    async fn retry_providers_over(
        took: Duration,
        found_at: Option<u32>,
    ) -> (Outcome<u32>, Vec<u64>) {
        let started = tokio::time::Instant::now();
        let mut starts = Vec::new();
        let found = retry_providers(|attempt| {
            starts.push(started.elapsed().as_secs());
            async move {
                tokio::time::sleep(took).await;
                if Some(attempt) == found_at {
                    Outcome::Found(attempt)
                } else {
                    Outcome::NotConnected
                }
            }
        })
        .await;
        (found, starts)
    }

    #[tokio::test(start_paused = true)]
    async fn a_provider_announced_after_the_first_lookup_is_found() {
        let (found, starts) = retry_providers_over(Duration::ZERO, Some(2)).await;
        assert!(matches!(found, Outcome::Found(2)));
        assert_eq!(starts, [0, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn empty_provider_lookups_repeat_within_the_retry_window() {
        let (found, starts) = retry_providers_over(Duration::ZERO, None).await;
        assert!(matches!(found, Outcome::NotConnected));
        assert_eq!(starts, [0, 2, 6]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_provider_lookup_is_not_repeated() {
        let (found, starts) = retry_providers_over(Duration::from_secs(9), None).await;
        assert!(matches!(found, Outcome::NotConnected));
        assert_eq!(starts, [0]);
    }

    /// Runs [`find_provider`] with lookups that find on `found_at` and see peers on `named_at`.
    async fn find_provider_over(
        found_at: Option<u32>,
        named_at: Option<u32>,
        nodes: usize,
    ) -> (Result<Outcome<u32>, HttpError>, bool) {
        let asked = std::cell::Cell::new(false);
        let outcome = find_provider(
            |attempt| async move {
                if Some(attempt) == found_at {
                    Outcome::Found(attempt)
                } else if Some(attempt) == named_at {
                    Outcome::NotFound
                } else {
                    Outcome::NotConnected
                }
            },
            || {
                asked.set(true);
                async move { Ok((0..nodes).map(|_| Node::random()).collect()) }
            },
        )
        .await;
        (outcome, asked.get())
    }

    #[tokio::test(start_paused = true)]
    async fn a_provider_found_at_once_costs_no_responder_lookup() {
        let (outcome, asked) = find_provider_over(Some(1), None, 0).await;
        assert!(matches!(outcome, Ok(Outcome::Found(1))));
        assert!(!asked);
    }

    #[tokio::test(start_paused = true)]
    async fn a_provider_found_on_a_retry_wins_over_no_responders() {
        let (outcome, asked) = find_provider_over(Some(2), None, 0).await;
        assert!(matches!(outcome, Ok(Outcome::Found(2))));
        assert!(asked);
    }

    #[tokio::test(start_paused = true)]
    async fn a_provider_named_by_mainline_costs_no_responder_lookup() {
        let (outcome, asked) = find_provider_over(None, Some(1), 0).await;
        assert!(matches!(outcome, Ok(Outcome::NotFound)));
        assert!(!asked);
    }

    #[tokio::test(start_paused = true)]
    async fn a_provider_named_on_a_retry_wins_over_no_responders() {
        let (outcome, asked) = find_provider_over(None, Some(2), 0).await;
        assert!(matches!(outcome, Ok(Outcome::NotFound)));
        assert!(asked);
    }

    #[tokio::test(start_paused = true)]
    async fn provider_lookups_that_nodes_answer_end_as_not_found() {
        let (outcome, _) = find_provider_over(None, None, 3).await;
        assert!(matches!(outcome, Ok(Outcome::NotFound)));
    }

    #[tokio::test(start_paused = true)]
    async fn provider_lookups_that_no_node_answers_are_not_connected() {
        let (outcome, _) = find_provider_over(None, None, 0).await;
        assert!(matches!(outcome, Ok(Outcome::NotConnected)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_provider_lookup_on_a_shut_down_node_is_a_bad_gateway() {
        let started = tokio::time::Instant::now();
        let outcome = find_provider(
            |_| async { Outcome::<()>::NotConnected },
            || async { Err(ActorShutdown) },
        )
        .await;
        assert!(matches!(outcome, Err(error) if error.status == StatusCode::BAD_GATEWAY));
        assert!(started.elapsed() < PROVIDER_BACKOFF);
    }

    #[test]
    fn hash_sequence_sizes() {
        assert!(!could_be_hash_seq(0));
        assert!(!could_be_hash_seq(33));
        assert!(could_be_hash_seq(64));
        assert!(!could_be_hash_seq(MAX_COLLECTION_ROOT_BYTES + 32));
    }

    #[test]
    fn navigations_to_types_browsers_save_are_downloads() {
        let headers = |dest: &str| {
            let mut headers = HeaderMap::new();
            headers.insert("sec-fetch-mode", HeaderValue::from_static("navigate"));
            headers.insert("sec-fetch-dest", HeaderValue::from_str(dest).unwrap());
            headers
        };
        let page = headers("document");
        assert!(is_download(&page, "application/zip"));
        assert!(is_download(&page, "application/octet-stream"));
        assert!(!is_download(&page, "text/html; charset=utf-8"));
        assert!(!is_download(&page, "image/svg+xml"));
        assert!(!is_download(&page, "application/pdf"));
        // A link with a `download` attribute saves any type.
        assert!(is_download(&headers("empty"), "image/png"));
        // A script's fetch, or a request without the headers, is no download.
        assert!(!is_download(&headers("script"), "application/octet-stream"));
        assert!(!is_download(&HeaderMap::new(), "application/zip"));
    }

    #[tokio::test]
    async fn a_remembered_timeout_is_a_gateway_timeout() {
        use provider_cache::Miss;

        let dht = Dht::builder().no_bootstrap().port(0).build().unwrap();
        let index = AddrIndex::from_udp(UdpClient::attach(dht.clone()).await.unwrap());
        let endpoint = Endpoint::builder(presets::Minimal).bind().await.unwrap();
        let gateway = Gateway::new(endpoint.clone(), Resolver::new(dht, index));
        let hash = Hash::new(b"content");
        gateway.0.providers.record_missing(hash, Miss::TimedOut);
        let error = gateway.connection(hash).await.unwrap_err();
        assert_eq!(error.status, StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(error.retry, Some(error_page::RETRY_SOON));
        endpoint.close().await;
    }

    async fn setup_provider(
        events: Option<EventSender>,
    ) -> (MemStore, iroh::protocol::Router, Endpoint, Connection) {
        let store = MemStore::new();
        let provider = Endpoint::builder(presets::Minimal)
            .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
        let router = iroh::protocol::Router::builder(provider.clone())
            .accept(iroh_blobs::ALPN, BlobsProtocol::new(&store, events))
            .spawn();
        let client = Endpoint::builder(presets::Minimal).bind().await.unwrap();
        let connection = client
            .connect(provider.addr(), iroh_blobs::ALPN)
            .await
            .unwrap();
        (store, router, client, connection)
    }

    #[tokio::test]
    async fn collection_limits_cover_root_and_names() {
        tokio::time::timeout(Duration::from_secs(30), async {
            let (store, router, client, connection) = setup_provider(None).await;
            let child = Hash::new(b"file content need not be downloaded");

            // Empty collections and a name list exactly at its budget work.
            let mut boundary =
                Collection::from_iter([("x".repeat(MAX_COLLECTION_NAME_BYTES), child)]);
            let encoded_size = boundary.to_blobs().next().unwrap().len();
            let limit = Collection::HEADER.len() + 10 + MAX_COLLECTION_NAME_BYTES + 10;
            boundary = Collection::from_iter([(
                "x".repeat(MAX_COLLECTION_NAME_BYTES + limit - encoded_size),
                child,
            )]);
            assert_eq!(boundary.to_blobs().next().unwrap().len(), limit);
            for collection in [
                Collection::default(),
                boundary,
                // The name budget scales with the file count, and is shared:
                // one long path can use another file's unused allowance.
                Collection::from_iter([
                    ("x".repeat(2 * MAX_COLLECTION_NAME_BYTES), child),
                    (String::new(), child),
                ]),
            ] {
                let tag = collection.clone().store(&store).await.unwrap();
                assert_eq!(
                    read_collection(&connection, tag.hash()).await.unwrap(),
                    collection
                );
            }

            // A tiny, valid root must not permit an oversized name list.
            let oversized_names =
                Collection::from_iter([("x".repeat(2 * MAX_COLLECTION_NAME_BYTES), child)])
                    .store(&store)
                    .await
                    .unwrap();
            let error = read_collection(&connection, oversized_names.hash())
                .await
                .unwrap_err();
            assert!(error.to_string().contains("byte limit"), "{error:#}");
            assert!(matches!(error, ReadCollectionError::NotCollection(_)));

            // A forged name count is rejected before allocating its strings.
            let meta = store
                .blobs()
                .add_bytes(postcard::to_stdvec(&(*Collection::HEADER, u64::MAX)).unwrap())
                .await
                .unwrap();
            let root: HashSeq = [meta.hash, child].into_iter().collect();
            let tag = store.blobs().add_bytes(root.into_inner()).await.unwrap();
            let error = read_collection(&connection, tag.hash).await.unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("names and links length mismatch"),
                "{error:#}"
            );

            // Explicit collection reads must also enforce the root limit.
            let oversized_root = store
                .blobs()
                .add_bytes(vec![0; MAX_COLLECTION_ROOT_BYTES as usize + 32])
                .await
                .unwrap();
            let error = read_collection(&connection, oversized_root.hash)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("byte limit"), "{error:#}");
            assert!(matches!(error, ReadCollectionError::NotCollection(_)));
            let failure = classify_collection_error(&connection, oversized_root.hash, error);
            assert_eq!(failure.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(failure.retry, None);

            // A raw blob of a hash sequence's size is no collection.
            let raw = store.blobs().add_bytes(vec![7; 64]).await.unwrap();
            let error = read_collection(&connection, raw.hash).await.unwrap_err();
            assert!(
                matches!(error, ReadCollectionError::NotCollection(_)),
                "{error}"
            );
            // A root the provider cannot send is not taken for a raw blob.
            let error = read_collection(&connection, Hash::new(b"not provided"))
                .await
                .unwrap_err();
            assert!(
                matches!(error, ReadCollectionError::Unreadable(_)),
                "{error}"
            );

            client.close().await;
            router.shutdown().await.unwrap();
        })
        .await
        .expect("collection limit test timed out");
    }

    #[tokio::test]
    async fn a_collection_read_on_a_closed_connection_is_retried() {
        let (store, router, client, connection) = setup_provider(None).await;
        let tag = Collection::default().store(&store).await.unwrap();
        connection.close(0u32.into(), b"gone");
        let error = read_collection(&connection, tag.hash()).await.unwrap_err();
        let failure = classify_collection_error(&connection, tag.hash(), error);
        assert_eq!(failure.status, StatusCode::BAD_GATEWAY);
        assert_eq!(failure.retry, Some(error_page::RETRY_SOON));
        client.close().await;
        router.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn a_probe_tells_a_raw_blob_from_an_unreadable_root() {
        let (store, router, client, connection) = setup_provider(None).await;
        let dht = Dht::builder().no_bootstrap().port(0).build().unwrap();
        let index = AddrIndex::from_udp(UdpClient::attach(dht.clone()).await.unwrap());
        let gateway = Gateway::new(client.clone(), Resolver::new(dht, index));
        let raw = store.blobs().add_bytes(vec![7; 64]).await.unwrap();
        let probe = probe_collection(&gateway, raw.hash, Some(connection.clone()), "raw").await;
        assert_eq!(probe.err(), Some(NoCollection::Raw));
        let missing = Hash::new(b"not provided");
        let probe = probe_collection(&gateway, missing, Some(connection), "missing").await;
        assert_eq!(probe.err(), Some(NoCollection::Unknown));
        client.close().await;
        router.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn a_connection_closed_after_the_root_leaves_the_collection_unreadable() {
        tokio::time::timeout(Duration::from_secs(30), async {
            let (events, mut messages) = EventSender::channel(
                8,
                EventMask {
                    throttle: ThrottleMode::Intercept,
                    ..EventMask::DEFAULT
                },
            );
            let (store, router, client, connection) = setup_provider(Some(events)).await;
            let collection = Collection::from_iter([("a", Hash::new(b"a"))]);
            let tag = collection.store(&store).await.unwrap();
            let hash = tag.hash();
            let read = tokio::spawn({
                let connection = connection.clone();
                async move { read_collection(&connection, hash).await }
            });
            // The provider asks before it sends more than the root.
            let _throttle = loop {
                match messages.recv().await.unwrap() {
                    ProviderMessage::Throttle(throttle) => break throttle,
                    _ => continue,
                }
            };
            while connection.stats().frame_rx.stream == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            connection.close(0u32.into(), b"gone");
            let error = read.await.unwrap().unwrap_err();
            assert!(
                matches!(error, ReadCollectionError::Unreadable(_)),
                "{error}"
            );
            let failure = classify_collection_error(&connection, hash, error);
            assert_eq!(failure.status, StatusCode::BAD_GATEWAY);
            assert_eq!(failure.retry, Some(error_page::RETRY_SOON));
            client.close().await;
            router.shutdown().await.unwrap();
        })
        .await
        .expect("closed connection test timed out");
    }

    #[test]
    fn links_stay_on_the_origin() {
        let root = Root::at("root".into(), String::new(), Caching::Immutable);
        assert_eq!(root.link("a b/"), "/a%20b/");
        // Browsers would read these as `//evil.com/`, another host.
        assert_eq!(root.link("\\evil.com/"), "/%5Cevil.com/");
        assert_eq!(root.link("/evil.com/"), "/.//evil.com/");
        let root = Root::at("root".into(), "/blake3/root".into(), Caching::Immutable);
        assert_eq!(root.link(""), "/blake3/root/");
        assert_eq!(root.link("/evil.com/"), "/blake3/root//evil.com/");
    }

    #[test]
    fn attachment_escapes_parameter_delimiters() {
        // `;` and `=` end a parameter, so an unescaped one makes the extended
        // form unparseable and the browser falls back to the ASCII name.
        let header = attachment("report;v2=final.txt");
        assert_eq!(
            header,
            "attachment; filename=\"report_v2_final.txt\"; \
             filename*=UTF-8''report%3Bv2%3Dfinal.txt"
        );
        assert!(attachment("a b.txt").contains("filename*=UTF-8''a%20b.txt"));
        assert!(attachment("grüße.txt").contains("filename*=UTF-8''gr%C3%BC%C3%9Fe.txt"));
        // Plain names stay readable in both forms.
        assert_eq!(
            attachment("notes-1.txt"),
            "attachment; filename=\"notes-1.txt\"; filename*=UTF-8''notes-1.txt"
        );
    }

    #[test]
    fn canonical_z32_and_loopback_only() {
        let hash = Hash::new(b"hello");
        assert_eq!(parse_hash(&z32::encode(hash.as_bytes())).unwrap(), hash);
        assert!(parse_hash(&hash.to_hex()).is_err());
        assert!(parse_hash(&"0".repeat(52)).is_err());
        let mut alias = z32::encode(&[0; 32]);
        alias.pop();
        alias.push('b');
        assert!(parse_hash(&alias).is_err());
        assert!(validate_listen_addr("127.0.0.1:8080".parse().unwrap()).is_ok());
        assert!(validate_listen_addr("[::1]:8080".parse().unwrap()).is_ok());
        assert!(validate_listen_addr("0.0.0.0:8080".parse().unwrap()).is_err());
    }
}
