//! `?debug`: what discovery finds right now, bypassing all caches.
//!
//! For a hash: serving stops at the first provider that passes a probe and
//! remembers what it found. This asks Mainline for peers, looks up every peer
//! in the address index and probes every endpoint found, so the page also
//! shows peers that did not resolve and providers that failed. Providers that
//! links named for the hash are listed and probed first.
//!
//! For a Pkarr key: every answer Mainline returns, the newest record in the
//! zone format the iroh-share GUI edits, and a link to the debug page of the
//! content it points to.
//!
//! Both pages stream: they show what has been found so far while the lookups
//! run, and end with the complete page.
//!
//! `/debug/cache`: the cache's usage, its counters, and the sites it holds
//! blobs for. It lists what the user browsed, so it answers only requests
//! that a browser did not send on behalf of a page.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    convert::Infallible,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4},
    pin::pin,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    body::Body,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use iroh::{Endpoint, EndpointId};
use iroh_blobs::Hash;
use iroh_mainline_endpoint_discovery::{AddrIndexError, SignedRecord, infohash_from_blake3};
use n0_future::{BufferedStreamExt, StreamExt, stream};
use simple_dns::{
    Packet,
    rdata::{RData, SVCB, SVCParam},
};
use tokio::{sync::mpsc, time::Instant};

use crate::{
    Gateway, PAGE_CSS, PkarrName, Private, Site, format_size, html_escape, pkarr_redirect,
};

/// How long to keep collecting answers from Mainline.
const MAINLINE_TIMEOUT: Duration = Duration::from_secs(15);
/// Deadline for one probe, as when serving.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const CONCURRENT_LOOKUPS: usize = 16;
const CONCURRENT_PROBES: usize = 8;
/// Gap between the starts of index lookups.
///
/// TODO: remove once the index servers run n0-mainline 0.7.1 or later, which
/// splits GRO batches (https://github.com/n0-computer/n0-mainline/pull/11).
/// Older Linux servers drop lookups that arrive back to back, since their
/// socket coalesces them into one datagram they cannot parse.
const LOOKUP_SPACING: Duration = Duration::from_millis(20);

/// One index record for a peer, or why there is none.
enum Resolution {
    Record(SignedRecord),
    NotInIndex,
    Failed(AddrIndexError),
}

/// Renders the providers page for `hash`.
pub(crate) async fn providers(gateway: &Gateway, hash: Hash) -> Response {
    let encoded = z32::encode(hash.as_bytes());
    let gateway = gateway.clone();
    streamed_page(
        &format!("Providers of {encoded}"),
        move |mut snapshots| async move {
            if !gateway.0.hints.get(hash).is_empty() {
                snapshots
                    .show(status("Probing providers named by links…"))
                    .await;
            }
            let hinted = hinted_section(&gateway, hash).await;
            let page = providers_section(&gateway, hash, &hinted, &mut snapshots).await;
            snapshots.show(page).await;
        },
    )
}

/// Renders the providers that links named for `hash`, each probed, if there are any.
async fn hinted_section(gateway: &Gateway, hash: Hash) -> String {
    let hinted = gateway.0.hints.get(hash);
    if hinted.is_empty() {
        return String::new();
    }
    let probes: Vec<(EndpointId, Result<Duration, String>)> = stream::iter(hinted)
        .map(|provider| {
            let endpoint = gateway.0.endpoint.clone();
            async move { (provider, probe(&endpoint, hash, provider).await) }
        })
        .buffered_ordered(CONCURRENT_PROBES)
        .collect()
        .await;
    let mut html = format!(
        "<p class=\"meta\">{} providers named by links, asked before Mainline.</p>\n\
         <table>\n<tr><th>Endpoint</th><th class=\"size\">Probe</th></tr>\n",
        probes.len()
    );
    for (provider, probe) in &probes {
        let id = provider.to_string();
        let probe = match probe {
            Ok(latency) => format!("{} ms", latency.as_millis()),
            Err(error) => html_escape(error),
        };
        html.push_str(&format!(
            "<tr><td class=\"hash\"><span title=\"{id}\">{id}</span></td>\
             <td class=\"size\">{probe}</td></tr>\n"
        ));
    }
    html.push_str("</table>\n");
    html
}

/// Renders the Pkarr page for `name`, linking to its content target's debug page.
///
/// It shows the whole packet of the key, with the records of its apps.
///
/// `host` is the request's `Host` header when it came in on a Pkarr
/// subdomain, used to link to the content's debug page on the same port.
pub(crate) async fn pkarr(
    gateway: &Gateway,
    name: &PkarrName,
    encoded: &str,
    host: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let gateway = gateway.clone();
    let key = *name.key.as_bytes();
    let record = name.record_name();
    let encoded = encoded.to_owned();
    let host = host.map(str::to_owned);
    let previous = if from_page(headers) {
        Vec::new()
    } else {
        gateway.0.pkarr.lock().expect("poisoned").previous(name)
    };
    let private = !previous.is_empty();
    let mut response = streamed_page(
        &format!("Pkarr {encoded}"),
        move |mut snapshots| async move {
            let started = Instant::now();
            snapshots
                .show(status("Asking Mainline for the record…"))
                .await;
            let mut items = Vec::new();
            let lookup = async {
                let mut answers = gateway
                    .resolver_now()
                    .ok_or_else(|| crate::NOT_CONNECTED.message.into_owned())?
                    .dht()
                    .get_mutable(&key, None, None)
                    .await
                    .map_err(|error| error.to_string())?;
                while let Some(item) = answers.next().await {
                    items.push(item);
                    snapshots
                        .show({
                            let page = PkarrPage {
                                key: &key,
                                record: &record,
                                host: host.as_deref(),
                                items: &items,
                                previous: &previous,
                            };
                            page.render(None, started.elapsed())
                        })
                        .await;
                }
                Ok::<_, String>(())
            };
            let note = mainline_note(tokio::time::timeout(MAINLINE_TIMEOUT, lookup).await);
            let page = PkarrPage {
                key: &key,
                record: &record,
                host: host.as_deref(),
                items: &items,
                previous: &previous,
            };
            let body = page.render(note.as_deref(), started.elapsed());
            snapshots.show(format!("{body}{}", status("Done."))).await;
        },
    );
    if private {
        // The content served before tells which pages the user opened.
        response.extensions_mut().insert(Private);
    }
    response
}

/// What the Pkarr page shows: the answers Mainline returned for a key.
struct PkarrPage<'a> {
    key: &'a [u8; 32],
    /// The name of the record that the page's name selects.
    record: &'a str,
    /// The request's `Host` header when it came in on a Pkarr subdomain.
    host: Option<&'a str>,
    items: &'a [n0_mainline::MutableItem],
    /// Content this gateway served for the key before the latest, newest first.
    previous: &'a [Hash],
}

impl PkarrPage<'_> {
    /// Renders the answers so far, with `note` saying why the lookup stopped early.
    fn render(&self, note: Option<&str>, elapsed: Duration) -> String {
        let Self {
            key,
            record,
            host,
            items,
            previous,
        } = *self;
        let mut body = format!(
            "<p class=\"meta\">{} answers from Mainline in {:.1} s.</p>\n",
            items.len(),
            elapsed.as_secs_f64(),
        );
        if let Some(note) = note {
            body.push_str(&format!("<p class=\"meta\">{}</p>\n", html_escape(note)));
        }
        // Several sequence numbers mean some nodes still hold an older record.
        let mut answers: BTreeMap<i64, usize> = BTreeMap::new();
        for item in items {
            *answers.entry(item.seq()).or_default() += 1;
        }
        if !answers.is_empty() {
            body.push_str(
                "<table>\n<tr><th>Sequence</th><th class=\"size\">Published</th>\
                 <th class=\"size\">Answers</th></tr>\n",
            );
            for (seq, count) in answers.iter().rev() {
                body.push_str(&format!(
                    "<tr><td>{seq}</td><td class=\"size\">{}</td><td class=\"size\">{count}</td></tr>\n",
                    published(*seq)
                ));
            }
            body.push_str("</table>\n");
        }
        let newest = items
            .iter()
            .filter(|item| item.seq() >= 0 && item.key() == key)
            .max_by_key(|item| item.seq());
        let mut content = None;
        match newest {
            None => body.push_str("<p>No record found.</p>\n"),
            Some(item) => {
                match text(&z32::encode(key), item.value()) {
                    Ok(text) => body.push_str(&format!(
                        "<h2>Record</h2>\n<pre>{}</pre>\n",
                        html_escape(&text)
                    )),
                    Err(error) => body.push_str(&format!(
                        "<p>Cannot show the record: {}</p>\n",
                        html_escape(&error)
                    )),
                }
                content = Packet::parse(item.value())
                    .ok()
                    .and_then(|packet| pkarr_redirect::target(&packet, record))
                    .and_then(|authority| pkarr_redirect::content_hash(&authority));
            }
        }
        // A subdomain request links to the content's own origin on the same
        // port. A path request stays on this origin.
        let port = host.map_or(String::new(), |host| {
            host.rsplit_once(':')
                .map_or(String::new(), |(_, port)| format!(":{port}"))
        });
        let link = |hash: &str| match host {
            Some(_) => format!("http://{hash}.blake3.localhost{port}/?debug"),
            None => format!("/blake3/{hash}/?debug"),
        };
        if let Some(hash) = content {
            let hash = z32::encode(hash.as_bytes());
            body.push_str(&format!(
                "<p><a href=\"{}\">Providers of {hash}</a></p>\n",
                html_escape(&link(&hash))
            ));
        }
        if !previous.is_empty() {
            // Pages loaded before the name moved still get their files from these.
            body.push_str("<h2>Served before</h2>\n<ul>\n");
            for hash in previous {
                let hash = z32::encode(hash.as_bytes());
                body.push_str(&format!(
                    "<li><a href=\"{}\">{hash}</a></li>\n",
                    html_escape(&link(&hash))
                ));
            }
            body.push_str("</ul>\n");
        }
        body
    }
}

/// Describes when a sequence number was published, if it is a timestamp.
///
/// Pkarr publishers use microseconds since the Unix epoch.
fn published(seq: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_micros() as i64);
    // Anything before 2017 is not a microsecond timestamp.
    if seq < 1_500_000_000_000_000 {
        return String::new();
    }
    format!(
        "{} ago",
        format_age((now.saturating_sub(seq) / 1_000_000) as u64)
    )
}

/// Renders every peer Mainline returns for `hash`, with its index records and probes.
///
/// Shows progress while the lookups run. Every snapshot, and the returned
/// page, starts with `prefix`.
async fn providers_section(
    gateway: &Gateway,
    hash: Hash,
    prefix: &str,
    snapshots: &mut Snapshots,
) -> String {
    let started = Instant::now();
    let render = |status_line: Option<&str>,
                  peers: &BTreeSet<SocketAddrV4>,
                  note: Option<&str>,
                  rows: &[(SocketAddrV4, Resolution)],
                  probes: &HashMap<EndpointId, Result<Duration, String>>| {
        let table = render_providers(peers, note, rows, probes, started.elapsed());
        let status_line = status_line.map(status).unwrap_or_default();
        format!("{prefix}{status_line}{table}")
    };
    let no_probes = HashMap::new();
    snapshots
        .show(render(
            Some("Asking Mainline for peers…"),
            &BTreeSet::new(),
            None,
            &[],
            &no_probes,
        ))
        .await;

    let infohash = infohash_from_blake3(&blake3::Hash::from_bytes(*hash.as_bytes()));
    let mut peers = BTreeSet::new();
    let lookup = async {
        let mut batches = gateway
            .resolver_now()
            .ok_or_else(|| crate::NOT_CONNECTED.message.into_owned())?
            .dht()
            .get_peers(infohash.into())
            .await
            .map_err(|error| error.to_string())?;
        while let Some(batch) = batches.next().await {
            peers.extend(batch);
            snapshots
                .show({
                    render(
                        Some("Asking Mainline for peers…"),
                        &peers,
                        None,
                        &[],
                        &no_probes,
                    )
                })
                .await;
        }
        Ok::<_, String>(())
    };
    let note = mainline_note(tokio::time::timeout(MAINLINE_TIMEOUT, lookup).await);
    let note = note.as_deref();

    let mut lookups = Vec::new();
    let mut resolved = pin!(
        stream::iter(peers.iter().copied())
            // TODO: drop with LOOKUP_SPACING.
            .then(|peer| async move {
                tokio::time::sleep(LOOKUP_SPACING).await;
                peer
            })
            .map(|peer| {
                let index = gateway
                    .resolver_now()
                    .map(|resolver| resolver.index().clone());
                async move {
                    // The peers came through a resolver, so there is one.
                    let Some(index) = index else {
                        return Vec::new();
                    };
                    let resolutions = match index.lookup_uncached(peer).await {
                        Ok(records) if records.is_empty() => vec![Resolution::NotInIndex],
                        Ok(records) => records.into_iter().map(Resolution::Record).collect(),
                        Err(error) => vec![Resolution::Failed(error)],
                    };
                    resolutions
                        .into_iter()
                        .map(move |r| (peer, r))
                        .collect::<Vec<_>>()
                }
            })
            .buffered_unordered(CONCURRENT_LOOKUPS)
    );
    while let Some(resolutions) = resolved.next().await {
        lookups.extend(resolutions);
        snapshots
            .show({
                let status_line = "Looking up peers in the address index…";
                render(Some(status_line), &peers, note, &lookups, &no_probes)
            })
            .await;
    }

    let endpoints: BTreeSet<EndpointId> = lookups
        .iter()
        .filter_map(|(_, resolution)| match resolution {
            Resolution::Record(record) => Some(record.endpoint_id),
            _ => None,
        })
        .collect();
    let mut probes = HashMap::new();
    let mut probed = pin!(
        stream::iter(endpoints)
            .map(|provider| {
                let endpoint = gateway.0.endpoint.clone();
                async move { (provider, probe(&endpoint, hash, provider).await) }
            })
            .buffered_unordered(CONCURRENT_PROBES)
    );
    while let Some((provider, result)) = probed.next().await {
        probes.insert(provider, result);
        snapshots
            .show(render(
                Some("Probing endpoints…"),
                &peers,
                note,
                &lookups,
                &probes,
            ))
            .await;
    }
    let page = render(None, &peers, note, &lookups, &probes);
    format!("{page}{}", status("Done."))
}

/// Describes a Mainline lookup that did not run to completion.
fn mainline_note(
    result: Result<Result<(), String>, tokio::time::error::Elapsed>,
) -> Option<String> {
    match result {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(format!("Mainline lookup failed: {error}")),
        Err(_) => Some(format!(
            "Stopped collecting answers after {} s.",
            MAINLINE_TIMEOUT.as_secs()
        )),
    }
}

/// Returns how long `provider` took to serve a verified size for `hash`, or why it did not.
async fn probe(endpoint: &Endpoint, hash: Hash, provider: EndpointId) -> Result<Duration, String> {
    let started = Instant::now();
    let attempt = async {
        let connection = endpoint.connect(provider, iroh_blobs::ALPN).await?;
        crate::verified_size(&connection, hash).await
    };
    match tokio::time::timeout(PROBE_TIMEOUT, attempt).await {
        Ok(Ok(_size)) => Ok(started.elapsed()),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err(format!("timed out after {} s", PROBE_TIMEOUT.as_secs())),
    }
}

/// Renders the peers found so far, with their records and probes.
///
/// Peers whose lookup has not finished, and probes still running, show as
/// pending.
fn render_providers(
    peers: &BTreeSet<SocketAddrV4>,
    peers_note: Option<&str>,
    rows: &[(SocketAddrV4, Resolution)],
    probes: &HashMap<EndpointId, Result<Duration, String>>,
    elapsed: Duration,
) -> String {
    let mut rows: Vec<_> = rows.iter().collect();
    // Working providers first, fastest first, then failed probes, then peers
    // without a record.
    let rank = |resolution: &Resolution| match resolution {
        Resolution::Record(record) => match probes.get(&record.endpoint_id) {
            Some(Ok(latency)) => (0, *latency),
            _ => (1, Duration::ZERO),
        },
        Resolution::NotInIndex => (2, Duration::ZERO),
        Resolution::Failed(_) => (3, Duration::ZERO),
    };
    rows.sort_by(|(a_peer, a), (b_peer, b)| rank(a).cmp(&rank(b)).then(a_peer.cmp(b_peer)));
    let endpoints: BTreeSet<EndpointId> = rows
        .iter()
        .filter_map(|(_, resolution)| match resolution {
            Resolution::Record(record) => Some(record.endpoint_id),
            _ => None,
        })
        .collect();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let mut html = format!(
        "<p class=\"meta\">{} peers from Mainline, {} endpoints, in {:.1} s.</p>\n",
        peers.len(),
        endpoints.len(),
        elapsed.as_secs_f64(),
    );
    if let Some(note) = peers_note {
        html.push_str(&format!("<p class=\"meta\">{}</p>\n", html_escape(note)));
    }
    html.push_str(
        "<table>\n<tr><th>Peer</th><th>Endpoint</th><th class=\"size\">Record age</th>\
         <th class=\"size\">Probe</th></tr>\n",
    );
    for (peer, resolution) in rows.iter().copied() {
        let (endpoint, age, probe) = match resolution {
            Resolution::Record(record) => {
                let id = record.endpoint_id.to_string();
                let age = now.saturating_sub(record.payload.v1().ts);
                let probe = match probes.get(&record.endpoint_id) {
                    Some(Ok(latency)) => format!("{} ms", latency.as_millis()),
                    Some(Err(error)) => html_escape(error),
                    None => "…".into(),
                };
                (
                    format!("<span title=\"{id}\">{id}</span>"),
                    format_age(age),
                    probe,
                )
            }
            Resolution::NotInIndex => ("not in index".into(), String::new(), String::new()),
            Resolution::Failed(error) => (
                html_escape(&format!("index lookup failed: {error}")),
                String::new(),
                String::new(),
            ),
        };
        html.push_str(&format!(
            "<tr><td>{peer}</td><td class=\"hash\">{endpoint}</td>\
             <td class=\"size\">{age}</td><td class=\"size\">{probe}</td></tr>\n"
        ));
    }
    let resolved: BTreeSet<SocketAddrV4> = rows.iter().map(|(peer, _)| *peer).collect();
    for peer in peers.difference(&resolved) {
        html.push_str(&format!(
            "<tr><td>{peer}</td><td class=\"hash\">looking up…</td>\
             <td class=\"size\"></td><td class=\"size\"></td></tr>\n"
        ));
    }
    html.push_str("</table>\n");
    html
}

/// A paragraph saying what a streamed page is doing.
fn status(text: &str) -> String {
    format!("<p class=\"meta\">{}</p>\n", html_escape(text))
}

/// Progress of a streamed page; see [`streamed_page`].
struct Snapshots {
    tx: mpsc::Sender<Bytes>,
    /// Snapshots shown so far, which also numbers their ids.
    count: usize,
}

impl Snapshots {
    /// Shows `content` in place of what the page showed before.
    async fn show(&mut self, content: String) {
        // Hide the previous snapshot by id. A selector like `:last-of-type`
        // cannot do it: Chrome does not match it among children that are
        // still being parsed, so it would hide every snapshot until the end.
        let hide = match self.count.checked_sub(1) {
            Some(previous) => format!("<style>#s{previous} {{ display: none; }}</style>\n"),
            None => String::new(),
        };
        let id = self.count;
        self.count += 1;
        // A failed send means the browser went away, which also stops the
        // work that renders the page; see `streamed_page`.
        let _ = self
            .tx
            .send(Bytes::from(format!(
                "{hide}<section id=\"s{id}\">\n{content}</section>\n"
            )))
            .await;
    }
}

/// Streams a page whose content `work` shows as it goes.
///
/// The head goes out at once. Every snapshot follows in its own `<section>`,
/// together with a style rule that hides the one before, so the page updates
/// in place without scripts, which the sandboxed path routes would not run. The
/// last snapshot `work` shows is the complete page. If the browser goes away,
/// `work` is dropped.
fn streamed_page<F>(title: &str, work: impl FnOnce(Snapshots) -> F) -> Response
where
    F: Future<Output = ()> + Send + 'static,
{
    let title = html_escape(title);
    let head = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<meta charset=\"utf-8\">\n\
         <meta name=\"color-scheme\" content=\"light dark\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title}</title>\n<style>{PAGE_CSS}</style>\n\
         <main class=\"wide\">\n<h1>{title}</h1>\n"
    );
    let (tx, rx) = mpsc::channel(4);
    let closed = tx.clone();
    let work = work(Snapshots { tx, count: 0 });
    tokio::spawn(async move {
        tokio::select! {
            () = work => {}
            () = closed.closed() => {}
        }
    });
    let snapshots = stream::unfold(rx, |mut rx| async move {
        let snapshot = rx.recv().await?;
        Some((snapshot, rx))
    });
    let body = stream::once(Bytes::from(head))
        .chain(snapshots)
        .map(Ok::<_, Infallible>);
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Body::from_stream(body),
    )
        .into_response()
}

/// Returns whether a page sent the request, not the user by typing the URL.
///
/// Any origin may read the gateway's answers, so a page could otherwise
/// learn which sites the user visited.
fn from_page(headers: &HeaderMap) -> bool {
    headers.contains_key(header::ORIGIN)
        || headers
            .get("sec-fetch-site")
            .is_some_and(|site| site.as_bytes() != b"none")
}

/// Renders the cache page.
///
/// A request that a page sent gets 403, see [`from_page`]. The response
/// also has no CORS headers, so a page cannot read it if a client sends
/// neither header.
pub(crate) fn cache(gateway: &Gateway, headers: &HeaderMap) -> Response {
    if from_page(headers) {
        return (StatusCode::FORBIDDEN, "open this page directly").into_response();
    }
    let Some(local) = &gateway.0.local else {
        return (StatusCode::NOT_FOUND, "the gateway has no cache").into_response();
    };
    let cache = local.cache();
    let usage = cache.usage();
    let stats = cache.stats();
    let rows = |rows: &[(&str, String)]| {
        let mut html = String::from("<table>\n");
        for (name, value) in rows {
            html.push_str(&format!(
                "<tr><td>{name}</td><td class=\"size\">{}</td></tr>\n",
                html_escape(value)
            ));
        }
        html.push_str("</table>\n");
        html
    };
    let mut html = String::from("<h2>Usage</h2>\n");
    html.push_str(&rows(&[
        ("cached", format_size(usage.cached)),
        ("limit", format_size(usage.limit)),
        ("tagged", format_size(usage.tagged)),
        ("reclaiming", format_size(usage.reclaiming)),
        ("overhead", format_size(usage.overhead)),
        ("entries", usage.entries.to_string()),
    ]));
    html.push_str("<h2>Counters</h2>\n");
    html.push_str(&rows(&[
        ("hits", stats.hits.to_string()),
        ("hit bytes", format_size(stats.hit_bytes)),
        ("misses", stats.misses.to_string()),
        ("miss bytes", format_size(stats.miss_bytes)),
        ("evicted", stats.evicted.to_string()),
        ("evicted bytes", format_size(stats.evicted_bytes)),
        ("passes for the limit", stats.limit_passes.to_string()),
        ("passes for free disk", stats.disk_passes.to_string()),
        ("refetched", stats.refetched.to_string()),
    ]));
    html.push_str(
        "<h2>Sites</h2>\n<table>\n<tr><th>Site</th><th class=\"size\">Entries</th>\
         <th class=\"size\">Bytes</th><th class=\"size\">Last use</th></tr>\n",
    );
    let now = SystemTime::now();
    for group in cache.groups() {
        let name = html_escape(&group.name);
        let label = match group.name.parse::<Site>() {
            Ok(_) => format!("<a href=\"http://{name}.localhost/\">{name}</a>"),
            Err(_) => name,
        };
        let age = now
            .duration_since(group.last_used)
            .unwrap_or_default()
            .as_secs();
        html.push_str(&format!(
            "<tr><td>{label}</td><td class=\"size\">{}</td><td class=\"size\">{}</td>\
             <td class=\"size\">{} ago</td></tr>\n",
            group.entries,
            format_size(group.bytes),
            format_age(age),
        ));
    }
    html.push_str("</table>\n");
    streamed_page("Cache", move |mut snapshots| async move {
        snapshots.show(html).await;
    })
}

fn format_age(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds} s"),
        60..3600 => format!("{} min", seconds / 60),
        _ => format!("{} h", seconds / 3600),
    }
}

/// Renders a DNS packet as the zone-style lines the iroh-share GUI edits.
///
/// Follows `dns_records::text` in iroh-share, so the records it writes (HTTPS,
/// URI, TXT, A, AAAA) look the same in both. Types simple-dns does not know
/// are shown in the generic RFC 3597 form.
fn text(key: &str, bytes: &[u8]) -> Result<String, String> {
    use std::fmt::Write;
    let packet = Packet::parse(bytes).map_err(|e| e.to_string())?;
    let suffix = format!(".{key}");
    let mut text = String::new();
    for record in &packet.answers {
        let name = record.name.to_string();
        let owner = if name.eq_ignore_ascii_case(key) {
            "@".to_owned()
        } else {
            let cut = name.len().checked_sub(suffix.len());
            match cut.and_then(|cut| Some((name.get(..cut)?, name.get(cut..)?))) {
                Some((label, rest)) if !label.is_empty() && rest.eq_ignore_ascii_case(&suffix) => {
                    label.to_owned()
                }
                _ => return Err("record owner must be within this pkarr name".into()),
            }
        };
        let ttl = record.ttl;
        let (kind, data) = match &record.rdata {
            RData::A(a) => ("A".to_owned(), Ipv4Addr::from(a.address).to_string()),
            RData::AAAA(a) => ("AAAA".to_owned(), Ipv6Addr::from(a.address).to_string()),
            RData::CNAME(cname) => ("CNAME".to_owned(), format!("{}.", cname.0)),
            RData::TXT(txt) => {
                let parts: Vec<_> = txt
                    .iter_raw()
                    .map(|(key, value)| {
                        let mut part = key.to_vec();
                        if let Some(value) = value {
                            part.push(b'=');
                            part.extend_from_slice(value);
                        }
                        quote(&part)
                    })
                    .collect();
                ("TXT".to_owned(), parts.join(" "))
            }
            RData::HTTPS(https) => ("HTTPS".to_owned(), svcb(&https.0)),
            RData::SVCB(svcb_data) => ("SVCB".to_owned(), svcb(svcb_data)),
            // URI (RFC 7553), unknown to simple-dns: priority, weight, target.
            RData::NULL(256, uri) => {
                let (header, target) = uri
                    .get_data()
                    .split_first_chunk::<4>()
                    .ok_or("URI record is too short")?;
                let priority = u16::from_be_bytes([header[0], header[1]]);
                let weight = u16::from_be_bytes([header[2], header[3]]);
                (
                    "URI".to_owned(),
                    format!("{priority} {weight} {}", quote(target)),
                )
            }
            RData::NULL(code, data) => {
                let data = data.get_data();
                let hex: String = data.iter().map(|byte| format!("{byte:02x}")).collect();
                (format!("TYPE{code}"), format!("\\# {} {hex}", data.len()))
            }
            other => {
                writeln!(
                    text,
                    "; {owner} {ttl} IN {:?} (not shown)",
                    other.type_code()
                )
                .expect("writing to a String");
                continue;
            }
        };
        writeln!(text, "{owner} {ttl} IN {kind} {data}").expect("writing to a String");
    }
    Ok(text)
}

/// Renders SVCB or HTTPS data as `priority target. key=value ...`.
fn svcb(svcb: &SVCB<'_>) -> String {
    let join = |items: Vec<String>| items.join(",");
    let mut out = format!("{} {}.", svcb.priority, svcb.target);
    for param in svcb.iter_params() {
        out.push(' ');
        out.push_str(&match param {
            SVCParam::Port(port) => format!("port={port}"),
            SVCParam::Alpn(ids) => format!(
                "alpn={}",
                join(ids.iter().map(ToString::to_string).collect())
            ),
            SVCParam::NoDefaultAlpn => "no-default-alpn".to_owned(),
            SVCParam::Mandatory(keys) => {
                format!(
                    "mandatory={}",
                    join(keys.iter().map(|key| format!("key{key}")).collect())
                )
            }
            SVCParam::Ipv4Hint(ips) => format!(
                "ipv4hint={}",
                join(
                    ips.iter()
                        .map(|ip| Ipv4Addr::from(*ip).to_string())
                        .collect()
                )
            ),
            SVCParam::Ipv6Hint(ips) => format!(
                "ipv6hint={}",
                join(
                    ips.iter()
                        .map(|ip| Ipv6Addr::from(*ip).to_string())
                        .collect()
                )
            ),
            other => format!("key{}", other.key_code()),
        });
    }
    out
}

/// Quotes a character string, escaping what the zone parser would interpret.
fn quote(bytes: &[u8]) -> String {
    let mut quoted = String::from('"');
    for &byte in bytes {
        match byte {
            b'"' | b'\\' => {
                quoted.push('\\');
                quoted.push(byte.into());
            }
            0x20..=0x7e => quoted.push(byte.into()),
            _ => quoted.push_str(&format!("\\{byte:03}")),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use simple_dns::{
        CLASS, Name as DnsName, ResourceRecord,
        rdata::{A, HTTPS, NULL, RData as DnsRData, TXT},
    };

    use super::*;

    const KEY: &str = "5ti57aszf7kaicsncb4wgigkf9bju39kofiz8dthwdujkmz85u8y";

    #[test]
    fn records_render_like_the_iroh_share_gui() {
        let apex = DnsName::new_unchecked(KEY);
        let uri_owner = format!("_https._tcp.{KEY}");
        let mut with_port = SVCB::new(1, DnsName::new_unchecked("example.com"));
        with_port.set_port(8443);
        let mut uri = 0u16.to_be_bytes().to_vec();
        uri.extend(0u16.to_be_bytes());
        uri.extend(b"https://example.com/a?b");
        let mut packet = Packet::new_reply(0);
        packet.answers = vec![
            ResourceRecord::new(
                apex.clone(),
                CLASS::IN,
                300,
                DnsRData::HTTPS(HTTPS(SVCB::new(0, DnsName::new_unchecked("example.com")))),
            ),
            ResourceRecord::new(apex, CLASS::IN, 300, DnsRData::HTTPS(HTTPS(with_port))),
            ResourceRecord::new(
                DnsName::new_unchecked(&uri_owner),
                CLASS::IN,
                300,
                DnsRData::NULL(256, NULL::new(&uri).unwrap()),
            ),
        ];
        packet.answers.push(ResourceRecord::new(
            DnsName::new_unchecked(KEY),
            CLASS::IN,
            300,
            DnsRData::A(A {
                address: u32::from(Ipv4Addr::new(192, 0, 2, 1)),
            }),
        ));
        packet.answers.push(ResourceRecord::new(
            DnsName::new_unchecked(KEY),
            CLASS::IN,
            300,
            DnsRData::TXT(TXT::new().with_string("hello \"world\"").unwrap()),
        ));
        let bytes = packet.build_bytes_vec().unwrap();
        assert_eq!(
            text(KEY, &bytes).unwrap(),
            "@ 300 IN HTTPS 0 example.com.\n\
             @ 300 IN HTTPS 1 example.com. port=8443\n\
             _https._tcp 300 IN URI 0 0 \"https://example.com/a?b\"\n\
             @ 300 IN A 192.0.2.1\n\
             @ 300 IN TXT \"hello \\\"world\\\"\"\n"
        );
    }
}
