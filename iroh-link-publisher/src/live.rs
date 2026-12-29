//! Live sites: requests come over iroh and are answered from a folder or a local server.

use std::{
    collections::HashMap,
    io::SeekFrom,
    net::Ipv4Addr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use iroh::{
    EndpointId,
    endpoint::Connection,
    protocol::{AcceptError, ProtocolHandler},
};
use iroh_link_proxy::{Authority, OriginHost, Origins, UpstreamProxy};
use n0_error::{Result, StdResultExt};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt},
    net::TcpListener,
    sync::Semaphore,
};
use tokio_util::{io::ReaderStream, sync::CancellationToken};
use tracing::warn;

use crate::files::{self, Found};

/// How many visitors' connections the endpoint holds at a time.
const MAX_CONNECTIONS: usize = 512;
/// How many connections one visitor may hold. A gateway opens one.
const PER_VISITOR: usize = 2;
/// How the endpoint closes a connection over a limit.
const BUSY: (u32, &[u8]) = (1, b"busy");
/// How long a request's body may pause. No request to a folder needs one.
const BODY_PAUSE: Duration = Duration::from_secs(10);
/// The browser may keep an answer, but asks each time whether it is still current.
const ASK_EACH_TIME: HeaderValue = HeaderValue::from_static("no-cache");
const NO_SNIFF: HeaderValue = HeaderValue::from_static("nosniff");
const BYTES: HeaderValue = HeaderValue::from_static("bytes");

/// Serves the folder `root` on a loopback port until `stop`, and returns the port's address.
pub(crate) async fn serve_folder(root: PathBuf, stop: CancellationToken) -> Result<Authority> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.anyerr()?;
    let port = listener.local_addr().anyerr()?.port();
    let app = Router::new().fallback(answer).with_state(Arc::new(root));
    tokio::spawn(async move {
        let served = axum::serve(listener, app).with_graceful_shutdown(stop.cancelled_owned());
        if let Err(err) = served.await {
            warn!(%err, "the HTTP server of a folder stopped");
        }
    });
    Ok(Authority::new(Ipv4Addr::LOCALHOST.to_string(), port))
}

/// Answers a request from the folder.
async fn answer(State(root): State<Arc<PathBuf>>, request: Request) -> Response {
    let is_head = match *request.method() {
        Method::GET => false,
        Method::HEAD => true,
        _ => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
    };
    let path = request.uri().path();
    let file = match files::resolve(&root, path) {
        Some(Found::File(file)) => file,
        Some(Found::Folder) => {
            let query = request
                .uri()
                .query()
                .map(|q| format!("?{q}"))
                .unwrap_or_default();
            let location = format!("{path}/{query}");
            return (
                StatusCode::PERMANENT_REDIRECT,
                [(header::LOCATION, location)],
            )
                .into_response();
        }
        None => return StatusCode::NOT_FOUND.into_response(),
    };
    match send_file(file, request.headers(), is_head).await {
        Ok(response) => response,
        Err(err) => {
            warn!(%err, "cannot read a file of a site");
            StatusCode::NOT_FOUND.into_response()
        }
    }
}

/// Returns the file at `path`, or the one range of it that `headers` ask for.
async fn send_file(path: PathBuf, headers: &HeaderMap, is_head: bool) -> std::io::Result<Response> {
    let mut file = tokio::fs::File::open(&path).await?;
    let len = file.metadata().await?.len();
    let mime = mime_guess::from_path(&path).first_or_octet_stream();
    let mut response = Response::builder()
        .header(header::CONTENT_TYPE, mime.as_ref())
        .header(header::CACHE_CONTROL, ASK_EACH_TIME)
        .header(header::X_CONTENT_TYPE_OPTIONS, NO_SNIFF)
        .header(header::ACCEPT_RANGES, BYTES);
    let asked = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let (start, count) = match asked.map(|value| parse_range(value, len)) {
        None | Some(Range::Whole) => (0, len),
        Some(Range::Part { start, end }) => {
            let range = format!("bytes {start}-{end}/{len}");
            response = response
                .status(StatusCode::PARTIAL_CONTENT)
                .header(header::CONTENT_RANGE, range);
            (start, end - start + 1)
        }
        Some(Range::Unsatisfiable) => {
            let response = response
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{len}"))
                .body(Body::empty());
            return Ok(response.unwrap_or_default());
        }
    };
    response = response.header(header::CONTENT_LENGTH, count);
    let body = match is_head {
        true => Body::empty(),
        false => {
            file.seek(SeekFrom::Start(start)).await?;
            Body::from_stream(ReaderStream::new(file.take(count)))
        }
    };
    Ok(response.body(body).unwrap_or_default())
}

/// The part of a file a `Range` header asks for.
#[derive(Debug, PartialEq, Eq)]
enum Range {
    /// The header asks for something else than one byte range, so the whole file goes.
    Whole,
    /// Bytes `start` to `end`, both included.
    Part { start: u64, end: u64 },
    /// The range lies beyond the end of the file.
    Unsatisfiable,
}

/// Parses a `Range` header with a single byte range, for a file of `len` bytes.
fn parse_range(value: &str, len: u64) -> Range {
    let Some(spec) = value.trim().strip_prefix("bytes=") else {
        return Range::Whole;
    };
    let Some((first, last)) = spec.trim().split_once('-') else {
        return Range::Whole;
    };
    if spec.contains(',') {
        return Range::Whole;
    }
    let (first, last) = (first.trim(), last.trim());
    let (start, end) = match (first.parse::<u64>(), last.parse::<u64>()) {
        (Ok(start), Ok(end)) if start <= end => (start, end.min(len.saturating_sub(1))),
        (Ok(start), Err(_)) if last.is_empty() => (start, len.saturating_sub(1)),
        (Err(_), Ok(suffix)) if first.is_empty() && suffix > 0 => {
            (len.saturating_sub(suffix), len.saturating_sub(1))
        }
        _ => return Range::Whole,
    };
    match start < len {
        true => Range::Part { start, end },
        false => Range::Unsatisfiable,
    }
}

/// Returns the proxy that forwards each site's requests to its origin.
///
/// Requests for any other site are refused, so nothing else on this machine can be reached.
pub(crate) fn proxy(sites: impl IntoIterator<Item = ([u8; 32], Authority)>) -> Result<Limited> {
    // The public name tells an origin server which site is asked for.
    let origins = Origins::new(sites).with_host(OriginHost::Public);
    let proxy = UpstreamProxy::new(origins)?.with_request_body_timeout(Some(BODY_PAUSE));
    Ok(Limited {
        proxy,
        places: Semaphore::new(MAX_CONNECTIONS),
        visitors: Mutex::default(),
    })
}

/// The proxy with at most [`MAX_CONNECTIONS`] connections, [`PER_VISITOR`] from one endpoint.
#[derive(Debug)]
pub(crate) struct Limited {
    proxy: UpstreamProxy,
    places: Semaphore,
    /// A mark for each visitor, which each of its connections holds.
    visitors: Mutex<HashMap<EndpointId, Arc<()>>>,
}

impl Limited {
    /// Returns the mark of `visitor`, unless it holds all its connections.
    fn enter(&self, visitor: EndpointId) -> Option<Arc<()>> {
        let mut visitors = self.visitors.lock().unwrap_or_else(|e| e.into_inner());
        visitors.retain(|_, mark| Arc::strong_count(mark) > 1);
        let mark = visitors.entry(visitor).or_default();
        (Arc::strong_count(mark) <= PER_VISITOR).then(|| mark.clone())
    }
}

impl ProtocolHandler for Limited {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let place = self.places.try_acquire().ok();
        let place = place.zip(self.enter(connection.remote_id()));
        let Some(_place) = place else {
            connection.close(BUSY.0.into(), BUSY.1);
            return Ok(());
        };
        self.proxy.accept(connection).await
    }

    async fn shutdown(&self) {
        self.proxy.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_parse() {
        let part = |start, end| Range::Part { start, end };
        assert_eq!(parse_range("bytes=0-9", 100), part(0, 9));
        assert_eq!(parse_range("bytes=90-", 100), part(90, 99));
        assert_eq!(parse_range("bytes=-10", 100), part(90, 99));
        assert_eq!(parse_range("bytes=-500", 100), part(0, 99));
        assert_eq!(parse_range("bytes=50-500", 100), part(50, 99));
        assert_eq!(parse_range("bytes=100-", 100), Range::Unsatisfiable);
        assert_eq!(parse_range("bytes=0-1,5-6", 100), Range::Whole);
        assert_eq!(parse_range("bytes=9-0", 100), Range::Whole);
        assert_eq!(parse_range("items=0-9", 100), Range::Whole);
        assert_eq!(parse_range("bytes=-0", 100), Range::Whole);
    }

    #[tokio::test]
    async fn a_folder_is_served_with_ranges() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("index.html"), "<p>hello</p>").unwrap();
        std::fs::write(dir.path().join("site.key"), "secret").unwrap();
        let stop = CancellationToken::new();
        let origin = serve_folder(dir.path().to_path_buf(), stop.clone())
            .await
            .unwrap();
        let get = |path: &'static str, range: Option<&'static str>| {
            let origin = origin.clone();
            async move { fetch(&origin, path, range).await }
        };
        let (status, head, body) = get("/", None).await;
        assert_eq!(status, 200);
        assert!(head.contains("content-type: text/html"), "{head}");
        assert_eq!(body, "<p>hello</p>");
        let (status, head, body) = get("/index.html", Some("bytes=3-7")).await;
        assert_eq!(status, 206);
        assert!(head.contains("content-range: bytes 3-7/12"), "{head}");
        assert_eq!(body, "hello");
        assert_eq!(get("/site.key", None).await.0, 404);
        std::fs::create_dir(dir.path().join("docs")).unwrap();
        std::fs::write(dir.path().join("docs/index.html"), "docs").unwrap();
        let (status, head, _) = get("/docs?x=1", None).await;
        assert_eq!(status, 308);
        assert!(head.contains("location: /docs/?x=1"), "{head}");
        assert_eq!(get("/docs/", None).await.2, "docs");
        assert_eq!(get("/../etc/passwd", None).await.0, 404);
        std::fs::write(dir.path().join("index.html"), "new").unwrap();
        assert_eq!(get("/", None).await.2, "new");
        stop.cancel();
    }

    /// Sends one HTTP/1.1 request and returns the status, the lowercase head and the body.
    async fn fetch(origin: &Authority, path: &str, range: Option<&str>) -> (u16, String, String) {
        use tokio::io::AsyncWriteExt;
        let mut stream = tokio::net::TcpStream::connect((origin.host.as_str(), origin.port))
            .await
            .unwrap();
        let range = range.map(|r| format!("Range: {r}\r\n")).unwrap_or_default();
        let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\n{range}Connection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        let status = head[9..12].parse().unwrap();
        (status, head.to_ascii_lowercase(), body.to_owned())
    }
}
