//! Host names giving each hash, key and endpoint its own browser site.

use axum::{
    extract::{OriginalUri, Request},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header, uri::Authority},
    middleware::Next,
    response::{IntoResponse, Response},
};

use iroh::EndpointId;
use percent_encoding::percent_decode_str;

use crate::{HttpError, has_flag, parse_z32_bytes};

const LOCALHOST: &str = ".localhost";

/// The request headers deciding whether a path answers with a redirect.
pub(crate) const PAGE_LOAD_VARY: HeaderValue =
    HeaderValue::from_static("sec-fetch-mode, sec-fetch-dest");

/// The longest label DNS allows.
const MAX_LABEL: usize = 63;

/// A kind of name, written as a host label prefix and as a path segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A BLAKE3 hash of content.
    Blake3,
    /// A Pkarr public key.
    Pkarr,
    /// An iroh endpoint id, or a site of the endpoint.
    Iroh,
}

impl Kind {
    const ALL: [Self; 3] = [Self::Blake3, Self::Pkarr, Self::Iroh];

    fn as_str(self) -> &'static str {
        match self {
            Self::Blake3 => "blake3",
            Self::Pkarr => "pkarr",
            Self::Iroh => "iroh",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == value)
    }
}

/// Marks a request naming its hash, key or endpoint in its host.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Subdomain;

/// What the host of a request names.
#[derive(Debug, PartialEq, Eq)]
enum Host {
    /// `[<site>.]<kind>-<z32>.localhost`, served at `/<kind>/<label>`.
    Name { kind: Kind, label: String },
    /// A host moved to `to`, such as `<z32>.blake3.localhost` or a name with a trailing dot.
    Moved { to: String },
    /// A malformed name of one of the forms above.
    Invalid,
    /// Any other host, served by path.
    Other,
}

impl Host {
    /// Parses a lowercase host name without a port.
    fn parse(host: &str) -> Self {
        // Browsers give `<host>.` an origin of its own, so a name moves to `<host>`.
        let (host, is_absolute) = match host.strip_suffix('.') {
            Some(host) => (host, true),
            None => (host, false),
        };
        let Some(labels) = host.strip_suffix(LOCALHOST) else {
            return Self::Other;
        };
        let (above, top) = match labels.rsplit_once('.') {
            Some((above, top)) => (Some(above), top),
            None => (None, labels),
        };
        // z-base-32 has no `-`, so the prefix ends at the first one.
        let (kind, id) = match top.split_once('-') {
            Some((prefix, id)) => (Kind::parse(prefix), Some(id)),
            None => (Kind::parse(top), None),
        };
        let Some(kind) = kind else {
            return Self::Other;
        };
        // DNS refuses edge hyphens and long labels, but browsers can send them.
        let is_label = |label: &str| {
            !label.is_empty()
                && label.len() <= MAX_LABEL
                && !label.starts_with('-')
                && !label.ends_with('-')
        };
        if !labels.split('.').all(is_label) {
            return Self::Invalid;
        }
        let Some(id) = id else {
            // The dotted form put all names of a kind in the site `<kind>.localhost`.
            return match above.and_then(|label| host_name(kind, label)) {
                Some(to) => Self::Moved { to },
                None => Self::Invalid,
            };
        };
        // A path spells a site above the key as `<site>-<z32>`.
        let label = match above {
            Some(site) => format!("{site}-{id}"),
            None => id.to_owned(),
        };
        match host_name(kind, &label) {
            // `iroh-<site>-<z32>` parses to the label of `<site>.iroh-<z32>`, but
            // only that host serves it.
            Some(name) if name != host => Self::Invalid,
            Some(_) if is_absolute => Self::Moved {
                to: host.to_owned(),
            },
            Some(_) => Self::Name { kind, label },
            None => Self::Invalid,
        }
    }
}

/// Returns the host name serving `label`, as `/<kind>/<label>` spells it.
fn host_name(kind: Kind, label: &str) -> Option<String> {
    let (site, id) = match kind {
        // Hashes and keys have no sites yet, so their labels are 32 bytes.
        Kind::Blake3 | Kind::Pkarr => {
            parse_z32_bytes(label).ok()?;
            (None, label.to_owned())
        }
        Kind::Iroh => {
            let (site, endpoint) = split_endpoint_label(label)?;
            (site, endpoint.to_z32())
        }
    };
    let host = format!("{}-{id}{LOCALHOST}", kind.as_str());
    Some(match site {
        Some(site) => format!("{site}.{host}"),
        None => host,
    })
}

/// Splits `[<site>-]<z32>`, the label of an endpoint site, into the site and the endpoint id.
pub(crate) fn split_endpoint_label(label: &str) -> Option<(Option<&str>, EndpointId)> {
    // z-base-32 has no `-`, so the endpoint id follows the last one.
    let (site, id) = match label.rsplit_once('-') {
        Some((site, id)) => (Some(site), id),
        None => (None, label),
    };
    let is_site = |site: &str| {
        !site.is_empty()
            && site
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if site.is_some_and(|site| !is_site(site)) {
        return None;
    }
    let endpoint = EndpointId::from_z32(id).ok()?;
    Some((site, endpoint))
}

/// Returns the origin serving `label`, on `port` if one is given.
///
/// `label` is spelled as in the path `/<kind>/<label>`.
pub(crate) fn origin(kind: Kind, label: &str, port: Option<u16>) -> Option<String> {
    let host = host_name(kind, label)?;
    Some(match port {
        Some(port) => format!("http://{host}:{port}"),
        None => format!("http://{host}"),
    })
}

/// Returns the port of `authority`, a `Host` header value.
#[cfg(feature = "proxy")]
pub(crate) fn port(authority: &str) -> Option<u16> {
    authority.parse::<Authority>().ok()?.port_u16()
}

/// Returns the authority a request was sent to.
fn authority(request: &Request) -> Option<Authority> {
    if let Some(authority) = request.uri().authority() {
        return Some(authority.clone());
    }
    request
        .headers()
        .get(header::HOST)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

/// Routes a request by its host name.
///
/// `[<site>.]<kind>-<z32>.localhost` is rewritten to the path serving it. The
/// dotted form and the name with a trailing dot answer GET and HEAD with a 301
/// to that host, and other methods with 405. A malformed name gets 400, and a
/// rewritten target too long for `Uri` gets 414.
pub(crate) async fn rewrite(mut request: Request, next: Next) -> Response {
    let Some(authority) = authority(&request) else {
        return next.run(request).await;
    };
    // Host names are case-insensitive, and z-base-32 is lowercase.
    let host = authority.host().to_ascii_lowercase();
    let path_and_query = request
        .uri()
        .path_and_query()
        .map_or("/", |value| value.as_str());
    let (kind, label) = match Host::parse(&host) {
        Host::Other => return next.run(request).await,
        Host::Invalid => {
            let error = HttpError::new(StatusCode::BAD_REQUEST, "invalid gateway host name");
            return error.into_response();
        }
        Host::Moved { to } => {
            if !is_read(request.method()) {
                return (
                    StatusCode::METHOD_NOT_ALLOWED,
                    [(header::ALLOW, "GET, HEAD")],
                )
                    .into_response();
            }
            let location = match authority.port_u16() {
                Some(port) => format!("http://{to}:{port}{path_and_query}"),
                None => format!("http://{to}{path_and_query}"),
            };
            let response = (
                StatusCode::MOVED_PERMANENTLY,
                [(header::LOCATION, location)],
            );
            return response.into_response();
        }
        Host::Name { kind, label } => (kind.as_str(), label),
    };
    // The bare route serves `/`, since it also detects collections.
    let rest = path_and_query.strip_prefix('/').unwrap_or(path_and_query);
    let rewritten = if rest.is_empty() || rest.starts_with('?') {
        format!("/{kind}/{label}{rest}")
    } else {
        format!("/{kind}/{label}/{rest}")
    };
    // The rewritten target can exceed the length limit of `Uri`. The request
    // must not go on unchanged, since its path can name another hash, key or
    // endpoint.
    let Ok(uri) = rewritten.parse::<Uri>() else {
        let error = HttpError::new(
            StatusCode::URI_TOO_LONG,
            "URI too long for a gateway host name",
        );
        return error.into_response();
    };
    // The outer router records the original URI before this runs, so
    // handlers reading it see the path they were routed by.
    request.extensions_mut().insert(OriginalUri(uri.clone()));
    *request.uri_mut() = uri;
    request.extensions_mut().insert(Subdomain);
    next.run(request).await
}

/// Redirects browser page loads from standard loopback hosts to the name's own origin.
pub(crate) async fn redirect_page_loads(request: Request, next: Next) -> Response {
    if request.extensions().get::<Subdomain>().is_some()
        || !is_read(request.method())
        || !is_page_load(request.headers())
        || has_flag(request.uri().query(), "download")
    {
        return next.run(request).await;
    }
    let Some((kind, rest)) = request
        .uri()
        .path()
        .strip_prefix('/')
        .and_then(|path| path.split_once('/'))
        .and_then(|(kind, rest)| Some((Kind::parse(kind)?, rest)))
    else {
        return next.run(request).await;
    };
    let (label, path) = rest.split_once('/').unwrap_or((rest, ""));
    let Some(authority) = authority(&request) else {
        return next.run(request).await;
    };
    // Subdomains of `localhost` reach only 127.0.0.1 and ::1, so this list
    // must not become `IpAddr::is_loopback`.
    if !matches!(
        authority.host().to_ascii_lowercase().as_str(),
        "localhost" | "localhost." | "127.0.0.1" | "[::1]"
    ) {
        return next.run(request).await;
    }
    let label = match kind {
        Kind::Blake3 => match percent_decode_str(label).decode_utf8() {
            Ok(label) => label,
            Err(_) => return next.run(request).await,
        },
        // On the key's host the flag goes to the site, so the Pkarr page stays on the path.
        Kind::Pkarr if has_flag(request.uri().query(), "debug") => {
            return next.run(request).await;
        }
        Kind::Pkarr => label.into(),
        // An endpoint site has no path form.
        Kind::Iroh => return next.run(request).await,
    };
    let Some(origin) = origin(kind, &label, authority.port_u16()) else {
        return next.run(request).await;
    };
    let mut location = format!("{origin}/{path}");
    if let Some(query) = request.uri().query() {
        location.push('?');
        location.push_str(query);
    }
    let mut response = (
        StatusCode::TEMPORARY_REDIRECT,
        [(header::LOCATION, location)],
    )
        .into_response();
    response.headers_mut().insert(header::VARY, PAGE_LOAD_VARY);
    response
}

fn is_read(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD)
}

/// Returns whether `headers` belong to a browser loading a top-level page.
fn is_page_load(headers: &HeaderMap) -> bool {
    let value = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    value("sec-fetch-mode") == Some("navigate") && value("sec-fetch-dest") == Some("document")
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "5ti57aszf7kaicsncb4wgigkf9bju39kofiz8dthwdujkmz85u8y";

    #[test]
    fn hosts_name_a_kind_by_prefix() {
        let name = |kind, label: &str| Host::Name {
            kind,
            label: label.to_owned(),
        };
        let host = format!("pkarr-{KEY}.localhost");
        assert_eq!(Host::parse(&host), name(Kind::Pkarr, KEY));
        let host = format!("blake3-{KEY}.localhost");
        assert_eq!(Host::parse(&host), name(Kind::Blake3, KEY));
        let host = format!("iroh-{KEY}.localhost");
        assert_eq!(Host::parse(&host), name(Kind::Iroh, KEY));
        let host = format!("my-blog.iroh-{KEY}.localhost");
        let label = format!("my-blog-{KEY}");
        assert_eq!(Host::parse(&host), name(Kind::Iroh, &label));
        assert_eq!(Host::parse("localhost"), Host::Other);
        assert_eq!(Host::parse("127.0.0.1"), Host::Other);
    }

    #[test]
    fn other_localhost_names_are_other() {
        for host in [
            "other.localhost".to_owned(),
            "my-.localhost".to_owned(),
            "-my.localhost".to_owned(),
            "a..b.localhost".to_owned(),
            format!("{}.localhost", "a".repeat(64)),
            format!("{KEY}.other.localhost"),
        ] {
            assert_eq!(Host::parse(&host), Host::Other, "{host}");
        }
    }

    #[test]
    fn names_with_a_trailing_dot_move_to_the_host_without_it() {
        let host = format!("blake3-{KEY}.localhost");
        let moved = Host::Moved { to: host.clone() };
        assert_eq!(Host::parse(&format!("{host}.")), moved);
        assert_eq!(Host::parse(&format!("{KEY}.blake3.localhost.")), moved);
        let blog = format!("blog.iroh-{KEY}.localhost");
        let blog_moved = Host::Moved { to: blog.clone() };
        assert_eq!(Host::parse(&format!("{blog}.")), blog_moved);
        assert_eq!(Host::parse("localhost."), Host::Other);
        assert_eq!(Host::parse("other.localhost."), Host::Other);
        assert_eq!(
            Host::parse(&format!("pkarr-{KEY}x.localhost.")),
            Host::Invalid
        );
    }

    #[test]
    fn malformed_names_are_invalid() {
        for host in [
            format!("pkarr-{KEY}x.localhost"),
            format!("site.pkarr-{KEY}.localhost"),
            format!("site.blake3-{KEY}.localhost"),
            format!("-site.pkarr-{KEY}.localhost"),
            format!("iroh-{KEY}x.localhost"),
            format!("iroh-blog-{KEY}.localhost"),
            format!("a.b.iroh-{KEY}.localhost"),
            format!("my_blog.iroh-{KEY}.localhost"),
            format!("-blog.iroh-{KEY}.localhost"),
            "iroh.localhost".to_owned(),
            format!("{}.pkarr-{KEY}.localhost", "a".repeat(64)),
            format!("a..pkarr-{KEY}.localhost"),
            "pkarr.localhost".to_owned(),
            "pkarr-.localhost".to_owned(),
            "short.blake3.localhost".to_owned(),
            format!("-{KEY}.blake3.localhost"),
        ] {
            assert_eq!(Host::parse(&host), Host::Invalid, "{host}");
        }
    }
}
