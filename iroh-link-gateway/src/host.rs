//! Host names giving each hash and key its own browser site.

use axum::{
    extract::{OriginalUri, Request},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header, uri::Authority},
    middleware::Next,
    response::{IntoResponse, Response},
};

use percent_encoding::percent_decode_str;

use crate::{HttpError, PkarrName, has_flag, parse_z32_bytes};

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
    /// A Pkarr public key, or one of its subdomains.
    Pkarr,
}

impl Kind {
    const ALL: [Self; 2] = [Self::Blake3, Self::Pkarr];

    fn as_str(self) -> &'static str {
        match self {
            Self::Blake3 => "blake3",
            Self::Pkarr => "pkarr",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == value)
    }
}

/// Marks a request on its name's own origin.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OwnOrigin {
    pub(crate) port: Option<u16>,
}

#[derive(Debug, PartialEq, Eq)]
enum Site {
    Blake3(String),
    Pkarr(PkarrName),
}

impl Site {
    fn parse(kind: Kind, label: &str) -> Option<Self> {
        match kind {
            Kind::Blake3 => {
                parse_z32_bytes(label).ok()?;
                Some(Self::Blake3(label.to_owned()))
            }
            Kind::Pkarr => label.parse().ok().map(Self::Pkarr),
        }
    }

    fn host(&self) -> String {
        match self {
            Self::Blake3(hash) => format!("{}-{hash}{LOCALHOST}", Kind::Blake3.as_str()),
            Self::Pkarr(PkarrName { key, subdomain }) => {
                let site = format!("{}-{}{LOCALHOST}", Kind::Pkarr.as_str(), key.to_z32());
                match subdomain {
                    Some(subdomain) => format!("{subdomain}.{site}"),
                    None => site,
                }
            }
        }
    }

    fn route(&self) -> (Kind, std::borrow::Cow<'_, str>) {
        match self {
            Self::Blake3(hash) => (Kind::Blake3, hash.as_str().into()),
            Self::Pkarr(name) => (Kind::Pkarr, name.to_string().into()),
        }
    }
}

/// What the host of a request names.
#[derive(Debug, PartialEq, Eq)]
enum Host {
    /// `[<subdomain>.]<kind>-<z32>.localhost`, served at `/<kind>/<label>`.
    Name(Site),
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
            return match above
                .and_then(|label| Site::parse(kind, label))
                .map(|site| site.host())
            {
                Some(to) => Self::Moved { to },
                None => Self::Invalid,
            };
        };
        // A path spells a subdomain of the key as `<subdomain>-<z32>`.
        let label = match above {
            Some(subdomain) => format!("{subdomain}-{id}"),
            None => id.to_owned(),
        };
        match Site::parse(kind, &label).filter(|site| site.host() == host) {
            Some(_) if is_absolute => Self::Moved {
                to: host.to_owned(),
            },
            Some(site) => Self::Name(site),
            None => Self::Invalid,
        }
    }
}

/// Returns the host serving `name` on the local gateway.
pub fn local_host(name: &PkarrName) -> String {
    Site::Pkarr(*name).host()
}

/// Returns the origin serving `label`, on `port` if one is given.
///
/// `label` is spelled as in the path `/<kind>/<label>`.
pub(crate) fn origin(kind: Kind, label: &str, port: Option<u16>) -> Option<String> {
    let host = Site::parse(kind, label)?.host();
    Some(match port {
        Some(port) => format!("http://{host}:{port}"),
        None => format!("http://{host}"),
    })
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
/// `[<subdomain>.]<kind>-<z32>.localhost` is rewritten to the path serving it.
/// The dotted form and the name with a trailing dot answer GET and HEAD with a
/// 301 to that host, and other methods with 405. A malformed name gets 400,
/// and a rewritten target too long for `Uri` gets 414.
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
    let site = match Host::parse(&host) {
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
        Host::Name(site) => site,
    };
    let (kind, label) = site.route();
    let kind = kind.as_str();
    // The bare route serves `/`, since it also detects collections.
    let rest = path_and_query.strip_prefix('/').unwrap_or(path_and_query);
    let rewritten = if rest.is_empty() || rest.starts_with('?') {
        format!("/{kind}/{label}{rest}")
    } else {
        format!("/{kind}/{label}/{rest}")
    };
    // The rewritten target can exceed the length limit of `Uri`. The request
    // must not go on unchanged, since its path can name another hash, key or
    // subdomain.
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
    request.extensions_mut().insert(OwnOrigin {
        port: authority.port_u16(),
    });
    if let Site::Pkarr(name) = site {
        request.extensions_mut().insert(name);
    }
    next.run(request).await
}

/// Redirects browser page loads from standard loopback hosts to the name's own origin.
pub(crate) async fn redirect_page_loads(request: Request, next: Next) -> Response {
    if request.extensions().get::<OwnOrigin>().is_some()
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
        Kind::Pkarr => label.into(),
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
        let host = format!("pkarr-{KEY}.localhost");
        assert_eq!(
            Host::parse(&host),
            Host::Name(Site::Pkarr(KEY.parse().unwrap()))
        );
        let host = format!("my-blog.pkarr-{KEY}.localhost");
        let label = format!("my-blog-{KEY}");
        assert_eq!(
            Host::parse(&host),
            Host::Name(Site::Pkarr(label.parse().unwrap()))
        );
        let host = format!("blake3-{KEY}.localhost");
        assert_eq!(Host::parse(&host), Host::Name(Site::Blake3(KEY.to_owned())));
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
        let chat = format!("chat.pkarr-{KEY}.localhost");
        let chat_moved = Host::Moved { to: chat.clone() };
        assert_eq!(Host::parse(&format!("{chat}.")), chat_moved);
        assert_eq!(
            Host::parse(&format!("chat-{KEY}.pkarr.localhost.")),
            chat_moved
        );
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
            format!("site.blake3-{KEY}.localhost"),
            format!("a.b.pkarr-{KEY}.localhost"),
            format!("pkarr-chat-{KEY}.localhost"),
            format!("my.pkarr-blog-{KEY}.localhost"),
            format!("-chat.pkarr-{KEY}.localhost"),
            format!("much-too-long.pkarr-{KEY}.localhost"),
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
