//! Host names that give each hash and key its own browser site.

use axum::{
    extract::{OriginalUri, Request},
    http::{StatusCode, Uri, header, uri::Authority},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::{HttpError, parse_z32_bytes};

const LOCALHOST: &str = ".localhost";

/// The longest label DNS allows. Chrome refuses longer ones, Firefox does not.
const MAX_LABEL: usize = 63;

/// A kind of name, written as a host label prefix and as a path segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A BLAKE3 hash of content.
    Blake3,
    /// A Pkarr public key.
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

/// Marks a request naming its hash or key in its host.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Subdomain;

/// What the host of a request names.
#[derive(Debug, PartialEq, Eq)]
enum Host {
    /// `<kind>-<z32>.localhost`, served at `/<kind>/<label>`.
    Name { kind: Kind, label: String },
    /// A dotted form such as `<z32>.blake3.localhost`, moved to `to`.
    Dotted { to: String },
    /// A malformed name of one of the forms above.
    Invalid,
    /// Any other host, served by path.
    Other,
}

impl Host {
    /// Parses a lowercase host name without a port.
    fn parse(host: &str) -> Self {
        let Some(labels) = host.strip_suffix(LOCALHOST) else {
            return Self::Other;
        };
        // Browsers accept edge hyphens and long labels, DNS does not.
        let is_label = |label: &str| {
            !label.is_empty()
                && label.len() <= MAX_LABEL
                && !label.starts_with('-')
                && !label.ends_with('-')
        };
        if !labels.split('.').all(is_label) {
            return Self::Invalid;
        }
        let (above, top) = match labels.rsplit_once('.') {
            Some((above, top)) => (Some(above), top),
            None => (None, labels),
        };
        // All names of a kind shared the site `<kind>.localhost` here.
        if let Some(kind) = Kind::parse(top) {
            return match above.and_then(|label| host_name(kind, label)) {
                Some(to) => Self::Dotted { to },
                None => Self::Invalid,
            };
        }
        // z-base-32 has no `-`, so the prefix ends at the first one.
        let Some((kind, id)) = top
            .split_once('-')
            .and_then(|(prefix, id)| Some((Kind::parse(prefix)?, id)))
        else {
            return Self::Other;
        };
        // A path spells a site above the key as `<site>-<z32>`.
        let label = match above {
            Some(site) => format!("{site}-{id}"),
            None => id.to_owned(),
        };
        match host_name(kind, &label) {
            Some(_) => Self::Name { kind, label },
            None => Self::Invalid,
        }
    }
}

/// Returns the host name serving `label`, as `/<kind>/<label>` spells it.
fn host_name(kind: Kind, label: &str) -> Option<String> {
    // No kind has sites yet, so every label is 32 bytes.
    parse_z32_bytes(label).ok()?;
    Some(format!("{}-{label}{LOCALHOST}", kind.as_str()))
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
/// `<kind>-<z32>.localhost` is rewritten to the path serving it.
/// The dotted forms answer a permanent redirect to it and serve no content.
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
        Host::Dotted { to } => {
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
    if let Ok(uri) = rewritten.parse::<Uri>() {
        // The outer router records the original URI before this runs, so
        // handlers reading it see the path they were routed by.
        request.extensions_mut().insert(OriginalUri(uri.clone()));
        *request.uri_mut() = uri;
        request.extensions_mut().insert(Subdomain);
    }
    next.run(request).await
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
        assert_eq!(Host::parse("localhost"), Host::Other);
        assert_eq!(Host::parse("other.localhost"), Host::Other);
        assert_eq!(Host::parse("127.0.0.1"), Host::Other);
    }

    #[test]
    fn malformed_names_are_invalid() {
        for host in [
            format!("pkarr-{KEY}x.localhost"),
            format!("site.pkarr-{KEY}.localhost"),
            format!("site.blake3-{KEY}.localhost"),
            format!("-site.pkarr-{KEY}.localhost"),
            "pkarr.localhost".to_owned(),
            "short.blake3.localhost".to_owned(),
            "trailing-.localhost".to_owned(),
            format!("{}.localhost", "a".repeat(64)),
        ] {
            assert_eq!(Host::parse(&host), Host::Invalid, "{host}");
        }
    }
}
