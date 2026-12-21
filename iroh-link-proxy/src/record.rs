//! Pkarr records naming websites served over iroh.

use http::Uri;
use iroh::EndpointId;
use iroh_proxy_utils::{ALPN, Authority};
use n0_error::e;
use simple_dns::{
    CLASS, CharacterString, Name, Packet, ResourceRecord,
    rdata::{RData, SVCB, SVCParam},
};

use crate::ProxyRecordError;

/// Labels of a site's record below its Pkarr zone.
const SERVICE: &str = "_http._tcp";

/// Port of a site's authority in requests to its endpoint.
const PORT: u16 = 80;

/// Time to live of published records, in seconds.
const TTL: u32 = 300;

/// Key of the SVCB `alpn` parameter, from RFC 9460.
const ALPN_KEY: u16 = 1;

/// Domain below which a Pkarr key names its site on the web.
pub(crate) const PUBLIC_DOMAIN: &str = "pkarr.net";

/// The Pkarr public key of a website and the endpoint serving it over iroh.
///
/// A Pkarr record publishes a site as
/// `_http._tcp SVCB 1 <endpoint>. alpn=iroh-http-proxy/1 mandatory=alpn`, with
/// the endpoint id in z-base-32. Requests reach the endpoint as
/// `http://<pkarr key>/<path>`, and the endpoint maps the key to its local
/// origin.
///
/// # Examples
///
/// ```
/// use iroh::SecretKey;
/// use iroh_link_proxy::ProxyRecord;
///
/// let record = ProxyRecord::new([7; 32], SecretKey::generate().public());
/// let packet = record.to_packet()?;
/// assert_eq!(ProxyRecord::from_packet(&packet, &[7; 32]), Some(record));
/// # Ok::<_, iroh_link_proxy::ProxyRecordError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, derive_more::Display)]
#[display("{} at {endpoint}", z32::encode(pkarr_key))]
pub struct ProxyRecord {
    pkarr_key: [u8; 32],
    endpoint: EndpointId,
}

impl ProxyRecord {
    /// Creates the site named by the Pkarr public key `pkarr_key`, served by `endpoint`.
    pub fn new(pkarr_key: [u8; 32], endpoint: EndpointId) -> Self {
        Self {
            pkarr_key,
            endpoint,
        }
    }

    /// Returns the Pkarr public key naming the site.
    pub fn pkarr_key(&self) -> &[u8; 32] {
        &self.pkarr_key
    }

    /// Returns the endpoint serving the site.
    pub fn endpoint(&self) -> EndpointId {
        self.endpoint
    }

    /// Returns the authority naming the site at its endpoint.
    pub fn authority(&self) -> Authority {
        site_authority(&self.pkarr_key, None)
    }

    /// Returns the site's public name, `<pkarr key>.pkarr.net`.
    pub fn public_host(&self) -> String {
        format!("{}.{PUBLIC_DOMAIN}", z32::encode(&self.pkarr_key))
    }

    /// Returns the site's endpoint with the site's authority.
    #[cfg(feature = "downstream")]
    pub fn endpoint_authority(&self) -> iroh_proxy_utils::downstream::EndpointAuthority {
        iroh_proxy_utils::downstream::EndpointAuthority::new(self.endpoint, self.authority())
    }

    /// Returns a DNS packet publishing the site under its Pkarr key.
    ///
    /// # Errors
    ///
    /// Fails if the record cannot be encoded.
    pub fn to_packet(&self) -> Result<Packet<'static>, ProxyRecordError> {
        let owner = format!("{SERVICE}.{}", z32::encode(&self.pkarr_key));
        let owner = Name::new(&owner)
            .map_err(|source| e!(ProxyRecordError::Record, source))?
            .into_owned();
        let target = self.endpoint.to_z32();
        let target = Name::new(&target)
            .map_err(|source| e!(ProxyRecordError::Record, source))?
            .into_owned();
        let alpn =
            CharacterString::new(ALPN).map_err(|source| e!(ProxyRecordError::Record, source))?;
        let mut svcb = SVCB::new(1, target);
        svcb.set_mandatory([ALPN_KEY].into_iter());
        svcb.set_alpn(&[alpn]);
        let mut packet = Packet::new_reply(0);
        packet.answers.push(ResourceRecord::new(
            owner,
            CLASS::IN,
            TTL,
            RData::SVCB(svcb.into_owned()),
        ));
        Ok(packet)
    }

    /// Returns the site a Pkarr packet for `pkarr_key` publishes, if any.
    ///
    /// Picks the service-mode record of the lowest priority offering the proxy ALPN.
    pub fn from_packet(packet: &Packet<'_>, pkarr_key: &[u8; 32]) -> Option<Self> {
        let owner = format!("{SERVICE}.{}", z32::encode(pkarr_key));
        packet
            .answers
            .iter()
            .filter(|record| {
                record.class == CLASS::IN && record.name.to_string().eq_ignore_ascii_case(&owner)
            })
            .filter_map(|record| {
                let RData::SVCB(svcb) = &record.rdata else {
                    return None;
                };
                if svcb.priority == 0 || !offers_proxy(svcb) || !has_only_alpn_mandatory(svcb) {
                    return None;
                }
                let target = svcb.target.to_string();
                let target = target.trim_end_matches('.').to_ascii_lowercase();
                let endpoint = EndpointId::from_z32(&target).ok()?;
                Some((svcb.priority, endpoint))
            })
            .min_by_key(|(priority, _)| *priority)
            .map(|(_, endpoint)| Self::new(*pkarr_key, endpoint))
    }
}

/// Returns the authority naming the site `[<site>.]<key>` at the endpoint serving it.
///
/// `key` is a Pkarr public key or an endpoint id.
pub fn site_authority(key: &[u8; 32], site: Option<&str>) -> Authority {
    let key = z32::encode(key);
    let host = match site {
        Some(site) => format!("{site}.{key}"),
        None => key,
    };
    Authority::new(host, PORT)
}

/// Maps a `Location` from `site` to a path on the site's origin at the client.
///
/// Both `http://<site>` and the site's `public_host` over `http` or `https`
/// count as the site. Returns `None` for a location outside the site, to be
/// left as it is.
pub fn rewrite_location(
    site: &Authority,
    public_host: Option<&str>,
    location: &str,
) -> Option<String> {
    let (location, fragment) = match location.split_once('#') {
        Some((location, fragment)) => (location, Some(fragment)),
        None => (location, None),
    };
    let uri = Uri::try_from(location).ok()?;
    if uri.authority().is_some() {
        let authority = Authority::from_absolute_uri(&uri).ok()?;
        let is_site = authority.host.eq_ignore_ascii_case(&site.host);
        let is_public = public_host.is_some_and(|host| authority.host.eq_ignore_ascii_case(host));
        let is_own = match (uri.scheme_str(), authority.port) {
            (Some("http"), PORT) => is_site || is_public,
            (Some("https"), 443) => is_public,
            _ => false,
        };
        if !is_own {
            return None;
        }
    } else if !location.starts_with('/') || location.starts_with("//") {
        return None;
    }
    let mut local = uri.path().to_owned();
    if let Some(query) = uri.query() {
        local.push('?');
        local.push_str(query);
    }
    if let Some(fragment) = fragment {
        local.push('#');
        local.push_str(fragment);
    }
    Some(local)
}

/// Returns whether `svcb` lists the proxy ALPN.
fn offers_proxy(svcb: &SVCB<'_>) -> bool {
    svcb.iter_params().any(|param| match param {
        SVCParam::Alpn(ids) => ids
            .iter()
            .any(|id| String::try_from(id.clone()).is_ok_and(|id| id.as_bytes() == ALPN)),
        _ => false,
    })
}

/// Returns whether `alpn` is the only key `svcb` makes mandatory, per RFC 9460 Section 8.
fn has_only_alpn_mandatory(svcb: &SVCB<'_>) -> bool {
    svcb.iter_params().all(|param| match param {
        SVCParam::Mandatory(keys) => keys.iter().all(|key| *key == ALPN_KEY),
        _ => true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> ProxyRecord {
        ProxyRecord::new([9; 32], iroh::SecretKey::from_bytes(&[3; 32]).public())
    }

    #[test]
    fn packets_roundtrip() {
        let record = record();
        let bytes = record.to_packet().unwrap().build_bytes_vec().unwrap();
        let packet = Packet::parse(&bytes).unwrap();
        assert_eq!(
            ProxyRecord::from_packet(&packet, record.pkarr_key()),
            Some(record)
        );
        assert_eq!(ProxyRecord::from_packet(&packet, &[8; 32]), None);
    }

    #[test]
    fn records_without_the_proxy_alpn_are_ignored() {
        let record = record();
        let mut packet = record.to_packet().unwrap();
        let RData::SVCB(svcb) = &mut packet.answers[0].rdata else {
            unreachable!()
        };
        svcb.set_alpn(&[CharacterString::new(b"h2").unwrap()]);
        assert_eq!(ProxyRecord::from_packet(&packet, record.pkarr_key()), None);
    }

    #[test]
    fn records_with_unknown_mandatory_keys_are_ignored() {
        let record = record();
        let mut packet = record.to_packet().unwrap();
        let RData::SVCB(svcb) = &mut packet.answers[0].rdata else {
            unreachable!()
        };
        svcb.set_mandatory([ALPN_KEY, 3].into_iter());
        assert_eq!(ProxyRecord::from_packet(&packet, record.pkarr_key()), None);
    }

    #[test]
    fn locations_are_rewritten_into_the_site() {
        let record = record();
        let host = z32::encode(record.pkarr_key());
        for (location, expected) in [
            (format!("http://{host}/a"), Some("/a")),
            (format!("http://{host}:80"), Some("/")),
            (format!("http://{host}?x"), Some("/?x")),
            ("/a?b".to_owned(), Some("/a?b")),
            (format!("http://{host}:8080/a"), None),
            (format!("http://{host}x/a"), None),
            (format!("https://{host}/a"), None),
            (format!("http://{host}.pkarr.net/a"), Some("/a")),
            (format!("https://{host}.PKARR.net:443/a?b"), Some("/a?b")),
            (format!("https://{host}.pkarr.net:8443/a"), None),
            (format!("https://x{host}.pkarr.net/a"), None),
            (
                format!("http://{}/a#top", host.to_uppercase()),
                Some("/a#top"),
            ),
            ("//example.com/a".to_owned(), None),
            ("https://example.com/".to_owned(), None),
            ("relative".to_owned(), None),
        ] {
            let public_host = record.public_host();
            let rewritten = rewrite_location(&record.authority(), Some(&public_host), &location);
            assert_eq!(rewritten.as_deref(), expected, "{location}");
        }
        let public = format!("https://{}/a", record.public_host());
        assert_eq!(rewrite_location(&record.authority(), None, &public), None);
    }
}
