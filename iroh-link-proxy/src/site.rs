//! Sites served over iroh, and their Pkarr records.

use http::{Uri, uri::Scheme};
use iroh::EndpointId;
use iroh_proxy_utils::{ALPN, Authority, downstream::EndpointAuthority};
use n0_error::e;
use simple_dns::{
    CLASS, CharacterString, Name, Packet, ResourceRecord,
    rdata::{RData, SVCB, SVCParam},
};

use crate::SiteError;

/// Labels of a site's record below its Pkarr zone.
const SERVICE: &str = "_http._tcp";

/// Port of a site's authority in requests to its endpoint.
const PORT: u16 = 80;

/// Time to live of published records, in seconds.
const TTL: u32 = 300;

/// Key of the SVCB `alpn` parameter, from RFC 9460.
const ALPN_KEY: u16 = 1;

/// A website served over iroh: its Pkarr public key and the endpoint serving it.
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
/// use iroh_link_proxy::Site;
///
/// let site = Site::new([7; 32], SecretKey::generate().public());
/// let packet = site.to_packet()?;
/// assert_eq!(Site::from_packet(&packet, &[7; 32]), Some(site));
/// # Ok::<_, iroh_link_proxy::SiteError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, derive_more::Display)]
#[display("{} at {endpoint}", z32::encode(pkarr_key))]
pub struct Site {
    pkarr_key: [u8; 32],
    endpoint: EndpointId,
}

impl Site {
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
        pkarr_key_authority(&self.pkarr_key)
    }

    /// Returns the site's endpoint with the site's authority.
    pub fn endpoint_authority(&self) -> EndpointAuthority {
        EndpointAuthority::new(self.endpoint, self.authority())
    }

    /// Maps a `Location` from the site onto `base`, the site's root at the client.
    ///
    /// `base` is empty when the site has an origin of its own. Returns `None`
    /// for a location outside the site, to be left as it is.
    pub fn local_location(&self, location: &str, base: &str) -> Option<String> {
        let (location, fragment) = match location.split_once('#') {
            Some((location, fragment)) => (location, Some(fragment)),
            None => (location, None),
        };
        let uri = Uri::try_from(location).ok()?;
        if uri.authority().is_some() {
            let authority = Authority::from_absolute_uri(&uri).ok()?;
            let own = self.authority();
            let is_own = uri.scheme() == Some(&Scheme::HTTP)
                && authority.host.eq_ignore_ascii_case(&own.host)
                && authority.port == own.port;
            if !is_own {
                return None;
            }
        } else if !location.starts_with('/') || location.starts_with("//") {
            return None;
        }
        let mut local = format!("{base}{}", uri.path());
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

    /// Returns a DNS packet publishing the site under its Pkarr key.
    ///
    /// # Errors
    ///
    /// Fails if the record cannot be encoded.
    pub fn to_packet(&self) -> Result<Packet<'static>, SiteError> {
        let owner = format!("{SERVICE}.{}", z32::encode(&self.pkarr_key));
        let owner = Name::new(&owner)
            .map_err(|source| e!(SiteError::Record, source))?
            .into_owned();
        let target = self.endpoint.to_z32();
        let target = Name::new(&target)
            .map_err(|source| e!(SiteError::Record, source))?
            .into_owned();
        let alpn = CharacterString::new(ALPN).map_err(|source| e!(SiteError::Record, source))?;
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
                if svcb.priority == 0 || !offers_proxy(svcb) {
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

/// Returns the authority naming the site of `pkarr_key` at its endpoint.
pub(crate) fn pkarr_key_authority(pkarr_key: &[u8; 32]) -> Authority {
    Authority::new(z32::encode(pkarr_key), PORT)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn site() -> Site {
        Site::new([9; 32], iroh::SecretKey::from_bytes(&[3; 32]).public())
    }

    #[test]
    fn packets_roundtrip() {
        let site = site();
        let bytes = site.to_packet().unwrap().build_bytes_vec().unwrap();
        let packet = Packet::parse(&bytes).unwrap();
        assert_eq!(Site::from_packet(&packet, site.pkarr_key()), Some(site));
        assert_eq!(Site::from_packet(&packet, &[8; 32]), None);
    }

    #[test]
    fn records_without_the_proxy_alpn_are_ignored() {
        let site = site();
        let mut packet = site.to_packet().unwrap();
        let RData::SVCB(svcb) = &mut packet.answers[0].rdata else {
            unreachable!()
        };
        svcb.set_alpn(&[CharacterString::new(b"h2").unwrap()]);
        assert_eq!(Site::from_packet(&packet, site.pkarr_key()), None);
    }

    #[test]
    fn locations_map_into_the_site() {
        let site = site();
        let host = z32::encode(site.pkarr_key());
        for (location, base, expected) in [
            (format!("http://{host}/a"), "", Some("/a")),
            (format!("http://{host}:80"), "/pkarr/k", Some("/pkarr/k/")),
            (format!("http://{host}?x"), "", Some("/?x")),
            ("/a?b".to_owned(), "/pkarr/k", Some("/pkarr/k/a?b")),
            (format!("http://{host}:8080/a"), "", None),
            (format!("http://{host}x/a"), "", None),
            (format!("https://{host}/a"), "", None),
            (
                format!("http://{}/a#top", host.to_uppercase()),
                "",
                Some("/a#top"),
            ),
            ("//example.com/a".to_owned(), "", None),
            ("https://example.com/".to_owned(), "", None),
            ("relative".to_owned(), "", None),
        ] {
            assert_eq!(
                site.local_location(&location, base).as_deref(),
                expected,
                "{location}"
            );
        }
    }
}
