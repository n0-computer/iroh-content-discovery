//! Origins of the sites an endpoint serves.

use std::collections::BTreeMap;

use http::HeaderValue;
use iroh::EndpointId;
use iroh_proxy_utils::{
    Authority, HttpProxyRequest,
    upstream::{OriginResolver, Rejection, Resolution},
};

use crate::record::{pkarr_key_authority, public_host};

/// The `Host` an origin receives with each request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OriginHost {
    /// The origin's own authority, such as `localhost:3000`.
    #[default]
    Origin,
    /// The site's public name, `<pkarr key>.pkarr.net`.
    Public,
}

/// The local origins of the sites an endpoint serves, by Pkarr public key.
///
/// A request for a site is forwarded to its origin. Requests for any other
/// authority are refused with 403 Forbidden, so the endpoint cannot be used to
/// reach the rest of its network.
///
/// # Examples
///
/// ```
/// use iroh_link_proxy::{Authority, OriginHost, Origins, UpstreamProxy};
///
/// let origin = Authority::new("localhost".to_owned(), 3000);
/// let origins = Origins::new([([7; 32], origin)]).with_host(OriginHost::Public);
/// let proxy = UpstreamProxy::new(origins)?;
/// # Ok::<_, n0_error::AnyError>(())
/// ```
#[derive(Debug, Clone, Default)]
pub struct Origins {
    sites: BTreeMap<Authority, SiteOrigin>,
    host: OriginHost,
}

/// A single site's origin and public name.
#[derive(Debug, Clone)]
struct SiteOrigin {
    origin: Authority,
    public_host: String,
}

impl Origins {
    /// Creates the map serving the site of each Pkarr public key from its origin.
    pub fn new(sites: impl IntoIterator<Item = ([u8; 32], Authority)>) -> Self {
        let sites = sites
            .into_iter()
            .map(|(pkarr_key, origin)| {
                let site = SiteOrigin {
                    origin,
                    public_host: public_host(&pkarr_key),
                };
                (pkarr_key_authority(&pkarr_key), site)
            })
            .collect();
        Self {
            sites,
            host: OriginHost::default(),
        }
    }

    /// Sets the `Host` the origins receive.
    pub fn with_host(mut self, host: OriginHost) -> Self {
        self.host = host;
        self
    }
}

impl OriginResolver for Origins {
    async fn resolve<'a>(
        &'a self,
        _remote_id: EndpointId,
        req: &'a HttpProxyRequest,
    ) -> Result<Resolution, Rejection> {
        let authority = req.kind.authority().map_err(|_| Rejection::BadRequest)?;
        let authority = Authority::new(authority.host.to_ascii_lowercase(), authority.port);
        let site = self.sites.get(&authority).ok_or(Rejection::Forbidden)?;
        let origin = site.origin.clone();
        let resolution = match self.host {
            OriginHost::Origin => Resolution::Forward(origin),
            OriginHost::Public => {
                let host = HeaderValue::try_from(site.public_host.as_str())
                    .map_err(|_| Rejection::BadRequest)?;
                Resolution::ForwardWithHost { origin, host }
            }
        };
        Ok(resolution)
    }
}
