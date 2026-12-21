//! Origins of the sites an endpoint serves.

use std::collections::BTreeMap;

use http::HeaderValue;
use iroh::EndpointId;
use iroh_proxy_utils::{
    Authority, HttpProxyRequest, HttpProxyRequestKind,
    upstream::{Origin, OriginResolver, Rejection, Resolution},
};

use crate::record::{PUBLIC_DOMAIN, pkarr_key_authority};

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
/// authority, and CONNECT tunnels, are refused with 403 Forbidden, so the
/// endpoint cannot be used to reach the rest of its network.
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
    sites: BTreeMap<Authority, Origin>,
}

impl Origins {
    /// Creates the map serving the site of each Pkarr public key from its origin.
    pub fn new(sites: impl IntoIterator<Item = ([u8; 32], Authority)>) -> Self {
        let sites = sites
            .into_iter()
            .map(|(pkarr_key, origin)| (pkarr_key_authority(&pkarr_key), Origin::new(origin)))
            .collect();
        Self { sites }
    }

    /// Sets the `Host` the origins receive.
    pub fn with_host(mut self, host: OriginHost) -> Self {
        for (site, origin) in &mut self.sites {
            let authority = origin.authority().clone();
            let public = HeaderValue::try_from(format!("{}.{PUBLIC_DOMAIN}", site.host));
            *origin = match (host, public) {
                (OriginHost::Public, Ok(public)) => Origin::new(authority).with_host(public),
                _ => Origin::new(authority),
            };
        }
        self
    }
}

impl OriginResolver for Origins {
    async fn resolve<'a>(
        &'a self,
        _remote_id: EndpointId,
        req: &'a HttpProxyRequest,
    ) -> Result<Resolution, Rejection> {
        // A tunnel would pass by the `Host` and `Location` rewriting.
        if matches!(req.kind, HttpProxyRequestKind::Tunnel { .. }) {
            return Err(Rejection::Forbidden);
        }
        let authority = req.kind.authority().map_err(|_| Rejection::BadRequest)?;
        let authority = Authority::new(authority.host.to_ascii_lowercase(), authority.port);
        let origin = self.sites.get(&authority).ok_or(Rejection::Forbidden)?;
        Ok(origin.clone().into())
    }
}
