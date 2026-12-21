//! Origins of the sites an endpoint serves.

use std::collections::BTreeMap;

use http::{HeaderName, HeaderValue};
use iroh::EndpointId;
use iroh_proxy_utils::{
    Authority, HttpProxyRequest, HttpProxyRequestKind,
    upstream::{Origin, OriginResolver, Rejection, Resolution},
};

use crate::record::{PUBLIC_DOMAIN, site_authority};

const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

/// The `Host` an origin receives with each request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OriginHost {
    /// The origin's own authority, such as `localhost:3000`.
    #[default]
    Origin,
    /// The site's public name, `<pkarr key>.pkarr.net`.
    Public,
}

/// The local origins of the sites an endpoint serves, by Pkarr public key or endpoint id.
///
/// A request for a site is forwarded to its origin, with
/// `X-Forwarded-Host: <pkarr key>.pkarr.net` and `X-Forwarded-Proto: https`
/// for a Pkarr site. Requests for any other authority, and CONNECT tunnels,
/// are refused with 403 Forbidden, so the endpoint cannot be used to reach the
/// rest of its network.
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
    endpoint_sites: BTreeMap<Authority, Origin>,
}

impl Origins {
    /// Creates the map serving the site of each Pkarr public key from its origin.
    pub fn new(sites: impl IntoIterator<Item = ([u8; 32], Authority)>) -> Self {
        let sites = sites
            .into_iter()
            .map(|(key, origin)| {
                let site = site_authority(&key, None);
                let origin = public_origin(&site, origin, OriginHost::default());
                (site, origin)
            })
            .collect();
        Self {
            sites,
            endpoint_sites: BTreeMap::new(),
        }
    }

    /// Adds the site `[<site>.]<endpoint id>`, served from `origin`.
    ///
    /// The site has no public name, so its origin always receives its own `Host`.
    pub fn with_endpoint_site(
        mut self,
        endpoint: EndpointId,
        site: Option<&str>,
        origin: Authority,
    ) -> Self {
        let site = site.map(str::to_ascii_lowercase);
        let name = site_authority(endpoint.as_bytes(), site.as_deref());
        self.endpoint_sites.insert(name, Origin::new(origin));
        self
    }

    /// Sets the `Host` the origins receive.
    pub fn with_host(mut self, host: OriginHost) -> Self {
        for (site, origin) in &mut self.sites {
            *origin = public_origin(site, origin.authority().clone(), host);
        }
        self
    }
}

/// Returns the origin of the Pkarr site `site` at `authority`, with its public URL.
fn public_origin(site: &Authority, authority: Authority, host: OriginHost) -> Origin {
    let origin = Origin::new(authority);
    // A z-base-32 key is always a valid header value.
    let Ok(public) = HeaderValue::try_from(format!("{}.{PUBLIC_DOMAIN}", site.host)) else {
        return origin;
    };
    let origin = origin
        .with_header(X_FORWARDED_HOST, public.clone())
        .with_header(X_FORWARDED_PROTO, HeaderValue::from_static("https"));
    match host {
        OriginHost::Public => origin.with_host(public),
        OriginHost::Origin => origin,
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
        let origin = self.sites.get(&authority);
        let origin = origin
            .or_else(|| self.endpoint_sites.get(&authority))
            .ok_or(Rejection::Forbidden)?;
        Ok(origin.clone().into())
    }
}
