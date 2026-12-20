//! Origins of the sites an endpoint serves.

use std::collections::BTreeMap;

use iroh::EndpointId;
use iroh_proxy_utils::{
    Authority, HttpProxyRequest,
    upstream::{Rejection, Resolution, Resolver},
};

use crate::site::pkarr_key_authority;

/// The local origins of the sites an endpoint serves, by Pkarr public key.
///
/// A request for a site is forwarded to its origin. Requests for any other
/// authority are refused with 403 Forbidden, so the endpoint cannot be used to
/// reach the rest of its network.
#[derive(Debug, Clone, Default)]
pub struct Origins(BTreeMap<Authority, Authority>);

impl Origins {
    /// Creates the map serving the site of each Pkarr public key from its origin.
    pub fn new(sites: impl IntoIterator<Item = ([u8; 32], Authority)>) -> Self {
        let sites = sites
            .into_iter()
            .map(|(pkarr_key, origin)| (pkarr_key_authority(&pkarr_key), origin))
            .collect();
        Self(sites)
    }
}

impl Resolver for Origins {
    async fn resolve<'a>(
        &'a self,
        _remote_id: EndpointId,
        req: &'a HttpProxyRequest,
    ) -> Result<Resolution, Rejection> {
        let authority = req.kind.authority().map_err(|_| Rejection::BadRequest)?;
        let authority = Authority::new(authority.host.to_ascii_lowercase(), authority.port);
        self.0
            .get(&authority)
            .cloned()
            .map(Resolution::Forward)
            .ok_or(Rejection::Forbidden)
    }
}
