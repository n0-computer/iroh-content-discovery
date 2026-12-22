//! Websites served over iroh, named by SVCB records in Pkarr packets.

mod error;
#[cfg(feature = "upstream")]
mod origins;
mod record;

#[cfg(feature = "downstream")]
pub use iroh_proxy_utils::downstream::{DownstreamProxy, EndpointAuthority, PoolOpts, ProxyError};
#[cfg(feature = "upstream")]
pub use iroh_proxy_utils::upstream::UpstreamProxy;
pub use iroh_proxy_utils::{ALPN, Authority, DOWNSTREAM_PROXY_NAME, UPSTREAM_PROXY_NAME};

#[cfg(feature = "upstream")]
pub use self::origins::{OriginHost, Origins};
pub use self::{
    error::ProxyRecordError,
    record::{ProxyRecord, site_authority},
};
