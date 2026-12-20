//! Websites served over iroh, named by SVCB records in Pkarr packets.
//!
//! The `downstream` feature sends requests to sites and `upstream` serves
//! them from local origins. Both are on by default.

mod error;
#[cfg(feature = "upstream")]
mod origins;
mod site;

#[cfg(feature = "downstream")]
pub use iroh_proxy_utils::downstream::{DownstreamProxy, EndpointAuthority, ProxyError};
#[cfg(feature = "upstream")]
pub use iroh_proxy_utils::upstream::UpstreamProxy;
pub use iroh_proxy_utils::{ALPN, Authority};

#[cfg(feature = "upstream")]
pub use self::origins::Origins;
pub use self::{error::SiteError, site::Site};
