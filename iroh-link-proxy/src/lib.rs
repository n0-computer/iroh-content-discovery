//! Websites served over iroh, named by SVCB records in Pkarr packets.

mod error;
mod origins;
mod site;

pub use iroh_proxy_utils::{
    ALPN, Authority,
    downstream::{DownstreamProxy, ProxyError},
    upstream::UpstreamProxy,
};

pub use self::{error::SiteError, origins::Origins, site::Site};
