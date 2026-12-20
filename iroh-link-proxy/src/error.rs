//! Errors of proxy records.

/// Failure to encode a proxy record.
#[n0_error::stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum ProxyRecordError {
    /// The record does not fit in a DNS packet.
    #[error("cannot encode the record")]
    Record {
        /// The encoding failure.
        #[error(std_err, source)]
        source: simple_dns::SimpleDnsError,
    },
}
