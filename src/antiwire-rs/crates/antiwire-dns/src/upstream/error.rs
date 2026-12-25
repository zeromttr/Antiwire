//! Why an upstream exchange, and with it a lookup, ended without an answer.

use std::fmt;

use hickory_proto::op::ResponseCode;
use hickory_proto::rr::rdata::opt::EdnsOption;
use hickory_resolver::net::NetError;

use super::resolver::is_dns_level_error;

/// Why an exchange brought no answer.
#[derive(Debug, thiserror::Error)]
pub(crate) enum UpstreamError {
    #[error(transparent)]
    NotSent(#[from] NotSent),
    #[error("{0}")]
    Answered(ServerFailure),
    /// The query was sent, and no usable answer came back.
    #[error(transparent)]
    Net(#[from] NetError),
}

impl UpstreamError {
    /// Whether the query never left this host.
    ///
    /// Such an error says nothing about the name, so it is not a resolution
    /// failure in the RFC 9520 §2 sense and must not hold the name.
    pub(crate) fn never_sent(&self) -> bool {
        matches!(self, Self::NotSent(_))
    }
}

/// Why a query never left this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum NotSent {
    #[error("upstream admission denied")]
    AdmissionDenied,
    /// The tier could not admit the query to its pooled connections in time.
    #[error("upstream tier busy")]
    TierBusy,
    /// The tier went down while the query waited its turn on it.
    #[error("upstream tier went down")]
    TierWentDown,
    /// Every tier is down and its one recovery attempt is already running.
    #[error("every upstream tier is down")]
    EveryTierDown,
    /// The exchange ran out of time while each of its attempts still waited
    /// its turn: behind the attempt opening a tier's connection, or for a slot.
    #[error("upstream query not sent in time")]
    OutOfTime,
}

/// A failure an upstream answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServerFailure {
    pub(crate) code: ResponseCode,
    /// The extended errors that came with it, as this resolver passes them on.
    pub(crate) extended_errors: Vec<EdnsOption>,
}

impl fmt::Display for ServerFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "upstream answered: {}", self.code)
    }
}

/// Why a lookup ended without an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LookupFailure {
    /// Every upstream is down, so none was asked.
    Unreachable,
    /// The upstreams that were tried did not answer in time, or their
    /// connections failed.
    NoAnswer,
    /// An upstream answered with a failure of its own.
    Answered(ServerFailure),
    /// The name failed a moment ago and was not asked for again.
    Held,
    /// Nothing the client can be told: this resolver was too busy to ask, or
    /// could not use the answer.
    Other,
}

impl From<UpstreamError> for LookupFailure {
    fn from(error: UpstreamError) -> Self {
        match error {
            UpstreamError::NotSent(NotSent::TierWentDown | NotSent::EveryTierDown) => {
                Self::Unreachable
            }
            UpstreamError::NotSent(NotSent::AdmissionDenied | NotSent::TierBusy) => Self::Other,
            UpstreamError::Answered(failure) => Self::Answered(failure),
            UpstreamError::Net(error) if is_dns_level_error(&error) => Self::Other,
            UpstreamError::NotSent(NotSent::OutOfTime) | UpstreamError::Net(_) => Self::NoAnswer,
        }
    }
}

/// An answer that arrived but could not be kept.
impl From<crate::DnsError> for LookupFailure {
    fn from(_: crate::DnsError) -> Self {
        Self::Other
    }
}
