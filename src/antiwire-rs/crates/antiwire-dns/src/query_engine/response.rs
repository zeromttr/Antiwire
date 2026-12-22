//! The parsed response a reply is encoded from.

use hickory_proto::op::{Edns, Message, Metadata};

use crate::ai::PostResponseWork;
use crate::response_cache::{SentSection, ServedAnswer};

/// Parsed response a reply is encoded from.
///
/// A cache hit shares the cached parse tree rather than cloning it: the
/// client-specific header lives in `metadata`, and the records are read
/// through sections that count their TTLs down.
pub(crate) struct PreparedResponse {
    /// Header with the client's transaction ID and RD bit applied.
    pub(crate) metadata: Metadata,
    body: ResponseBody,
    /// Post-response AI work submitted only after the send succeeds.
    /// `None` for malformed, special-use, transport failures, and SERVFAIL.
    post_ai: Option<PostResponseWork>,
}

impl PreparedResponse {
    /// Takes the post-response work, leaving `None` behind.
    pub(crate) fn take_post_ai(&mut self) -> Option<PostResponseWork> {
        self.post_ai.take()
    }

    /// True for a cached answer served past its TTL.
    #[must_use]
    pub(crate) fn stale(&self) -> bool {
        matches!(&self.body, ResponseBody::Cached(served) if served.stale)
    }
}

enum ResponseBody {
    /// Freshly built policy, special-use, error, or miss response.
    Owned(Message),
    /// Cached answer, its record TTLs counted down for this serve.
    Cached(ServedAnswer),
}

impl PreparedResponse {
    #[must_use]
    pub(crate) fn edns(&self) -> Option<&Edns> {
        match &self.body {
            ResponseBody::Owned(message) => message.edns.as_ref(),
            ResponseBody::Cached(served) => served.cached.message().edns.as_ref(),
        }
    }

    #[must_use]
    pub(crate) fn answers(&self) -> SentSection<'_> {
        match &self.body {
            ResponseBody::Owned(message) => SentSection::unaged(&message.answers),
            ResponseBody::Cached(served) => served.answers(),
        }
    }

    #[must_use]
    pub(crate) fn authorities(&self) -> SentSection<'_> {
        match &self.body {
            ResponseBody::Owned(message) => SentSection::unaged(&message.authorities),
            ResponseBody::Cached(served) => served.authorities(),
        }
    }

    #[must_use]
    pub(crate) fn additionals(&self) -> SentSection<'_> {
        match &self.body {
            ResponseBody::Owned(message) => SentSection::unaged(&message.additionals),
            ResponseBody::Cached(served) => served.additionals(),
        }
    }
}

/// Serves a cached answer by sharing its parse tree with the encoder.
///
/// Only the header is copied (it is `Copy`); the records are the stored ones.
pub(super) fn prepare_cached_message(
    served: ServedAnswer,
    request: &Message,
    post_ai: Option<PostResponseWork>,
) -> PreparedResponse {
    let mut metadata = served.cached.message().metadata;
    metadata.id = request.metadata.id;
    metadata.recursion_desired = request.metadata.recursion_desired;
    // RFC 6840 §5.8: AD goes only to a client that asked, by AD or DO.
    metadata.authentic_data &= request.metadata.authentic_data
        || request
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);
    PreparedResponse {
        metadata,
        body: ResponseBody::Cached(served),
        post_ai,
    }
}

pub(crate) fn prepare_uncached_message(
    message: Message,
    post_ai: Option<PostResponseWork>,
) -> PreparedResponse {
    PreparedResponse {
        metadata: message.metadata,
        body: ResponseBody::Owned(message),
        post_ai,
    }
}
