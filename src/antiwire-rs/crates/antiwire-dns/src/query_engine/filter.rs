//! What an upstream's answer becomes before it is cached: itself, or an empty
//! answer where rebinding protection withholds it.

use antiwire_tuning::DNS_NEGATIVE_ANSWER_TTL_SECONDS;
use hickory_proto::op::Message;
use tracing::warn;

use crate::Result;
use crate::ede::{EDE_BLOCKED, EDE_FILTERED, build_ede_option};
use crate::messages::{build_nodata_response, synthetic_edns, synthetic_soa};
use crate::provider_block::ProviderFilter;
use crate::rebinding::message_find_rebinding_address;
use crate::response_cache::{CachedAnswer, ResponseCache, Withheld};
use crate::upstream::UpstreamAnswer;

#[derive(Clone, Copy)]
pub(super) struct AnswerFilter {
    pub(super) provider: ProviderFilter,
    pub(super) rebinding_protection: bool,
}

impl AnswerFilter {
    /// The cache entry for an upstream's `answer` to `request`.
    ///
    /// A provider block is withheld like any other answer naming a protected
    /// address: an attacker's `0.0.0.0` looks the same as a provider's, so
    /// passing it on would open the hole the protection closes. Only what is
    /// reported differs, so the block is looked for first.
    pub(super) fn entry(self, request: &Message, answer: UpstreamAnswer) -> Result<CachedAnswer> {
        let provider_block = self.provider.is_block(&answer.message);
        let address = self
            .rebinding_protection
            .then(|| message_find_rebinding_address(&answer.message))
            .flatten();
        let Some(address) = address else {
            let mut entry = ResponseCache::entry_from_upstream(answer)?;
            entry.withheld = provider_block.then_some(Withheld::ByProvider);
            return Ok(entry);
        };
        let withheld = if provider_block {
            Withheld::ByProvider
        } else {
            warn!(
                question = request.queries.first().map(tracing::field::display),
                %address,
                "dns rebinding protection blocked upstream answer"
            );
            Withheld::Rebinding
        };
        let mut entry =
            ResponseCache::entry_from_message(&withheld_answer(request, withheld), true)?;
        entry.withheld = Some(withheld);
        Ok(entry)
    }
}

/// NODATA in place of an upstream answer that rebinding protection withholds,
/// with an RFC 8914 error that says why. Its SOA lets the client cache it (RFC
/// 2308 §5) for as long as this resolver does.
fn withheld_answer(request: &Message, reason: Withheld) -> Message {
    let mut nodata = build_nodata_response(request);
    if let Some(question) = request.queries.first() {
        nodata.add_authority(synthetic_soa(
            question.name().clone(),
            DNS_NEGATIVE_ANSWER_TTL_SECONDS,
        ));
    }
    let mut edns = synthetic_edns(request.edns.as_ref());
    let (code, text) = match reason {
        Withheld::Rebinding => (EDE_FILTERED, "Antiwire: DNS Rebinding Filtered"),
        Withheld::ByProvider => (EDE_BLOCKED, "Antiwire: Blocked by DNS Provider"),
    };
    edns.options_mut()
        .insert(build_ede_option(code, Some(text)));
    nodata.set_edns(edns);
    nodata
}
