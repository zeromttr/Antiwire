//! Cache lookup keys and the query bits that make an answer valid.

use hickory_proto::op::Message;

use smol_str::SmolStr;

bitflags::bitflags! {
    /// Query properties that change what a correct answer looks like, and so
    /// must not be shared between cache entries.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub(crate) struct QueryFlags: u8 {
        /// RD header bit: authoritative/non-recursive answers must not alias
        /// the recursive answer normally requested by stub clients.
        const RECURSION_DESIRED = 1;
        /// Client sent an OPT record. A non-EDNS client must not receive one
        /// back.
        const EDNS = 1 << 1;
        /// EDNS DO bit: DNSSEC answers carry RRSIGs that plain queries must
        /// not get.
        const DNSSEC_OK = 1 << 2;
        /// CD header bit: checking-disabled answers bypass upstream
        /// validation.
        const CHECKING_DISABLED = 1 << 3;
    }
}

impl QueryFlags {
    #[must_use]
    pub(crate) fn from_request(request: &Message) -> Self {
        let edns = request.edns.as_ref();
        let mut flags = Self::empty();
        flags.set(Self::RECURSION_DESIRED, request.metadata.recursion_desired);
        flags.set(Self::EDNS, edns.is_some());
        flags.set(
            Self::DNSSEC_OK,
            edns.is_some_and(|edns| edns.flags().dnssec_ok),
        );
        flags.set(Self::CHECKING_DISABLED, request.metadata.checking_disabled);
        flags
    }
}

/// Cache lookup key for a DNS question.
///
/// The domain is normalized by [`crate::domain_key`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    pub(crate) domain: SmolStr,
    pub(crate) qtype: hickory_proto::rr::RecordType,
    pub(crate) qclass: u16,
    pub(crate) flags: QueryFlags,
}

impl CacheKey {
    #[cfg(any(test, feature = "bench-internals"))]
    #[must_use]
    pub(crate) fn from_query(
        domain: &str,
        qtype: hickory_proto::rr::RecordType,
        qclass: u16,
    ) -> Self {
        Self {
            domain: crate::domain_key::from_presentation(domain.to_owned()),
            qtype,
            qclass,
            flags: QueryFlags::default(),
        }
    }

    /// Builds a key from a domain that has already been normalized.
    pub(crate) fn from_normalized_query(
        domain: SmolStr,
        qtype: hickory_proto::rr::RecordType,
        qclass: u16,
    ) -> Self {
        debug_assert!(!domain.bytes().any(|byte| byte.is_ascii_uppercase()));
        Self {
            domain,
            qtype,
            qclass,
            flags: QueryFlags::default(),
        }
    }

    #[must_use]
    pub(crate) fn with_flags(mut self, flags: QueryFlags) -> Self {
        self.flags = flags;
        self
    }
}
