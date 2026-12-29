//! RFC 8914 Extended DNS Errors (EDE).
//!
//! Provides standardized diagnostic codes for EDNS OPT pseudo-records, enabling
//! clients (e.g. browsers, `dig +ede`) to distinguish between policy blocks,
//! content filtering, and network errors.

use hickory_proto::rr::rdata::opt::EdnsOption;

/// RFC 8914 Option Code for Extended DNS Error.
pub(crate) const EDNS_OPTION_CODE_EDE: u16 = 15;

/// EDE 3: Stale Answer (served from cache past its TTL, RFC 8767).
pub(crate) const EDE_STALE_ANSWER: u16 = 3;
/// EDE 13: Cached Error (a SERVFAIL answered from a cached failure, RFC 9520).
pub(crate) const EDE_CACHED_ERROR: u16 = 13;
/// EDE 15: Blocked (The request was blocked by administrator or firewall policy).
pub(crate) const EDE_BLOCKED: u16 = 15;
/// EDE 17: Filtered (The request was filtered by content/security filter, e.g. rebinding).
pub(crate) const EDE_FILTERED: u16 = 17;

/// EDE 22: No Reachable Authority (no upstream could be asked).
pub(crate) const EDE_NO_REACHABLE_AUTHORITY: u16 = 22;
/// EDE 23: Network Error (an upstream was asked and did not answer).
pub(crate) const EDE_NETWORK_ERROR: u16 = 23;

/// Builds an RFC 8914 Extended DNS Error [`EdnsOption`].
#[must_use]
pub(crate) fn build_ede_option(info_code: u16, extra_text: Option<&str>) -> EdnsOption {
    let mut bytes = Vec::with_capacity(2 + extra_text.map_or(0, str::len));
    bytes.extend_from_slice(&info_code.to_be_bytes());
    if let Some(text) = extra_text {
        bytes.extend_from_slice(text.as_bytes());
    }
    EdnsOption::Unknown(EDNS_OPTION_CODE_EDE, bytes)
}

/// EDE 15 (Blocked) option for policy block responses.
#[must_use]
pub(crate) fn blocked_by_policy_option() -> EdnsOption {
    build_ede_option(EDE_BLOCKED, Some("Antiwire: Blocked by policy"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ede_option_wire_encoding_matches_rfc8914() {
        let opt = build_ede_option(EDE_BLOCKED, Some("Antiwire: Blocked"));
        match opt {
            EdnsOption::Unknown(code, data) => {
                assert_eq!(code, 15);
                assert!(data.len() >= 2);
                let info_code = u16::from_be_bytes([data[0], data[1]]);
                assert_eq!(info_code, 15);
                let text = std::str::from_utf8(&data[2..]).expect("valid utf8");
                assert_eq!(text, "Antiwire: Blocked");
            }
            _ => panic!("expected Unknown(15, data)"),
        }
    }

    #[test]
    fn ede_option_without_extra_text() {
        let opt = build_ede_option(EDE_FILTERED, None);
        match opt {
            EdnsOption::Unknown(code, data) => {
                assert_eq!(code, 15);
                assert_eq!(data.len(), 2);
                let info_code = u16::from_be_bytes([data[0], data[1]]);
                assert_eq!(info_code, 17);
            }
            _ => panic!("expected Unknown(15, data)"),
        }
    }
}
