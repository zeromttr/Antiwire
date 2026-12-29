//! RFC 8914 Extended DNS Errors (EDE).
//!
//! Provides standardized diagnostic codes for EDNS OPT pseudo-records, enabling
//! clients (e.g. browsers, `dig +ede`) to distinguish between policy blocks,
//! content filtering, and network errors.

use hickory_proto::rr::rdata::opt::EdnsOption;

/// RFC 8914 Option Code for Extended DNS Error.
pub(crate) const EDNS_OPTION_CODE_EDE: u16 = 15;

/// EDE 0: Other (RFC 8914 §4.1 asks for text that says what it was).
pub(crate) const EDE_OTHER: u16 = 0;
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

/// The RFC 8914 info code of `option`, or `None` when it is not an extended
/// error.
#[must_use]
pub(crate) fn info_code(option: &EdnsOption) -> Option<u16> {
    match option {
        EdnsOption::Unknown(EDNS_OPTION_CODE_EDE, data) => {
            Some(u16::from_be_bytes(*data.first_chunk()?))
        }
        _ => None,
    }
}

/// The extended error an upstream sent, as this resolver passes it on, or
/// `None` when `option` is not one.
///
/// RFC 8914 §3: to the client the error appears to come from this resolver, so
/// its text says whose it is.
#[must_use]
pub(crate) fn from_upstream(option: &EdnsOption) -> Option<EdnsOption> {
    let info_code = info_code(option)?;
    let EdnsOption::Unknown(_, data) = option else {
        return None;
    };
    // The text may be null terminated (RFC 8914 §2).
    let text = String::from_utf8_lossy(&data[2..]);
    let text = text.trim_end_matches('\0');
    Some(if text.is_empty() {
        build_ede_option(info_code, Some("DNS provider"))
    } else {
        build_ede_option(info_code, Some(&format!("DNS provider: {text}")))
    })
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
    fn an_upstreams_error_is_passed_on_under_its_name() {
        let named = |text| build_ede_option(EDE_FILTERED, Some(text));
        for (sent, passed_on) in [
            (named("on a list"), named("DNS provider: on a list")),
            (named("on a list\0"), named("DNS provider: on a list")),
            (build_ede_option(EDE_FILTERED, None), named("DNS provider")),
        ] {
            assert_eq!(from_upstream(&sent), Some(passed_on));
        }
        for not_an_error in [
            EdnsOption::Unknown(EDNS_OPTION_CODE_EDE, vec![0]),
            EdnsOption::Unknown(10, vec![0; 8]),
        ] {
            assert_eq!(from_upstream(&not_an_error), None);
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
