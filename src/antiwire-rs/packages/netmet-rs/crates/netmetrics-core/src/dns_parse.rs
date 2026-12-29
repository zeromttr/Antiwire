use std::net::IpAddr;

/// Parses Windows DNS-Client `QueryResults` text into canonical, deduplicated addresses and
/// the shortest TTL, which is `None` when the text carries none.
#[doc(hidden)]
#[must_use]
pub fn parse_dns_result_addresses_with_ttl(text: &str) -> (Vec<IpAddr>, Option<u64>) {
    let mut answers = Vec::new();
    for token in text.split([';', ',', ' ', '\t', '\r', '\n']) {
        if let Ok(address) = token.trim().parse::<IpAddr>() {
            let address = address.to_canonical();
            if !answers.contains(&address) {
                answers.push(address);
            }
        }
    }
    let mut rest = text;
    let mut ttl_ms = None::<u64>;
    while let Some(index) = rest
        .as_bytes()
        .windows(4)
        .position(|window| window.eq_ignore_ascii_case(b"ttl:"))
    {
        rest = rest[index.saturating_add(4)..].trim_start();
        let digits_end = rest
            .bytes()
            .position(|byte| !byte.is_ascii_digit())
            .unwrap_or(rest.len());
        if let Ok(seconds) = rest[..digits_end].parse::<u64>() {
            let this_ttl = seconds.saturating_mul(1_000);
            ttl_ms = Some(ttl_ms.map_or(this_ttl, |current| current.min(this_ttl)));
        }
        rest = &rest[digits_end..];
    }
    (answers, ttl_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn result_text_unwraps_mapped_v4_and_reads_ttl() {
        let (answers, ttl_ms) = parse_dns_result_addresses_with_ttl(
            "type: 1 example.test ::ffff:203.0.113.5 TTL: 45; type: 28 2001:db8::1 TTL: 90",
        );
        assert_eq!(
            answers,
            vec![
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            ]
        );
        assert_eq!(ttl_ms, Some(45_000));
    }

    #[test]
    fn ttl_markers_are_matched_without_lowercasing_the_input() {
        let (_, ttl_ms) =
            parse_dns_result_addresses_with_ttl("203.0.113.1 Ttl: 12; 2001:db8::1 tTL: 8");
        assert_eq!(ttl_ms, Some(8_000));
        let (_, explicit_zero) = parse_dns_result_addresses_with_ttl("203.0.113.1 TTL: 0");
        assert_eq!(explicit_zero, Some(0));
        let (_, absent) = parse_dns_result_addresses_with_ttl("203.0.113.1 ttl 5");
        assert_eq!(absent, None);
        let (_, malformed) = parse_dns_result_addresses_with_ttl("203.0.113.1 TTL: nope TTL: 3");
        assert_eq!(malformed, Some(3_000));
    }

    #[test]
    fn result_text_preserves_ipv6_addresses_ending_in_double_colon() {
        let (answers, _) = parse_dns_result_addresses_with_ttl("2001:db8:: :: TTL: 12");
        assert_eq!(
            answers,
            vec![
                IpAddr::V6("2001:db8::".parse().unwrap()),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ]
        );
    }
}
