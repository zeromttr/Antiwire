#[cfg(feature = "embedded-oui")]
use std::collections::HashMap;
#[cfg(feature = "embedded-oui")]
use std::io::Read;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum OuiError {
    #[error("failed to load embedded OUI database: {0}")]
    Load(String),
    #[error("embedded OUI support not enabled (build with `embedded-oui` feature)")]
    Disabled,
}

/// MAC vendor resolution from an embedded IEEE OUI database when enabled.
#[derive(Clone, Debug)]
pub struct OuiResolver {
    #[cfg(feature = "embedded-oui")]
    vendors: HashMap<[u8; 3], String>,
}

impl OuiResolver {
    /// Loads the vendor table built into the binary.
    ///
    /// # Errors
    ///
    /// [`OuiError::Disabled`] without the `embedded-oui` feature, and [`OuiError::Load`]
    /// when the table cannot be decompressed.
    pub fn from_embedded() -> Result<Self, OuiError> {
        #[cfg(feature = "embedded-oui")]
        {
            const OUI_DATA_GZ: &[u8] = include_bytes!("../assets/oui.gz");

            let mut decoder = flate2::read::GzDecoder::new(OUI_DATA_GZ);
            let mut oui_text = String::new();
            decoder
                .read_to_string(&mut oui_text)
                .map_err(|e| OuiError::Load(e.to_string()))?;

            let vendors = parse_oui_text(&oui_text);

            if vendors.is_empty() {
                return Err(OuiError::Load(
                    "no OUI entries found in embedded data".to_owned(),
                ));
            }

            Ok(Self { vendors })
        }

        #[cfg(not(feature = "embedded-oui"))]
        {
            Err(OuiError::Disabled)
        }
    }

    pub fn vendor(&self, mac: &str) -> Option<&str> {
        #[cfg(feature = "embedded-oui")]
        {
            let prefix = parse_mac_prefix(mac)?;
            // Locally administered addresses are randomized or assigned by the
            // local administrator, so their first three bytes are not an IEEE
            // manufacturer identity even if they happen to match one.
            if prefix[0] & 0x02 != 0 {
                return None;
            }
            self.vendors.get(&prefix).map(String::as_str)
        }

        #[cfg(not(feature = "embedded-oui"))]
        {
            let _ = mac;
            None
        }
    }
}

#[cfg(feature = "embedded-oui")]
fn parse_oui_text(oui_text: &str) -> HashMap<[u8; 3], String> {
    let mut vendors = HashMap::new();
    for line in oui_text.lines() {
        let Some((prefix, vendor)) = line.trim().split_once('\t') else {
            continue;
        };
        let Some(prefix) = oui_prefix(prefix.as_bytes()) else {
            continue;
        };
        vendors.entry(prefix).or_insert_with(|| vendor.to_owned());
    }
    vendors
}

/// The first three octets of `mac`, written with `:` or `-` separators (octets may be
/// unpadded, as macOS prints them) or as bare hex digits.
#[cfg(feature = "embedded-oui")]
fn parse_mac_prefix(mac: &str) -> Option<[u8; 3]> {
    let mac = mac.trim();
    let separator = if mac.contains(':') {
        ':'
    } else if mac.contains('-') {
        '-'
    } else {
        return oui_prefix(mac.as_bytes().get(..6)?);
    };
    let mut octets = mac.split(separator).map(|octet| match octet.as_bytes() {
        [low] => hex_digit(*low),
        [high, low] => hex_pair(*high, *low),
        _ => None,
    });
    Some([octets.next()??, octets.next()??, octets.next()??])
}

/// Exactly six hex digits as three bytes.
#[cfg(feature = "embedded-oui")]
fn oui_prefix(digits: &[u8]) -> Option<[u8; 3]> {
    let digits: &[u8; 6] = digits.try_into().ok()?;
    Some([
        hex_pair(digits[0], digits[1])?,
        hex_pair(digits[2], digits[3])?,
        hex_pair(digits[4], digits[5])?,
    ])
}

#[cfg(feature = "embedded-oui")]
fn hex_pair(high: u8, low: u8) -> Option<u8> {
    Some(hex_digit(high)? << 4 | hex_digit(low)?)
}

/// One ASCII hex digit. Bytes of a multi-byte character are never digits.
#[cfg(feature = "embedded-oui")]
fn hex_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "embedded-oui")]
    #[test]
    fn embedded_oui_resolves_known_prefix() {
        let resolver = OuiResolver::from_embedded().expect("oui db");
        let vendor = resolver.vendor("00:1B:63:AA:BB:CC");
        assert!(vendor.is_some());
    }

    #[cfg(feature = "embedded-oui")]
    #[test]
    fn oui_parser_and_common_mac_formats_resolve_exact_vendor() {
        let resolver = OuiResolver {
            vendors: parse_oui_text("001B63\tApple, Inc.\ninvalid\n"),
        };

        assert_eq!(resolver.vendor("00:1b:63:aa:bb:cc"), Some("Apple, Inc."));
        assert_eq!(resolver.vendor("00-1B-63-AA-BB-CC"), Some("Apple, Inc."));
        assert_eq!(resolver.vendor("001B63AABBCC"), Some("Apple, Inc."));
        assert_eq!(resolver.vendor("not-a-mac"), None);
        assert_eq!(resolver.vendor("0:1b:63:a:b:c"), Some("Apple, Inc."));
        assert_eq!(resolver.vendor("+0:1b:63:aa:bb:cc"), None);
        assert_eq!(resolver.vendor("00:1b"), None);
    }

    #[cfg(feature = "embedded-oui")]
    #[test]
    fn non_ascii_input_is_rejected_without_panicking() {
        let resolver = OuiResolver {
            vendors: parse_oui_text("0\u{e9}1234\tBroken\n001B63\tApple, Inc.\n"),
        };
        assert_eq!(resolver.vendors.len(), 1);
        assert_eq!(resolver.vendor("0\u{e9}1234"), None);
        assert_eq!(resolver.vendor("\u{e9}\u{e9}\u{e9}"), None);
        assert_eq!(resolver.vendor("0\u{e9}:1b:63"), None);
    }

    #[cfg(feature = "embedded-oui")]
    #[test]
    fn randomized_mac_does_not_claim_an_ieee_vendor() {
        let resolver = OuiResolver {
            vendors: parse_oui_text("021B63\tWrong Vendor\n"),
        };
        assert_eq!(resolver.vendor("02:1B:63:AA:BB:CC"), None);
    }

    #[cfg(not(feature = "embedded-oui"))]
    #[test]
    fn disabled_feature_returns_error() {
        assert!(OuiResolver::from_embedded().is_err());
    }
}
