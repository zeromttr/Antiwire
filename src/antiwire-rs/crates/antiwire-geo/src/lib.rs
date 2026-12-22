//! `GeoIP` and MAC vendor (OUI) resolution.

mod geo;
mod network_names;
mod oui;
#[cfg(test)]
mod test_support;

pub use geo::{GeoError, GeoIpLookup, GeoResult};
pub use oui::{OuiError, OuiResolver};
