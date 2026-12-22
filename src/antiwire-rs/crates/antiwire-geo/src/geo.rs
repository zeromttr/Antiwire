use std::fs::File;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use maxminddb::{PathElement, Reader};
use thiserror::Error;

use crate::network_names::NetworkNames;

// Allows the City database with ample room for growth, while bounding each load.
const MAX_DATABASE_BYTES: u64 = 256 * 1024 * 1024;

/// Where a Country or City record has its country code.
const COUNTRY_CODE: [PathElement<'static>; 2] =
    [PathElement::Key("country"), PathElement::Key("iso_code")];
/// Where an ASN record has its network operator.
const OPERATOR: [PathElement<'static>; 1] = [PathElement::Key("autonomous_system_organization")];

#[derive(Debug, Error)]
pub enum GeoError {
    #[error("geoip data not loaded")]
    NotLoaded,
}

#[derive(Debug, Clone, Default)]
pub struct GeoResult {
    pub country_code: String,
    pub isp: String,
}

/// `GeoIP` lookup via `MaxMind` `GeoLite2` databases on disk. A database is read once; its
/// file is neither kept in memory nor held open.
pub struct GeoIpLookup {
    country: Option<NetworkNames>,
    asn: Option<NetworkNames>,
    city: Option<NetworkNames>,
}

impl Default for GeoIpLookup {
    fn default() -> Self {
        Self::new()
    }
}

impl GeoIpLookup {
    pub fn new() -> Self {
        Self {
            country: None,
            asn: None,
            city: None,
        }
    }

    /// Auto-discovers `GeoLite2` databases from common install paths.
    pub fn with_auto_discovery() -> Self {
        Self::from_found(discover(search_paths()))
    }

    /// Prefers the daemon's managed geoip directory (where `GeoDatabaseService`
    /// writes downloaded databases); falls back to [`Self::with_auto_discovery`]'s
    /// search paths so manually-installed system-wide mmdb files still work.
    pub fn with_data_dir(data_dir: impl AsRef<Path>) -> Self {
        let found = discover([data_dir.as_ref().to_path_buf()]);
        if found.iter().any(Option::is_some) {
            Self::from_found(found)
        } else {
            Self::with_auto_discovery()
        }
    }

    fn from_found([country, asn, city]: [Option<PathBuf>; 3]) -> Self {
        Self::from_paths(country, asn, city)
    }

    pub fn from_paths(
        country_path: Option<PathBuf>,
        asn_path: Option<PathBuf>,
        city_path: Option<PathBuf>,
    ) -> Self {
        Self {
            country: read_names(country_path, &COUNTRY_CODE),
            asn: read_names(asn_path, &OPERATOR),
            city: read_names(city_path, &COUNTRY_CODE),
        }
    }

    pub fn is_loaded(&self) -> bool {
        self.country.is_some() || self.asn.is_some() || self.city.is_some()
    }

    /// Looks up the country and the network operator of `ip`. A private or local address
    /// gets an empty result.
    ///
    /// # Errors
    ///
    /// [`GeoError::NotLoaded`] when no database is loaded.
    pub fn lookup(&self, ip: IpAddr) -> Result<GeoResult, GeoError> {
        if !self.is_loaded() {
            return Err(GeoError::NotLoaded);
        }

        if is_private_or_local(ip) {
            return Ok(GeoResult::default());
        }

        // The City database carries the country too, for a host that only has it.
        let country_code = [&self.country, &self.city]
            .into_iter()
            .flatten()
            .map(|names| names.name(ip))
            .find(|code| !code.is_empty())
            .unwrap_or_default();
        let isp = self.asn.as_ref().map_or("", |names| names.name(ip));

        Ok(GeoResult {
            country_code: country_code.to_owned(),
            isp: isp.to_owned(),
        })
    }
}

/// File names of the Country, ASN and City databases, in [`GeoIpLookup::from_paths`] order.
const DATABASE_FILES: [&str; 3] = [
    "GeoLite2-Country.mmdb",
    "GeoLite2-ASN.mmdb",
    "GeoLite2-City.mmdb",
];

/// Each database from the first of `directories` that holds it.
fn discover(directories: impl IntoIterator<Item = PathBuf>) -> [Option<PathBuf>; 3] {
    let mut found: [Option<PathBuf>; 3] = Default::default();
    for directory in directories {
        for (slot, name) in found.iter_mut().zip(DATABASE_FILES) {
            if slot.is_none() {
                let path = directory.join(name);
                if path.is_file() {
                    *slot = Some(path);
                }
            }
        }
        if found.iter().all(Option::is_some) {
            break;
        }
    }
    found
}

fn read_names(path: Option<PathBuf>, name: &[PathElement<'_>]) -> Option<NetworkNames> {
    let bytes = read_database(&path?, MAX_DATABASE_BYTES).ok()?;
    NetworkNames::read(&Reader::from_source(bytes).ok()?, name)
}

fn read_database(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(io::Error::other(
            "GeoIP database is not a regular file within the size limit",
        ));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    // Also bound the read: the file may grow after metadata was obtained.
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(io::Error::other("GeoIP database exceeds the size limit"));
    }
    Ok(bytes)
}

fn search_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();

    if let Some(directories) = ProjectDirs::from("com", "Antiwire", "Antiwire") {
        paths.push(directories.data_local_dir().join("geoip"));
    }

    paths.push(PathBuf::from("/usr/share/GeoIP"));
    paths.push(PathBuf::from("/usr/local/share/GeoIP"));
    paths.push(PathBuf::from("/opt/homebrew/share/GeoIP"));
    paths.push(PathBuf::from("/var/lib/GeoIP"));

    if let Some(program_data) = std::env::var_os("ProgramData") {
        paths.push(PathBuf::from(program_data).join("GeoIP"));
    }

    // Never resolve database names relative to the daemon's working directory.
    paths.retain(|path| path.is_absolute());
    paths
}

/// IPv4-mapped IPv6 addresses are judged as the IPv4 address they carry.
fn is_private_or_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || ((v6.segments()[0] & 0xffc0) == 0xfe80)
                || ((v6.segments()[0] & 0xfe00) == 0xfc00)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Database, map, text};

    #[test]
    fn discovery_uses_only_absolute_paths() {
        assert!(search_paths().iter().all(|path| path.is_absolute()));
    }

    #[test]
    fn database_reads_are_limited() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("database.mmdb");
        std::fs::write(&path, b"12345").unwrap();
        assert_eq!(read_database(&path, 5).unwrap(), b"12345");
        assert!(read_database(&path, 4).is_err());
        assert!(read_database(dir.path(), 100).is_err());
    }

    #[test]
    fn mapped_private_addresses_are_private() {
        for address in [
            "10.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "fe80::1",
            "100.64.0.1",
        ] {
            assert!(is_private_or_local(address.parse().unwrap()), "{address}");
        }
        for address in ["1.1.1.1", "::ffff:1.1.1.1", "2606:4700::1111"] {
            assert!(!is_private_or_local(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn discovery_takes_each_database_from_the_first_directory_holding_it() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        std::fs::write(first.path().join("GeoLite2-ASN.mmdb"), b"").unwrap();
        std::fs::write(second.path().join("GeoLite2-ASN.mmdb"), b"").unwrap();
        std::fs::write(second.path().join("GeoLite2-City.mmdb"), b"").unwrap();

        let [country, asn, city] =
            discover([first.path().to_path_buf(), second.path().to_path_buf()]);
        assert_eq!(country, None);
        assert_eq!(asn, Some(first.path().join("GeoLite2-ASN.mmdb")));
        assert_eq!(city, Some(second.path().join("GeoLite2-City.mmdb")));
    }

    #[test]
    fn empty_resolver_is_not_loaded() {
        let geo = GeoIpLookup::new();
        assert!(!geo.is_loaded());
        assert!(geo.lookup("127.0.0.1".parse().unwrap()).is_err());
    }

    #[test]
    fn each_database_answers_for_what_it_holds() {
        let dir = tempfile::tempdir().unwrap();
        let write = |file: &str, networks: &[(&str, Vec<u8>)]| {
            let path = dir.path().join(file);
            std::fs::write(&path, Database::new(networks).bytes()).unwrap();
            Some(path)
        };
        let located = |code| map(&[("country", map(&[("iso_code", text(code))]))]);
        let operated = |name| map(&[("autonomous_system_organization", text(name))]);
        let country = write("country", &[("1.0.0.0/8", located("AU"))]);
        let asn = write("asn", &[("2.0.0.0/7", operated("Example Net"))]);
        let city = write(
            "city",
            &[
                ("1.0.0.0/8", located("NZ")),
                ("2.0.0.0/8", located("FR")),
                ("10.0.0.0/8", located("US")),
            ],
        );

        let geo = GeoIpLookup::from_paths(country, asn, city);
        for (address, country_code, isp) in [
            ("1.1.1.1", "AU", ""),
            ("2.1.1.1", "FR", "Example Net"),
            ("3.1.1.1", "", "Example Net"),
            ("4.1.1.1", "", ""),
            ("10.1.1.1", "", ""),
        ] {
            let result = geo.lookup(address.parse().unwrap()).unwrap();
            assert_eq!(result.country_code, country_code, "{address}");
            assert_eq!(result.isp, isp, "{address}");
        }
    }

    #[test]
    fn a_damaged_database_is_not_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("damaged.mmdb");
        let located = map(&[("country", map(&[("iso_code", text("AU"))]))]);
        let mut database = Database::new(&[("1.0.0.0/8", located)]);
        database.break_records();
        std::fs::write(&path, database.bytes()).unwrap();
        assert!(!GeoIpLookup::from_paths(None, None, Some(path)).is_loaded());
    }

    #[test]
    fn auto_discovery_lookup_when_available() {
        let geo = GeoIpLookup::with_auto_discovery();
        if !geo.is_loaded() {
            return;
        }

        let result = geo.lookup("1.1.1.1".parse().unwrap()).expect("lookup");
        assert_ne!(result.country_code, "");
    }

    #[test]
    fn from_paths_opens_existing_files() {
        for base in search_paths() {
            if !base.is_dir() {
                continue;
            }

            let country = base.join("GeoLite2-Country.mmdb");
            if !country.is_file() {
                continue;
            }

            let geo = GeoIpLookup::from_paths(Some(country), None, None);
            assert!(geo.is_loaded());
            return;
        }
    }
}
