//! The one name Antiwire wants for each network of a `MaxMind` database.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ahash::AHashMap;
use maxminddb::{PathElement, Reader, WithinOptions};

/// The id of the empty name, for networks the database has none for.
const NO_NAME: u32 = 0;

/// What a database calls each network, such as its country, without the rest of the file.
///
/// Neighbouring networks of the same name are one range. The City database is 50 MB, most
/// of it about places; its countries are 700,000 ranges in 7 MB.
pub(crate) struct NetworkNames {
    names: Vec<Box<str>>,
    ipv4: Ranges<u32>,
    ipv6: Ranges<u64>,
}

impl NetworkNames {
    /// Takes the text at `path` out of every record. `None` when the database is damaged or
    /// has something other than text there.
    pub(crate) fn read(database: &Reader<Vec<u8>>, path: &[PathElement<'_>]) -> Option<Self> {
        let mut names = vec![Box::from("")];
        let mut name_ids = AHashMap::from([("", NO_NAME)]);
        // Networks share records, and reading one is the slow part.
        let mut record_ids = AHashMap::new();
        let mut ipv4 = Ranges::default();
        let mut ipv6 = Ranges::default();

        // A network without data ends the range before it.
        let options = WithinOptions::default().include_networks_without_data();
        for network in database.networks(options).ok()? {
            let network = network.ok()?;
            let id = match network.offset() {
                None => NO_NAME,
                Some(record) => {
                    if let Some(id) = record_ids.get(&record) {
                        *id
                    } else {
                        let name = network.decode_path(path).ok()?.unwrap_or_default();
                        let next = u32::try_from(names.len()).ok()?;
                        let id = *name_ids.entry(name).or_insert(next);
                        if id == next {
                            names.push(name.into());
                        }
                        record_ids.insert(record, id);
                        id
                    }
                }
            };
            match network.network().ok()?.network() {
                IpAddr::V4(start) => ipv4.push(start.to_bits(), id),
                IpAddr::V6(start) => ipv6.push(subnet(start), id),
            }
        }

        names.shrink_to_fit();
        ipv4.shrink_to_fit();
        ipv6.shrink_to_fit();
        Some(Self { names, ipv4, ipv6 })
    }

    /// The name of the network `address` is in, or an empty one.
    pub(crate) fn name(&self, address: IpAddr) -> &str {
        let id = match address {
            IpAddr::V4(address) => self.ipv4.name(address.to_bits()),
            IpAddr::V6(address) => match carried_ipv4(address) {
                Some(carried) => self.ipv4.name(carried.to_bits()),
                None => self.ipv6.name(subnet(address)),
            },
        };
        &self.names[id as usize]
    }
}

/// Address ranges in order, each running from its start to the start of the next.
#[derive(Default)]
struct Ranges<Address> {
    starts: Vec<Address>,
    names: Vec<u32>,
}

impl<Address: Copy + Ord> Ranges<Address> {
    /// Adds the network after the last one.
    fn push(&mut self, start: Address, name: u32) {
        if self.names.last() != Some(&name) && self.starts.last() != Some(&start) {
            self.starts.push(start);
            self.names.push(name);
        }
    }

    fn name(&self, address: Address) -> u32 {
        let started = self.starts.partition_point(|start| *start <= address);
        started
            .checked_sub(1)
            .map_or(NO_NAME, |range| self.names[range])
    }

    fn shrink_to_fit(&mut self) {
        self.starts.shrink_to_fit();
        self.names.shrink_to_fit();
    }
}

/// The /64 of `address`, which is as finely as names are kept. A /64 is one local network,
/// and the City database does not divide any.
fn subnet(address: Ipv6Addr) -> u64 {
    (address.to_bits() >> 64) as u64
}

/// The IPv4 address that decides the name of `address`: the one inside an IPv4-mapped or
/// 6to4 address, and a Teredo address's server. `MaxMind` databases point these prefixes
/// at their IPv4 networks, which a walk leaves out.
fn carried_ipv4(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let [first, second, third, fourth, ..] = address.segments();
    let (high, low) = match (first, second) {
        (0x2002, _) => (second, third),
        (0x2001, 0) => (third, fourth),
        _ => return address.to_ipv4(),
    };
    Some(Ipv4Addr::from_bits(u32::from(high) << 16 | u32::from(low)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Database, map, text};

    const NAME: [PathElement<'static>; 1] = [PathElement::Key("name")];

    fn named(name: &str) -> Vec<u8> {
        map(&[("name", text(name))])
    }

    fn read(networks: &[(&str, Vec<u8>)]) -> NetworkNames {
        NetworkNames::read(&Database::new(networks).reader(), &NAME).expect("readable database")
    }

    #[track_caller]
    fn assert_names(names: &NetworkNames, expected: &[(&str, &str)]) {
        for (address, name) in expected {
            assert_eq!(names.name(address.parse().unwrap()), *name, "{address}");
        }
    }

    #[test]
    fn an_address_has_the_name_of_its_network() {
        let names = read(&[
            ("1.0.0.0/24", named("AU")),
            ("1.0.2.0/23", named("CN")),
            ("255.255.255.0/24", named("ZZ")),
            ("2400:cb00::/32", named("US")),
            ("2a00::/16", named("DE")),
        ]);
        assert_names(
            &names,
            &[
                ("0.0.0.0", ""),
                ("0.255.255.255", ""),
                ("1.0.0.0", "AU"),
                ("1.0.0.255", "AU"),
                ("1.0.1.0", ""),
                ("1.0.1.255", ""),
                ("1.0.2.0", "CN"),
                ("1.0.3.255", "CN"),
                ("1.0.4.0", ""),
                ("255.255.255.255", "ZZ"),
                ("2400:caff:ffff:ffff:ffff:ffff:ffff:ffff", ""),
                ("2400:cb00::", "US"),
                ("2400:cb00:ffff:ffff:ffff:ffff:ffff:ffff", "US"),
                ("2400:cb01::", ""),
                ("2a00:ffff::1", "DE"),
                ("ffff::1", ""),
            ],
        );
    }

    #[test]
    fn neighbours_of_the_same_name_are_one_range() {
        // Three records, as places in the same country have, and two names.
        let place = |name, city| map(&[("name", text(name)), ("city", text(city))]);
        let names = read(&[
            ("0.0.0.0/2", place("US", "Austin")),
            ("64.0.0.0/2", place("US", "Boston")),
            ("128.0.0.0/1", place("CA", "Ottawa")),
        ]);
        assert_eq!(names.ipv4.starts, [0, 1 << 31]);
        assert_eq!(names.names.len(), 3, "the empty name, US and CA");
        assert_names(
            &names,
            &[("63.0.0.1", "US"), ("64.0.0.1", "US"), ("128.0.0.1", "CA")],
        );
    }

    #[test]
    fn an_address_that_carries_ipv4_has_the_ipv4_name() {
        // What a prefix that carries IPv4 is next to must not reach into it.
        let database = Database::new(&[
            ("1.2.3.0/24", named("AU")),
            ("2000::/16", named("US")),
            ("2001:1::/32", named("JP")),
            ("2003::/16", named("DE")),
        ]);
        let reader = database.reader();
        let names = NetworkNames::read(&reader, &NAME).expect("readable database");
        for (address, name) in [
            ("1.2.3.4", "AU"),
            ("::1.2.3.4", "AU"),
            ("::ffff:1.2.3.4", "AU"),
            ("::ffff:1.2.4.4", ""),
            ("2002:102:304::1", "AU"),
            ("2002:102:404::1", ""),
            ("2001:0:102:304::1", "AU"),
            ("2001:0:102:404::1", ""),
            ("2001:1::1", "JP"),
            ("2003::1", "DE"),
        ] {
            let address = address.parse().unwrap();
            assert_eq!(names.name(address), name, "{address}");
            let looked_up = reader.lookup(address).unwrap().decode_path::<&str>(&NAME);
            assert_eq!(
                looked_up.unwrap().unwrap_or_default(),
                name,
                "the database itself, {address}"
            );
        }
    }

    #[test]
    fn a_divided_64_has_one_name() {
        let names = read(&[
            ("2a00::/65", named("DE")),
            ("2a00:0:0:0:8000::/65", named("FR")),
            ("2a00:0:0:1::/64", named("FR")),
        ]);
        assert_names(
            &names,
            &[
                ("2a00::1", "DE"),
                ("2a00::8000:0:0:1", "DE"),
                ("2a00:0:0:1::1", "FR"),
            ],
        );
    }

    #[test]
    fn a_record_without_the_name_is_unnamed_and_one_of_another_kind_is_refused() {
        let elsewhere = map(&[("place", text("Paris"))]);
        assert_names(
            &read(&[("1.0.0.0/8", named("AU")), ("2.0.0.0/8", elsewhere)]),
            &[("1.1.1.1", "AU"), ("2.1.1.1", "")],
        );

        let nested = Database::new(&[("1.0.0.0/8", map(&[("name", named("AU"))]))]);
        assert!(NetworkNames::read(&nested.reader(), &NAME).is_none());
    }

    #[test]
    fn a_database_that_points_past_its_records_is_refused() {
        let mut database = Database::new(&[("1.0.0.0/8", named("AU"))]);
        database.break_records();
        assert!(NetworkNames::read(&database.reader(), &NAME).is_none());
    }
}
