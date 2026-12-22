//! Writes small `MaxMind` databases.

use std::net::{IpAddr, Ipv6Addr};

use maxminddb::Reader;

/// The bits an IPv4 prefix is under, `::/96`.
const IPV4_DEPTH: u32 = 96;

/// Prefixes `MaxMind` points at the IPv4 networks: IPv4-mapped, Teredo and 6to4.
const IPV4_ALIASES: [(&str, u32); 3] = [("::ffff:0:0", 96), ("2001::", 32), ("2002::", 16)];

/// `value` in the data format of the file.
pub(crate) fn text(value: &str) -> Vec<u8> {
    encode(2, value.len(), value.as_bytes())
}

pub(crate) fn map(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let entries_bytes: Vec<u8> = entries
        .iter()
        .flat_map(|(key, value)| [text(key), value.clone()].concat())
        .collect();
    encode(7, entries.len(), &entries_bytes)
}

/// Sizes up to 284, which take one byte more from 29 on.
fn encode(kind: u8, size: usize, bytes: &[u8]) -> Vec<u8> {
    let extra = size.checked_sub(29);
    let extra = extra.map(|extra| u8::try_from(extra).expect("a size up to 284"));
    let mut value = vec![kind << 5 | u8::try_from(size.min(29)).expect("at most 29")];
    value.extend(extra);
    value.extend(bytes);
    value
}

#[derive(Clone, Copy)]
enum Branch {
    Empty,
    Node(usize),
    Record(usize),
}

/// A database under construction. Networks must not overlap.
pub(crate) struct Database {
    nodes: Vec<[Branch; 2]>,
    records: Vec<u8>,
}

impl Database {
    /// One record for each network, such as `("1.0.0.0/24", map(..))`.
    pub(crate) fn new(networks: &[(&str, Vec<u8>)]) -> Self {
        let mut database = Self {
            nodes: vec![[Branch::Empty; 2]],
            records: Vec::new(),
        };
        for (network, record) in networks {
            let (address, length) = network.split_once('/').expect("address/length");
            let length: u32 = length.parse().expect("prefix length");
            let (bits, length) = match address.parse().expect("address") {
                IpAddr::V4(address) => (u128::from(address.to_bits()), IPV4_DEPTH + length),
                IpAddr::V6(address) => (address.to_bits(), length),
            };
            database.set(bits, length, Branch::Record(database.records.len()));
            database.records.extend(record);
        }
        let ipv4 = (0..IPV4_DEPTH).fold(0, |node, _| database.child(node, 0));
        for (address, length) in IPV4_ALIASES {
            let address: Ipv6Addr = address.parse().expect("address");
            database.set(address.to_bits(), length, Branch::Node(ipv4));
        }
        database
    }

    fn set(&mut self, address: u128, length: u32, branch: Branch) {
        let bit = |depth: u32| usize::from(address >> (127 - depth) & 1 == 1);
        let node = (0..length - 1).fold(0, |node, depth| self.child(node, bit(depth)));
        self.nodes[node][bit(length - 1)] = branch;
    }

    /// The node at `side` of `node`, added when there is none.
    fn child(&mut self, node: usize, side: usize) -> usize {
        match self.nodes[node][side] {
            Branch::Node(child) => child,
            Branch::Empty => {
                self.nodes.push([Branch::Empty; 2]);
                let child = self.nodes.len() - 1;
                self.nodes[node][side] = Branch::Node(child);
                child
            }
            Branch::Record(_) => panic!("networks overlap"),
        }
    }

    /// Drops the records the tree points at.
    pub(crate) fn break_records(&mut self) {
        self.records.clear();
    }

    pub(crate) fn bytes(&self) -> Vec<u8> {
        let number = |value: usize| u32::try_from(value).expect("a small file").to_be_bytes();
        let mut file = Vec::new();
        for branch in self.nodes.iter().flatten() {
            file.extend(number(match branch {
                Branch::Empty => self.nodes.len(),
                Branch::Node(node) => *node,
                Branch::Record(offset) => self.nodes.len() + 16 + offset,
            }));
        }
        file.extend([0; 16]);
        file.extend(&self.records);
        file.extend(b"\xab\xcd\xefMaxMind.com");
        let short = |value: u8| encode(5, 1, &[value]);
        file.extend(map(&[
            ("binary_format_major_version", short(2)),
            ("binary_format_minor_version", short(0)),
            // An extended kind: 64-bit numbers and arrays, both empty here.
            ("build_epoch", vec![0, 9 - 7]),
            ("database_type", text("Test")),
            ("description", map(&[])),
            ("ip_version", short(6)),
            ("languages", vec![0, 11 - 7]),
            ("node_count", encode(6, 4, &number(self.nodes.len()))),
            ("record_size", short(32)),
        ]));
        file
    }

    pub(crate) fn reader(&self) -> Reader<Vec<u8>> {
        Reader::from_source(self.bytes()).expect("a database the reader accepts")
    }
}
