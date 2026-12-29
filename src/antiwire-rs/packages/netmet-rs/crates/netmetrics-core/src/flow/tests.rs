use super::*;
use crate::test_support::moment;
use crate::{
    CookieSource, Owner, ProcessIdentity, ProcessInfo, ProcessTable, Protocol, SocketCookie,
    Timestamp, UnknownCause,
};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

mod accounting;
mod attribution;
mod cookies;
mod finishing;
mod local_close;
mod sharing;

impl FlowTable {
    /// A byte observation that carries no attribution.
    fn add_bytes(&mut self, key: FlowKey, timestamp: Timestamp) -> UpsertOutcome {
        self.add_attributed_bytes_ref(key, 0, |_| None, UnknownCause::NoSource, timestamp, None)
    }
}

fn key(port: u16) -> FlowKey {
    FlowKey {
        protocol: Protocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        local_port: port,
        remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        remote_port: 443,
        sharer: 0,
    }
}

fn cookie(value: u64) -> SocketCookie {
    SocketCookie {
        value,
        source: CookieSource::LinuxSockCookie,
    }
}
