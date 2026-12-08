use super::*;
use crate::{CookieSource, ProcessIdentity, Protocol, SocketCookie};
use std::net::{IpAddr, Ipv4Addr};

mod accounting;
mod attribution;
mod cookies;
mod finishing;
mod local_close;
mod scan_cost;

impl FlowTable {
    /// A byte observation that carries no attribution.
    fn add_bytes(&mut self, key: FlowKey, timestamp: u64) -> UpsertOutcome {
        self.add_attributed_bytes(key, 0, None, timestamp)
    }

    /// A byte observation that carries a PID and perhaps a process, and no cookie.
    #[allow(clippy::needless_pass_by_value)]
    fn add_attributed_bytes(
        &mut self,
        key: FlowKey,
        pid: u32,
        process: Option<ProcessIdentity>,
        timestamp: u64,
    ) -> UpsertOutcome {
        self.add_attributed_bytes_ref(key, pid, process.as_ref(), timestamp, None)
    }
}

fn key(port: u16) -> FlowKey {
    FlowKey {
        protocol: Protocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        local_port: port,
        remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        remote_port: 443,
    }
}

fn cookie(value: u64) -> SocketCookie {
    SocketCookie {
        value,
        source: CookieSource::LinuxSockCookie,
    }
}
