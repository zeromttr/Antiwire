//! Who owns the socket a request reached a server on this host from.
//!
//! Two sources can say. The record of the native events names a socket's owner whatever
//! became of the socket since, but its reader can lag the request, by up to a second on
//! Windows. The socket tables name an owner at once, but only while the socket is open, and
//! a client may close its socket as soon as it has its answer.
//!
//! So a lookup is begun before the answer is sent, with [`ClientSocket::owner`], which takes
//! what can be had without blocking, and finished after it, with [`OwnerLookup::finish`].
//! The record answers wherever a reader keeps one. The tables are read before the answer
//! only where none does ([`TableRead`]), and after it for what the record missed, such as a
//! socket opened before the reader started.

use crate::dns_divert::original_endpoint;
use crate::owner_cache::{Pending, SocketOwnerCache, WithoutScan};
use netmetrics_core::endpoint_owner::{
    TcpConnection, endpoint_owner_at, endpoint_owners_available, recorded_endpoint_owner_at,
};
use netmetrics_core::{
    ATTRIBUTION, AttributionCounters, EndpointOwner, LocalEndpoint, Ownership, Protocol,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::{Duration, Instant};

#[cfg(all(test, windows))]
mod live;
#[cfg(test)]
mod tests;

/// How long after a request the record's reader is waited for. On Windows a marker normally
/// ends the wait much sooner, and the rest covers a session that cannot say how far it has
/// come, which delivers within about a second.
const RECORD_WAIT: Duration = if cfg!(windows) {
    Duration::from_millis(1_250)
} else {
    Duration::from_millis(50)
};

/// Where a lookup the record cannot answer may read the socket tables.
///
/// On Windows that reads one protocol's tables in well under a millisecond. Elsewhere it
/// walks every process's open files, which takes tens of milliseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TableUse {
    /// Only where it is cheap: elsewhere such a client has no owner.
    WhereCheap,
    /// Everywhere.
    Everywhere,
}

/// The socket a request came from, as the server that took the request saw it.
#[derive(Clone, Debug)]
pub struct ClientSocket {
    protocol: Protocol,
    address: SocketAddr,
    asked_at: Instant,
    answer_by: Instant,
    connection: Option<Arc<TcpConnection>>,
}

impl ClientSocket {
    /// The socket at `address`, which sent a request that arrived at `asked_at`. The client
    /// waits for the answer until `answer_by` at the latest: after that its port may be
    /// another socket's, so the tables are not read for it.
    ///
    /// A client whose DNS the divert ([`crate::dns_divert`]) sent here has the address the
    /// divert gave it. It is looked up by its own.
    #[must_use]
    pub const fn new(
        protocol: Protocol,
        address: SocketAddr,
        asked_at: Instant,
        answer_by: Instant,
    ) -> Self {
        Self {
            protocol,
            address,
            asked_at,
            answer_by,
            connection: None,
        }
    }

    /// The same socket, as the client end of `connection`, which the request came over: an
    /// owner found for one request then names the later ones at once.
    #[must_use]
    pub fn on_connection(self, connection: &Arc<TcpConnection>) -> Self {
        Self {
            // Only Windows records both ends of a connect, without which no owner can be
            // told to be the connection's.
            connection: cfg!(windows).then(|| Arc::clone(connection)),
            ..self
        }
    }

    /// Begins to look up the process that owns the socket. Call it before the answer is
    /// sent, while the client still holds the socket open; it never blocks.
    ///
    /// Where the lookup needs the tables before then, it comes with a [`TableRead`]. Run
    /// that somewhere it may block, and send the answer after it.
    #[must_use]
    pub fn owner(self, tables: TableUse) -> (OwnerLookup, Option<TableRead>) {
        if let Some(pid) = self.connection.as_ref().and_then(|open| open.cached()) {
            return (OwnerLookup::known(Ownership::Resolved(pid)), None);
        }
        let seen = LocalEndpoint {
            address: self.address.ip(),
            port: self.address.port(),
        };
        let client = Client {
            protocol: self.protocol,
            endpoint: original_endpoint(self.protocol, seen).unwrap_or(seen),
            asked_at: self.asked_at,
            answer_by: self.answer_by,
            tables,
        };
        let recorded = if cfg!(windows) {
            // Reading it also asks for the events it lacks, so finishing finds them sooner.
            recorded_endpoint_owner_at(client.protocol, client.endpoint, client.asked_at)
        } else if endpoint_owners_available() {
            // The reader proves within about a millisecond that it has caught up, so the
            // whole lookup is left to `finish`.
            EndpointOwner::Behind
        } else {
            EndpointOwner::Unavailable
        };
        client.begin(recorded, self.connection, SocketOwnerCache::shared())
    }
}

/// A lookup of a request's sender ([`ClientSocket::owner`]), to finish once the answer is
/// sent.
#[derive(Debug)]
pub struct OwnerLookup(Progress);

#[derive(Debug)]
enum Progress {
    Known(Ownership),
    Open(Open),
}

impl OwnerLookup {
    const fn known(owner: Ownership) -> Self {
        Self(Progress::Known(owner))
    }

    /// The process that owned the socket when the request came. May wait for the record's
    /// reader, for about a second after the request at most, and may read the socket tables:
    /// call it where that holds nothing up.
    #[must_use]
    pub fn finish(self) -> Ownership {
        match self.0 {
            Progress::Known(owner) => owner,
            Progress::Open(open) => {
                let connection = open.connection.clone();
                let (protocol, endpoint) = (open.client.protocol, open.client.endpoint);
                let asked_at = open.client.asked_at;
                open.finish(
                    |at, wait| match &connection {
                        Some(connection) if at == asked_at => {
                            connection.owner_at(endpoint, at, wait)
                        }
                        _ => endpoint_owner_at(protocol, endpoint, at, wait),
                    },
                    SocketOwnerCache::shared(),
                )
            }
        }
    }
}

/// A read of the socket tables that has to come before the answer, since the client may
/// close its socket once it has that.
///
/// Dropping it unrun is allowed, as when a server holds as many answers back as it may: the
/// lookup then reads the tables itself when it is finished, and names the owner only if the
/// socket is still open.
#[derive(Debug)]
pub struct TableRead {
    client: Client,
    found: SyncSender<Ownership>,
}

impl TableRead {
    /// Reads the tables, or waits for a read already running that will show the socket.
    /// Blocks for that long.
    pub fn run(self) {
        self.run_in(SocketOwnerCache::shared());
    }

    fn run_in(self, tables: &SocketOwnerCache<'_>) {
        // Not held to the refresh interval, unlike a lookup: a read is asked for here only
        // when one is due, so another started since usually answers, and where that one
        // failed the answer must not be held back for the rest of the interval.
        let client = &self.client;
        let read = tables.snapshot_since(client.protocol, client.asked_at, client.answer_by);
        let found = found(read.map(|snapshot| {
            snapshot
                .owners()
                .local_endpoint_owner(client.protocol, client.endpoint)
        }));
        if let Some(owner) = found {
            // The lookup may have been dropped; its owner is then not needed.
            let _ = self.found.send(owner);
        }
    }
}

/// What a lookup is for.
#[derive(Clone, Copy, Debug)]
struct Client {
    protocol: Protocol,
    /// The client's own endpoint, not one a divert gave it.
    endpoint: LocalEndpoint,
    asked_at: Instant,
    answer_by: Instant,
    tables: TableUse,
}

impl Client {
    /// Takes what `recorded`, the record as it stands, and the newest read of `tables` say.
    fn begin(
        self,
        recorded: EndpointOwner,
        connection: Option<Arc<TcpConnection>>,
        tables: &SocketOwnerCache<'_>,
    ) -> (OwnerLookup, Option<TableRead>) {
        let open = |provisional, table| {
            OwnerLookup(Progress::Open(Open {
                client: self,
                connection,
                provisional,
                table,
            }))
        };
        match recorded {
            EndpointOwner::Resolved(pid) => (open(Some(pid), None), None),
            EndpointOwner::Unavailable if !self.may_read_tables() => {
                (OwnerLookup::known(Ownership::NotFound), None)
            }
            EndpointOwner::Unavailable => {
                match tables.owner_without_scan(self.protocol, self.endpoint, self.asked_at) {
                    WithoutScan::Owner(owner) => (OwnerLookup::known(owner), None),
                    // A read is running, or none is due yet. Waiting for one would hold up
                    // the answer, so finishing does, and may find the socket closed.
                    WithoutScan::ScanNotDue => (open(None, None), None),
                    WithoutScan::ScanDue => {
                        let (found, table) = sync_channel(1);
                        let read = TableRead {
                            client: self,
                            found,
                        };
                        (open(None, Some(table)), Some(read))
                    }
                }
            }
            _ => (open(None, None), None),
        }
    }

    const fn may_read_tables(self) -> bool {
        cfg!(windows) || matches!(self.tables, TableUse::Everywhere)
    }

    /// The owner `recorded` gives for the request, given a moment and how long it may wait
    /// for the reader to reach it, or else the one `tables` do.
    fn settle(
        self,
        recorded: impl Fn(Instant, Duration) -> EndpointOwner,
        tables: &SocketOwnerCache<'_>,
    ) -> Ownership {
        // Counted from the request, not from now: lookups are finished one after another,
        // and a reader that stalls must hold a queue of them up once, not once each.
        let wait = RECORD_WAIT.saturating_sub(self.asked_at.elapsed());
        let at_request = recorded(self.asked_at, wait);
        self.count_recorded(at_request);
        if let EndpointOwner::Resolved(pid) = at_request {
            return Ownership::Resolved(pid);
        }
        if Instant::now() > self.answer_by {
            AttributionCounters::count(&ATTRIBUTION.client_table_skipped);
            return Ownership::NotFound;
        }
        // The record named no owner for the request. One it names now was bound since, and
        // the tables would show that socket.
        if let EndpointOwner::Resolved(_) = recorded(Instant::now(), Duration::ZERO) {
            AttributionCounters::count(&ATTRIBUTION.client_table_rebound);
            return Ownership::NotFound;
        }
        let owner = if self.may_read_tables() {
            let (asked_at, answer_by) = (self.asked_at, self.answer_by);
            found(tables.owner(self.protocol, self.endpoint, asked_at, answer_by))
                .unwrap_or(Ownership::NotFound)
        } else {
            Ownership::NotFound
        };
        AttributionCounters::count(if owner.resolved_pid().is_some() {
            &ATTRIBUTION.client_table_resolved
        } else {
            &ATTRIBUTION.client_table_unresolved
        });
        owner
    }

    fn count_recorded(self, recorded: EndpointOwner) {
        AttributionCounters::count(match recorded {
            EndpointOwner::Resolved(_) => &ATTRIBUTION.client_recorded,
            EndpointOwner::NotFound => &ATTRIBUTION.client_not_found,
            EndpointOwner::Untrusted => &ATTRIBUTION.client_untrusted,
            EndpointOwner::Behind => &ATTRIBUTION.client_behind,
            EndpointOwner::Unavailable => &ATTRIBUTION.client_unavailable,
        });
        let on_loopback = self.endpoint.address.is_loopback();
        if on_loopback && !matches!(recorded, EndpointOwner::Resolved(_)) {
            AttributionCounters::count(&ATTRIBUTION.client_loopback_misses);
        }
    }
}

/// The owner a read of the tables that ended with `read` gives, or `None` when it could not
/// read them, which says nothing of the client.
fn found(read: Result<Ownership, Pending>) -> Option<Ownership> {
    match read {
        Ok(owner) => Some(owner),
        // The port may be another socket's by now.
        Err(Pending::DeadlinePassed) => Some(Ownership::NotFound),
        Err(Pending::ScanFailed) => None,
    }
}

/// A lookup with more to find out.
#[derive(Debug)]
struct Open {
    client: Client,
    connection: Option<Arc<TcpConnection>>,
    /// The owner the record named as the lookup began. It is not the answer: a close of that
    /// socket, and the bind of the endpoint's next one, may still have been on their way.
    provisional: Option<u32>,
    /// What the [`TableRead`] handed out finds. Nothing comes when that is dropped, or could
    /// not read the tables.
    table: Option<Receiver<Ownership>>,
}

impl Open {
    fn finish(
        self,
        recorded: impl Fn(Instant, Duration) -> EndpointOwner,
        tables: &SocketOwnerCache<'_>,
    ) -> Ownership {
        if let Some(table) = self.table {
            let left = self
                .client
                .answer_by
                .saturating_duration_since(Instant::now());
            if let Ok(owner) = table.recv_timeout(left) {
                return owner;
            }
        }
        let owner = self.client.settle(recorded, tables);
        if let Some(pid) = self.provisional {
            AttributionCounters::count(if owner == Ownership::Resolved(pid) {
                &ATTRIBUTION.client_provisional_confirmed
            } else {
                &ATTRIBUTION.client_provisional_overturned
            });
        }
        owner
    }
}
