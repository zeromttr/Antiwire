//! Asks netmet which process a query came from.
//!
//! [`ClientSocket`] decides where that is looked up, and does all of it that may block
//! apart from the reply: what the client's socket has to be open for comes as a read of the
//! socket tables to run before the reply is sent, and the rest runs after it, on the
//! attribution workers. This says where that read runs ([`Scans`]).

use std::cell::RefCell;
use std::net::SocketAddr;

use antiwire_tuning::DNS_QUERY_DEADLINE;
use netmetrics::{ClientSocket, OwnerLookup, Protocol, TableRead, TableUse};
use tokio::runtime::{Handle, RuntimeFlavor};

use crate::query_context::{DnsQueryContext, Transport};

/// Where a read of the socket tables runs that has to come before the reply.
#[derive(Clone, Copy)]
pub(crate) enum Scans<'a> {
    /// On this thread, stepping off its async worker where it can: for a
    /// query answered on a task of its own, a TCP connection's or a miss's.
    Here,
    /// Handed to the reply of a query a UDP receive loop answers itself, so a
    /// read never stalls that loop.
    HandedOff(&'a HandedOffLookups),
}

/// The client a query came from, and where the socket tables are read for its
/// owner.
#[derive(Clone, Copy)]
pub(crate) struct QueryClient<'a> {
    pub(crate) context: &'a DnsQueryContext,
    pub(crate) scans: Scans<'a>,
}

impl<'a> QueryClient<'a> {
    /// A client whose owner is looked up on this thread ([`Scans::Here`]).
    pub(crate) fn scanned_here(context: &'a DnsQueryContext) -> Self {
        Self {
            context,
            scans: Scans::Here,
        }
    }
}

impl QueryClient<'_> {
    /// Begins to look up the client's owner. Call it before the reply is sent, while the
    /// client still holds its socket open, and finish it off the reply path.
    pub(crate) fn owner(self, tables: TableUse) -> OwnerLookup {
        let (lookup, read) = socket_of(self.context).owner(tables);
        match (read, self.scans) {
            (Some(read), Scans::HandedOff(lookups)) => lookups.0.borrow_mut().push(read),
            (Some(read), Scans::Here) => run_here(read),
            (None, _) => {}
        }
        lookup
    }
}

/// The socket `context`'s query came from. Its client gives up at the query deadline.
fn socket_of(context: &DnsQueryContext) -> ClientSocket {
    let protocol = match context.transport {
        Transport::Tcp => Protocol::Tcp,
        Transport::Udp => Protocol::Udp,
    };
    let received_at = context.received_at;
    let deadline = received_at
        .checked_add(DNS_QUERY_DEADLINE)
        .unwrap_or(received_at);
    let address = SocketAddr::new(context.client_addr, context.client_port);
    let socket = ClientSocket::new(protocol, address, received_at, deadline);
    match &context.tcp {
        Some(connection) => socket.on_connection(connection),
        None => socket,
    }
}

/// Runs `read` on this thread, first stepping off the async worker on a multi-threaded
/// runtime so its other tasks keep running.
fn run_here(read: TableRead) {
    match Handle::try_current() {
        Ok(runtime) if runtime.runtime_flavor() != RuntimeFlavor::CurrentThread => {
            tokio::task::block_in_place(|| read.run());
        }
        _ => read.run(),
    }
}

/// Reads of the socket tables a receive loop hands off while it answers one query, to run
/// before that query's reply is sent, on a thread that may block. They have to see the
/// client's socket, and the client closes it once the reply arrives.
#[derive(Default)]
pub(crate) struct HandedOffLookups(RefCell<Vec<TableRead>>);

impl HandedOffLookups {
    /// These reads, or `None` when nothing was handed off.
    pub(crate) fn any(mut self) -> Option<Self> {
        (!self.0.get_mut().is_empty()).then_some(self)
    }

    /// Runs the reads. Blocks for them; run it where that may.
    pub(crate) fn run(self) {
        for read in self.0.into_inner() {
            read.run();
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use netmetrics::Ownership;
    use parking_lot::Mutex;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::time::{Duration, Instant};

    /// A client that has just asked, and the socket it asked from, open until dropped.
    ///
    /// Tests take turns, each long enough for the tables to be due a read again. A lookup
    /// made while another test's read runs gets none before the reply, and by the time it
    /// can read them itself the socket is closed.
    pub(crate) fn waiting_client() -> (impl Sized, DnsQueryContext) {
        static TURN: Mutex<()> = Mutex::new(());
        let turn = TURN.lock();
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client socket");
        let local = socket.local_addr().expect("client address");
        std::thread::sleep(Duration::from_millis(300));
        let context = DnsQueryContext {
            tcp: None,
            client_addr: local.ip(),
            client_port: local.port(),
            transport: Transport::Udp,
            received_at: Instant::now(),
        };
        ((socket, turn), context)
    }

    /// The owner found for a client that closes its socket once it is answered.
    fn owner_of_a_closing_client(scans: Scans<'_>, before_reply: impl FnOnce()) -> Ownership {
        let (socket, context) = waiting_client();
        let context = &context;
        let lookup = QueryClient { context, scans }.owner(TableUse::Everywhere);
        before_reply();
        drop(socket);
        lookup.finish()
    }

    #[test]
    fn a_receive_loop_hands_its_reads_to_the_reply() {
        assert!(
            HandedOffLookups::default().any().is_none(),
            "a reply with nothing handed off carries no reads"
        );
        let lookups = HandedOffLookups::default();
        let owner = owner_of_a_closing_client(Scans::HandedOff(&lookups), || {
            for read in lookups.0.take() {
                read.run();
            }
        });
        assert_eq!(owner, Ownership::Resolved(std::process::id()));
    }

    /// Off a runtime, on a current-thread one, which cannot step off its worker, and on a
    /// multi-threaded one.
    #[test]
    fn a_task_of_its_own_reads_where_it_is() {
        let look = || owner_of_a_closing_client(Scans::Here, || {});
        let me = Ownership::Resolved(std::process::id());
        assert_eq!(look(), me);
        for mut runtime in [
            tokio::runtime::Builder::new_current_thread(),
            tokio::runtime::Builder::new_multi_thread(),
        ] {
            let runtime = runtime.build().expect("runtime");
            assert_eq!(runtime.block_on(async { look() }), me);
        }
    }
}
