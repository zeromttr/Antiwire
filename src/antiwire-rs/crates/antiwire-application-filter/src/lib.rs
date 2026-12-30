//! Blocks the traffic of applications on macOS.
//!
//! pf matches addresses and ports, not programs. What macOS offers for programs is a content
//! filter, `NEFilterDataProvider`, which only runs in a system extension. This crate holds:
//!
//! - `antiwire-application-filter-extension`, the system extension. It asks nobody about a
//!   connection: it holds the list of blocked programs and looks each connection up in it.
//! - `antiwire-application-filter`, the application that carries the extension and turns it on
//!   and off, since macOS only takes one from an application the user runs.
//! - This library, with which the daemon gives the extension its list, over a socket that only
//!   root can reach.
//!
//! macOS runs neither without an Apple Developer ID certificate, so releases have none of it.
//! See `packaging/macos/application-filter/README.md`.

// The socket is a Unix one.
#![cfg(unix)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

mod client;
mod server;

pub use client::Connection;
pub use server::Filter;

/// The bundle identifier of the system extension.
pub const EXTENSION_IDENTIFIER: &str = "com.antiwire.application-filter.extension";

/// Where the extension listens for the daemon. macOS empties `/var/run` when it starts.
const DIRECTORY: &str = "/var/run/antiwire-application-filter";
const SOCKET: &str = "socket";

/// The blocked traffic of each program, by the path of its executable.
pub type Blocked = BTreeMap<String, BlockedTraffic>;

/// Which connections of a program are blocked, by the end that opens them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedTraffic {
    pub outbound: bool,
    pub inbound: bool,
}

/// What the daemon asks of the extension, one JSON value a line. Each is answered with the
/// [`Blocked`] programs after it.
#[derive(Debug, Serialize, Deserialize)]
enum Request {
    /// Block these programs and no others, for as long as the connection stays open. With
    /// `keep` they stay blocked when it closes.
    Block { programs: Blocked, keep: bool },
    /// Change nothing.
    Report,
}
