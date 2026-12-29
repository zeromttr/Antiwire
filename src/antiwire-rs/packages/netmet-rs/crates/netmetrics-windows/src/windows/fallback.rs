//! IP Helper polling while ETW is unavailable.

use crate::owner_module;
use netmetrics_core::{FlowKey, Timestamp};
use netmetrics_sys::{BackendError, BackendErrorKind, BackendEvent, EventSink};
use std::collections::{HashMap, HashSet};

/// The fallback's name in the events it reports.
pub(super) const IP_HELPER_SOURCE: &str = "windows-ip-helper";

/// Snapshot-only polling of the owner tables while kernel ETW is unavailable, run by a
/// [`netmetrics_sys::SnapshotFallback`].
///
/// Opens and closes come from table diffs; there are no byte counts. The known sockets
/// persist across ETW retries, so returning to polling does not re-announce every socket.
#[derive(Debug, Default)]
pub(super) struct IpHelperFallback {
    previous: HashMap<FlowKey, i64>,
}

impl IpHelperFallback {
    /// The connections the fallback announced and has not seen close, for the source that
    /// takes over from it.
    pub(super) fn into_announced(self) -> HashSet<FlowKey> {
        self.previous.into_keys().collect()
    }

    /// Reads the owner tables once and reports what changed since the last poll.
    pub(super) fn poll(&mut self, sink: &EventSink) -> Result<(), BackendError> {
        let timestamp = Timestamp::now();
        // The owner-module tables carry pid and creation timestamp together, so this path
        // gets both attribution and identity from one call.
        let sockets = owner_module::snapshot().map_err(|detail| {
            BackendError::new(BackendErrorKind::Io, "windows-owner-module", detail)
        })?;
        let mut current = HashMap::with_capacity(sockets.len());
        for socket in &sockets {
            current.insert(socket.key, socket.created);
            // A changed timestamp on a known tuple means the port was recycled onto a new
            // socket between polls; the cookie lets the flow table split them.
            if self.previous.get(&socket.key) != Some(&socket.created) {
                sink.emit(BackendEvent::Opened {
                    key: socket.key,
                    pid: socket.pid,
                    unknown: None,
                    cookie: Some(socket.cookie()),
                    timestamp,
                    start_key: 0,
                });
            }
        }
        for key in self.previous.keys() {
            if !current.contains_key(key) {
                sink.emit(BackendEvent::Closed {
                    pid: 0,
                    key: *key,
                    at: timestamp.at,
                });
            }
        }
        self.previous = current;
        Ok(())
    }
}
