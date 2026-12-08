//! Process and cookie enrichment guarded by socket identity.

use super::FlowTable;
use crate::{CookieSource, FlowKey, FlowMeta, ProcessIdentity, SocketCookie};
use std::sync::Arc;

impl FlowTable {
    pub(super) fn should_update_process(
        meta: &FlowMeta,
        incoming_pid: u32,
        incoming: Option<&ProcessIdentity>,
    ) -> bool {
        let Some(incoming) = incoming else {
            return false;
        };
        if incoming_pid == 0 || (meta.pid != 0 && meta.pid != incoming_pid) {
            return false;
        }
        match meta.process.as_ref() {
            Some(current) => {
                let same_instance = current.start_ts == incoming.start_ts
                    || (current.start_ts == 0 && incoming.start_ts <= meta.open_ts);
                let keeps_path = !current.executable.contains(['\\', '/'])
                    || incoming.executable.contains(['\\', '/']);
                same_instance && keeps_path && current != incoming
            }
            None => incoming.start_ts == 0 || incoming.start_ts <= meta.open_ts,
        }
    }

    pub(super) fn should_upgrade_cookie(
        stored: Option<SocketCookie>,
        incoming: Option<SocketCookie>,
    ) -> bool {
        match (stored, incoming) {
            (None, Some(_)) => true,
            (Some(stored), Some(incoming)) => {
                stored.source == CookieSource::LinuxInode
                    && incoming.source == CookieSource::LinuxSockCookie
            }
            _ => false,
        }
    }

    /// Records `pid` on a flow that is already tracked and still unowned.
    ///
    /// Returns false when the flow is absent or already has an owner, so a
    /// close cannot create a connection that was never opened here.
    pub fn adopt_pid_if_present(
        &mut self,
        key: FlowKey,
        pid: u32,
        process: Option<&ProcessIdentity>,
    ) -> bool {
        if pid == 0 {
            return false;
        }
        let key = self.resolve_existing_key(key);
        let Some(entry) = self.entries.get_mut(&key) else {
            return false;
        };
        if entry.meta.pid != 0 {
            return false;
        }
        let process_changed = Self::should_update_process(&entry.meta, pid, process);
        let meta = Arc::make_mut(&mut entry.meta);
        meta.pid = pid;
        if process_changed {
            meta.process = process.cloned();
        }
        true
    }

    /// Backfills process identity on active rows attributed to `pid`.
    pub fn update_process(&mut self, pid: u32, process: &ProcessIdentity) -> usize {
        let mut updated = 0;
        for entry in self.entries.values_mut() {
            if entry.meta.pid == pid && Self::should_update_process(&entry.meta, pid, Some(process))
            {
                Arc::make_mut(&mut entry.meta).process = Some(process.clone());
                updated += 1;
            }
        }
        updated
    }
}
