//! Process and cookie enrichment guarded by socket identity.

use super::FlowTable;
use crate::process::{WINDOWS_SYSTEM_PID, started_by};
use crate::{CookieSource, FlowKey, FlowMeta, ProcessIdentity, SocketCookie};

impl FlowTable {
    /// Gives the flow `meta` describes the owner `pid`, and returns whether it changed. A flow
    /// keeps the first owner it is given. On Windows, one first given the System process,
    /// which sends for others, takes the first user owner that follows and keeps that one
    /// (#27); the System process's identity goes with it.
    pub(super) fn take_owner(meta: &mut FlowMeta, pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        let replaces_system =
            cfg!(windows) && meta.pid == WINDOWS_SYSTEM_PID && pid != WINDOWS_SYSTEM_PID;
        if meta.pid != 0 && !replaces_system {
            return false;
        }
        if replaces_system {
            meta.process = None;
        }
        meta.pid = pid;
        true
    }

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
                    || (current.start_ts == 0 && started_by(incoming, meta.open_ts));
                // A flow keeps the path it was named with. Another path for the same process
                // is an exec after the flow opened, and a bare name would lose the path.
                let keeps_name = !current.executable.contains(['\\', '/'])
                    || incoming.executable == current.executable;
                same_instance && keeps_name && current != incoming
            }
            None => started_by(incoming, meta.open_ts),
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

    /// Records `pid` on a flow that is already tracked and still unowned, or owned only by
    /// the System process on Windows.
    ///
    /// Returns false when the flow is absent or keeps the owner it has, so a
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
        if !Self::take_owner(&mut entry.meta, pid) {
            return false;
        }
        let process_changed = Self::should_update_process(&entry.meta, pid, process);
        if process_changed {
            entry.meta.process = process.cloned();
        }
        true
    }

    /// Backfills process identity on active rows attributed to `pid`, each with the process
    /// `process_at` gives for when the row opened.
    pub fn update_process<'a>(
        &mut self,
        pid: u32,
        mut process_at: impl FnMut(u64) -> Option<&'a ProcessIdentity>,
    ) -> usize {
        let mut updated = 0;
        for entry in self
            .entries
            .values_mut()
            .filter(|entry| entry.meta.pid == pid)
        {
            let process = process_at(entry.meta.open_ts);
            if Self::should_update_process(&entry.meta, pid, process) {
                entry.meta.process = process.cloned();
                updated += 1;
            }
        }
        updated
    }
}
