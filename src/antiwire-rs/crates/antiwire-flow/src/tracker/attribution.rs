//! The attribution predicates for tracked flows: what kind of owner a flow has, and which
//! later evidence may change it.

use crate::process_resolver;
use crate::processor::ReportedOwner;
use antiwire_policy::{AppIdentity, AppKind};
use netmetrics_core::{CookieSource, FlowMeta, SocketCookie};

/// The kind of owner a closed connection ended with, as an index into the
/// tracker's closed-owner counts: a program, the system, a process known by
/// name only, no owner, and a process that had exited.
pub(super) fn closed_owner_kind(kind: AppKind) -> usize {
    match kind {
        AppKind::Program => 0,
        AppKind::System => 1,
        AppKind::NameOnly => 2,
        AppKind::NoOwner => 3,
        AppKind::Unidentified => 4,
    }
}

/// Whether a flow owned by `known` takes the owner `incoming` that an event from netmet
/// names for it, both PIDs, zero for none.
///
/// netmet names a flow's owner when it opens, names it again when it learns the owner
/// better, and closes it with the owner it ended with, so the latest event is the
/// flow's owner, whatever the flow had: another process that had the PID when the flow
/// opened, more of the same process, or less. Two events are not netmet's word on the
/// flow. One that names no process says nothing of a flow that has one. And one that
/// names another process is another socket reusing the tuple, except on Windows, where
/// a flow first owned by the System process, which sends for others, takes the first
/// user owner. Mirrors netmet's `FlowTable`.
pub(super) fn takes_owner(known: u32, incoming: u32) -> bool {
    let replaces_system = process_resolver::is_windows_system(known)
        && !process_resolver::is_windows_system(incoming);
    incoming != 0 && (known == 0 || known == incoming || replaces_system)
}

/// Creation timestamp of the process netmet names for the flow, when it gave one.
/// Ownerless metadata carries none, so a PID-less event can neither prove
/// continuity (adopting a foreign identity) nor poison it (blocking a later
/// real owner with a bogus timestamp that matches nothing observable).
pub(super) fn attributable_process_start_ts(meta: &FlowMeta) -> Option<u64> {
    ReportedOwner::of(&meta.owner)
        .start_ts
        .filter(|start_ts| *start_ts > 0)
}

/// Mirrors [`netmetrics_core::FlowTable`]'s cookie-source upgrade rule.
///
/// A cookie only compares against one from the same source, so a coarse `LinuxInode`
/// cookie has to yield to the boot-unique `LinuxSockCookie` when one arrives. Without the
/// upgrade the stored source never changes and a recycled tuple goes undetected.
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

/// The key the program at `path` is counted by.
pub(super) fn path_key(path: &str) -> String {
    // Windows paths are case-insensitive; elsewhere case distinguishes files.
    if cfg!(windows) {
        path.to_ascii_lowercase()
    } else {
        path.to_owned()
    }
}

/// [`path_key`] of the program `app` is; `None` for any other kind of owner.
pub(super) fn program_key(app: &AppIdentity) -> Option<String> {
    app.executable().map(path_key)
}
