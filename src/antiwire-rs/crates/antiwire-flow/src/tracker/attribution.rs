//! The attribution predicates for tracked flows: what kind of owner a flow has, and which
//! later evidence may change it.

use super::ActiveFlow;
use super::FlowTracker;
use crate::process_resolver;
use crate::processor::ReportedOwner;
use crate::store::FlowStore;
use crate::system_services;
use netmetrics_core::{CookieSource, FlowMeta, SocketCookie};

impl<S: FlowStore> FlowTracker<S> {
    /// Maps empty unattributed flows to the canonical `Unknown (No Owner)` application row.
    pub(super) fn normalize_unattributed(
        &self,
        app_id: i32,
        app_path: String,
        app_name: String,
    ) -> (i32, String, String) {
        if app_path.is_empty() && app_id == 0 {
            if let Some(processor) = &self.processor {
                return processor.unknown_no_owner();
            }
        }
        (app_id, app_path, app_name)
    }

    pub(super) fn normalize_active_flow(&self, flow: &mut ActiveFlow) {
        if flow.app_path.is_empty() && flow.app_id == 0 {
            let (app_id, app_path, app_name) =
                self.normalize_unattributed(0, String::new(), String::new());
            flow.app_id = app_id;
            flow.app_path = app_path;
            flow.app_name = app_name;
        }
    }
}

/// The kind of owner a closed connection ended with, as an index into the
/// tracker's closed-owner counts: an application with a real executable path,
/// `System`, a process known by name only, no owner, a process that had
/// exited, and any other unknown.
pub(super) fn closed_owner_kind(app_path: &str, app_name: &str) -> usize {
    if system_services::is_system_identity(app_path, app_name) {
        1
    } else if app_path.is_empty() || app_path.eq_ignore_ascii_case("Unknown (No Owner)") {
        3
    } else if app_path.eq_ignore_ascii_case("Unknown (Exited)") {
        4
    } else if process_resolver::is_unknown_placeholder(app_path) {
        5
    } else if process_resolver::is_synthetic_path(app_path) {
        2
    } else {
        0
    }
}

pub(super) fn is_unknown_attribution(flow: &ActiveFlow) -> bool {
    flow.app_name
        .eq_ignore_ascii_case(process_resolver::UNKNOWN_APP_NAME)
        || flow.app_path.eq_ignore_ascii_case("Unknown (Exited)")
}

/// Acceptance rule for a later identity of a flow.
///
/// Unknown rows take any named identity. A placeholder already carries a real
/// name, so only a real path may replace it: a fallback or unknown result is
/// never an upgrade.
pub(super) fn identity_upgrade_acceptable(
    placeholder: bool,
    app_path: &str,
    app_name: &str,
) -> bool {
    if app_path.is_empty() || app_name.eq_ignore_ascii_case(process_resolver::UNKNOWN_APP_NAME) {
        return false;
    }
    if placeholder && process_resolver::is_synthetic_path(app_path) {
        return false;
    }
    true
}

/// Whether a flow owned by `current` takes `incoming` as its owner although it has one: on
/// Windows, a flow first owned by the System process, which sends for others, takes the
/// first user owner netmet names, with that owner's identity. Mirrors netmet's `FlowTable`.
pub(super) fn replaces_system(current: u32, incoming: u32) -> bool {
    process_resolver::is_windows_system(current)
        && incoming != 0
        && !process_resolver::is_windows_system(incoming)
}

/// Whether evidence from process `incoming` speaks for a flow owned by `known`: either
/// is unknown, or they are one process. A different known PID is another socket reusing
/// the tuple, never a correction; [`replaces_system`] is the one exception, and its caller
/// applies it first. Mirrors netmet's `should_update_process`.
pub(super) fn same_owner(known: u32, incoming: u32) -> bool {
    known == 0 || incoming == 0 || known == incoming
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

/// Whether nothing names the flow's owner yet: netmet may still name it, with a later
/// open event or with the close.
pub(super) fn is_unowned(flow: &ActiveFlow) -> bool {
    is_unknown_attribution(flow)
        || (flow.pid == 0
            && flow.app_id == 0
            // A folded System identity whose store id is still pending (the
            // sighting write failed transiently) already has its owner: the id
            // is retried at flush time.
            && !system_services::is_system_identity(&flow.app_path, &flow.app_name))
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

/// Stable key for counting applications; `None` for flows without a real owner.
pub(super) fn application_identity(path: &str, name: &str) -> Option<String> {
    let path = path.trim();
    if path.is_empty()
        || process_resolver::is_synthetic_path(path)
        || name.eq_ignore_ascii_case(process_resolver::UNKNOWN_APP_NAME)
    {
        return None;
    }
    // Windows paths are case-insensitive; elsewhere case distinguishes files.
    Some(if cfg!(windows) {
        path.to_ascii_lowercase()
    } else {
        path.to_owned()
    })
}
