//! How tracked flows are counted by their owner.

use antiwire_policy::{AppIdentity, AppKind};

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
