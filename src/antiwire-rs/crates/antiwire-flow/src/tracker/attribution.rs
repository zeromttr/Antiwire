//! How tracked flows are counted by their owner.

use antiwire_policy::{AppIdentity, AppKind, app_path_key};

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

/// The key the program `app` is counted by; `None` for any other kind of owner.
pub(super) fn program_key(app: &AppIdentity) -> Option<String> {
    app.executable().map(app_path_key)
}
