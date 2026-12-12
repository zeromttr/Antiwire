//! Native PF status and ioctl errors.

use firew_core::{Error, ErrorKind};
use pfctl::PfCtl;

/// pfctl 0.7 `PfCtl::is_enabled` uses `DIOCGETSTATUS` without changing host state.
pub(crate) fn open_pf() -> Result<PfCtl, Error> {
    PfCtl::new().map_err(|e| map_pf_err_kind(&e, ErrorKind::PermissionDenied))
}

pub(crate) fn pf_enabled(pf: &mut PfCtl) -> Result<bool, Error> {
    pf.is_enabled()
        .map_err(|e| map_pf_err_kind(&e, ErrorKind::BackendUnavailable))
}

pub(crate) fn ensure_pf_enabled(pf: &mut PfCtl) -> Result<(), Error> {
    if pf_enabled(pf)? {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::BackendUnavailable,
            "PF is disabled on this host",
        ))
    }
}

pub(crate) fn map_pf_err_kind(err: &pfctl::Error, fallback: ErrorKind) -> Error {
    let text = err.to_string();
    let lower = text.to_ascii_lowercase();
    let kind = if lower.contains("permission denied")
        || lower.contains("operation not permitted")
        || lower.contains("eacces")
        || lower.contains("eperm")
    {
        ErrorKind::PermissionDenied
    } else if lower.contains("invalid") {
        ErrorKind::InvalidRule
    } else {
        fallback
    };
    Error::new(kind, format!("pf: {text}"))
}
