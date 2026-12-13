//! What becomes of outbound DNS that bypasses the resolver, in whichever form this process
//! may use.
//!
//! With `WinDivert` turned on ([`crate::enable_windivert`]) it is sent back to the
//! stub, which answers it: [`crate::dns_divert`]. That needs the driver, so it exists only
//! on `x86_64`. Otherwise it is refused with the Windows Filtering Platform, which needs
//! no driver and works on every architecture: [`crate::dns_block`].

use netmetrics_core::{DivertReport, LocalEndpoint, Protocol};

use crate::dns_block::{self, ActiveBlock};

pub(crate) use netmetrics_core::DNS_PORT;
/// The port DNS over TLS and DNS over QUIC use.
pub(crate) const ENCRYPTED_DNS_PORT: u16 = 853;

/// The live divert. Dropping it removes it.
pub struct DnsDivert {
    /// Held for its `Drop`, which removes the divert.
    _form: Form,
}

/// Each form is held for its `Drop`.
enum Form {
    /// Bypassing DNS is sent to the stub by `WinDivert`.
    #[cfg(target_arch = "x86_64")]
    Redirect {
        _divert: crate::dns_divert::ActiveDivert,
    },
    /// Bypassing DNS is refused by the Windows Filtering Platform.
    Block { _block: ActiveBlock },
}

/// Installs the divert: the `WinDivert` redirect when `WinDivert` is turned on, and the
/// filter-platform block otherwise. Which one is decided here, once: drop the divert and
/// install it again after turning `WinDivert` on or off.
///
/// # Errors
///
/// When the form chosen cannot be installed. A redirect that fails is not replaced by a
/// block.
pub fn install(redirect_v6: bool, report: DivertReport) -> Result<DnsDivert, String> {
    #[cfg(target_arch = "x86_64")]
    if crate::windivert_opt_in::windivert_enabled() {
        let form = Form::Redirect {
            _divert: crate::dns_divert::install(redirect_v6, report)?,
        };
        return Ok(DnsDivert { _form: form });
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = redirect_v6;
    let form = Form::Block {
        _block: dns_block::install(report)?,
    };
    Ok(DnsDivert { _form: form })
}

/// Original local endpoint of a query the `WinDivert` redirect sent to the stub. `None`
/// for every other client: the block rewrites nothing.
#[must_use]
pub fn original_endpoint(protocol: Protocol, endpoint: LocalEndpoint) -> Option<LocalEndpoint> {
    #[cfg(target_arch = "x86_64")]
    {
        crate::dns_divert::original_endpoint(protocol, endpoint)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (protocol, endpoint);
        None
    }
}
