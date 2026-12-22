//! Keeps the host's packet filter running for the rules in it.
//!
//! Only macOS needs this. pf enforces nothing until a program enables it, and `firew` uses pf
//! without ever enabling it. So the daemon holds a pf reference of its own here, apart from the
//! one the port 53 divert holds, and releases it when its rules are gone. pf then goes back to
//! how it was, unless another program needs it.

use std::path::Path;

use crate::Result;

/// Keeps the packet filter running. The default is for a system where it always runs.
pub(crate) trait PacketFilter: Send {
    /// Starts it if it is not running, and keeps it running until told otherwise.
    fn hold(&mut self) -> Result<()> {
        Ok(())
    }

    /// Starts it again if another program stopped it. Returns whether one had.
    fn restart_if_stopped(&mut self) -> Result<bool> {
        Ok(false)
    }

    /// Lets it stop, once nothing else needs it either.
    fn release(&mut self) -> Result<()> {
        Ok(())
    }

    /// Leaves it running when this process ends, for rules that stay installed. The next
    /// [`Self::hold`] takes over.
    fn leave_running(&mut self) {}
}

/// This host's packet filter. What a later process needs to release it is kept in `data_dir`.
#[cfg(target_os = "macos")]
pub(crate) fn on_host(data_dir: &Path) -> Box<dyn PacketFilter> {
    Box::new(pf::Pf::new(data_dir))
}

/// This host's packet filter, which nothing has to start: `BFE` runs with Windows, and
/// nftables and iptables are part of the Linux kernel.
#[cfg(not(target_os = "macos"))]
pub(crate) fn on_host(_: &Path) -> Box<dyn PacketFilter> {
    struct AlwaysRunning;
    impl PacketFilter for AlwaysRunning {}
    Box::new(AlwaysRunning)
}

#[cfg(target_os = "macos")]
mod pf {
    use std::path::{Path, PathBuf};

    use firew_rs::ErrorKind;
    use netmetrics::PfReference;

    use super::PacketFilter;
    use crate::{EnforceError, Result};

    /// The file in the data directory that the token of the reference is recorded in. Every
    /// version must agree on it, so that one releases what another left. The divert has its own.
    const TOKEN_FILE: &str = "pf-firewall-token";

    pub(super) struct Pf {
        token_file: PathBuf,
        reference: Option<PfReference>,
    }

    impl Pf {
        pub(super) fn new(data_dir: &Path) -> Self {
            let token_file = data_dir.join(TOKEN_FILE);
            Self {
                // `--data-dir` may be relative. `netmetrics` refuses a path that still is.
                token_file: std::path::absolute(&token_file).unwrap_or(token_file),
                reference: None,
            }
        }
    }

    impl PacketFilter for Pf {
        fn hold(&mut self) -> Result<()> {
            if self.reference.is_none() {
                let reference = PfReference::take(&self.token_file)
                    .map_err(|error| failure("PF could not be enabled", &error))?;
                self.reference = Some(reference);
            }
            Ok(())
        }

        fn restart_if_stopped(&mut self) -> Result<bool> {
            self.reference.as_mut().map_or(Ok(false), |reference| {
                reference
                    .renew()
                    .map_err(|error| failure("PF could not be kept enabled", &error))
            })
        }

        fn release(&mut self) -> Result<()> {
            self.reference.take().map_or(Ok(()), |reference| {
                reference
                    .release()
                    .map_err(|error| failure("PF could not be released", &error))
            })
        }

        fn leave_running(&mut self) {
            if let Some(reference) = self.reference.take() {
                reference.keep();
            }
        }
    }

    fn failure(what: &str, error: &str) -> EnforceError {
        firew_rs::Error::new(ErrorKind::BackendUnavailable, format!("{what}: {error}")).into()
    }
}
