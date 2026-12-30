//! Blocks programs with the eBPF programs of `netmetrics`.

use std::path::{Path, PathBuf};

use antiwire_policy::RuleDirection;
use netmetrics::program_block::{self, BlockedTraffic, ProgramBlocker};

use super::{Blocked, ProgramFilter};

/// Where the BPF file system is, which systemd mounts at boot. What is to outlive the daemon is
/// pinned below it, until the computer restarts.
const BPF_FILE_SYSTEM: &str = "/sys/fs/bpf";

/// Only trying tells whether the kernel can.
pub(super) const UNSUPPORTED: Option<&str> = None;

fn pins(prefix: &str) -> PathBuf {
    Path::new(BPF_FILE_SYSTEM).join(prefix)
}

pub(super) fn start(prefix: &str, outlive_process: bool) -> Result<Box<dyn ProgramFilter>, String> {
    let pins = pins(prefix);
    let blocker = match ProgramBlocker::start(&pins, outlive_process) {
        Err(error) if outlive_process => {
            let blocker = ProgramBlocker::start(&pins, false)?;
            tracing::warn!(%error, "programs are only blocked while the daemon runs");
            blocker
        }
        started => started?,
    };
    Ok(Box::new(blocker))
}

pub(super) fn clear_leftover(prefix: &str) -> Result<(), String> {
    program_block::clear_leftover(&pins(prefix))
}

impl ProgramFilter for ProgramBlocker {
    fn block_only(&mut self, programs: &Blocked) -> Result<(), String> {
        let programs = programs
            .iter()
            .map(|(path, direction)| (path.clone(), traffic(*direction)))
            .collect();
        ProgramBlocker::block_only(self, &programs)
    }

    fn catch_up(&mut self) -> Result<(), String> {
        self.adopt_open_sockets()
    }

    fn leave_installed(self: Box<Self>) -> Result<(), String> {
        ProgramBlocker::leave_installed(*self)
    }
}

fn traffic(direction: RuleDirection) -> BlockedTraffic {
    BlockedTraffic {
        outbound: direction != RuleDirection::Inbound,
        inbound: direction != RuleDirection::Outbound,
    }
}
