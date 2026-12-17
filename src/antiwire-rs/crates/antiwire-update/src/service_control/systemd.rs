//! The `antiwire-daemon.service` systemd unit on Linux.
//!
//! The unit belongs to the package, so the updater never edits it: an upgrade
//! installs a new package, whose files replace the old ones under the same
//! paths. [`DaemonService::set_image`] is therefore refused. Stop, start, and
//! the health check go through `systemctl`.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

use super::{DaemonService, Proof, confirm_settled, poll_until};
use crate::commands::{self, QUICK};
use crate::{UpdateError, readiness};
use antiwire_system_program::system_command;

/// The unit in `packaging/linux/antiwire-daemon.service`.
const UNIT: &str = "antiwire-daemon.service";

/// The daemon's systemd unit.
#[derive(Debug, Clone)]
pub struct SystemdDaemonService {
    data_dir: PathBuf,
}

/// The unit properties the swap reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UnitStatus {
    pub active_state: String,
    pub sub_state: String,
    pub main_pid: Option<u32>,
}

impl UnitStatus {
    fn running(&self) -> Option<u32> {
        (self.active_state == "active" && self.sub_state == "running")
            .then_some(self.main_pid)
            .flatten()
    }

    fn stopped(&self) -> bool {
        matches!(self.active_state.as_str(), "inactive" | "failed")
    }
}

/// Reads `systemctl show --property=…` output: one `Key=value` per line.
pub(crate) fn parse_show(output: &str) -> UnitStatus {
    let mut status = UnitStatus::default();
    for line in output.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "ActiveState" => value.clone_into(&mut status.active_state),
            "SubState" => value.clone_into(&mut status.sub_state),
            "MainPID" => status.main_pid = value.trim().parse().ok().filter(|pid| *pid != 0),
            _ => {}
        }
    }
    status
}

impl SystemdDaemonService {
    /// The unit, for a daemon whose data directory is `data_dir`.
    #[must_use]
    pub fn new(data_dir: &Path) -> Self {
        Self {
            data_dir: data_dir.to_path_buf(),
        }
    }

    fn status() -> Result<UnitStatus, UpdateError> {
        let output = systemctl_ok(
            "read the daemon unit",
            &["show", UNIT, "--property=ActiveState,SubState,MainPID"],
        )?;
        Ok(parse_show(&String::from_utf8_lossy(&output.stdout)))
    }
}

impl DaemonService for SystemdDaemonService {
    fn stop(&self, timeout: Duration) -> Result<(), UpdateError> {
        let deadline = Instant::now() + timeout;
        systemctl_ok("stop the daemon unit", &["stop", "--no-block", UNIT])?;
        poll_until(
            deadline,
            || Ok(Self::status()?.stopped().then_some(())),
            || {
                UpdateError::Service(format!(
                    "{UNIT} did not stop within {} seconds",
                    timeout.as_secs()
                ))
            },
        )
    }

    fn set_image(&self, _daemon_exe: &Path, _data_dir: &Path) -> Result<(), UpdateError> {
        Err(UpdateError::Service(format!(
            "{UNIT} belongs to the antiwire package; install a package to change it"
        )))
    }

    /// Enables and starts the unit, waits for its process to give `proof`, then
    /// until the same process has run for `settle`.
    ///
    /// Enabling is part of starting because a package from before
    /// `preremove.sh` checked its argument disables the unit during an RPM
    /// upgrade. The package's post-install script may already have started the
    /// new daemon; `start` leaves a running unit alone.
    fn start_healthy(
        &self,
        proof: Proof,
        start_timeout: Duration,
        settle: Duration,
    ) -> Result<(), UpdateError> {
        // The daemon the post-install script started may have announced itself
        // already; only another process's announcement is stale.
        readiness::discard_stale(&self.data_dir, Self::status()?.running())?;
        // The package may have replaced the unit file.
        systemctl_ok("reload systemd", &["daemon-reload"])?;
        systemctl_ok("enable the daemon unit", &["enable", UNIT])?;
        // A build that kept crashing, restarted by `Restart=on-failure`, the
        // package scripts and the swap, can leave the unit over its start rate
        // limit, and systemd then refuses this start. `reset-failed` "also
        // resets ... the start rate limit counter" (systemctl(1)). A failure
        // here is only logged: the start below reports what matters.
        if let Err(error) = systemctl_ok("reset the daemon unit", &["reset-failed", UNIT]) {
            tracing::warn!(%error, "a start limit the daemon reached may still apply");
        }
        // Waits for a stop that is still finishing, so it gets the whole budget.
        let start = systemctl(&["start", UNIT], start_timeout)?;
        if !start.status.success() {
            return Err(UpdateError::Unhealthy(format!(
                "{UNIT} did not start: {}",
                commands::stderr(&start)
            )));
        }

        let running = || Ok(Self::status()?.running());
        let ready = || Ok(running()?.filter(|pid| proof.given_by(*pid, &self.data_dir)));
        let pid = poll_until(Instant::now() + start_timeout, ready, || {
            UpdateError::Unhealthy(format!(
                "the daemon was not ready within {} seconds",
                start_timeout.as_secs()
            ))
        })?;
        // `Restart=on-failure` brings a crashed daemon back with a new pid.
        confirm_settled(settle, pid, running)
    }
}

/// Runs `systemctl` to `action`, and fails unless it succeeds.
fn systemctl_ok(action: &str, args: &[&str]) -> Result<Output, UpdateError> {
    commands::succeeded(action, systemctl(args, QUICK)?)
}

fn systemctl(args: &[&str], timeout: Duration) -> Result<Output, UpdateError> {
    let mut command =
        system_command("systemctl").map_err(|error| UpdateError::io("find", "systemctl", error))?;
    commands::run(command.args(args), timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_running_unit() {
        let status = parse_show("ActiveState=active\nSubState=running\nMainPID=4242\n");
        assert_eq!(status.running(), Some(4242));
        assert!(!status.stopped());
    }

    #[test]
    fn a_restarting_unit_is_not_running() {
        let status = parse_show("ActiveState=activating\nSubState=auto-restart\nMainPID=0\n");
        assert_eq!(status.running(), None);
        assert!(!status.stopped());
    }

    #[test]
    fn inactive_and_failed_are_stopped() {
        assert!(parse_show("ActiveState=inactive\nSubState=dead\nMainPID=0").stopped());
        assert!(parse_show("ActiveState=failed\nSubState=failed\nMainPID=0").stopped());
    }
}
