//! Runs the system programs the updater depends on, each with a deadline and a
//! limit on how much of its output is kept.

use std::process::{Command, Output};
use std::time::Duration;

use crate::UpdateError;

/// For a program that answers at once.
pub(crate) const QUICK: Duration = Duration::from_secs(30);
/// For a program that unpacks an archive or installs a package, which is left half
/// installed if it is stopped partway.
pub(crate) const LONG: Duration = Duration::from_secs(10 * 60);

/// Copies, zips and unzips app bundles with their symlinks and code signature
/// intact: ditto(1).
#[cfg(target_os = "macos")]
pub(crate) const DITTO: &str = "/usr/bin/ditto";

/// How much of the end of a package manager's output is kept.
const KEPT_OUTPUT: u64 = 64 * 1024;

/// Runs `command` and returns how it exited and what it printed.
///
/// # Errors
///
/// When it cannot start, runs past `timeout`, or prints too much. An
/// unsuccessful exit is not an error: check `status`.
pub(crate) fn run(command: &mut Command, timeout: Duration) -> Result<Output, UpdateError> {
    antiwire_system_program::run(command, timeout)
        .map_err(|error| UpdateError::io("run", command.get_program(), error))
}

/// Runs a package manager for up to [`LONG`]. However much it prints, only the end
/// of it is kept, where the reason for a failure is.
///
/// # Errors
///
/// As [`run`], except for printing too much.
pub(crate) fn run_package_manager(command: &mut Command) -> Result<Output, UpdateError> {
    antiwire_system_program::run_keeping_tail(command, LONG, KEPT_OUTPUT)
        .map_err(|error| UpdateError::io("run", command.get_program(), error))
}

/// `output`, if its program succeeded, and otherwise why it could not `action`.
pub(crate) fn succeeded(action: &str, output: Output) -> Result<Output, UpdateError> {
    if output.status.success() {
        return Ok(output);
    }
    let problem = stderr(&output);
    Err(UpdateError::Service(format!(
        "could not {action}: {problem}"
    )))
}

/// What `output` printed to standard error, trimmed.
pub(crate) fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_that_cannot_start_is_named_in_the_error() {
        let error = run(&mut Command::new("antiwire-no-such-program"), QUICK)
            .expect_err("it does not exist");
        assert!(error.to_string().contains("antiwire-no-such-program"));
    }
}
