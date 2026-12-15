//! Detach the interactive daemon from its parent console / job object.
//!
//! ## Why this exists
//!
//! Closing a terminal window delivers `CTRL_CLOSE` to the console process group,
//! which Tokio parks long enough for DNS restore. **System restart is different:**
//! Windows Terminal / `conhost` / `cargo` typically sit in a Job Object. On reboot
//! the job is torn down with `TerminateProcess` on every member — no
//! `WM_QUERYENDSESSION`, no console control event, no chance to restore DNS.
//!
//! Re-spawning ourselves with `CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS`
//! makes the daemon a first-class process that receives normal session-end
//! messages and is not killed merely because the terminal died.

#![allow(unsafe_code)]

use anyhow::Context;
use std::env;
use std::ffi::OsString;
use std::process::{Command, Stdio};
use tracing::{info, warn};
use windows::Win32::System::Console::FreeConsole;
/// Passed to the breakaway copy, so it runs the daemon instead of detaching
/// again.
const DETACHED_CHILD_FLAG: &str = "--detached-child";

/// If we are still attached to a parent job/console, re-launch ourselves as a
/// breakaway detached process and exit the parent with success.
/// `detached_child` is whether this process is that breakaway copy.
///
/// Returns `true` when this process should continue running the daemon.
pub fn ensure_detached_or_continue(foreground: bool, detached_child: bool) -> bool {
    if foreground {
        info!("--foreground: staying attached to the parent console/job");
        return true;
    }
    if detached_child {
        // Child process: drop the console so CSRSS treats us as a GUI-class
        // process for shutdown (session-end window owns notifications).
        // SAFETY: [FreeConsole](https://learn.microsoft.com/en-us/windows/console/freeconsole) only affects this process.
        match unsafe { FreeConsole() } {
            Ok(()) => info!("detached daemon: freed console; session-end window owns shutdown"),
            Err(error) => warn!(%error, "FreeConsole failed after detach"),
        }
        return true;
    }

    match relaunch_detached() {
        Ok(()) => {
            info!("spawned breakaway detached antiwire-daemon; parent exiting");
            false
        }
        Err(error) => {
            warn!(
                error = %format!("{error:#}"),
                "could not detach from parent job/console; continuing attached \
                 (system restart may hard-kill this process before DNS restore)"
            );
            true
        }
    }
}

fn relaunch_detached() -> anyhow::Result<()> {
    let exe = env::current_exe().context("current_exe")?;
    let mut args: Vec<OsString> = env::args_os().skip(1).collect();
    if !args.iter().any(|a| a == "--no-service") {
        args.push(OsString::from("--no-service"));
    }
    args.push(OsString::from(DETACHED_CHILD_FLAG));
    let mut command = Command::new(exe);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    antiwire_update::launcher::detach_breakaway(&mut command);
    command.spawn().context("spawn detached daemon")?;
    Ok(())
}
