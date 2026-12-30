//! Blocks programs with the content filter of `antiwire-application-filter`.
//!
//! The user turns that filter on and off at any time, and macOS runs it apart from the daemon.
//! So a rule is refused while the filter is off, and the caller's next try finds it on.

use antiwire_application_filter::{Blocked as Programs, BlockedTraffic, Connection};

use super::{Blocked, ProgramFilter};

/// Only asking the filter tells whether it is on.
pub(super) const UNSUPPORTED: Option<&str> = None;

struct ApplicationFilter {
    /// What is blocked, as last asked for.
    programs: Programs,
    /// Whether the blocks stay when the daemon dies.
    keep: bool,
    /// What the blocks were made through. `None` until the filter took some.
    connection: Option<Connection>,
}

/// There is one filter, so the prefix that tells the rules of a test from the daemon's has
/// nothing to name.
pub(super) fn start(_: &str, outlive_process: bool) -> Result<Box<dyn ProgramFilter>, String> {
    clear_leftover("")?;
    Ok(Box::new(ApplicationFilter {
        programs: Programs::new(),
        keep: outlive_process,
        connection: None,
    }))
}

pub(super) fn clear_leftover(_: &str) -> Result<(), String> {
    match open() {
        Ok(mut connection) => connection
            .block_only(&Programs::new(), false)
            .map_err(|error| error.to_string()),
        // A filter that is off blocks nothing.
        Err(_) => Ok(()),
    }
}

impl ApplicationFilter {
    /// Has the filter block `programs`, through a new connection when macOS started it again
    /// since.
    fn block(&mut self) -> Result<(), String> {
        if let Some(connection) = &mut self.connection
            && connection.block_only(&self.programs, self.keep).is_ok()
        {
            return Ok(());
        }
        let mut connection = open()?;
        connection
            .block_only(&self.programs, self.keep)
            .map_err(|error| error.to_string())?;
        self.connection = Some(connection);
        Ok(())
    }
}

impl ProgramFilter for ApplicationFilter {
    fn is_available(&self) -> bool {
        open().is_ok()
    }

    fn block_only(&mut self, programs: &Blocked) -> Result<(), String> {
        let programs = programs.iter().map(|(path, blocked)| {
            let blocked = BlockedTraffic {
                outbound: blocked.outbound,
                inbound: blocked.inbound,
            };
            (path.clone(), blocked)
        });
        let before = std::mem::replace(&mut self.programs, programs.collect());
        self.block().inspect_err(|_| self.programs = before)
    }

    /// macOS shows the filter every new connection, so there is nothing to catch up with.
    fn catch_up(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn leave_installed(mut self: Box<Self>) -> Result<(), String> {
        self.keep = true;
        // Without a connection nothing is blocked.
        let left = match self.connection {
            Some(_) => self.block(),
            None => Ok(()),
        };
        self.connection = None;
        left
    }
}

impl Drop for ApplicationFilter {
    /// Blocks that are to outlive the daemon would stay when their connection closes.
    fn drop(&mut self) {
        if self.connection.is_some() {
            self.programs.clear();
            self.keep = false;
            if let Err(error) = self.block() {
                tracing::warn!(%error, "programs may still be blocked");
            }
        }
    }
}

/// Connects to the filter, which only answers while it is on.
fn open() -> Result<Connection, String> {
    Connection::open()
        .and_then(|mut connection| connection.blocked().map(|_| connection))
        .map_err(|error| format!("the application filter is not turned on: {error}"))
}
