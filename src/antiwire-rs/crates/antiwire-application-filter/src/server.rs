//! The extension's end: holds the list and tells what it blocks.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::{Blocked, DIRECTORY, Request, SOCKET};

/// The programs blocked, as the daemon last said.
#[derive(Clone, Default)]
pub struct Filter(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    /// Whether macOS has the filter look at connections. While it does not, nothing is
    /// blocked, and the daemon gets no answer.
    running: bool,
    listening: bool,
    programs: Blocked,
    /// The connection the list came through, which it ends with. `None` for one to keep.
    holder: Option<u64>,
    connections: u64,
}

impl Filter {
    /// Starts to answer the daemon.
    ///
    /// # Errors
    ///
    /// The socket cannot be made where only root reaches it.
    pub fn start(&self) -> io::Result<()> {
        self.start_in(Path::new(DIRECTORY))
    }

    pub(crate) fn start_in(&self, directory: &Path) -> io::Result<()> {
        let mut state = self.state();
        if !state.listening {
            let listener = listen(directory)?;
            let filter = self.clone();
            std::thread::Builder::new()
                .name("daemon".to_owned())
                .spawn(move || filter.accept(&listener))?;
            state.listening = true;
        }
        state.running = true;
        Ok(())
    }

    /// Stops answering, and forgets what was blocked. It can be started again.
    pub fn stop(&self) {
        let mut state = self.state();
        state.running = false;
        state.programs.clear();
        state.holder = None;
    }

    /// Whether a connection of one of `programs` is blocked. They are only asked for while
    /// something is.
    pub fn blocks(&self, outbound: bool, programs: impl FnOnce() -> Vec<String>) -> bool {
        if self.state().programs.is_empty() {
            return false;
        }
        let programs = programs();
        let state = self.state();
        programs.iter().any(|program| {
            state.programs.get(program).is_some_and(|blocked| {
                if outbound {
                    blocked.outbound
                } else {
                    blocked.inbound
                }
            })
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn accept(&self, listener: &UnixListener) {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                // Out of descriptors, most likely. Trying at once would only spin.
                std::thread::sleep(std::time::Duration::from_secs(1));
                continue;
            };
            let filter = self.clone();
            // The daemon tries again when it gets no answer.
            let _ = std::thread::Builder::new()
                .name("connection".to_owned())
                .spawn(move || filter.serve(&stream));
        }
    }

    /// Answers until the daemon is gone or says something else than a request.
    fn serve(&self, mut stream: &UnixStream) {
        let connection = {
            let mut state = self.state();
            state.connections += 1;
            state.connections
        };
        for line in BufReader::new(stream).lines() {
            let answer = line
                .ok()
                .and_then(|line| serde_json::from_str(&line).ok())
                .and_then(|request| self.answer(connection, request))
                .and_then(|programs| serde_json::to_string(&programs).ok());
            let Some(answer) = answer else { break };
            if stream.write_all(format!("{answer}\n").as_bytes()).is_err() {
                break;
            }
        }
        let mut state = self.state();
        if state.holder == Some(connection) {
            state.programs.clear();
            state.holder = None;
        }
    }

    /// The programs blocked after `request`, or `None` while the filter does not run.
    fn answer(&self, connection: u64, request: Request) -> Option<Blocked> {
        let mut state = self.state();
        if !state.running {
            return None;
        }
        if let Request::Block { programs, keep } = request {
            state.programs = programs;
            state.holder = (!keep).then_some(connection);
        }
        Some(state.programs.clone())
    }
}

/// Listens in `directory`, which nobody else can enter.
fn listen(directory: &Path) -> io::Result<UnixListener> {
    // One that is there is of a filter that is gone, or was put there by somebody else.
    match std::fs::remove_dir_all(directory) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    std::fs::DirBuilder::new().mode(0o700).create(directory)?;
    UnixListener::bind(directory.join(SOCKET))
}

#[cfg(test)]
mod tests;
