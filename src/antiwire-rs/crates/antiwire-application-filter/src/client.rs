//! The daemon's end: gives the extension its list.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::{Blocked, DIRECTORY, Request, SOCKET};

/// How long the extension may take to answer, which it does from memory.
const TIMEOUT: Duration = Duration::from_secs(2);

/// A connection to the extension. What was blocked through it ends when it closes, unless it
/// is to be kept.
pub struct Connection(BufReader<UnixStream>);

impl Connection {
    /// # Errors
    ///
    /// The extension does not run, or something other than root is in its place.
    pub fn open() -> io::Result<Self> {
        let directory = std::fs::symlink_metadata(DIRECTORY)?;
        // Only root can have put a socket into such a directory.
        if !directory.is_dir() || directory.uid() != 0 || directory.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{DIRECTORY} is not root's alone"),
            ));
        }
        Self::open_in(Path::new(DIRECTORY))
    }

    pub(crate) fn open_in(directory: &Path) -> io::Result<Self> {
        let stream = UnixStream::connect(directory.join(SOCKET))?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        Ok(Self(BufReader::new(stream)))
    }

    /// Blocks `programs` and no others. With `keep` they stay blocked when this connection
    /// closes.
    ///
    /// # Errors
    ///
    /// The extension did not confirm it. What it blocks then is not known.
    pub fn block_only(&mut self, programs: &Blocked, keep: bool) -> io::Result<()> {
        let request = Request::Block {
            programs: programs.clone(),
            keep,
        };
        if self.ask(&request)? == *programs {
            Ok(())
        } else {
            Err(io::Error::other(
                "it blocks other programs than it was told",
            ))
        }
    }

    /// The programs blocked now.
    ///
    /// # Errors
    ///
    /// The extension did not answer, as when the filter is turned off.
    pub fn blocked(&mut self) -> io::Result<Blocked> {
        self.ask(&Request::Report)
    }

    fn ask(&mut self, request: &Request) -> io::Result<Blocked> {
        let mut line = serde_json::to_vec(request)?;
        line.push(b'\n');
        self.0.get_mut().write_all(&line)?;
        let mut answer = String::new();
        if self.0.read_line(&mut answer)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(serde_json::from_str(&answer)?)
    }
}
