//! Bounded stdin and output for ipset(8) and pfctl(8).

use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use firew_core::{Error, ErrorKind};

const OUTPUT_LIMIT: u64 = 32 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);

/// Runs a system tool with a fixed locale. The caller classifies its exit status.
///
/// # Errors
/// Rejects relative paths, oversized output, timeouts and I/O failures.
pub fn run_tool(program: &str, args: &[&str], input: Option<&str>) -> Result<Output, Error> {
    if !Path::new(program).is_absolute() {
        return Err(Error::new(
            ErrorKind::InvalidConfiguration,
            "expected an absolute firewall tool path",
        ));
    }
    let mut command = Command::new(program);
    command.args(args).env_clear().env("LC_ALL", "C");
    run(&mut command, input, TIMEOUT).map_err(|e| {
        let kind = match e.kind() {
            io::ErrorKind::NotFound => ErrorKind::BackendUnavailable,
            io::ErrorKind::PermissionDenied => ErrorKind::PermissionDenied,
            io::ErrorKind::FileTooLarge => ErrorKind::LimitExceeded,
            _ => ErrorKind::Internal,
        };
        Error::new(kind, format!("{program}: {e}")).with_source(e)
    })
}

/// Returns stdout for commands where every unsuccessful exit is a failure.
///
/// # Errors
/// Classifies stderr with the calling backend's error vocabulary.
pub fn checked_stdout(
    output: Output,
    context: impl std::fmt::Display,
    classify: fn(&str) -> ErrorKind,
) -> Result<Vec<u8>, Error> {
    if output.status.success() {
        return Ok(output.stdout);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let detail = stderr.trim();
    Err(Error::new(classify(detail), format!("{context}: {detail}")))
}

fn read_limited(reader: impl Read, limit: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    let size = reader.take(limit + 1).read_to_end(&mut data)?;
    if u64::try_from(size).is_ok_and(|n| n <= limit) {
        Ok(data)
    } else {
        Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            "firewall tool output exceeded limit",
        ))
    }
}

fn run(command: &mut Command, input: Option<&str>, timeout: Duration) -> io::Result<Output> {
    let mut child = command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + timeout;
    // std::process::Stdio: drain both pipes while submitting the batch. Even
    // an early rejection can fill stderr before the child finishes reading.
    thread::scope(|scope| {
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");
        let out = scope.spawn(move || read_limited(stdout, OUTPUT_LIMIT));
        let err = scope.spawn(move || read_limited(stderr, OUTPUT_LIMIT));
        let writer = child
            .stdin
            .take()
            .zip(input)
            .map(|(mut pipe, text)| scope.spawn(move || pipe.write_all(text.as_bytes())));
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(result.err().unwrap_or_else(|| {
                        io::Error::new(io::ErrorKind::TimedOut, "firewall tool timed out")
                    }));
                }
            }
        };
        let stdout = out.join().expect("stdout reader")?;
        let stderr = err.join().expect("stderr reader")?;
        if let Some(writer) = writer {
            let written = writer.join().expect("stdin writer");
            if status.success() {
                written?;
            }
        }
        Ok(Output {
            status,
            stdout,
            stderr,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_relative_commands_and_truncated_listings() {
        assert_eq!(
            run_tool("pfctl", &[], None).unwrap_err().kind(),
            ErrorKind::InvalidConfiguration
        );
        assert_eq!(read_limited(&b"ab"[..], 2).unwrap(), b"ab");
        assert_eq!(
            read_limited(&b"abc"[..], 2).unwrap_err().kind(),
            io::ErrorKind::FileTooLarge
        );
    }

    #[test]
    fn captures_output_and_reaps_a_slow_child() {
        if std::env::var_os("FIREW_TEST_SLEEP").is_some() {
            thread::sleep(Duration::from_secs(5));
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let output = run_tool(exe.to_str().unwrap(), &["--list"], None).unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8(output.stdout)
            .unwrap()
            .contains("captures_output_and_reaps_a_slow_child"));
        let mut command = Command::new(exe);
        command
            .arg("captures_output_and_reaps_a_slow_child")
            .env("FIREW_TEST_SLEEP", "1");
        assert_eq!(
            run(&mut command, None, Duration::from_millis(50))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }
}
