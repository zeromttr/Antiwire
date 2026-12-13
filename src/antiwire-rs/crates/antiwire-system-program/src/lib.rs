//! Locate system programs without searching the process environment.

use std::io::{self, Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_COMMAND_OUTPUT: u64 = 1024 * 1024;

#[cfg(unix)]
const SYSTEM_DIRS: [&str; 4] = ["/usr/bin", "/usr/sbin", "/bin", "/sbin"];

/// `name` in the system directories, or `None` when it is not installed.
#[must_use]
pub fn system_program(name: &str) -> Option<PathBuf> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return None;
    }
    #[cfg(windows)]
    {
        let root = system_directory().ok()?;
        let path = if name == "powershell" {
            root.join(r"WindowsPowerShell\v1.0\powershell.exe")
        } else {
            root.join(format!("{name}.exe"))
        };
        path.is_file().then_some(path)
    }
    #[cfg(unix)]
    SYSTEM_DIRS
        .iter()
        .map(|dir| std::path::Path::new(dir).join(name))
        .find(|path| path.is_file())
}

/// [`system_program`], or a `NotFound` error naming `name`.
///
/// # Errors
///
/// When `name` is in none of the system directories.
pub fn require_system_program(name: &str) -> std::io::Result<PathBuf> {
    system_program(name).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{name} is not installed in a system directory"),
        )
    })
}

/// Microsoft Learn: `GetSystemDirectoryW` returns the length excluding NUL
/// on success, or the required capacity including NUL if it does not fit.
#[cfg(windows)]
#[expect(unsafe_code, reason = "Read the trusted system directory from Windows")]
fn system_directory() -> io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt as _;
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buffer = [0u16; 260];
    // SAFETY: the binding takes the size from this writable UTF-16 slice.
    let len = unsafe { GetSystemDirectoryW(Some(&mut buffer)) } as usize;
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    if len >= buffer.len() {
        return Err(io::Error::other("system path too long"));
    }
    Ok(std::ffi::OsString::from_wide(&buffer[..len]).into())
}

/// Run a system utility with a deadline and bounded output.
///
/// # Errors
/// Fails on missing utilities, unsuccessful status, timeout or excessive output.
pub fn run_command(program: &str, arguments: &[&str]) -> io::Result<String> {
    run_command_with_timeout(
        Command::new(require_system_program(program)?)
            .env("LC_ALL", "C")
            .args(arguments),
        COMMAND_TIMEOUT,
    )
}

fn run_command_with_timeout(command: &mut Command, timeout: Duration) -> io::Result<String> {
    let mut output = tempfile::tempfile()?;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(output.try_clone()?)
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + timeout;
    let status = loop {
        let status = match child.try_wait() {
            Ok(status) => status,
            Err(error) => {
                stop_command(&mut child);
                return Err(error);
            }
        };
        if let Some(status) = status {
            break status;
        }
        if output.metadata()?.len() > MAX_COMMAND_OUTPUT {
            stop_command(&mut child);
            return Err(io::Error::other("system command output too large"));
        }
        if Instant::now() >= deadline {
            stop_command(&mut child);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "system command command timed out",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if !status.success() {
        return Err(io::Error::other(format!(
            "system command command exited with {status}"
        )));
    }
    if output.metadata()?.len() > MAX_COMMAND_OUTPUT {
        return Err(io::Error::other("system command output too large"));
    }
    output.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    output
        .take(MAX_COMMAND_OUTPUT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_COMMAND_OUTPUT {
        return Err(io::Error::other("system command output too large"));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn stop_command(child: &mut std::process::Child) {
    let _ = child.kill();
    // Reap killed children on Unix instead of leaving zombies. Poll with a
    // bounded grace so even an unresponsive kernel cannot extend the deadline
    // into another unbounded wait.
    let deadline = Instant::now() + Duration::from_millis(250);
    while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn windows_programs_use_system_paths() {
        let root = system_directory().unwrap();
        for name in ["arp", "ipconfig", "netsh", "schtasks", "powershell"] {
            assert!(require_system_program(name).unwrap().starts_with(&root));
        }
        assert!(system_program("../arp").is_none());
    }
    #[test]
    fn timeout_test_child() {
        if std::env::var_os("ANTIWIRE_NETMAP_TIMEOUT_CHILD").is_some() {
            std::thread::sleep(Duration::from_secs(30));
        }
    }

    #[test]
    fn inspection_command_has_a_deadline() {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "tests::timeout_test_child", "--nocapture"])
            .env("ANTIWIRE_NETMAP_TIMEOUT_CHILD", "1");
        let started = Instant::now();
        let error = run_command_with_timeout(&mut command, Duration::from_millis(100)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn stopped_inspection_command_is_reaped() {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::timeout_test_child"])
            .env("ANTIWIRE_NETMAP_TIMEOUT_CHILD", "1")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        stop_command(&mut child);
        assert!(child.try_wait().unwrap().is_some());
    }

    #[test]
    fn a_program_that_is_not_installed_is_not_found() {
        assert_eq!(system_program("antiwire-no-such-program"), None);
        let error = require_system_program("antiwire-no-such-program").expect_err("absent");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }

    #[cfg(unix)]
    #[test]
    fn finds_a_system_tool_by_absolute_path() {
        let shell = system_program("sh").expect("every Unix has sh");
        assert!(shell.is_absolute());
        assert!(SYSTEM_DIRS.iter().any(|dir| shell.starts_with(dir)));
    }
}
