//! System programs: found only in the system directories, and run bounded.
//!
//! [`system_program`] finds a utility without searching `PATH`. [`run`] runs a
//! child with a deadline and a cap on what it may print, and kills it, with the
//! processes it started, when either is passed. [`run_keeping_tail`] has only the
//! deadline. [`run_command`] is the first two together for a utility whose output
//! is parsed.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
pub mod command_line;
#[cfg(windows)]
mod job;

/// How long [`run_command`] lets a utility run.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
/// The most a child may write to stdout, and to stderr, before it is stopped.
const MAX_COMMAND_OUTPUT: u64 = 1024 * 1024;
/// How often [`run`] checks on a child.
const POLL: Duration = Duration::from_millis(10);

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
        let path = system_directory().ok()?.join(format!("{name}.exe"));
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
pub fn require_system_program(name: &str) -> io::Result<PathBuf> {
    system_program(name).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("{name} is not installed in a system directory"),
        )
    })
}

/// A command for the system utility `name`, with `LC_ALL=C` so text it
/// prints for people is in the one locale its parsers expect.
///
/// # Errors
///
/// When `name` is in none of the system directories.
pub fn system_command(name: &str) -> io::Result<Command> {
    let mut command = Command::new(require_system_program(name)?);
    command.env("LC_ALL", "C");
    Ok(command)
}

/// The directory Windows keeps its own programs in, such as `C:\Windows\System32`.
///
/// # Errors
///
/// When Windows does not say, or its path is longer than 259 characters.
// Microsoft Learn: `GetSystemDirectoryW` returns the length excluding NUL
// on success, or the required capacity including NUL if it does not fit.
#[cfg(windows)]
#[expect(unsafe_code, reason = "Read the trusted system directory from Windows")]
pub fn system_directory() -> io::Result<PathBuf> {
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

/// Runs the system utility `program` with `arguments`, and returns what it
/// printed.
///
/// # Errors
///
/// When the utility is not installed, cannot start, exits unsuccessfully,
/// runs past its deadline or prints too much.
pub fn run_command(program: &str, arguments: &[&str]) -> io::Result<String> {
    let output = run(system_command(program)?.args(arguments), COMMAND_TIMEOUT)?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{program} exited with {}",
            output.status
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Runs `command` with no stdin and no console window, and returns how it
/// exited and what it printed.
///
/// The child is stopped when `timeout` passes or it prints more than 1 MiB
/// to either stream. On Windows it runs in a job that kills every process it
/// started when the job closes, so a descendant cannot outlive it; a program
/// that starts children must not do so before it is assigned to the job,
/// which happens right after it starts. On Unix stopping it kills the process
/// group it leads: every descendant that did not move to another. Output goes to
/// unnamed temporary files, so a descendant holding a pipe open cannot keep this
/// waiting.
///
/// # Errors
///
/// When the child cannot start, runs past `timeout` (`TimedOut`) or prints
/// too much. An unsuccessful exit is not an error: check `status`.
pub fn run(command: &mut Command, timeout: Duration) -> io::Result<Output> {
    run_bounded(command, timeout, None)
}

/// [`run`], except that the child may print any amount, of which the last `kept`
/// bytes of each stream are returned: for one that must not be stopped partway.
///
/// # Errors
///
/// As [`run`], except for printing too much.
pub fn run_keeping_tail(command: &mut Command, timeout: Duration, kept: u64) -> io::Result<Output> {
    run_bounded(command, timeout, Some(kept))
}

fn run_bounded(command: &mut Command, timeout: Duration, tail: Option<u64>) -> io::Result<Output> {
    let deadline = Instant::now() + timeout;
    #[cfg(windows)]
    let job = job::KillOnClose::new()?;
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(job::CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        // A group of its own, led by the child, for `kill_group`.
        command.process_group(0);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()?;
    #[cfg(windows)]
    if let Err(error) = job.assign(&child) {
        // A short-lived child may have exited before it could be assigned.
        if !matches!(child.try_wait(), Ok(Some(_))) {
            stop(&mut child);
            return Err(error);
        }
    }
    let status = wait_bounded(&mut child, deadline, || {
        Ok(tail.is_none() && (too_large(&stdout)? || too_large(&stderr)?))
    })
    .inspect_err(|_| stop(&mut child))?;
    #[cfg(windows)]
    drop(job);
    Ok(Output {
        status,
        stdout: read_capped(&mut stdout, tail)?,
        stderr: read_capped(&mut stderr, tail)?,
    })
}

/// Waits for `child` to exit. On an error the caller has to stop it.
fn wait_bounded(
    child: &mut Child,
    deadline: Instant,
    printed_too_much: impl Fn() -> io::Result<bool>,
) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if printed_too_much()? {
            return Err(io::Error::other("system command output too large"));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "system command timed out",
            ));
        }
        std::thread::sleep(POLL);
    }
}

fn too_large(file: &File) -> io::Result<bool> {
    Ok(file.metadata()?.len() > MAX_COMMAND_OUTPUT)
}

/// Reads `file`, or the last `tail` bytes of it.
fn read_capped(file: &mut File, tail: Option<u64>) -> io::Result<Vec<u8>> {
    let length = file.metadata()?.len();
    file.seek(SeekFrom::Start(
        tail.map_or(0, |tail| length.saturating_sub(tail)),
    ))?;
    let mut bytes = Vec::new();
    file.take(MAX_COMMAND_OUTPUT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_COMMAND_OUTPUT {
        return Err(io::Error::other("system command output too large"));
    }
    Ok(bytes)
}

/// Kills every process in the group `child` leads: kill(2).
#[cfg(unix)]
#[expect(unsafe_code, reason = "Signal a whole process group")]
fn kill_group(child: &Child) -> io::Result<()> {
    let group = libc::pid_t::try_from(child.id()).map_err(io::Error::other)?;
    // Negated, 0 would name this process's own group and 1 every process.
    if group <= 1 {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    // SAFETY: `kill` takes two integers and touches no memory of this process.
    // `group` is above 1, so its negation cannot overflow and names only the
    // process group with that ID. The child has not been reaped, so the kernel
    // has not given its ID to another process or group.
    if unsafe { libc::kill(-group, libc::SIGKILL) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Kills `child`, on Unix with the group it leads, and reaps it, so it is not
/// left a zombie on Unix. On Windows its job ends what it started. The reap
/// waits a bounded grace, so even an unresponsive kernel cannot extend the
/// caller's deadline into an unbounded wait.
fn stop(child: &mut Child) {
    #[cfg(unix)]
    let group_killed = kill_group(child).is_ok();
    #[cfg(not(unix))]
    let group_killed = false;
    if !group_killed {
        let _ = child.kill();
    }
    let deadline = Instant::now() + Duration::from_millis(250);
    while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
        std::thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run as a child by the tests below: sleeps, or prints, as asked.
    #[test]
    fn child_process() {
        if std::env::var_os("ANTIWIRE_SYSTEM_PROGRAM_SLEEP").is_some() {
            std::thread::sleep(Duration::from_secs(30));
        }
        if let Some(pid_file) = std::env::var_os("ANTIWIRE_SYSTEM_PROGRAM_SPAWN") {
            std::thread::sleep(Duration::from_millis(500));
            let mut grandchild = this_test_binary("ANTIWIRE_SYSTEM_PROGRAM_SLEEP")
                .env_remove("ANTIWIRE_SYSTEM_PROGRAM_SPAWN")
                .spawn()
                .unwrap();
            std::fs::write(pid_file, grandchild.id().to_string()).unwrap();
            // Never returns before the job ends both processes.
            grandchild.wait().unwrap();
        }
        if std::env::var_os("ANTIWIRE_SYSTEM_PROGRAM_FLOOD").is_some() {
            let line = "x".repeat(64 * 1024);
            for _ in 0..64 {
                println!("{line}");
            }
        }
    }

    fn this_test_binary(variable: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "tests::child_process", "--nocapture"])
            .env(variable, "1");
        command
    }

    #[cfg(windows)]
    #[test]
    fn windows_programs_use_system_paths() {
        let root = system_directory().unwrap();
        for name in ["arp", "ipconfig", "netsh", "schtasks"] {
            assert!(require_system_program(name).unwrap().starts_with(&root));
        }
        assert!(system_program("../arp").is_none());
    }

    #[test]
    fn a_child_past_its_deadline_is_stopped() {
        let started = Instant::now();
        let error = run(
            &mut this_test_binary("ANTIWIRE_SYSTEM_PROGRAM_SLEEP"),
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    fn is_running(pid: &str) -> bool {
        #[cfg(windows)]
        {
            let filter = format!("PID eq {pid}");
            let listed = run_command("tasklist", &["/NH", "/FI", &filter]).unwrap();
            listed.contains(pid)
        }
        // ps(1) fails for a process that is gone. A killed one stays a zombie
        // until its new parent collects it.
        #[cfg(unix)]
        {
            run_command("ps", &["-o", "stat=", "-p", pid])
                .is_ok_and(|state| !state.trim_start().starts_with('Z'))
        }
    }

    /// A process the child started is stopped with it. The child waits before
    /// starting it, so on Windows it is in the job by then.
    #[test]
    fn a_child_past_its_deadline_is_stopped_with_its_descendants() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("grandchild.pid");
        let mut command = this_test_binary("ANTIWIRE_SYSTEM_PROGRAM_SPAWN");
        command.env("ANTIWIRE_SYSTEM_PROGRAM_SPAWN", &pid_file);
        let error = run(&mut command, Duration::from_secs(5)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let pid = std::fs::read_to_string(&pid_file).expect("the grandchild started");
        let deadline = Instant::now() + Duration::from_secs(5);
        while is_running(pid.trim()) {
            assert!(Instant::now() < deadline, "the grandchild outlived the job");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn a_child_that_prints_too_much_is_stopped() {
        let error = run(
            &mut this_test_binary("ANTIWIRE_SYSTEM_PROGRAM_FLOOD"),
            Duration::from_secs(30),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "system command output too large");
    }

    #[test]
    fn a_talkative_child_can_finish_with_the_end_of_its_output_kept() {
        let output = run_keeping_tail(
            &mut this_test_binary("ANTIWIRE_SYSTEM_PROGRAM_FLOOD"),
            Duration::from_secs(30),
            100,
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 100);
        let end = String::from_utf8_lossy(&output.stdout);
        assert!(end.contains("test result: ok"), "{end}");
    }

    #[test]
    fn output_shorter_than_the_tail_is_kept_whole() {
        let mut file = tempfile::tempfile().unwrap();
        io::Write::write_all(&mut file, b"short").unwrap();
        assert_eq!(read_capped(&mut file, Some(100)).unwrap(), b"short");
        assert_eq!(read_capped(&mut file, Some(2)).unwrap(), b"rt");
    }

    #[test]
    fn output_and_an_unsuccessful_status_are_returned() {
        #[cfg(windows)]
        let mut command = system_command("cmd").unwrap();
        #[cfg(windows)]
        command.args(["/d", "/c", "echo captured& echo problem 1>&2& exit 7"]);
        #[cfg(unix)]
        let mut command = system_command("sh").unwrap();
        #[cfg(unix)]
        command.args(["-c", "echo captured; echo problem >&2; exit 7"]);

        let output = run(&mut command, Duration::from_secs(10)).unwrap();
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "captured");
        assert_eq!(String::from_utf8_lossy(&output.stderr).trim(), "problem");
    }

    #[test]
    fn a_stopped_child_is_reaped() {
        let mut child = this_test_binary("ANTIWIRE_SYSTEM_PROGRAM_SLEEP")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        stop(&mut child);
        assert!(child.try_wait().unwrap().is_some());
    }

    #[test]
    fn a_program_that_is_not_installed_is_not_found() {
        assert_eq!(system_program("antiwire-no-such-program"), None);
        let error = require_system_program("antiwire-no-such-program").expect_err("absent");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[cfg(unix)]
    #[test]
    fn finds_a_system_tool_by_absolute_path() {
        let shell = system_program("sh").expect("every Unix has sh");
        assert!(shell.is_absolute());
        assert!(SYSTEM_DIRS.iter().any(|dir| shell.starts_with(dir)));
    }
}
