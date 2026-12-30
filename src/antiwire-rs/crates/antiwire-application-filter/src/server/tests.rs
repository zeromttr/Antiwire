//! Both ends together, over a socket of the test's own.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::*;
use crate::{BlockedTraffic, Connection};

struct Extension {
    filter: Filter,
    directory: PathBuf,
    _root: tempfile::TempDir,
}

impl Extension {
    fn started() -> Self {
        let root = tempfile::tempdir().expect("directory");
        let directory = root.path().join("filter");
        let filter = Filter::default();
        filter.start_in(&directory).expect("start");
        Self {
            filter,
            directory,
            _root: root,
        }
    }

    fn connect(&self) -> Connection {
        Connection::open_in(&self.directory).expect("connect")
    }

    fn blocks(&self, program: &str, outbound: bool) -> bool {
        self.filter.blocks(outbound, || vec![program.to_owned()])
    }

    /// Whether the extension blocks nothing once it noticed that a connection closed.
    fn ends_its_blocks(&self) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if self.connect().blocked().expect("ask").is_empty() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }
}

const EVERYTHING: BlockedTraffic = BlockedTraffic {
    outbound: true,
    inbound: true,
};

fn blocked<const N: usize>(programs: [(&str, BlockedTraffic); N]) -> Blocked {
    programs
        .into_iter()
        .map(|(path, traffic)| (path.to_owned(), traffic))
        .collect()
}

#[test]
fn a_program_is_blocked_in_the_directions_asked_for() {
    let extension = Extension::started();
    let mut daemon = extension.connect();
    assert!(!extension.blocks("/opt/app", true));

    let outbound = BlockedTraffic {
        inbound: false,
        ..EVERYTHING
    };
    let programs = blocked([("/opt/app", outbound), ("/opt/other", EVERYTHING)]);
    daemon.block_only(&programs, false).expect("block");
    assert!(extension.blocks("/opt/app", true));
    assert!(!extension.blocks("/opt/app", false));
    assert!(extension.blocks("/opt/other", false));
    assert!(!extension.blocks("/opt/app2", true));
    assert_eq!(extension.connect().blocked().expect("ask"), programs);

    // Either of the programs behind a connection is enough.
    let two = || vec!["/opt/helper".to_owned(), "/opt/app".to_owned()];
    assert!(extension.filter.blocks(true, two));

    daemon
        .block_only(&blocked([("/opt/other", EVERYTHING)]), false)
        .expect("block another");
    assert!(!extension.blocks("/opt/app", true));
}

#[test]
fn nobody_looks_for_the_program_while_none_is_blocked() {
    let extension = Extension::started();
    assert!(!extension.filter.blocks(true, || panic!("asked for it")));
}

#[test]
fn blocks_end_with_the_daemon_unless_they_are_to_be_kept() {
    let extension = Extension::started();
    let programs = blocked([("/opt/app", EVERYTHING)]);
    let mut daemon = extension.connect();
    daemon.block_only(&programs, false).expect("block");
    // Somebody who only asked and left ends nothing.
    extension.connect().blocked().expect("ask");
    assert!(extension.blocks("/opt/app", true));
    drop(daemon);
    assert!(extension.ends_its_blocks());

    let mut daemon = extension.connect();
    daemon.block_only(&programs, true).expect("block");
    drop(daemon);
    std::thread::sleep(Duration::from_millis(100));
    assert!(extension.blocks("/opt/app", true), "they were to be kept");

    let mut next = extension.connect();
    next.block_only(&Blocked::new(), false).expect("clear");
    assert!(!extension.blocks("/opt/app", true));
}

#[test]
fn a_filter_that_is_turned_off_blocks_nothing_and_says_so() {
    let extension = Extension::started();
    let programs = blocked([("/opt/app", EVERYTHING)]);
    let mut daemon = extension.connect();
    daemon.block_only(&programs, true).expect("block");

    extension.filter.stop();
    assert!(!extension.blocks("/opt/app", true));
    daemon.block_only(&programs, true).expect_err("no answer");
    extension.connect().blocked().expect_err("no answer");

    let again = extension.filter.start_in(&extension.directory);
    again.expect("start again");
    let mut daemon = extension.connect();
    daemon.block_only(&programs, false).expect("block");
    assert!(extension.blocks("/opt/app", true));
}

#[test]
fn what_is_no_request_changes_nothing() {
    let extension = Extension::started();
    let mut daemon = extension.connect();
    let programs = blocked([("/opt/app", EVERYTHING)]);
    daemon.block_only(&programs, false).expect("block");

    let mut stranger = UnixStream::connect(extension.directory.join(SOCKET)).expect("connect");
    stranger.write_all(b"{\"Unblock\":1}\n").expect("write");
    let mut answer = String::new();
    let read = BufReader::new(&stranger).read_line(&mut answer);
    assert_eq!(read.expect("closed"), 0, "{answer}");
    assert!(extension.blocks("/opt/app", true));
}

#[test]
fn only_its_own_user_reaches_the_socket() {
    let root = tempfile::tempdir().expect("directory");
    let directory = root.path().join("filter");
    // Left by another filter, and open to everyone.
    std::fs::create_dir(&directory).expect("directory");
    std::fs::write(directory.join(SOCKET), "").expect("a stale socket");
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o777)).expect("open");

    Filter::default().start_in(&directory).expect("start");
    let mode = std::fs::metadata(&directory).expect("directory").mode();
    assert_eq!(mode & 0o777, 0o700);
}
