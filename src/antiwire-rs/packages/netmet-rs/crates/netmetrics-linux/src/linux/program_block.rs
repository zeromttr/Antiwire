//! Blocks the IP traffic of programs, with the eBPF programs of `ebpf/program_block.bpf.c`.
//!
//! The programs attach to the root of the cgroup v2 hierarchy, which every process and socket
//! of the host is in, and judge each socket by the program that opened it. `ebpf/README.md` is
//! the contract with them.

use super::{configured_object, find_companion_object};
use crate::program_path;
use aya::maps::{HashMap, MapData};
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::{CgroupAttachMode, Iter, Program};
use aya::{Btf, Ebpf};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

const OBJECT: &str = "program_block.bpf.o";

/// Give each socket its program, and refuse a connection. Attached for as long as the blocker
/// lives, so a socket opened before its program was blocked is already known.
const SOCKET_PROGRAMS: [&str; 7] = [
    "own_new_socket",
    "own_bound_socket4",
    "own_bound_socket6",
    "allow_connect4",
    "allow_connect6",
    "allow_sendmsg4",
    "allow_sendmsg6",
];
/// Judge every packet of the host, so they are attached only while a program is blocked.
const PACKET_PROGRAMS: [&str; 2] = ["allow_egress", "allow_ingress"];
/// Gives open sockets their program.
const ADOPTER: &str = "adopt_sockets";

/// `OUTBOUND` and `INBOUND` in the eBPF source.
const OUTBOUND: u32 = 1;
const INBOUND: u32 = 2;

/// Which traffic of a program is blocked, by the end that opens it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BlockedTraffic {
    /// Connections the program opens, and datagrams it sends first.
    pub outbound: bool,
    /// Connections and datagrams that reach a port the program listens on.
    pub inbound: bool,
}

impl BlockedTraffic {
    /// The value of a blocked program in the `BLOCKED` map.
    fn bits(self) -> u32 {
        u32::from(self.outbound) * OUTBOUND + u32::from(self.inbound) * INBOUND
    }
}

/// The eBPF programs that block, attached. Dropping it detaches them, and nothing is blocked
/// then, unless [`Self::leave_installed`] was called first.
pub struct ProgramBlocker {
    programs: Ebpf,
    /// The traffic blocked of each program, by the hash of its path.
    blocked: HashMap<MapData, u64, u32>,
    cgroup: File,
    pins: PathBuf,
    /// Whether links are pinned as they are made, so that they outlive this process.
    outlive_process: bool,
    socket_links: Vec<Attached>,
    packet_links: Vec<Attached>,
}

impl ProgramBlocker {
    /// Loads and attaches the programs, with nothing blocked yet. Replaces those an earlier
    /// process left pinned in `pins`.
    ///
    /// `pins` is a directory in the BPF file system for this blocker alone. It is made when
    /// needed. With `outlive_process` the blocks stay when this process dies, however it dies.
    ///
    /// # Errors
    ///
    /// When this host cannot block programs: the object is not installed, the process lacks a
    /// privilege, there is no cgroup v2, or the kernel is older than 5.11 or has no BTF.
    pub fn start(pins: &Path, outlive_process: bool) -> Result<Self, String> {
        let object = find_companion_object(OBJECT, configured_object().as_deref())
            .ok_or_else(|| format!("{OBJECT} is not installed"))?;
        let mounts = fs::read_to_string("/proc/self/mountinfo")
            .map_err(|error| format!("/proc/self/mountinfo: {error}"))?;
        let root = cgroup2_mount(&mounts).ok_or("no cgroup v2 hierarchy is mounted")?;
        let cgroup = File::open(root).map_err(|error| format!("{root}: {error}"))?;
        let mut programs =
            Ebpf::load_file(&object).map_err(|error| describe("loading", OBJECT, &error))?;
        load(&mut programs)?;
        let blocked = programs
            .take_map("BLOCKED")
            .ok_or("the object has no BLOCKED map")?;
        let blocked =
            HashMap::try_from(blocked).map_err(|error| describe("opening", "BLOCKED", &error))?;
        clear_leftover(pins)?;
        let mut started = Self {
            programs,
            blocked,
            cgroup,
            pins: pins.to_owned(),
            outlive_process,
            socket_links: Vec::new(),
            packet_links: Vec::new(),
        };
        started.socket_links = started.attach(&SOCKET_PROGRAMS)?;
        started.adopt_open_sockets()?;
        Ok(started)
    }

    /// Blocks each program in `programs`, by the path of its executable, and no other.
    ///
    /// The path is the one `/proc/<pid>/exe` has while the program runs, so a symbolic link
    /// names no program.
    ///
    /// # Errors
    ///
    /// When a path cannot be a program's, or the kernel refuses the change. What was blocked
    /// before is then still blocked.
    pub fn block_only(
        &mut self,
        programs: &BTreeMap<String, BlockedTraffic>,
    ) -> Result<(), String> {
        let mut wanted = BTreeMap::new();
        for (path, traffic) in programs {
            let bits = traffic.bits();
            if bits != 0 {
                *wanted.entry(program_path::hash(path)?).or_default() |= bits;
            }
        }
        if !wanted.is_empty() && self.packet_links.is_empty() {
            self.adopt_open_sockets()?;
            self.packet_links = self.attach(&PACKET_PROGRAMS)?;
        }
        let before = self.contents()?;
        if let Err(error) = self.write(&wanted) {
            return Err(match self.write(&before) {
                Ok(()) => error,
                Err(again) => format!("{error}. Putting back what was blocked: {again}"),
            });
        }
        if wanted.is_empty() {
            self.packet_links.clear();
        }
        Ok(())
    }

    /// Gives every open socket without a program the one that holds it. Those are the sockets
    /// the first process opened for a service, which has them only once it runs.
    ///
    /// # Errors
    ///
    /// When the kernel cannot list open files.
    pub fn adopt_open_sockets(&mut self) -> Result<(), String> {
        let failed = |error: &dyn Error| describe("running", ADOPTER, error);
        let adopter: &mut Iter = self
            .programs
            .program_mut(ADOPTER)
            .ok_or_else(|| missing(ADOPTER))?
            .try_into()
            .map_err(|error: aya::programs::ProgramError| failed(&error))?;
        let link = adopter.attach().map_err(|error| failed(&error))?;
        let link = adopter.take_link(link).map_err(|error| failed(&error))?;
        let mut files = link.into_file().map_err(|error| failed(&error))?;
        // The program runs as this is read, and writes nothing to it. A read that has gone over
        // a million files with nothing to show for it ends in `EAGAIN` and is taken up again by
        // the next (`bpf_seq_read` in `kernel/bpf/bpf_iter.c`).
        let mut nothing = [0; 64];
        loop {
            match files.read(&mut nothing) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(error) => return Err(failed(&error)),
            }
        }
    }

    /// Leaves everything that is blocked now blocked after this process, until
    /// [`clear_leftover`] or the next [`Self::start`] with the same directory, or a reboot.
    ///
    /// # Errors
    ///
    /// When the links cannot be pinned. Nothing is blocked any more then.
    pub fn leave_installed(mut self) -> Result<(), String> {
        if self.packet_links.is_empty() {
            return Ok(());
        }
        let links = std::mem::take(&mut self.socket_links)
            .into_iter()
            .chain(std::mem::take(&mut self.packet_links));
        // Held until all are pinned: dropping one takes its pin away.
        let pinned = links
            .map(|link| link.pin(&self.pins))
            .collect::<Result<Vec<_>, _>>()?;
        for link in pinned {
            link.leave();
        }
        Ok(())
    }

    /// Every blocked program in the kernel's map.
    fn contents(&self) -> Result<BTreeMap<u64, u32>, String> {
        self.blocked
            .iter()
            .collect::<Result<_, _>>()
            .map_err(|error| describe("reading", "BLOCKED", &error))
    }

    /// Makes `wanted` all that the kernel's map holds. What it held is still there after an
    /// error, along with some of `wanted`.
    fn write(&mut self, wanted: &BTreeMap<u64, u32>) -> Result<(), String> {
        // Additions first, because only they can fail for want of room.
        for (program, bits) in wanted {
            self.blocked
                .insert(program, bits, 0)
                .map_err(|error| describe("adding to", "BLOCKED", &error))?;
        }
        for program in self.contents()?.into_keys() {
            if !wanted.contains_key(&program) {
                self.blocked
                    .remove(&program)
                    .map_err(|error| describe("removing from", "BLOCKED", &error))?;
            }
        }
        Ok(())
    }

    /// Attaches the programs called `names`, all or none.
    fn attach(&mut self, names: &[&'static str]) -> Result<Vec<Attached>, String> {
        let mut links = Vec::with_capacity(names.len());
        for name in names {
            let program = self
                .programs
                .program_mut(name)
                .ok_or_else(|| missing(name))?;
            let link = attach_to_cgroup(program, &self.cgroup)
                .map_err(|error| describe("attaching", name, error.as_ref()))?;
            let attached = Attached::Live { name, link };
            links.push(if self.outlive_process {
                attached.pin(&self.pins)?
            } else {
                attached
            });
        }
        Ok(links)
    }
}

/// A program attached to the cgroup. Dropping it detaches the program, pinned or not.
enum Attached {
    Live { name: &'static str, link: FdLink },
    Pinned(Pin),
}

impl Attached {
    /// Pins the link in `pins`, so that it outlives this process.
    fn pin(self, pins: &Path) -> Result<Self, String> {
        let Self::Live { name, link } = self else {
            return Ok(self);
        };
        match fs::DirBuilder::new().mode(0o700).create(pins) {
            Err(error) if error.kind() != ErrorKind::AlreadyExists => {
                return Err(describe("making", &pins.display().to_string(), &error));
            }
            _ => {}
        }
        link.pin(pins.join(name))
            .map(|link| Self::Pinned(Pin(Some(link))))
            .map_err(|error| describe("pinning", name, &error))
    }

    /// Leaves the program attached if it is pinned.
    fn leave(self) {
        if let Self::Pinned(mut pin) = self {
            drop(pin.0.take());
        }
    }
}

/// A link's pin, taken away when this is dropped with it.
struct Pin(Option<PinnedLink>);

impl Drop for Pin {
    fn drop(&mut self) {
        // A pin that is already gone keeps nothing attached.
        let _ = self.0.take().map(PinnedLink::unpin);
    }
}

/// Detaches the programs an earlier process left pinned in `pins`, and removes the directory.
///
/// # Errors
///
/// When a pin cannot be removed, which leaves its program attached.
pub fn clear_leftover(pins: &Path) -> Result<(), String> {
    match fs::remove_dir_all(pins) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(describe("removing", &pins.display().to_string(), &error))
        }
        _ => Ok(()),
    }
}

/// Loads every program, so that a kernel that cannot run one is found out before any attaches.
fn load(programs: &mut Ebpf) -> Result<(), String> {
    let kernel_types =
        Btf::from_sys_fs().map_err(|error| describe("reading", "the kernel's BTF", &error))?;
    for (name, program) in programs.programs_mut() {
        match program {
            Program::CgroupSock(program) => program.load(),
            Program::CgroupSockAddr(program) => program.load(),
            Program::CgroupSkb(program) => program.load(),
            Program::Iter(program) => program.load("task_file", &kernel_types),
            _ => return Err(format!("{name} is not a program this loader knows")),
        }
        .map_err(|error| describe("loading", name, &error))?;
    }
    Ok(())
}

/// Attaches a loaded program to `cgroup`, for that group and all below it.
fn attach_to_cgroup(program: &mut Program, cgroup: &File) -> Result<FdLink, Box<dyn Error>> {
    // A link always lets the programs of others run beside it, and the kernel refuses the flag
    // that would ask for it (`cgroup_bpf_link_attach` in `kernel/bpf/cgroup.c`).
    let mode = CgroupAttachMode::Single;
    let link = match program {
        Program::CgroupSock(program) => {
            let link = program.attach(cgroup, mode)?;
            program.take_link(link)?.try_into()?
        }
        Program::CgroupSockAddr(program) => {
            let link = program.attach(cgroup, mode)?;
            program.take_link(link)?.try_into()?
        }
        Program::CgroupSkb(program) => {
            let direction = program
                .expected_attach_type()
                .ok_or("the program names no direction")?;
            let link = program.attach(cgroup, direction, mode)?;
            program.take_link(link)?.try_into()?
        }
        _ => return Err("the program does not attach to a cgroup".into()),
    };
    Ok(link)
}

/// Where the cgroup v2 hierarchy is mounted, from the text of `/proc/<pid>/mountinfo`: the
/// fifth field of a line whose file system type, the first field after the lone `-`, is
/// `cgroup2` (`proc_pid_mountinfo(5)`).
fn cgroup2_mount(mountinfo: &str) -> Option<&str> {
    mountinfo.lines().find_map(|line| {
        let (mount, filesystem) = line.split_once(" - ")?;
        (filesystem.split(' ').next() == Some("cgroup2"))
            .then(|| mount.split(' ').nth(4))
            .flatten()
    })
}

fn missing(program: &str) -> String {
    format!("the object has no program {program}")
}

/// `error` and everything that caused it, after what was being done to `subject`. Aya's errors
/// leave the system's own words to their source.
fn describe(doing: &str, subject: &str, error: &dyn Error) -> String {
    let mut message = format!("{doing} {subject}: {error}");
    let mut cause = error.source();
    while let Some(error) = cause {
        message = format!("{message}: {error}");
        cause = error.source();
    }
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cgroup_root_is_found_among_the_mounts() {
        let unified = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
35 24 0:30 / /sys/fs/cgroup rw,nosuid shared:9 - cgroup2 cgroup2 rw,nsdelegate";
        assert_eq!(cgroup2_mount(unified), Some("/sys/fs/cgroup"));

        let hybrid = "\
32 24 0:27 / /sys/fs/cgroup ro,nosuid - tmpfs tmpfs ro,mode=755
33 32 0:28 / /sys/fs/cgroup/unified rw,nosuid shared:10 - cgroup2 cgroup2 rw
34 32 0:29 / /sys/fs/cgroup/systemd rw,nosuid - cgroup cgroup rw,name=systemd";
        assert_eq!(cgroup2_mount(hybrid), Some("/sys/fs/cgroup/unified"));

        let version_one = "34 32 0:29 / /sys/fs/cgroup/systemd rw - cgroup cgroup rw";
        assert_eq!(cgroup2_mount(version_one), None);
    }
}
