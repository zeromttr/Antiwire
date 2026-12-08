//! Owners and cookies, each taken only when it names a flow better than what it has.

use super::FlowTable;
use crate::attribution_stats::{ATTRIBUTION, AttributionCounters};
use crate::process::{ProcessTable, WINDOWS_SYSTEM_PID, started_by};
use crate::{
    CookieSource, FlowKey, FlowRecord, Owner, ProcessIdentity, ProcessInfo, SocketCookie,
    UnknownCause,
};

/// The owner one event names for a flow, borrowed from the event and the process table:
/// an [`Owner`] is built from it only when the flow takes it.
#[derive(Clone, Copy, Debug)]
pub(super) enum Named<'a> {
    Unknown(UnknownCause),
    Kernel,
    Partial {
        pid: u32,
        name: Option<&'a str>,
        start_ts: u64,
    },
    Process(u32, &'a ProcessIdentity),
}

impl<'a> Named<'a> {
    /// What an event that names `pid` says of the owner of a flow that opened at `open_ts`,
    /// given `process`, the process that had `pid` then as far as the process table knows.
    /// A process created over a second after the flow opened is a later holder of the PID,
    /// so it names nothing; with no path, the process is known only in part. On Windows,
    /// PID 4 is the System process, which is the kernel. `unknown` says why an event that
    /// names no PID does not.
    pub(super) fn of(
        pid: u32,
        process: Option<&'a ProcessIdentity>,
        open_ts: u64,
        unknown: UnknownCause,
    ) -> Self {
        if pid == 0 {
            return Self::Unknown(unknown);
        }
        if cfg!(windows) && pid == WINDOWS_SYSTEM_PID {
            return Self::Kernel;
        }
        match process.filter(|process| started_by(process, open_ts)) {
            Some(process) if process.has_path() => Self::Process(pid, process),
            Some(process) => Self::Partial {
                pid,
                name: process.short_name(),
                start_ts: process.start_ts,
            },
            None => Self::Partial {
                pid,
                name: None,
                start_ts: 0,
            },
        }
    }

    fn pid(self) -> Option<u32> {
        match self {
            Self::Process(pid, _) | Self::Partial { pid, .. } => Some(pid),
            Self::Kernel | Self::Unknown(_) => None,
        }
    }

    pub(super) fn owner(self) -> Owner {
        match self {
            Self::Unknown(cause) => Owner::Unknown(cause),
            Self::Kernel => Owner::Kernel,
            Self::Partial {
                pid,
                name,
                start_ts,
            } => Owner::Partial {
                pid,
                name: name.map(str::to_owned),
                start_ts,
            },
            Self::Process(pid, identity) => Owner::Process(ProcessInfo {
                pid,
                identity: identity.clone(),
            }),
        }
    }

    /// The owner the flow `current` owns takes from this, when this names it better. Why a
    /// flow has no owner is better than nothing, though the first reason given stays. Any
    /// owner is better than none, and on Windows any process better than the kernel, which
    /// sends for others (#27). After that the flow keeps the first PID it was given. A start
    /// time other than the one the flow has is another process with the PID, which the
    /// process table gives because it ran when the flow opened: the flow was named for the
    /// PID's earlier or later process when it did not know of this one yet, so this one
    /// replaces it, however little is known of it. Of the same process, the flow only learns
    /// more: a path, a start time, a name, or that its program was replaced, and never loses
    /// any. A path other than the flow's for the same start time is an exec after the flow
    /// opened, so the flow keeps its path, and a name the flow has is not spelt another way.
    fn taken(self, current: &Owner) -> Option<Owner> {
        let replaces = match (current, self) {
            (Owner::Unknown(UnknownCause::NoSource), Self::Unknown(cause)) => {
                cause != UnknownCause::NoSource
            }
            (_, Self::Unknown(_)) | (Owner::Kernel, Self::Kernel) => false,
            (Owner::Unknown(_) | Owner::Kernel, _) => true,
            (_, Self::Kernel) => false,
            _ if current.pid() != self.pid() => false,
            (
                Owner::Partial {
                    name: held_name,
                    start_ts: held_start,
                    ..
                },
                Self::Process(pid, process),
            ) => {
                if other_process(*held_start, process.start_ts) {
                    corrected()
                } else {
                    let held = ProcessIdentity {
                        executable: process.executable.clone(),
                        name: held_name.clone().unwrap_or_default(),
                        start_ts: *held_start,
                        replaced: false,
                    };
                    AttributionCounters::count(&ATTRIBUTION.partial_filled);
                    return Some(Owner::Process(ProcessInfo {
                        pid,
                        identity: learnt_identity(process, &held),
                    }));
                }
            }
            (Owner::Process(held), Self::Partial { name, start_ts, .. }) => {
                if other_process(held.identity.start_ts, start_ts) {
                    corrected()
                } else {
                    let partial = ProcessIdentity {
                        executable: held.identity.executable.clone(),
                        name: name.unwrap_or_default().to_owned(),
                        start_ts,
                        replaced: false,
                    };
                    let learnt = Owner::Process(ProcessInfo {
                        pid: held.pid,
                        identity: learnt_identity(&held.identity, &partial),
                    });
                    return (learnt != *current).then_some(learnt);
                }
            }
            (
                Owner::Partial {
                    pid,
                    name: held,
                    start_ts: held_start,
                },
                Self::Partial { name, start_ts, .. },
            ) => {
                if other_process(*held_start, start_ts) {
                    corrected()
                } else {
                    let learnt = Owner::Partial {
                        pid: *pid,
                        name: held.clone().or_else(|| name.map(str::to_owned)),
                        start_ts: if *held_start == 0 {
                            start_ts
                        } else {
                            *held_start
                        },
                    };
                    return (learnt != *current).then_some(learnt);
                }
            }
            (Owner::Process(held), Self::Process(_, process)) => {
                let held_identity = &held.identity;
                if other_process(held_identity.start_ts, process.start_ts) {
                    corrected()
                } else if held_identity.executable == process.executable {
                    let learnt = Owner::Process(ProcessInfo {
                        pid: held.pid,
                        identity: learnt_identity(held_identity, process),
                    });
                    return (learnt != *current).then_some(learnt);
                } else {
                    false
                }
            }
        };
        replaces.then(|| self.owner())
    }
}

/// Counts a flow renamed for the process that had its PID when it opened, which it now takes.
fn corrected() -> bool {
    AttributionCounters::count(&ATTRIBUTION.generation_corrected);
    true
}

/// What `held` and `process`, two accounts of one process running one program, tell of it
/// together: what `held` knows, and what only `process` does.
fn learnt_identity(held: &ProcessIdentity, process: &ProcessIdentity) -> ProcessIdentity {
    ProcessIdentity {
        executable: held.executable.clone(),
        name: if held.name.is_empty() {
            process.name.clone()
        } else {
            held.name.clone()
        },
        start_ts: if held.start_ts == 0 {
            process.start_ts
        } else {
            held.start_ts
        },
        replaced: held.replaced || process.replaced,
    }
}

impl ProcessTable {
    /// The owner of something `pid` did at `t`, named as a flow that opened then would be:
    /// the process that had `pid` then, as far as the table knows, or no one for PID 0.
    #[must_use]
    pub fn owner_at(&self, pid: u32, t: u64) -> Owner {
        Named::of(pid, self.at(pid, t), t, UnknownCause::NoSource).owner()
    }
}

impl From<ProcessInfo> for Owner {
    /// The owner a flow takes for `process`: none for PID 0, the kernel for the System
    /// process on Windows, and otherwise the process, by its path when it has one and
    /// otherwise known in part.
    fn from(process: ProcessInfo) -> Self {
        let ProcessInfo { pid, identity } = &process;
        Named::of(
            *pid,
            Some(identity),
            identity.start_ts,
            UnknownCause::NoSource,
        )
        .owner()
    }
}

/// Whether two known start times are of different processes.
fn other_process(held: u64, named: u64) -> bool {
    held != 0 && named != 0 && held != named
}

impl FlowTable {
    /// Gives `owner` what `named` says when it names the flow better, and returns whether
    /// it did.
    pub(super) fn take_owner(owner: &mut Owner, named: Named) -> bool {
        let taken = named.taken(owner);
        if let Some(taken) = taken {
            *owner = taken;
            true
        } else {
            false
        }
    }

    pub(super) fn should_upgrade_cookie(
        stored: Option<SocketCookie>,
        incoming: Option<SocketCookie>,
    ) -> bool {
        match (stored, incoming) {
            (None, Some(_)) => true,
            (Some(stored), Some(incoming)) => {
                stored.source == CookieSource::LinuxInode
                    && incoming.source == CookieSource::LinuxSockCookie
            }
            _ => false,
        }
    }

    /// Records `pid`, and `process` when it is the process that had `pid` when the flow
    /// opened, on a flow that is already tracked, when they name it better.
    ///
    /// Returns false when the flow is absent or keeps the owner it has, so a
    /// close cannot create a connection that was never opened here.
    pub fn adopt_pid_if_present(
        &mut self,
        key: FlowKey,
        pid: u32,
        process: Option<&ProcessIdentity>,
    ) -> bool {
        let key = self.resolve_existing_key(key);
        let Some(entry) = self.entries.get_mut(&key) else {
            return false;
        };
        let named = Named::of(pid, process, entry.meta.open_ts, UnknownCause::NoSource);
        Self::take_owner(&mut entry.meta.owner, named)
    }

    /// Names again the active flows `pid` owns, each with the process `process_at` gives for
    /// when it opened, and returns those it named better.
    pub fn update_process<'a>(
        &mut self,
        pid: u32,
        mut process_at: impl FnMut(u64) -> Option<&'a ProcessIdentity>,
    ) -> Vec<FlowRecord> {
        let mut updated = Vec::new();
        for (key, entry) in &mut self.entries {
            if entry.meta.owner.pid() != Some(pid) {
                continue;
            }
            let open_ts = entry.meta.open_ts;
            let named = Named::of(pid, process_at(open_ts), open_ts, UnknownCause::NoSource);
            if Self::take_owner(&mut entry.meta.owner, named) {
                updated.push(entry.record(*key));
            }
        }
        updated
    }
}
