//! Owners and cookies, each taken only when it names a flow better than what it has.

use super::{FlowEntry, FlowTable};
use crate::attribution_stats::AttributionCounters;
use crate::process::{
    ProcessTable, StartKeyMatch, WINDOWS_SYSTEM_PID, start_keys_agree, started_by,
};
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
    fn taken(self, current: &Owner, counters: &AttributionCounters) -> Option<Owner> {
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
                    corrected(counters)
                } else {
                    let held = ProcessIdentity {
                        executable: process.executable.clone(),
                        name: held_name.clone().unwrap_or_default(),
                        start_ts: *held_start,
                        replaced: false,
                        start_key: 0,
                    };
                    AttributionCounters::count(&counters.partial_filled);
                    return Some(Owner::Process(ProcessInfo {
                        pid,
                        identity: learnt_identity(process, &held),
                    }));
                }
            }
            (Owner::Process(held), Self::Partial { name, start_ts, .. }) => {
                if other_process(held.identity.start_ts, start_ts) {
                    corrected(counters)
                } else {
                    let partial = ProcessIdentity {
                        executable: held.identity.executable.clone(),
                        name: name.unwrap_or_default().to_owned(),
                        start_ts,
                        replaced: false,
                        start_key: 0,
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
                    corrected(counters)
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
                    corrected(counters)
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

/// Counts in `counters` a flow renamed for the process that had its PID when it opened,
/// which it now takes.
fn corrected(counters: &AttributionCounters) -> bool {
    AttributionCounters::count(&counters.generation_corrected);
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
        // Not learnt: a flow's own start key names its owner (`FlowTable::name_by_start_key`),
        // and a key learnt alone would republish the flow for nothing.
        start_key: held.start_key,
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

/// The creation time of the process `owner` names, zero when it names none or not its time.
fn named_start(owner: &Owner) -> u64 {
    match owner {
        Owner::Process(info) => info.identity.start_ts,
        Owner::Partial { start_ts, .. } => *start_ts,
        Owner::Kernel | Owner::Unknown(_) => 0,
    }
}

/// The start key of the process `owner` names, zero when it names none or not its key.
fn named_start_key(owner: &Owner) -> u64 {
    match owner {
        Owner::Process(info) => info.identity.start_key,
        Owner::Partial { .. } | Owner::Kernel | Owner::Unknown(_) => 0,
    }
}

/// Whether two known start times are of different processes.
fn other_process(held: u64, named: u64) -> bool {
    held != 0 && named != 0 && held != named
}

impl FlowTable {
    /// Gives `owner` what `named` says when it names the flow better, and returns whether
    /// it did, counting what it learnt in `counters`.
    pub(super) fn take_owner(
        owner: &mut Owner,
        named: Named,
        counters: &AttributionCounters,
    ) -> bool {
        let taken = named.taken(owner, counters);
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
        let Some(entry) = self
            .entries
            .get_mut(&key)
            .filter(|entry| entry.start_key == 0)
        else {
            return false;
        };
        let named = Named::of(pid, process, entry.meta.open_ts, UnknownCause::NoSource);
        Self::take_owner(&mut entry.meta.owner, named, self.counters)
    }

    /// Notes that the process of `pid` with start key `start_key` opened the flow at `key`
    /// (or, between two hosts, at its reverse), and names the flow for that key
    /// ([`Self::name_for_key`]). Returns the flow's key when its owner changed. A flow
    /// another PID owns is not named for `pid`'s process, and a flow keeps the first key it
    /// is given, refusing another.
    pub fn name_by_start_key(
        &mut self,
        key: FlowKey,
        pid: u32,
        start_key: u64,
        processes: &ProcessTable,
    ) -> Option<FlowKey> {
        let key = self.resolve_existing_key(key);
        let entry = self.entries.get_mut(&key)?;
        if start_key == 0
            || entry.meta.owner.pid() != Some(pid)
            || !start_keys_agree(entry.start_key, start_key)
        {
            return None;
        }
        entry.start_key = start_key;
        Self::name_for_key(entry, pid, processes, self.counters).then_some(key)
    }

    /// Names the flow of `entry`, which `pid` owns, for the process `processes` says opened
    /// it, and returns whether that changed its owner.
    ///
    /// A flow without a start key takes the process that had `pid` when it opened when that
    /// names it better ([`Named::taken`]'s rules, which keep a path an exec replaced). A flow
    /// with one is named for what its key and the time give
    /// ([`ProcessTable::at_with_start_key`]), whatever it was named before: keys exist only
    /// on Windows, where no exec replaces a program. So it is named for the process with its
    /// key, unless the table shows that process stopped before the flow opened (the key is
    /// then an earlier socket's), when it gets its PID alone. Two exceptions keep what the
    /// flow knows. A flow already named for the process with its key keeps that name once
    /// the table no longer holds the key: the process was dropped, as one is some time after
    /// it stops, and a later process of the PID says nothing of it. And a key the table
    /// cannot match ([`StartKeyMatch::Keyless`] or [`StartKeyMatch::Unknown`]) changes
    /// nothing when the table knows no process of `pid` at the flow's time at all and does
    /// not hold the one the flow is named for. A rename to another creation time is counted
    /// as corrected in `counters`.
    fn name_for_key(
        entry: &mut FlowEntry,
        pid: u32,
        processes: &ProcessTable,
        counters: &AttributionCounters,
    ) -> bool {
        let open_ts = entry.meta.open_ts;
        let (matched, process) = processes.match_start_key(pid, entry.start_key, open_ts);
        if entry.start_key == 0 {
            let named = Named::of(pid, process, open_ts, UnknownCause::NoSource);
            return Self::take_owner(&mut entry.meta.owner, named, counters);
        }
        let held = named_start(&entry.meta.owner);
        let key_held = matches!(matched, StartKeyMatch::Held(_));
        if !key_held && named_start_key(&entry.meta.owner) == entry.start_key {
            return false;
        }
        let unmatched = matches!(matched, StartKeyMatch::Keyless | StartKeyMatch::Unknown);
        if unmatched
            && process.is_none()
            && processes.at(pid, open_ts).is_none()
            && !processes.holds_start(pid, held)
        {
            return false;
        }
        let owner = Named::of(pid, process, open_ts, UnknownCause::NoSource).owner();
        let changed = owner != entry.meta.owner;
        let other = other_process(held, named_start(&owner));
        entry.meta.owner = owner;
        changed && (!other || corrected(counters))
    }

    /// Names again the active flows `pid` owns, each for the process `processes` now says
    /// opened it ([`Self::name_for_key`]), and returns those whose owner changed.
    pub fn update_process(&mut self, pid: u32, processes: &ProcessTable) -> Vec<FlowRecord> {
        let mut updated = Vec::new();
        for (key, entry) in &mut self.entries {
            if entry.meta.owner.pid() != Some(pid) {
                continue;
            }
            let changed = Self::name_for_key(entry, pid, processes, self.counters);
            if changed {
                updated.push(entry.record(*key));
            }
        }
        updated
    }

    /// The start key of the process that opened the flow at `key`, zero when unknown or the
    /// flow is untracked.
    #[must_use]
    pub fn start_key(&self, key: &FlowKey) -> u64 {
        let key = self.resolve_existing_key(*key);
        self.entries.get(&key).map_or(0, |entry| entry.start_key)
    }
}
