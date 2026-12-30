//! Names the script a process runs, when its program is a runtime of a scripting language,
//! and the processes that led to it.
//!
//! It is read from the command line, which whoever starts a process chooses, so it is a label
//! and no identity: see [`Script`]. The rest of the command line may hold secrets, and is
//! not kept.

mod options;
mod runtimes;

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use antiwire_store::{Script, ScriptKind, ScriptParent, ScriptRun};
use antiwire_tuning::{MAX_SCRIPT_PARENTS, SCRIPT_RUN_CACHE_CAP};
use moka::policy::EvictionPolicy;
use moka::sync::Cache;
use netmetrics::Owner;

use super::ProcessIdentities;
use super::launch::Started;
use super::path::executable_name;
use crate::sanitize;
use runtimes::Runtime;

/// The scripts of the processes asked for, by [`ProcessIdentities`].
pub(super) struct ScriptRuns {
    runs: Cache<RunKey, Option<Arc<ScriptRun>>>,
}

/// A process: its PID and creation time, and its program, which it can change on Unix.
type RunKey = (u32, u64, String);

impl ScriptRuns {
    pub(super) fn new() -> Self {
        Self {
            runs: Cache::builder()
                .max_capacity(SCRIPT_RUN_CACHE_CAP)
                .eviction_policy(EvictionPolicy::lru())
                .build(),
        }
    }

    /// The script `owner` runs, and what led to it. What could not be read is asked for again.
    pub(super) fn run_of(
        &self,
        identities: &ProcessIdentities,
        owner: &Owner,
    ) -> Option<Arc<ScriptRun>> {
        let Owner::Process(process) = owner else {
            return None;
        };
        let executable = &process.identity.executable;
        // Most programs are no runtime, and nothing is asked about them.
        runtimes::runtime_at(executable).or_else(|| runtimes::builder_of(executable))?;
        let key = (process.pid, owner.start_ts()?, executable.clone());
        if let Some(run) = self.runs.get(&key) {
            return run;
        }
        let started = Started::new(identities.owners(), process.clone());
        let run = run(&started, identities).ok()?.map(Arc::new);
        self.runs.insert(key, run.clone());
        run
    }
}

/// What a runtime was told to run, as its command line puts it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Given {
    /// A path, possibly relative, or an address.
    File(String),
    /// A module or class, by name.
    Module(String),
    /// A task of the project, by name.
    Task(String),
    /// A package to fetch and run, by name.
    Package(String),
    /// Code on the command line or from standard input.
    Inline,
    /// What the process that started it runs, which it is a part of.
    Part,
}

/// How a process was started cannot be read, or not yet.
struct Unread;

/// The script `process` runs, or `None` when it runs none.
fn run(process: &Started<'_>, identities: &ProcessIdentities) -> Result<Option<ScriptRun>, Unread> {
    let executable = &process.process().identity.executable;
    let script = match runtimes::runtime_at(executable) {
        Some(runtime) => match given(process, runtime)? {
            Some(Given::Part) => script_of_starter(process, runtime)?,
            given => given.and_then(|given| named(runtime.name, given, || process.directory())),
        },
        None => match runtimes::builder_of(executable) {
            Some(builder) => script_of_starter(process, builder)?,
            None => None,
        },
    };
    Ok(script.map(|script| ScriptRun {
        program: sanitize::trimmed(executable, sanitize::MAX_PATH_CHARS),
        script,
        parents: parents(process, identities),
    }))
}

/// The processes that led to `process`, the nearest first.
fn parents(process: &Started<'_>, identities: &ProcessIdentities) -> Vec<ScriptParent> {
    std::iter::successors(process.parent(), Started::parent)
        .take(MAX_SCRIPT_PARENTS)
        .map(|parent| {
            let app = identities.identity_of(&Owner::from(parent.process().clone()));
            let executable = &parent.process().identity.executable;
            let script = runtimes::runtime_at(executable)
                .and_then(|runtime| script_given(&parent, runtime).ok()?);
            ScriptParent {
                // The path of a host process says what it hosts, as its name does.
                path: app.executable().map_or_else(String::new, |_| {
                    sanitize::trimmed(executable, sanitize::MAX_PATH_CHARS)
                }),
                name: app.name,
                script: script.map_or_else(String::new, |script| script.name),
            }
        })
        .collect()
}

/// The script of the process that started `process`, when that is the same `runtime`.
fn script_of_starter(process: &Started<'_>, runtime: &Runtime) -> Result<Option<Script>, Unread> {
    let parent = process.parent().ok_or(Unread)?;
    match runtimes::runtime_at(&parent.process().identity.executable) {
        Some(starter) if starter.name == runtime.name => script_given(&parent, starter),
        _ => Ok(None),
    }
}

/// The script `process` was given as `runtime`, or `None` when it was given none.
fn script_given(process: &Started<'_>, runtime: &Runtime) -> Result<Option<Script>, Unread> {
    let given = given(process, runtime)?;
    Ok(given.and_then(|given| named(runtime.name, given, || process.directory())))
}

fn given(process: &Started<'_>, runtime: &Runtime) -> Result<Option<Given>, Unread> {
    let arguments = process.arguments(runtime.split).ok_or(Unread)?;
    Ok(runtime.given(&arguments))
}

/// The script that `given` is to `runtime`, started in `directory`. `None` when it has no name.
fn named<'a>(
    runtime: &str,
    given: Given,
    directory: impl FnOnce() -> Option<&'a Path>,
) -> Option<Script> {
    let (kind, name, path) = match given {
        Given::File(file) => {
            let path = located(file.trim(), directory);
            let name = executable_name(path.trim_end_matches(['/', '\\']));
            (ScriptKind::File, name, path)
        }
        Given::Module(module) => (ScriptKind::Module, module, String::new()),
        Given::Task(task) => (ScriptKind::Task, task, String::new()),
        Given::Package(package) => (ScriptKind::Package, without_secrets(package), String::new()),
        Given::Inline => (ScriptKind::Inline, String::new(), String::new()),
        Given::Part => return None,
    };
    let script = Script {
        runtime: runtime.to_owned(),
        kind,
        name: sanitize::trimmed(&name, sanitize::MAX_NAME_CHARS),
        path: sanitize::trimmed(&path, sanitize::MAX_PATH_CHARS),
    };
    // `.` is a folder that is not known.
    let is_named = !script.name.trim_matches('.').is_empty();
    (kind == ScriptKind::Inline || is_named).then_some(script)
}

/// Where `file` is for a process started in `directory`, or `file` as it stands when that is
/// not known. Nothing is looked up on the disk: this may be a path another process made up.
fn located<'a>(file: &str, directory: impl FnOnce() -> Option<&'a Path>) -> String {
    if file.contains("://") {
        return without_secrets(file.to_owned());
    }
    // A Unix path on Windows is one of Cygwin or the like, which alone know where that is.
    if cfg!(windows) && file.starts_with('/') {
        return file.to_owned();
    }
    let path = if Path::new(file).is_absolute() {
        PathBuf::from(file)
    } else {
        match directory() {
            Some(directory) => directory.join(file),
            None => return file.to_owned(),
        }
    };
    let mut whole = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                whole.pop();
            }
            part => whole.push(part),
        }
    }
    whole.to_string_lossy().into_owned()
}

/// `address` without what may be a secret in it: a user, a query and a fragment. Anything that
/// is no address is returned as it is.
fn without_secrets(address: String) -> String {
    let Some((scheme, rest)) = address.split_once("://") else {
        return address;
    };
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = host.rsplit('@').next().unwrap_or_default();
    format!("{scheme}://{host}{path}")
}

#[cfg(test)]
mod tests;
