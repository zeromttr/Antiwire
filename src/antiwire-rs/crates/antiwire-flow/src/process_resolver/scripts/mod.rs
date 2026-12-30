//! Names the script a process runs, when its program is a runtime of a scripting language.
//!
//! It is read from the command line, which whoever starts a process chooses, so it is a label
//! and no identity: see [`Script`]. The rest of the command line may hold secrets, and is
//! not kept.

mod options;
mod runtimes;

use std::path::{Component, Path, PathBuf};

use antiwire_store::{Script, ScriptKind};

use super::launch::Started;
use super::path::executable_name;
use crate::sanitize;
use runtimes::Runtime;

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
pub(super) struct Unread;

/// The script `process` runs, or `None` when it runs none.
pub(super) fn script_of(process: &Started<'_>) -> Result<Option<Script>, Unread> {
    let executable = &process.process().identity.executable;
    // Most programs are no runtime, and nothing is asked about them.
    if let Some(runtime) = runtimes::runtime_at(executable) {
        return match given(process, runtime)? {
            Some(Given::Part) => script_of_starter(process, runtime),
            given => Ok(given.and_then(|given| script_from(process, runtime, given))),
        };
    }
    match runtimes::builder_of(executable) {
        Some(builder) => script_of_starter(process, builder),
        None => Ok(None),
    }
}

/// The script of the process that started `process`, when that is the same `runtime`.
fn script_of_starter(process: &Started<'_>, runtime: &Runtime) -> Result<Option<Script>, Unread> {
    let parent = process.parent().ok_or(Unread)?;
    match runtimes::runtime_at(&parent.process().identity.executable) {
        Some(starter) if starter.name == runtime.name => {
            Ok(given(&parent, starter)?.and_then(|given| script_from(&parent, starter, given)))
        }
        _ => Ok(None),
    }
}

fn script_from(process: &Started<'_>, runtime: &Runtime, given: Given) -> Option<Script> {
    named(runtime.name, given, || process.directory())
}

/// What `process`, a `runtime`, was given to run, or `None` when that is nothing.
fn given(process: &Started<'_>, runtime: &Runtime) -> Result<Option<Given>, Unread> {
    let arguments = process.arguments(runtime.split).ok_or(Unread)?;
    Ok(runtime.given(&arguments))
}

/// The script that `given` is to `runtime`, started in `directory`. `None` when it has no name.
fn named(
    runtime: &str,
    given: Given,
    directory: impl FnOnce() -> Option<PathBuf>,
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
fn located(file: &str, directory: impl FnOnce() -> Option<PathBuf>) -> String {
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
