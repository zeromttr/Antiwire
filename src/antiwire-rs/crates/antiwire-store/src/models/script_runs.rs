//! What script a connection was made by, and how that was started.

use super::RecordedSignature;

/// What a runtime was given to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptKind {
    /// A file, or the address of one.
    File,
    /// A module or class, by its name.
    Module,
    /// A task of a project, such as a script of its `package.json`.
    Task,
    /// A package that is fetched and run.
    Package,
    /// Code on the command line or from a pipe. Only that it was is known: the code may hold
    /// secrets.
    Inline,
}

impl ScriptKind {
    const ALL: [Self; 5] = [
        Self::File,
        Self::Module,
        Self::Task,
        Self::Package,
        Self::Inline,
    ];

    /// The name the database stores this kind by, which also names it in exports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Module => "module",
            Self::Task => "task",
            Self::Package => "package",
            Self::Inline => "inline",
        }
    }

    /// The kind stored as `name`, or `None` when no kind is.
    pub(crate) fn from_stored(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

/// What a runtime runs.
///
/// A label, and no evidence: whoever starts a process chooses its command line. So a script is
/// not an application, and no rule or verdict goes by one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Script {
    /// The runtime as it is known, such as `node`.
    pub runtime: String,
    pub kind: ScriptKind,
    /// The script's file name, module, task or package. Empty for [`ScriptKind::Inline`].
    pub name: String,
    /// Where the script is, as far as that is known: a path, or an address without its query.
    /// Empty for what is no file.
    pub path: String,
}

/// A script that was run, and the processes that led to it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ScriptRun {
    /// The executable that made the connection. It is not always the runtime: what `go run`
    /// builds is a program of its own.
    pub program: String,
    pub script: Script,
    /// The processes it was started by, the nearest first, as far as they are known.
    pub parents: Vec<ScriptParent>,
}

/// A process in the chain that led to a script.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ScriptParent {
    pub name: String,
    pub path: String,
    /// The name of the script it was running itself. Empty when it ran none.
    pub script: String,
}

/// The signatures of what took part in a [`ScriptRun`], each `None` when it was not checked or
/// could not be told.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScriptSignatures {
    pub program: Option<RecordedSignature>,
    pub script: Option<RecordedSignature>,
    /// As many as the run has parents, in the same order.
    pub parents: Vec<Option<RecordedSignature>>,
}

/// A [`ScriptRun`] as it is on record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedScriptRun {
    pub run: ScriptRun,
    pub signatures: ScriptSignatures,
}
