//! What a connection came from: a program, the script it ran, and what started it.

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

/// What a connection came from.
///
/// Like a [`Script`] this is what the processes say of themselves. On Windows whoever starts a
/// process can name another as its parent.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Origin {
    /// The executable that made the connection. It is not always the runtime of the script:
    /// what `go run` builds is a program of its own.
    pub program: String,
    /// The script it ran. `None` when it ran none, or that could not be told.
    pub script: Option<Script>,
    /// The processes it was started by, the nearest first, as far as they are known.
    pub parents: Vec<OriginParent>,
}

/// A process in the chain that led to a program.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OriginParent {
    pub name: String,
    pub path: String,
    /// The name of the script it was running itself. Empty when it ran none.
    pub script: String,
}

/// The signatures of what took part in an [`Origin`], each `None` when it was not checked or
/// could not be told.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OriginSignatures {
    pub program: Option<RecordedSignature>,
    pub script: Option<RecordedSignature>,
    /// As many as the origin has parents, in the same order.
    pub parents: Vec<Option<RecordedSignature>>,
}

/// An [`Origin`] as it is on record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedOrigin {
    pub origin: Origin,
    pub signatures: OriginSignatures,
}
