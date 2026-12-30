//! The programs that run scripts, and which script a command line of one names.
//!
//! Each is read by the options its own documentation lists, as far as they matter: which are
//! given the code itself, and which take a value that would otherwise be mistaken for the
//! script. No argument but the script is kept, since any other may be a secret.

mod automation;
mod built;
mod compiled;
mod erlang;
mod interpreters;
mod javascript;
mod jvm;
mod powershell;
mod script_hosts;

use super::Given;
use crate::process_resolver::command_line;
use crate::process_resolver::path::executable_name;
pub(super) use built::builder_of;

/// A program that runs scripts.
pub(super) struct Runtime {
    /// What it is called, whichever of its programs was started.
    pub(super) name: &'static str,
    /// How it splits a command line into arguments.
    pub(super) split: fn(&str) -> Vec<String>,
    /// What the arguments after the program's name say it runs.
    read: fn(&[String]) -> Option<Given>,
}

impl Runtime {
    /// What a process of this was told to run, by its `arguments`, the first of which is the
    /// name it was started by. `None` when it runs no script, or none can be told.
    pub(super) fn given(&self, arguments: &[String]) -> Option<Given> {
        let (started_as, arguments) = arguments.split_first()?;
        // One program can be several, by the name of the link it was started by: `bunx` is
        // `bun` on Unix, and `sh` can be `busybox`.
        let started_as = runtime_at(started_as).filter(|link| link.name == self.name);
        (started_as.unwrap_or(self).read)(arguments)
    }
}

const fn runtime(name: &'static str, read: fn(&[String]) -> Option<Given>) -> Runtime {
    Runtime {
        name,
        split: command_line::split,
        read,
    }
}

/// The runtimes, by the names their executables have, without `.exe`.
const RUNTIMES: &[(&[&str], Runtime)] = &[
    (&["node", "nodejs"], runtime("node", javascript::node)),
    (&["bun"], runtime("bun", javascript::bun)),
    (&["bunx"], runtime("bun", javascript::bun_package)),
    (&["deno"], runtime("deno", javascript::deno)),
    (
        &["electron", "electron helper"],
        runtime("electron", javascript::electron),
    ),
    (
        &["python", "pythonw"],
        runtime("python", interpreters::python),
    ),
    (&["pypy", "pypyw"], runtime("pypy", interpreters::python)),
    (&["ruby", "rubyw"], runtime("ruby", interpreters::ruby)),
    (&["jruby", "jrubyw"], runtime("jruby", interpreters::jruby)),
    (&["perl", "wperl"], runtime("perl", interpreters::perl)),
    (
        &["php", "php-cgi", "php-win"],
        runtime("php", interpreters::php),
    ),
    (&["lua", "luajit"], runtime("lua", interpreters::lua)),
    (&["java", "javaw"], runtime("java", jvm::java)),
    (&["dotnet"], runtime("dotnet", compiled::dotnet)),
    (&["csi"], runtime("csi", compiled::csharp_or_fsharp)),
    (
        &["fsi", "fsianycpu"],
        runtime("fsi", compiled::csharp_or_fsharp),
    ),
    (&["go"], runtime("go", built::go)),
    (&["cargo"], runtime("rust", built::cargo)),
    (&["rust-script"], runtime("rust", built::rust_script)),
    (&["nim"], runtime("nim", built::nim)),
    (&["zig"], runtime("zig", built::zig)),
    (&["crystal"], runtime("crystal", built::crystal)),
    (
        &["dart", "dartvm", "dartaotruntime"],
        runtime("dart", compiled::dart),
    ),
    (
        &["swift-frontend"],
        runtime("swift", compiled::swift_frontend),
    ),
    (&["ghc"], runtime("haskell", compiled::ghc)),
    (
        &["runghc", "runhaskell"],
        runtime("haskell", compiled::runghc),
    ),
    (
        &["beam.smp", "erl", "werl"],
        runtime("erlang", erlang::erlang),
    ),
    (
        &["powershell"],
        runtime("powershell", powershell::windows_powershell),
    ),
    (&["pwsh"], runtime("powershell", powershell::powershell)),
    (&["bash"], runtime("bash", interpreters::shell)),
    (&["sh", "ash"], runtime("sh", interpreters::shell)),
    (&["busybox"], runtime("sh", interpreters::busybox)),
    (&["dash"], runtime("dash", interpreters::shell)),
    (&["zsh"], runtime("zsh", interpreters::shell)),
    (&["ksh"], runtime("ksh", interpreters::shell)),
    (&["fish"], runtime("fish", interpreters::shell)),
    (&["csh"], runtime("csh", interpreters::shell)),
    (&["tcsh"], runtime("tcsh", interpreters::shell)),
    (&["nu"], runtime("nushell", interpreters::nushell)),
    (
        &["cmd"],
        Runtime {
            split: command_line::split_cmd,
            ..runtime("cmd", script_hosts::cmd)
        },
    ),
    (&["wscript"], runtime("wscript", script_hosts::script_host)),
    (&["cscript"], runtime("cscript", script_hosts::script_host)),
    (&["mshta"], runtime("mshta", script_hosts::mshta)),
    (&["regsvr32"], runtime("regsvr32", script_hosts::regsvr32)),
    (
        // By the text it is built for, as in `AutoHotkeyU64`, and the one of its own tools.
        &["autohotkey", "autohotkeya", "autohotkeyu", "autohotkeyux"],
        runtime("autohotkey", automation::autohotkey),
    ),
    (&["autoit"], runtime("autoit", automation::autoit)),
    (&["r", "rterm", "rscript"], runtime("r", interpreters::r)),
    (&["julia"], runtime("julia", interpreters::julia)),
    (&["tclsh", "wish"], runtime("tcl", interpreters::tcl)),
    (
        &["osascript"],
        runtime("osascript", interpreters::osascript),
    ),
];

/// The runtime the program at `executable` is.
pub(super) fn runtime_at(executable: &str) -> Option<&'static Runtime> {
    let stem = stem(executable);
    let named = |name: &str| {
        RUNTIMES
            .iter()
            .find(|(names, _)| names.contains(&name))
            .map(|(_, runtime)| runtime)
    };
    named(&stem).or_else(|| named(unversioned(&stem)?))
}

/// The name before the version in `stem`, and before what follows the version, which says how
/// the program was built: `python3.13t`, `luajit-2.1.0-beta3`, `autohotkey64_uia`.
fn unversioned(stem: &str) -> Option<&str> {
    let (name, version) = stem.split_at(stem.find(|first: char| first.is_ascii_digit())?);
    let after = version.trim_start_matches(|digit: char| digit.is_ascii_digit());
    // Built for threads, as in `tclsh86t`. Any other letter is one of a name: `node2vec`.
    let after = after.strip_prefix('t').unwrap_or(after);
    let name = name.trim_end_matches('-');
    // One or two letters before a number are another program.
    (name.len() > 2 && (after.is_empty() || after.starts_with(['.', '-', '_']))).then_some(name)
}

/// The file name of `path` as the table has it.
fn stem(path: &str) -> String {
    let name = executable_name(path).to_ascii_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name).to_owned()
}

/// The first of `arguments` that is a file with one of `extensions`, before a `--`, which the
/// script's own arguments follow.
fn first_with_extension(arguments: &[String], extensions: &[&str]) -> Option<Given> {
    let file = arguments
        .iter()
        .take_while(|argument| *argument != "--")
        .find(|argument| has_extension(argument, extensions))?;
    Some(Given::File(file.clone()))
}

fn has_extension(file: &str, extensions: &[&str]) -> bool {
    file.rsplit_once('.').is_some_and(|(_, extension)| {
        extensions
            .iter()
            .any(|known| extension.eq_ignore_ascii_case(known))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a process of `program` that was started with `arguments` runs.
    fn given(program: &str, arguments: &[&str]) -> Option<Given> {
        let mut line = vec![program.to_owned()];
        line.extend(arguments.iter().map(|&argument| argument.to_owned()));
        runtime_at(program)
            .unwrap_or_else(|| panic!("{program} is a runtime"))
            .given(&line)
    }

    pub(super) fn file(path: &str) -> Given {
        Given::File(path.to_owned())
    }

    pub(super) fn module(name: &str) -> Given {
        Given::Module(name.to_owned())
    }

    pub(super) fn task(name: &str) -> Given {
        Given::Task(name.to_owned())
    }

    pub(super) fn package(name: &str) -> Given {
        Given::Package(name.to_owned())
    }

    pub(super) const INLINE: Option<Given> = Some(Given::Inline);

    /// Asserts what each of the command lines of `program` runs.
    pub(super) fn check(program: &str, cases: &[(&[&str], Option<Given>)]) {
        for (arguments, expected) in cases {
            assert_eq!(
                &given(program, arguments),
                expected,
                "{program} {arguments:?}"
            );
        }
    }

    #[test]
    fn runtimes_are_known_by_their_executables_whatever_their_version() {
        let name = |path| runtime_at(path).map(|runtime| runtime.name);
        for (path, expected) in [
            (r"C:\Program Files\nodejs\node.exe", "node"),
            (r"C:\Users\a\.bun\bin\BUN.EXE", "bun"),
            ("/usr/bin/python3.12", "python"),
            (r"C:\Python\pythonw.exe", "python"),
            ("/usr/bin/perl5.36.0", "perl"),
            ("/usr/bin/lua5.4", "lua"),
            ("/usr/bin/python3.13t", "python"),
            (r"C:\Python\python3.15-64.exe", "python"),
            ("/usr/bin/luajit-2.1.0-beta3", "lua"),
            ("/usr/local/bin/node-22", "node"),
            (r"C:\Program Files\PowerShell\7\pwsh.exe", "powershell"),
            ("/usr/lib/R/bin/exec/R", "r"),
        ] {
            assert_eq!(name(path), Some(expected), "{path}");
        }
        for path in [
            "/usr/bin/r2",
            "/opt/nodeapp",
            "/usr/bin/node2vec",
            "/usr/bin/python3to2",
            r"C:\apps\bunny.exe",
            "",
            "3.12",
        ] {
            assert_eq!(name(path), None, "{path}");
        }
    }
}
