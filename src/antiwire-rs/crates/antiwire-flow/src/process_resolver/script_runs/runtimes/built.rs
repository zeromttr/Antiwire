//! Languages whose scripts are built into a program of their own, which is then started: Go,
//! Rust, Nim, Zig and Crystal.

use super::super::Given;
use super::super::options::{NO_OPTIONS, Options, looks_like_file};
use super::{Runtime, first_with_extension, has_extension, runtime_at};

/// The runtime that built the program at `executable` from a script, only to run it, which
/// its place tells: the process that started it names the script.
pub(in super::super) fn builder_of(executable: &str) -> Option<&'static Runtime> {
    let folders: Vec<&str> = executable.split(['/', '\\']).collect();
    // In a temporary folder, or in the build cache since Go 1.24, which are both named so.
    // <https://pkg.go.dev/cmd/go#hdr-Build_and_test_caching>
    if folders.iter().any(|folder| folder.starts_with("go-build")) {
        return runtime_at("go");
    }
    // Cargo names the folder by a hash, the start of which is a folder of its own.
    // <https://doc.rust-lang.org/nightly/cargo/reference/unstable.html#script>
    let is_hash = |folder: &str, length| {
        folder.len() == length && folder.bytes().all(|digit| digit.is_ascii_hexdigit())
    };
    if folders.windows(4).any(|folders| {
        matches!(folders, ["build", start, rest, "target"] if is_hash(start, 2) && is_hash(rest, 14))
    }) || folders
        .windows(2)
        .any(|folders| folders == ["rust-script", "binaries"])
    {
        return runtime_at("cargo");
    }
    match folders.as_slice() {
        // <https://github.com/crystal-lang/crystal/blob/master/src/compiler/crystal/util.cr>
        [.., file] if file.starts_with("crystal-run-") => runtime_at("crystal"),
        // <https://github.com/nim-lang/Nim/blob/devel/compiler/options.nim>
        [.., "nimcache" | "nim", project, _]
            if project.ends_with("_d") || project.ends_with("_r") =>
        {
            runtime_at("nim")
        }
        // <https://github.com/ziglang/zig/blob/master/src/main.zig>
        [.., "o", folder, _] if is_hash(folder, 32) => runtime_at("zig"),
        // <https://learn.microsoft.com/dotnet/core/sdk/file-based-apps>
        folders => folders
            .windows(2)
            .any(|folders| folders == ["dotnet", "runfile"])
            .then(|| runtime_at("dotnet"))?,
    }
}

/// <https://pkg.go.dev/cmd/go#hdr-Compile_and_run_Go_program>
pub(super) fn go(arguments: &[String]) -> Option<Given> {
    let mut arguments = arguments.iter().map(String::as_str);
    let mut next = arguments.next()?;
    // `-C` may come before the command or after it.
    if next == "-C" {
        arguments.next();
        next = arguments.next()?;
    }
    if next != "run" {
        return None;
    }
    while let Some(argument) = arguments.next() {
        let Some(option) = argument.strip_prefix('-') else {
            let package = argument.to_owned();
            return Some(
                if has_extension(argument, &["go"]) || argument.starts_with(['.', '/', '\\']) {
                    Given::File(package)
                } else {
                    Given::Package(package)
                },
            );
        };
        if matches!(
            option.strip_prefix('-').unwrap_or(option),
            "C" | "p"
                | "asmflags"
                | "buildmode"
                | "compiler"
                | "covermode"
                | "coverpkg"
                | "exec"
                | "gccgoflags"
                | "gcflags"
                | "installsuffix"
                | "ldflags"
                | "mod"
                | "modfile"
                | "overlay"
                | "pgo"
                | "pkgdir"
                | "tags"
                | "toolexec"
        ) {
            arguments.next();
        }
    }
    None
}

/// Cargo, when it is given a file to build and run in place of a command.
///
/// <https://doc.rust-lang.org/nightly/cargo/reference/unstable.html#script>
pub(super) fn cargo(arguments: &[String]) -> Option<Given> {
    let arguments = match arguments.split_first() {
        Some((toolchain, rest)) if toolchain.starts_with('+') => rest,
        _ => arguments,
    };
    Options {
        value: "CZ",
        long_value: &["color", "config"],
        ..NO_OPTIONS
    }
    .given_or(arguments, |file, _| {
        looks_like_file(file).then(|| Given::File(file.to_owned()))
    })
}

/// <https://rust-script.org>
pub(super) fn rust_script(arguments: &[String]) -> Option<Given> {
    Options {
        code: "el",
        value: "bdtuwx",
        long_code: &["expr", "loop"],
        long_value: &[
            "base-path",
            "dep",
            "extern",
            "pkg-path",
            "toolchain",
            "unstable-feature",
            "wrapper",
        ],
        long_flag: &["bench", "cargo-output", "debug", "force", "test"],
        ..NO_OPTIONS
    }
    .given(arguments)
}

/// <https://nim-lang.org/docs/nimc.html>, whose options hold their values: `--define:release`.
pub(super) fn nim(arguments: &[String]) -> Option<Given> {
    let mut runs_file = false;
    for argument in arguments {
        match argument.as_str() {
            "-" => return Some(Given::Inline),
            option if option.starts_with("--eval") => return Some(Given::Inline),
            option if option.starts_with('-') => {}
            file if runs_file || has_extension(file, &["nims"]) => {
                return Some(Given::File(file.to_owned()));
            }
            "r" | "e" => runs_file = true,
            _ => return None,
        }
    }
    None
}

/// <https://ziglang.org/documentation/master/>, and `zig run --help`.
pub(super) fn zig(arguments: &[String]) -> Option<Given> {
    let (command, rest) = arguments.split_first()?;
    match command.as_str() {
        "run" => first_with_extension(rest, &["zig", "c", "cpp"]),
        "test" => Some(Given::Task("test".to_owned())),
        _ => None,
    }
}

/// <https://crystal-lang.org/reference/latest/man/crystal/>
pub(super) fn crystal(arguments: &[String]) -> Option<Given> {
    let options = Options {
        value: "DOfo",
        long_value: &[
            "define",
            "emit",
            "exclude-warnings",
            "format",
            "frame-pointers",
            "link-flags",
            "mattr",
            "mcmodel",
            "mcpu",
            "output",
            "prelude",
            "stdin-filename",
            "target",
            "threads",
            "warnings",
            "x86-asm-syntax",
        ],
        ..NO_OPTIONS
    };
    let (command, rest) = arguments.split_first()?;
    match command.as_str() {
        "run" | "i" | "interactive" => options.given(rest),
        "eval" => Some(Given::Inline),
        "spec" => Some(Given::Task("spec".to_owned())),
        file => looks_like_file(file).then(|| Given::File(file.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{INLINE, check, file, package, task};
    use super::builder_of;

    #[test]
    fn go_runs_files_and_packages() {
        check(
            "go",
            &[
                (&["run", "main.go", "x"], Some(file("main.go"))),
                (
                    &["run", "-tags", "a,b", "-race", "./cmd/app"],
                    Some(file("./cmd/app")),
                ),
                (&["-C", "dir", "run", "."], Some(file("."))),
                (
                    &["run", "example.test/tool@latest"],
                    Some(package("example.test/tool@latest")),
                ),
                (&["build", "main.go"], None),
            ],
        );
    }

    #[test]
    fn rust_runs_a_file_it_builds() {
        check(
            "cargo.exe",
            &[
                (&["-Zscript", "fetch.rs", "x"], Some(file("fetch.rs"))),
                (
                    &["+nightly", "-Z", "script", "--quiet", "./fetch"],
                    Some(file("./fetch")),
                ),
                (&["run", "--", "x.rs"], None),
                (&["--color", "never", "build"], None),
                (&["publish", "--token", "hunter2"], None),
            ],
        );
        check(
            "rust-script",
            &[
                (&["--debug", "fetch.rs", "x"], Some(file("fetch.rs"))),
                (&["-d", "time=0.3", "fetch"], Some(file("fetch"))),
                (&["-e", "1 + 1"], INLINE),
                (&["--clear-cache"], None),
            ],
        );
    }

    #[test]
    fn nim_zig_and_crystal_run_a_file_they_build() {
        check(
            "nim.exe",
            &[
                (
                    &["r", "-d:release", "--path:lib", "fetch.nim", "x"],
                    Some(file("fetch.nim")),
                ),
                (&["--hints:off", "r", "fetch"], Some(file("fetch"))),
                (&["e", "build.nims"], Some(file("build.nims"))),
                (&["build.nims", "x"], Some(file("build.nims"))),
                (&["--eval:echo 1"], INLINE),
                (&["r", "-", "hunter2"], INLINE),
                (&["c", "fetch.nim"], None),
                (&["r"], None),
            ],
        );
        check(
            "zig.exe",
            &[
                (
                    &["run", "-O", "ReleaseFast", "fetch.zig", "--", "b.zig"],
                    Some(file("fetch.zig")),
                ),
                (&["run", "--", "b.zig"], None),
                (&["test", "fetch.zig"], Some(task("test"))),
                (&["build", "run"], None),
                (&["build-exe", "fetch.zig"], None),
            ],
        );
        check(
            "crystal.exe",
            &[
                (&["fetch.cr", "x"], Some(file("fetch.cr"))),
                (
                    &["run", "--release", "-D", "flag", "fetch.cr", "--", "x"],
                    Some(file("fetch.cr")),
                ),
                (&["eval", "puts 1"], INLINE),
                (&["spec"], Some(task("spec"))),
                (&["build", "fetch.cr"], None),
            ],
        );
    }

    #[test]
    fn a_program_that_was_built_is_known_by_where_it_is() {
        let builder = |path| builder_of(path).map(|runtime| runtime.name);
        for (path, expected) in [
            (
                r"C:\Users\a\AppData\Local\Temp\go-build123\b001\exe\main.exe",
                Some("go"),
            ),
            ("/home/a/.cache/go-build/ab/abcd-d/main", Some("go")),
            (
                r"C:\Users\a\AppData\Local\Temp\dotnet\runfile\app-ab12\bin\debug\app.exe",
                Some("dotnet"),
            ),
            (
                r"C:\Users\a\.cargo\build\28\daaae9cecc1c29\target\debug\fetch.exe",
                Some("rust"),
            ),
            (
                r"C:\Users\a\AppData\Local\rust-script\binaries\release\fetch_63007e22.exe",
                Some("rust"),
            ),
            (
                r"C:\Users\a\AppData\Local\crystal\cache\crystal-run-fetch.tmp.exe",
                Some("crystal"),
            ),
            (r"C:\Users\a\nimcache\fetch_d\fetch_5F3C2A.exe", Some("nim")),
            ("/home/a/.cache/nim/fetch_r/fetch_5F3C2A", Some("nim")),
            (
                r"C:\work\.zig-cache\o\0123456789abcdef0123456789abcdef\fetch.exe",
                Some("zig"),
            ),
            (r"C:\work\nim\fetch_d.exe", None),
            ("/work/o/build/fetch", None),
            (r"C:\work\app\target\debug\app.exe", None),
            (r"C:\work\build\app\target\app.exe", None),
            (r"C:\Program Files\dotnet\dotnet.exe", None),
            ("/usr/bin/main", None),
        ] {
            assert_eq!(builder(path), expected, "{path}");
        }
    }
}
