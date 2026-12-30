//! The runtimes of languages that are compiled and run in one go, beside those of Java: C#,
//! F#, Dart, Swift and Haskell.

use super::super::Given;
use super::super::options::{NO_OPTIONS, Options, looks_like_file};
use super::{first_with_extension, has_extension, stem};

/// <https://learn.microsoft.com/dotnet/core/tools/dotnet>
pub(super) fn dotnet(arguments: &[String]) -> Option<Given> {
    const HOST_OPTIONS: Options = Options {
        long_value: &[
            "additional-deps",
            "additionalprobingpath",
            "depsfile",
            "fx-version",
            "roll-forward",
            "roll-forward-on-no-candidate-fx",
            "runtimeconfig",
        ],
        ..NO_OPTIONS
    };
    HOST_OPTIONS.given_or(arguments, |first, rest| match first {
        "exec" => HOST_OPTIONS.given_or(rest, dotnet_given),
        _ => dotnet_given(first, rest),
    })
}

/// What `dotnet` runs by its `first` argument that is no option of its own, and the `rest`.
fn dotnet_given(first: &str, rest: &[String]) -> Option<Given> {
    if has_extension(first, &["dll", "exe"]) {
        // The programs that run scripts of C# and F# are applications themselves.
        return match stem(first).as_str() {
            "fsi.dll" | "csi.dll" | "dotnet-script.dll" => csharp_or_fsharp(rest),
            _ => Some(Given::File(first.to_owned())),
        };
    }
    match first {
        // A program of one file. A project is run as a program of its own.
        "run" => first_with_extension(rest, &["cs"]),
        "fsi" | "script" => csharp_or_fsharp(rest),
        file if has_extension(file, &["cs"]) => Some(Given::File(file.to_owned())),
        _ => None,
    }
}

/// `csi` and `fsi`, whose options all differ from a script in how it ends.
pub(super) fn csharp_or_fsharp(arguments: &[String]) -> Option<Given> {
    first_with_extension(arguments, &["csx", "fsx", "fs"])
}

/// `dart`, the virtual machine that it starts to run a program, and the one for programs
/// that were compiled before.
///
/// <https://dart.dev/tools/dart-run>
pub(super) fn dart(arguments: &[String]) -> Option<Given> {
    const OPTIONS: Options = Options {
        code: "e",
        value: "DP",
        long_code: &["eval"],
        // Given to the virtual machine, beside what the program was compiled to.
        long_file: &["script_uri_override"],
        long_value: &[
            "define",
            "enable-experiment",
            "namespace",
            "package-constraint",
            "packages",
            "resident-compiler-info-file",
            "root-certs-cache",
            "root-certs-file",
            "timeline-recorder",
            "timeline-streams",
            "verbosity",
            "write-service-info",
        ],
        long_flag: &[
            "dds",
            "observe",
            "offline",
            "pause-isolates-on-exit",
            "pause-isolates-on-start",
            "pause-isolates-on-unhandled-exceptions",
            "print-dtd",
            "profile-microtasks",
            "profile-startup",
            "resident",
            "serve-devtools",
            "serve-observatory",
            "trace-loading",
            "verbose",
        ],
        ..NO_OPTIONS
    };
    OPTIONS.given_or(arguments, |command, rest| match command {
        "run" => OPTIONS.given_or(rest, |name, _| {
            Some(match name.split_once('@') {
                // Where to get the package follows, which may hold a password.
                Some((package, _)) if !has_extension(name, &["dart"]) => {
                    Given::Package(package.to_owned())
                }
                _ if looks_like_file(name) => Given::File(name.to_owned()),
                _ => Given::Package(name.to_owned()),
            })
        }),
        "test" => Some(Given::Task("test".to_owned())),
        file => looks_like_file(file).then(|| Given::File(file.to_owned())),
    })
}

/// The compiler of Swift, which `swift` becomes to run a script, named right after the option
/// that says so.
///
/// <https://github.com/swiftlang/swift-driver/blob/main/Sources/SwiftDriver/Jobs/InterpretJob.swift>
pub(super) fn swift_frontend(arguments: &[String]) -> Option<Given> {
    let option = arguments
        .iter()
        .position(|argument| argument == "-interpret")?;
    arguments.get(option + 1).cloned().map(Given::File)
}

/// `runghc`, which starts the compiler to run the script.
///
/// <https://downloads.haskell.org/ghc/latest/docs/users_guide/runghc.html>
pub(super) fn runghc(arguments: &[String]) -> Option<Given> {
    let arguments = match arguments {
        // The compiler to start.
        [option, _, rest @ ..] if option == "-f" => rest,
        arguments => arguments,
    };
    let script = arguments
        .iter()
        .find(|argument| !argument.starts_with('-'))?;
    Some(Given::File(script.clone()))
}

/// The compiler of Haskell, which runs code given by `-e`. For `runghc` that is a call with the
/// arguments of the script, which comes last.
///
/// <https://github.com/ghc/ghc/blob/master/utils/runghc/Main.hs>
pub(super) fn ghc(arguments: &[String]) -> Option<Given> {
    match arguments {
        [.., option, call, script] if option == "-e" && call.starts_with(":main ") => {
            Some(Given::File(script.clone()))
        }
        _ => arguments
            .iter()
            .any(|argument| argument == "-e")
            .then_some(Given::Inline),
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{INLINE, check, file, package, task};

    #[test]
    fn dotnet_runs_applications_and_single_files() {
        check(
            "dotnet.exe",
            &[
                (&["app.dll", "x"], Some(file("app.dll"))),
                (
                    &["exec", "--depsfile", "a.json", "app.dll"],
                    Some(file("app.dll")),
                ),
                (&["run", "app.cs", "--", "x.cs"], Some(file("app.cs"))),
                (&["run", "--file", "app.cs"], Some(file("app.cs"))),
                (&["run", "--", "x.cs"], None),
                (&["app.cs"], Some(file("app.cs"))),
                (&["fsi", "a.fsx"], Some(file("a.fsx"))),
                (
                    &[r"C:\sdk\FSharp\fsi.dll", "--quiet", "a.fsx"],
                    Some(file("a.fsx")),
                ),
                (
                    &["exec", "/t/dotnet-script.dll", "a.csx"],
                    Some(file("a.csx")),
                ),
                (&["build", "a.csproj"], None),
            ],
        );
    }

    #[test]
    fn dart_runs_files_and_packages() {
        check(
            "dart.exe",
            &[
                (&["bin/main.dart", "x"], Some(file("bin/main.dart"))),
                (
                    &["run", "--enable-asserts", "-D", "a=b", "main.dart"],
                    Some(file("main.dart")),
                ),
                (&["run", "--observe", "bar:baz"], Some(package("bar:baz"))),
                (&["run", "dhttpd@^4.0.0", "x"], Some(package("dhttpd"))),
                (
                    &["run", "viz@{git: https://a:hunter2@a.test/viz.git}"],
                    Some(package("viz")),
                ),
                (&["run", "-e", "void main() {}"], INLINE),
                (&["test"], Some(task("test"))),
                (
                    &[
                        "--packages=a.json",
                        "/flutter/bin/cache/flutter_tools.snapshot",
                        "run",
                    ],
                    Some(file("/flutter/bin/cache/flutter_tools.snapshot")),
                ),
                (&["run"], None),
                (&["pub", "get"], None),
            ],
        );
        check(
            "dartvm",
            &[
                (
                    &["--executable_name=dart", "--packages=a.json", "main.dart"],
                    Some(file("main.dart")),
                ),
                (
                    &["--script_uri_override=main.dart", "/tmp/a.dill"],
                    Some(file("main.dart")),
                ),
            ],
        );
    }

    #[test]
    fn swift_runs_a_script_by_its_compiler() {
        check(
            "/usr/bin/swift-frontend",
            &[
                (
                    &["-frontend", "-interpret", "a.swift", "-module-name", "a"],
                    Some(file("a.swift")),
                ),
                (&["-frontend", "-c", "-primary-file", "a.swift"], None),
            ],
        );
    }

    #[test]
    fn haskell_runs_a_script_by_its_compiler() {
        for program in ["ghc.exe", "/usr/lib/ghc/bin/ghc-9.12.2"] {
            check(
                program,
                &[
                    (
                        &[
                            "-ignore-dot-ghci",
                            "-x",
                            "hs",
                            "-e",
                            ":set prog \"fetch.hs\"",
                            "-e",
                            ":main [\"--key\",\"hunter2\"]",
                            "fetch.hs",
                        ],
                        Some(file("fetch.hs")),
                    ),
                    (&["-e", "print 1", "A.hs"], INLINE),
                    (&["A.hs", "-e", ":main [\"hunter2\"]"], INLINE),
                    (&["-O2", "Main.hs"], None),
                ],
            );
        }
        check(
            "runghc.exe",
            &[
                (&["-isrc", "fetch.hs", "x"], Some(file("fetch.hs"))),
                (&["-f", "ghc", "--", "fetch.hs"], Some(file("fetch.hs"))),
                (&["--version"], None),
            ],
        );
    }
}
