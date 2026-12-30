//! Node.js, Bun and Deno, which run files, the tasks of a project and packages, and Electron,
//! which runs an app.

use super::super::Given;
use super::super::options::{NO_OPTIONS, Options, looks_like_file};

/// <https://nodejs.org/api/cli.html>
pub(super) fn node(arguments: &[String]) -> Option<Given> {
    const OPTIONS: Options = Options {
        code: "ep",
        value: "rC",
        long_code: &["eval", "print"],
        long_task: &["run"],
        long_value: &[
            "allow-env",
            "allow-fs-read",
            "allow-fs-write",
            "bench-name-pattern",
            "bench-reporter",
            "bench-reporter-destination",
            "build-sea",
            "build-snapshot-config",
            "conditions",
            "config-file",
            "cpu-prof-dir",
            "cpu-prof-name",
            "diagnostic-dir",
            "disable-proto",
            "disable-warning",
            "dns-result-order",
            "env-file",
            "env-file-if-exists",
            "experimental-default-type",
            "experimental-loader",
            "experimental-package-map",
            "experimental-policy",
            "experimental-sea-config",
            "experimental-test-repeat",
            "experimental-test-tag-filter",
            "heap-prof-dir",
            "heap-prof-name",
            "icu-data-dir",
            "import",
            "input-type",
            "inspect-port",
            "inspect-publish-uid",
            "loader",
            "localstorage-file",
            "openssl-config",
            "redirect-warnings",
            "report-dir",
            "report-directory",
            "report-filename",
            "require",
            "security-revert",
            "snapshot-blob",
            "test-coverage-exclude",
            "test-coverage-include",
            "test-global-setup",
            "test-name-pattern",
            "test-reporter",
            "test-reporter-destination",
            "test-rerun-failures",
            "test-shard",
            "test-skip-pattern",
            "title",
            "tls-cipher-list",
            "tls-groups",
            "tls-keylog",
            "trace-event-categories",
            "trace-event-file-pattern",
            "trace-require-module",
            "unhandled-rejections",
            "vfs-load",
            "watch-kill-signal",
            "watch-path",
        ],
        ..NO_OPTIONS
    };
    match arguments.split_first() {
        // The debugger, which runs what follows.
        Some((first, rest)) if first == "inspect" => OPTIONS.given(rest),
        _ => OPTIONS.given(arguments),
    }
}

/// <https://bun.com/docs/runtime>
const BUN: Options = Options {
    code: "ep",
    value: "rFdlc",
    long_code: &["eval", "print"],
    long_value: &[
        "conditions",
        "config",
        "cwd",
        "define",
        "drop",
        "elide-lines",
        "env-file",
        "filter",
        "import",
        "install",
        "loader",
        "port",
        "preload",
        "require",
        "shell",
        "title",
        "tsconfig-override",
    ],
    long_flag: &[
        "bun",
        "hot",
        "if-present",
        "parallel",
        "prefer-latest",
        "prefer-offline",
        "sequential",
        "silent",
        "smol",
        "verbose",
        "workspaces",
    ],
    ..NO_OPTIONS
};

pub(super) fn bun(arguments: &[String]) -> Option<Given> {
    BUN.given_or(arguments, |command, rest| match command {
        "run" => BUN.given_or(rest, |name, _| Some(file_or_task(name))),
        "x" => bun_package(rest),
        "test" => Some(Given::Task("test".to_owned())),
        "exec" => Some(Given::Inline),
        // The commands that run no code of the user's.
        "repl" | "check" | "lint" | "fmt" | "install" | "i" | "add" | "a" | "remove" | "rm"
        | "update" | "audit" | "dedupe" | "prune" | "outdated" | "link" | "unlink" | "publish"
        | "patch" | "pm" | "info" | "why" | "build" | "compile" | "init" | "create" | "c"
        | "upgrade" => None,
        name => Some(file_or_task(name)),
    })
}

/// What `bun x` or `bunx` runs.
pub(super) fn bun_package(arguments: &[String]) -> Option<Given> {
    Options {
        value: "p",
        long_value: &["package"],
        long_flag: BUN.long_flag,
        ..NO_OPTIONS
    }
    .given_or(arguments, |package, _| {
        Some(Given::Package(package.to_owned()))
    })
}

/// `name` as given to a runtime that runs both files and the tasks of a project.
fn file_or_task(name: &str) -> Given {
    if looks_like_file(name) {
        Given::File(name.to_owned())
    } else {
        Given::Task(name.to_owned())
    }
}

/// <https://docs.deno.com/runtime/reference/cli/>
pub(super) fn deno(arguments: &[String]) -> Option<Given> {
    const OPTIONS: Options = Options {
        value: "cLf",
        long_value: &[
            "cert",
            "conditions",
            "config",
            "cwd",
            "ext",
            "filter",
            "host",
            "import-map",
            "location",
            "log-level",
            "port",
            "preload",
            "seed",
        ],
        long_flag: &["cached-only", "check", "quiet", "recursive", "reload"],
        ..NO_OPTIONS
    };
    let module = |module: &str| {
        if module.starts_with("npm:") || module.starts_with("jsr:") {
            Given::Package(module.to_owned())
        } else if module.starts_with("data:") || module.starts_with("blob:") {
            Given::Inline
        } else {
            Given::File(module.to_owned())
        }
    };
    OPTIONS.given_or(arguments, |command, rest| match command {
        "run" | "serve" => OPTIONS.given_or(rest, |name, _| Some(module(name))),
        "task" => OPTIONS.given_or(rest, |name, _| Some(Given::Task(name.to_owned()))),
        "x" => OPTIONS.given_or(rest, |name, _| Some(Given::Package(name.to_owned()))),
        "eval" => Some(Given::Inline),
        "test" | "bench" => Some(Given::Task(command.to_owned())),
        name => looks_like_file(name).then(|| module(name)),
    })
}

/// Electron as it is while an app is written, given its folder. Once packaged, the app is a
/// program of its own.
///
/// <https://github.com/electron/electron/blob/main/default_app/main.ts>
pub(super) fn electron(arguments: &[String]) -> Option<Given> {
    // It starts more of itself, one of which connects for all of them.
    if arguments
        .iter()
        .any(|argument| argument.starts_with("--type="))
    {
        return Some(Given::Part);
    }
    Options {
        value: "r",
        long_file: &["app"],
        long_value: &["require"],
        ..NO_OPTIONS
    }
    .given(arguments)
}

#[cfg(test)]
mod tests {
    use super::super::super::Given;
    use super::super::runtime_at;
    use super::super::tests::{INLINE, check, file, package, task};

    #[test]
    fn node_runs_the_first_argument_that_belongs_to_no_option() {
        check(
            "node.exe",
            &[
                (&["server.js", "--port", "80"], Some(file("server.js"))),
                (
                    &[
                        "--require",
                        "a.cjs",
                        "--import=b.mjs",
                        "-r",
                        "c.js",
                        "test.ts",
                    ],
                    Some(file("test.ts")),
                ),
                (&["--inspect", "app"], Some(file("app"))),
                // Others that begin like these are given nothing.
                (
                    &["--allow-fs-read", "/a.d", "--watch-kill-signal", "2", "app"],
                    Some(file("app")),
                ),
                (&["--unheard-of", "secret", "app.js"], Some(file("app.js"))),
                (&["--unheard-of", "secret"], None),
                (&["inspect", "app.js"], Some(file("app.js"))),
                (&["--", "-odd.js"], Some(file("-odd.js"))),
                (&["--run", "dev"], Some(task("dev"))),
                (&["-e", "fetch('https://a.test')", "x.js"], INLINE),
                (&["--eval=1"], INLINE),
                (&["-pe", "1"], INLINE),
                (&["-"], INLINE),
                (&[], None),
                (&["--version"], None),
                (&["--require"], None),
            ],
        );
    }

    #[test]
    fn bun_runs_files_tasks_and_packages() {
        check(
            "bun",
            &[
                (&["test.mjs"], Some(file("test.mjs"))),
                (
                    &["run", "--watch", "src/index.ts"],
                    Some(file("src/index.ts")),
                ),
                (&["--cwd", "app", "run", "dev"], Some(task("dev"))),
                (&["dev"], Some(task("dev"))),
                (&["--hot", "run", "--silent", "dev"], Some(task("dev"))),
                (&["test", "a.test.ts"], Some(task("test"))),
                (&["x", "-p", "typescript", "tsc"], Some(package("tsc"))),
                (&["exec", "echo hi"], INLINE),
                (&["-e", "1"], INLINE),
                (&["run", "-"], INLINE),
                (&["install"], None),
                (&["add", "left.pad"], None),
                (&["run"], None),
            ],
        );
        check(
            "bunx.exe",
            &[(&["cowsay@1", "hi"], Some(package("cowsay@1")))],
        );
        let by_link = ["bunx", "--bun", "vite"].map(str::to_owned);
        let bun = runtime_at("/home/a/.bun/bin/bun").expect("bun");
        assert_eq!(bun.given(&by_link), Some(package("vite")));
    }

    #[test]
    fn deno_runs_modules_from_anywhere() {
        check(
            "deno",
            &[
                (&["run", "-A", "main.ts"], Some(file("main.ts"))),
                (&["run", "-R=abc", "main.ts"], Some(file("main.ts"))),
                (
                    &["run", "--allow-net=a.test", "https://a.test/x.ts"],
                    Some(file("https://a.test/x.ts")),
                ),
                (
                    &["serve", "--port", "80", "npm:srv@1"],
                    Some(package("npm:srv@1")),
                ),
                (&["main.ts"], Some(file("main.ts"))),
                (&["task", "dev"], Some(task("dev"))),
                (&["test"], Some(task("test"))),
                (&["eval", "1"], INLINE),
                (&["run", "-"], INLINE),
                (&["run", "data:text/javascript,1"], INLINE),
                (&["x", "npm:cowsay"], Some(package("npm:cowsay"))),
                (
                    &["run", "--allow-all", "npm:cowsay"],
                    Some(package("npm:cowsay")),
                ),
                (&["fmt"], None),
            ],
        );
    }

    #[test]
    fn electron_runs_an_app_in_many_processes() {
        check(
            r"C:\work\node_modules\electron\dist\electron.exe",
            &[
                (&["."], Some(file("."))),
                (
                    &["--inspect=5858", "-r", "a.js", "dist/main.js", "--x"],
                    Some(file("dist/main.js")),
                ),
                (&["--app=dist"], Some(file("dist"))),
                (&["--version"], None),
            ],
        );
        check(
            "/Electron.app/Contents/Frameworks/Electron Helper.app/Contents/MacOS/Electron Helper",
            &[(&["--type=utility", "--lang=en", "x"], Some(Given::Part))],
        );
    }
}
