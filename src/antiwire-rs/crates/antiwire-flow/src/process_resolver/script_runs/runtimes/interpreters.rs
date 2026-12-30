//! The runtimes that run one file, most of which read their options as `getopt` has them.

use super::super::Given;
use super::super::options::{NO_OPTIONS, Options};

/// <https://docs.python.org/3/using/cmdline.html>
pub(super) fn python(arguments: &[String]) -> Option<Given> {
    Options {
        code: "c",
        module: "m",
        value: "WX",
        long_value: &["check-hash-based-pycs"],
        ..NO_OPTIONS
    }
    .given(arguments)
}

/// <https://docs.ruby-lang.org/en/master/ruby/options_md.html>
const RUBY: Options = Options {
    code: "e",
    value: "rICE",
    attached: "xFiK",
    long_value: &["encoding", "external-encoding", "internal-encoding"],
    ..NO_OPTIONS
};

pub(super) fn ruby(arguments: &[String]) -> Option<Given> {
    RUBY.given(arguments)
}

/// Ruby on Java, with options for that beside those of Ruby.
///
/// <https://github.com/jruby/jruby/wiki/JRubyCommandLineParameters>
pub(super) fn jruby(arguments: &[String]) -> Option<Given> {
    Options {
        attached: "xFiKJX",
        ..RUBY
    }
    .given(arguments)
}

/// <https://perldoc.perl.org/perlrun>
pub(super) fn perl(arguments: &[String]) -> Option<Given> {
    Options {
        code: "eE",
        value: "I",
        attached: "CDFimMx",
        ..NO_OPTIONS
    }
    .given(arguments)
}

/// <https://www.php.net/manual/en/features.commandline.options.php>
pub(super) fn php(arguments: &[String]) -> Option<Given> {
    Options {
        code: "rBRE",
        file: "fF",
        value: "cdzSt",
        long_code: &["run", "process-begin", "process-code", "process-end"],
        long_file: &["file", "process-file"],
        long_value: &["php-ini", "define", "zend-extension", "server", "docroot"],
        ..NO_OPTIONS
    }
    .given(arguments)
}

/// <https://www.lua.org/manual/5.4/manual.html#7>
pub(super) fn lua(arguments: &[String]) -> Option<Given> {
    Options {
        code: "e",
        value: "l",
        attached: "jOb",
        ..NO_OPTIONS
    }
    .given(arguments)
}

/// <https://www.gnu.org/software/bash/manual/html_node/Invoking-Bash.html>, which the other
/// shells agree with as far as this goes.
pub(super) fn shell(arguments: &[String]) -> Option<Given> {
    Options {
        code: "cs",
        value: "oO",
        long_code: &["command"],
        long_value: &["rcfile", "init-file", "init-command"],
        ..NO_OPTIONS
    }
    .given(arguments)
}

/// `BusyBox`, one program that is many, started with the name of its shell as the first
/// argument. Started by that name, it is known by it.
///
/// <https://busybox.net/downloads/BusyBox.html>
pub(super) fn busybox(arguments: &[String]) -> Option<Given> {
    let (program, arguments) = arguments.split_first()?;
    matches!(program.as_str(), "sh" | "ash").then(|| shell(arguments))?
}

/// <https://www.nushell.sh/book/scripts.html>, and `nu --help`.
pub(super) fn nushell(arguments: &[String]) -> Option<Given> {
    let given = Options {
        code: "ce",
        value: "Im",
        long_code: &["commands", "execute"],
        long_value: &[
            "config",
            "config-home",
            "env-config",
            "error-style",
            "experimental-options",
            "include-path",
            "log-exclude",
            "log-file",
            "log-include",
            "log-level",
            "log-target",
            "mcp-allowed-hosts",
            "mcp-allowed-origins",
            "mcp-host",
            "mcp-port",
            "mcp-transport",
            "plugin-config",
            "plugins",
            "table-mode",
        ],
        ..NO_OPTIONS
    }
    .given(arguments)?;
    // What it also reads as `-c`, on Windows.
    Some(match given {
        Given::File(file) if file.eq_ignore_ascii_case("/c") => Given::Inline,
        given => given,
    })
}

/// `tclsh` and `wish`, which run a file only when it comes first, or after its encoding.
///
/// <https://www.tcl-lang.org/man/tcl/UserCmd/tclsh.html>
pub(super) fn tcl(arguments: &[String]) -> Option<Given> {
    let file = match arguments {
        [option, _, file, ..] if option == "-encoding" => file,
        [file, ..] => file,
        [] => return None,
    };
    (!file.starts_with('-')).then(|| Given::File(file.clone()))
}

/// <https://docs.julialang.org/en/v1/manual/command-line-interface/>
pub(super) fn julia(arguments: &[String]) -> Option<Given> {
    Options {
        code: "eE",
        module: "m",
        value: "JLptCH",
        attached: "Og",
        long_code: &["eval", "print"],
        long_value: &["sysimage", "load", "procs", "threads", "cpu-target", "home"],
        ..NO_OPTIONS
    }
    .given(arguments)
}

/// `osascript(1)`
pub(super) fn osascript(arguments: &[String]) -> Option<Given> {
    Options {
        code: "e",
        value: "ls",
        ..NO_OPTIONS
    }
    .given(arguments)
}

/// `Rscript`, and `R`, which that starts and which is given its script by `--file`.
///
/// <https://cran.r-project.org/doc/manuals/r-release/R-intro.html#Invoking-R-from-the-command-line>
pub(super) fn r(arguments: &[String]) -> Option<Given> {
    Options {
        code: "e",
        file: "f",
        value: "g",
        long_file: &["file"],
        long_value: &["gui", "encoding"],
        ..NO_OPTIONS
    }
    .given(arguments)
}

#[cfg(test)]
mod tests {
    use super::super::runtime_at;
    use super::super::tests::{INLINE, check, file, module};

    #[test]
    fn python_runs_files_modules_and_commands() {
        check(
            "python3.12",
            &[
                (&["-u", "app.py", "-c", "x"], Some(file("app.py"))),
                (
                    &["-X", "utf8", "-W", "ignore", "app.py"],
                    Some(file("app.py")),
                ),
                (&["-Xutf8", "app.py"], Some(file("app.py"))),
                (&["-m", "http.server", "80"], Some(module("http.server"))),
                (&["-Im", "pip", "install"], Some(module("pip"))),
                (&["-mpip"], Some(module("pip"))),
                (&["-Bc", "import os"], INLINE),
                (&["-c", "import os"], INLINE),
                (&["-"], INLINE),
                (&["-m"], None),
                (&["-i"], None),
            ],
        );
    }

    #[test]
    fn other_languages_run_files_and_code() {
        check(
            "ruby",
            &[
                (&["-Ilib", "-r", "json", "app.rb"], Some(file("app.rb"))),
                (&["-ne", "print"], INLINE),
            ],
        );
        check(
            "jruby.exe",
            &[
                (&["-J-ea", "-Xjit.logging=true", "a.rb"], Some(file("a.rb"))),
                (&["-e", "puts 1"], INLINE),
            ],
        );
        check(
            "perl",
            &[
                (&["-w", "-I", "lib", "-MJSON", "a.pl"], Some(file("a.pl"))),
                (&["-d:Trace", "-0777", "-i.bak", "a.pl"], Some(file("a.pl"))),
                (&["-lane", "print"], INLINE),
            ],
        );
        check(
            "php8.3",
            &[
                (&["-d", "x=1", "a.php"], Some(file("a.php"))),
                (&["-f", "a.php"], Some(file("a.php"))),
                (
                    &["-S", "localhost:80", "router.php"],
                    Some(file("router.php")),
                ),
                (&["-r", "echo 1;"], INLINE),
            ],
        );
        check(
            "lua5.4",
            &[
                (&["-l", "m", "a.lua"], Some(file("a.lua"))),
                (&["-e", "x=1"], INLINE),
            ],
        );
        check(
            "julia",
            &[
                (&["--project=.", "-t", "4", "a.jl"], Some(file("a.jl"))),
                (&["-E", "1"], INLINE),
            ],
        );
        check(
            "Rterm.exe",
            &[(
                &["--no-echo", "--no-restore", "--file=a.R", "--args", "x"],
                Some(file("a.R")),
            )],
        );
        check("Rscript", &[(&["--vanilla", "a.R"], Some(file("a.R")))]);
        check(
            "/usr/bin/osascript",
            &[
                (&["-l", "JavaScript", "a.js"], Some(file("a.js"))),
                (&["-e", "beep"], INLINE),
            ],
        );
        check(
            "bash",
            &[
                (&["-euo", "pipefail", "a.sh", "x"], Some(file("a.sh"))),
                (&["--rcfile", "x", "./deploy"], Some(file("./deploy"))),
                (&["-lc", "curl a.test"], INLINE),
                (&["-s", "--", "x"], INLINE),
                (&["-l"], None),
            ],
        );
    }

    #[test]
    fn busybox_runs_scripts_by_its_shell() {
        let script = Some(file("a.sh"));
        check(
            "/bin/busybox",
            &[
                (&["sh", "a.sh", "x"], script.clone()),
                (&["ash", "-c", "wget a.test"], INLINE),
                (&["wget", "a.test"], None),
                (&[], None),
            ],
        );
        let busybox = runtime_at("/bin/busybox").expect("BusyBox");
        for link in ["sh", "/bin/ash"] {
            let by_link = [link, "a.sh"].map(str::to_owned);
            assert_eq!(busybox.given(&by_link), script, "{link}");
        }
    }

    #[test]
    fn nushell_tcl_and_tcsh_run_files() {
        check(
            "nu",
            &[
                (&["--config", "a.nu", "b.nu", "x"], Some(file("b.nu"))),
                (&["-c", "http get a.test"], INLINE),
                (&["/c", "http get a.test"], INLINE),
                (&["--login"], None),
            ],
        );
        for program in ["tclsh86t.exe", "/usr/bin/wish8.6"] {
            check(
                program,
                &[
                    (&["a.tcl", "x"], Some(file("a.tcl"))),
                    (&["-encoding", "utf-8", "a.tcl"], Some(file("a.tcl"))),
                    (&["-name", "x"], None),
                    (&[], None),
                ],
            );
        }
        check(
            "/bin/tcsh",
            &[
                (&["-f", "a.csh"], Some(file("a.csh"))),
                (&["-c", "curl a.test"], INLINE),
            ],
        );
    }
}
