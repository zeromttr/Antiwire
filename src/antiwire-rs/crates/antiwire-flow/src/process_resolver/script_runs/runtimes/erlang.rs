//! The virtual machine of Erlang, which also runs Elixir.

use super::super::Given;
use super::stem;

/// The options of all it runs may hold the cookie that lets one machine control another, so
/// only what follows an option known here is taken for a script.
///
/// <https://www.erlang.org/doc/apps/erts/erl_cmd.html>
pub(super) fn erlang(arguments: &[String]) -> Option<Given> {
    let extra = arguments.iter().position(|argument| argument == "-extra");
    let (flags, extra) = arguments.split_at(extra.unwrap_or(arguments.len()));
    let extra = extra.get(1..).unwrap_or_default();
    if flags.iter().any(|flag| flag == "-elixir_root") {
        return elixir(extra);
    }
    let at = flags
        .iter()
        .position(|flag| matches!(flag.as_str(), "-s" | "-S" | "-run" | "-eval"))?;
    if flags[at] == "-eval" {
        return Some(Given::Inline);
    }
    match flags.get(at + 1)?.as_str() {
        "elixir" => elixir(extra),
        // <https://www.erlang.org/doc/apps/erts/escript_cmd.html>
        "escript" => extra.first().cloned().map(Given::File),
        module => Some(Given::Module(module.to_owned())),
    }
}

/// `elixir`, and `iex`, whose own options follow those of Erlang.
///
/// <https://github.com/elixir-lang/elixir/blob/main/lib/elixir/lib/kernel/cli.ex>
fn elixir(mut arguments: &[String]) -> Option<Given> {
    loop {
        let (argument, rest) = arguments.split_first()?;
        arguments = match argument.as_str() {
            "-e" | "--eval" | "--rpc-eval" => return Some(Given::Inline),
            // A script that is looked for in `PATH`.
            "-S" => {
                let (script, rest) = rest.split_first()?;
                return Some(mix_task(script, rest).unwrap_or_else(|| Given::Task(script.clone())));
            }
            "+iex" | "--color" | "--hidden" | "--no-color" | "--no-halt" => rest,
            "-pa"
            | "-pr"
            | "-pz"
            | "-r"
            | "--boot"
            | "--cookie"
            | "--dbg"
            | "--dot-iex"
            | "--erl"
            | "--erl-config"
            | "--logger-otp-reports"
            | "--logger-sasl-reports"
            | "--name"
            | "--remsh"
            | "--sname"
            | "--vm-args" => rest.get(1..)?,
            "--boot-var" | "--pipe-to" => rest.get(2..)?,
            option if option.starts_with(['-', '+']) => return None,
            script => {
                return Some(
                    mix_task(script, rest).unwrap_or_else(|| Given::File(script.to_owned())),
                );
            }
        };
    }
}

/// The task that `script` runs with `arguments`, when it is `mix`, which runs those of a
/// project.
fn mix_task(script: &str, arguments: &[String]) -> Option<Given> {
    let task = arguments.first()?;
    (stem(script) == "mix" && !task.starts_with('-')).then(|| Given::Task(task.clone()))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{INLINE, check, file, module, task};

    #[test]
    fn erlang_runs_modules_scripts_and_elixir() {
        let elixir = |arguments: &[&'static str]| {
            let start = [
                "-noshell",
                "-elixir_root",
                "/usr/lib/elixir/lib",
                "-setcookie",
                "hunter2",
                "-s",
                "elixir",
                "start_cli",
                "-extra",
            ];
            [&start, arguments].concat()
        };
        check(
            "/usr/lib/erlang/erts-15.0/bin/beam.smp",
            &[
                (
                    &["--", "-root", "/usr/lib/erlang", "--", "-s", "rabbit"],
                    Some(module("rabbit")),
                ),
                (&["-noshell", "-eval", "halt()."], INLINE),
                (
                    &["-run", "escript", "start", "-extra", "./rebar3", "compile"],
                    Some(file("./rebar3")),
                ),
                (&["-setcookie", "hunter2"], None),
                (&["-s"], None),
                (&elixir(&["a.exs", "x"]), Some(file("a.exs"))),
                (&elixir(&["-r", "b.exs", "a.exs"]), Some(file("a.exs"))),
                (
                    &elixir(&["/usr/bin/mix", "phx.server"]),
                    Some(task("phx.server")),
                ),
                (
                    &elixir(&["--no-halt", "+iex", "-S", "mix", "test"]),
                    Some(task("test")),
                ),
                (&elixir(&["+iex", "-S", "mix"]), Some(task("mix"))),
                (&elixir(&["-e", "IO.puts(1)"]), INLINE),
                (
                    &elixir(&["--cookie", "hunter2", "--boot-var", "A", "b", "a.exs"]),
                    Some(file("a.exs")),
                ),
                (&elixir(&["--unheard-of", "hunter2"]), None),
                (&elixir(&["+elixirc", "a.ex"]), None),
                (&elixir(&["--no-halt"]), None),
            ],
        );
        check(
            "erl.exe",
            &[(&["-s", "elixir", "-extra", "a.exs"], Some(file("a.exs")))],
        );
    }
}
