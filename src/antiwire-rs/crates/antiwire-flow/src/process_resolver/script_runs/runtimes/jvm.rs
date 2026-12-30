//! The Java virtual machine, and Groovy, Kotlin, Clojure and Ruby, whose scripts a class of
//! theirs runs in it.

use super::super::Given;
use super::super::options::{NO_OPTIONS, Options};
use super::{has_extension, interpreters};

/// <https://docs.oracle.com/en/java/javase/25/docs/specs/man/java.html>
pub(super) fn java(mut arguments: &[String]) -> Option<Given> {
    let mut archive = false;
    // A file of further arguments may name the class. What follows is then given to that
    // class, and may be anything.
    let mut is_program: fn(&str) -> bool = |_| true;
    loop {
        let (argument, rest) = arguments.split_first()?;
        arguments = rest;
        match argument.as_str() {
            "-jar" => archive = true,
            "-m" | "--module" => {
                let module = rest.first()?;
                return is_program(module).then(|| Given::Module(module.clone()));
            }
            "-cp"
            | "-classpath"
            | "--class-path"
            | "-p"
            | "--module-path"
            | "--upgrade-module-path"
            | "--add-modules"
            | "--limit-modules"
            | "--add-reads"
            | "--add-exports"
            | "--add-opens"
            | "--patch-module"
            | "--enable-native-access"
            | "--source" => arguments = rest.get(1..)?,
            file if file.starts_with('@') => is_program = looks_like_program,
            option if option.starts_with('-') => {
                if let Some(module) = option.strip_prefix("--module=") {
                    return is_program(module).then(|| Given::Module(module.to_owned()));
                }
            }
            other if !is_program(other) => return None,
            file if archive || has_extension(file, &["java"]) => {
                return Some(Given::File(file.to_owned()));
            }
            class => return class_given(class, rest),
        }
    }
}

/// Whether `argument` can be told to be a class or a file of Java from its look alone.
fn looks_like_program(argument: &str) -> bool {
    let class = argument.rsplit('/').next().unwrap_or(argument);
    has_extension(argument, &["jar", "java"])
        || class.rsplit_once('.').is_some_and(|(package, class)| {
            package.chars().all(|character| {
                character.is_ascii_lowercase()
                    || character.is_ascii_digit()
                    || matches!(character, '.' | '_')
            }) && class.starts_with(|first: char| first.is_ascii_uppercase())
                && class
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '_')
        })
}

/// What `class` runs with `arguments`: itself, or the script it is there to run.
fn class_given(class: &str, arguments: &[String]) -> Option<Given> {
    match class {
        "org.codehaus.groovy.tools.GroovyStarter" => groovy(arguments),
        "org.jetbrains.kotlin.runner.Main" | "org.jetbrains.kotlin.preloading.Preloader" => {
            kotlin(arguments)
        }
        "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler" => {
            let option = arguments
                .iter()
                .position(|argument| argument == "-script")?;
            arguments.get(option + 1).cloned().map(Given::File)
        }
        "clojure.main" => clojure(arguments),
        "org.jruby.Main" => interpreters::jruby(arguments),
        class => Some(Given::Module(class.to_owned())),
    }
}

/// What starts all the tools of Groovy, of which `groovy` runs scripts.
///
/// <https://groovy-lang.org/groovy.html>
fn groovy(arguments: &[String]) -> Option<Given> {
    if let [option, tool, ..] = arguments
        && option == "--main"
        && tool != "groovy.ui.GroovyMain"
    {
        return Some(Given::Module(tool.clone()));
    }
    Options {
        code: "e",
        value: "bcD",
        attached: "ail",
        long_value: &[
            "main",
            "conf",
            "classpath",
            "basescript",
            "configscript",
            "define",
            "disableopt",
            "encoding",
        ],
        long_flag: &["compile-static", "debug", "parameters", "type-checked"],
        ..NO_OPTIONS
    }
    .given(arguments)
}

/// `kotlin`, and what starts `kotlinc`, which is a class like any other.
///
/// <https://kotlinlang.org/docs/command-line.html>
fn kotlin(mut arguments: &[String]) -> Option<Given> {
    loop {
        let (argument, rest) = arguments.split_first()?;
        arguments = rest;
        match argument.as_str() {
            "-e" | "-expression" => return Some(Given::Inline),
            "-cp" | "-classpath" | "-compiler-path" | "-howtorun" | "-language-version" | "-P" => {
                arguments = rest.get(1..)?;
            }
            option if option.starts_with('-') => {}
            file if has_extension(file, &["kts", "jar"]) => {
                return Some(Given::File(file.to_owned()));
            }
            class => return class_given(class, rest),
        }
    }
}

/// <https://clojure.org/reference/repl_and_main>
fn clojure(mut arguments: &[String]) -> Option<Given> {
    loop {
        let (argument, rest) = arguments.split_first()?;
        match argument.as_str() {
            "-" | "-e" | "--eval" => return Some(Given::Inline),
            "-m" | "--main" => return rest.first().cloned().map(Given::Module),
            "-i" | "--init" | "--report" => arguments = rest.get(1..)?,
            option if option.starts_with('-') => return None,
            file => return Some(Given::File(file.to_owned())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{INLINE, check, file, module};

    #[test]
    fn java_runs_archives_modules_classes_and_sources() {
        check(
            "javaw.exe",
            &[
                (
                    &["-Xmx2g", "-jar", "-Da=b", "app.jar", "x"],
                    Some(file("app.jar")),
                ),
                (
                    &["-cp", "a.jar;b.jar", "com.example.Main"],
                    Some(module("com.example.Main")),
                ),
                (
                    &["-p", "mods", "-m", "app/com.example.Main"],
                    Some(module("app/com.example.Main")),
                ),
                (&["--module=app"], Some(module("app"))),
                (&["Hello.java"], Some(file("Hello.java"))),
                (&["@args"], None),
                (
                    &["-Da=b", "@args", "com.example.Main", "x"],
                    Some(module("com.example.Main")),
                ),
                (&["@args", "-jar", "app.jar"], Some(file("app.jar"))),
                (&["@args", "-m", "app/a.Main"], Some(module("app/a.Main"))),
                (&["@args", "-m", "hunter2"], None),
                (&["@args", "--module=hunter2"], None),
                (&["@args", "hunter2", "com.example.Main"], None),
                (&["@args", "eyJhbGci.eyJzdWIi.SflKxw"], None),
                (&["-version"], None),
            ],
        );
    }

    #[test]
    fn groovy_and_kotlin_run_scripts_in_java() {
        let groovy = |arguments: &[&'static str]| {
            let start = [
                "-classpath",
                "groovy.jar",
                "-Dscript.name=/usr/bin/groovy",
                "org.codehaus.groovy.tools.GroovyStarter",
                "--main",
                "groovy.ui.GroovyMain",
                "--conf",
                "groovy-starter.conf",
                "--classpath",
                ".",
            ];
            [&start, arguments].concat()
        };
        let runner = "org.jetbrains.kotlin.runner.Main";
        let compiler = "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler";
        check(
            "java",
            &[
                (&groovy(&["a.groovy", "x"]), Some(file("a.groovy"))),
                (&groovy(&["-c", "UTF-8", "Hello"]), Some(file("Hello"))),
                (&groovy(&["--debug", "Hello"]), Some(file("Hello"))),
                (&groovy(&["-ne", "println line"]), INLINE),
                (
                    &[
                        "org.codehaus.groovy.tools.GroovyStarter",
                        "--main",
                        "org.apache.groovy.groovysh.Main",
                    ],
                    Some(module("org.apache.groovy.groovysh.Main")),
                ),
                (
                    &["-cp", "kotlin-runner.jar", runner, "a.main.kts", "x"],
                    Some(file("a.main.kts")),
                ),
                (
                    &[runner, "-cp", "a.jar", "com.example.MainKt"],
                    Some(module("com.example.MainKt")),
                ),
                (&[runner, "-e", "println(1)"], INLINE),
                (
                    &[
                        "org.jetbrains.kotlin.preloading.Preloader",
                        "-cp",
                        "kotlin-compiler.jar",
                        compiler,
                        "-script",
                        "a.kts",
                    ],
                    Some(file("a.kts")),
                ),
                (&[compiler, "A.kt"], None),
            ],
        );
    }

    #[test]
    fn clojure_and_jruby_run_scripts_in_java() {
        let clojure = "clojure.main";
        check(
            "java",
            &[
                (
                    &["-cp", "clojure.jar", clojure, "-i", "b.clj", "a.clj", "x"],
                    Some(file("a.clj")),
                ),
                (&[clojure, "-m", "app.core", "x"], Some(module("app.core"))),
                (&[clojure, "-e", "(+ 1 1)"], INLINE),
                (&[clojure, "--report", "stderr", "-r"], None),
                (&[clojure], None),
                (
                    &["-Djruby.home=/opt/jruby", "org.jruby.Main", "-w", "a.rb"],
                    Some(file("a.rb")),
                ),
            ],
        );
    }
}
