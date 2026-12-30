use std::time::Instant;

use netmetrics::Launch;

use super::*;
use crate::test_support::{NO_SUCH_PID, app_path, process, timestamp_of};

/// Processes that netmet reported, none of which runs.
struct Reported(ProcessIdentities);

impl Reported {
    fn new() -> Self {
        Self(ProcessIdentities::new())
    }

    /// The process that is the `number`th to start, by the one before it, with `line`.
    fn start(&self, number: u32, executable: &str, line: Option<&str>) -> Owner {
        let pid = NO_SUCH_PID - number;
        let start_ts = netmetrics_core::unix_now_ms() - 10_000 + u64::from(number) * 1_000;
        let name = executable_name(executable);
        let process = process(pid, executable, &name, start_ts);
        let seen = timestamp_of(start_ts);
        self.0.owners().report_start(process.clone(), seen);
        self.0.owners().report_launch(
            pid,
            Launch {
                parent: pid + 1,
                command_line: line.map(str::to_owned),
            },
            Instant::now(),
        );
        Owner::from(process)
    }

    fn run_of(&self, owner: &Owner) -> Option<Arc<ScriptRun>> {
        self.0.script_run_of(owner)
    }
}

/// Where a file of that name would be, beside the programs of [`app_path`].
fn script_path(name: &str) -> String {
    app_path("").replace(".exe", name)
}

fn parent(executable: &str, script: &str) -> ScriptParent {
    ScriptParent {
        name: super::super::normalize_process_name(&executable_name(executable)),
        path: executable.to_owned(),
        script: script.to_owned(),
    }
}

#[test]
fn a_script_is_named_with_the_processes_that_led_to_it() {
    let reported = Reported::new();
    let (terminal, shell, bun) = (app_path("terminal"), app_path("pwsh"), app_path("bun"));
    let script = script_path("test.mjs");
    reported.start(1, &terminal, Some("terminal"));
    reported.start(
        2,
        &shell,
        Some("pwsh -NoLogo -File build.ps1 --token hunter2"),
    );
    let owner = reported.start(
        3,
        &bun,
        Some(&format!(r#"bun run "{script}" --key hunter2"#)),
    );

    let run = reported.run_of(&owner).expect("a script");
    assert_eq!(
        *run,
        ScriptRun {
            program: bun,
            script: Script {
                runtime: "bun".to_owned(),
                kind: ScriptKind::File,
                name: "test.mjs".to_owned(),
                path: script,
            },
            parents: vec![parent(&shell, "build.ps1"), parent(&terminal, "")],
        }
    );
    assert!(!format!("{run:?}").contains("hunter2"));
    let again = reported.run_of(&owner).expect("a script");
    assert!(Arc::ptr_eq(&run, &again), "it is remembered");
}

/// A host process is named by what it hosts, and its path stays that of a file.
#[test]
fn a_parent_that_hosts_others_keeps_its_path() {
    let reported = Reported::new();
    let host = app_path("svchost");
    let service = reported.start(1, &host, Some("svchost -k netsvcs"));
    let pid = service.pid().expect("a PID");
    let hosted = "Schedule (svchost.exe)";
    reported.0.label(pid, &format!("{host}::Schedule"), hosted);
    let owner = reported.start(2, &app_path("node"), Some("node a.js"));
    let run = reported.run_of(&owner).expect("a script");
    let expected = ScriptParent {
        name: hosted.to_owned(),
        path: host,
        script: String::new(),
    };
    assert_eq!(run.parents, [expected]);
}

#[test]
fn a_program_built_from_a_script_is_named_by_what_built_it() {
    let reported = Reported::new();
    let script = script_path("main.go");
    let built = app_path("go-build1/exe/main");
    reported.start(1, &app_path("go"), Some(&format!("go run {script}")));
    let owner = reported.start(2, &built, Some("main x.go"));
    let run = reported.run_of(&owner).expect("a script");
    assert_eq!(
        (run.script.runtime.as_str(), run.script.path.as_str()),
        ("go", script.as_str())
    );
    assert_eq!(run.program, built);

    let reported = Reported::new();
    let built = app_path("rust-script/binaries/release/fetch_63007e22");
    let script = script_path("fetch.rs");
    let line = format!("rust-script -d time {script} --key hunter2");
    reported.start(1, &app_path("rust-script"), Some(&line));
    let owner = reported.start(2, &built, Some("fetch_63007e22 --key hunter2"));
    let run = reported.run_of(&owner).expect("a script");
    assert_eq!(
        (run.script.runtime.as_str(), run.script.path.as_str()),
        ("rust", script.as_str())
    );

    let alone = Reported::new();
    alone.start(1, &app_path("explorer"), Some("explorer"));
    let owner = alone.start(2, &built, Some("main"));
    assert_eq!(
        alone.run_of(&owner),
        None,
        "nothing says what it was built from"
    );
}

/// Electron connects from a process of its own, whose command line names no app.
#[test]
fn a_part_of_an_app_is_named_by_what_started_it() {
    let reported = Reported::new();
    let (electron, script) = (app_path("electron"), script_path("main.js"));
    let part = Some("electron --type=utility --utility-sub-type=network");
    reported.start(1, &electron, Some(&format!("electron {script} hunter2")));
    let owner = reported.start(2, &electron, part);
    let run = reported.run_of(&owner).expect("a script");
    assert_eq!(run.script.path, script);
    assert_eq!(run.parents, [parent(&electron, "main.js")]);

    let owner = reported.start(3, &electron, part);
    assert_eq!(reported.run_of(&owner), None, "a part of a part");
}

#[test]
fn only_a_runtime_that_runs_something_has_a_script() {
    let reported = Reported::new();
    let script = |number, program: &str, line| {
        let owner = reported.start(number, &app_path(program), Some(line));
        reported.run_of(&owner).map(|run| run.script.clone())
    };
    assert_eq!(script(1, "app", "app test.mjs"), None);
    assert_eq!(script(2, "node", "node --version"), None);
    let inline = script(3, "python", "python -c \"print('hunter2')\"").expect("code");
    assert_eq!(inline.kind, ScriptKind::Inline);
    assert_eq!((inline.name.as_str(), inline.path.as_str()), ("", ""));
}

#[test]
fn what_cannot_be_read_yet_is_asked_for_again() {
    let reported = Reported::new();
    let node = app_path("node");
    let owner = reported.start(1, &node, None);
    assert_eq!(reported.run_of(&owner), None);
    let owner = reported.start(1, &node, Some("node late.js"));
    assert_eq!(
        reported
            .run_of(&owner)
            .map(|run| run.script.name.clone())
            .as_deref(),
        Some("late.js")
    );
}

#[test]
fn a_chain_of_processes_ends() {
    let reported = Reported::new();
    let owner = (1..=9)
        .map(|number| reported.start(number, &app_path("sh"), Some("sh a.sh")))
        .last()
        .expect("the last");
    let run = reported.run_of(&owner).expect("a script");
    assert_eq!(run.parents.len(), MAX_SCRIPT_PARENTS);
}

#[test]
fn a_file_is_found_from_the_folder_of_its_process() {
    let at = |file: &str, directory: Option<&str>| located(file, || directory.map(Path::new));
    let (folder, up) = if cfg!(windows) {
        (r"C:\work\app", r"C:\work\x.js")
    } else {
        ("/work/app", "/work/x.js")
    };
    let inside = Path::new(folder).join("src").join("x.js");
    let inside = inside.to_str().expect("text");
    assert_eq!(at("./src/x.js", Some(folder)), inside);
    assert_eq!(at("../x.js", Some(folder)), up);
    assert_eq!(at(".", Some(folder)), folder);
    assert_eq!(at(up, Some(folder)), up);
    assert_eq!(at("x.js", None), "x.js", "as far as it is known");
    assert_eq!(at("/c/x.sh", None), "/c/x.sh");
    assert_eq!(
        at("https://user:hunter2@a.test/b/x.ts?token=hunter2#c", None),
        "https://a.test/b/x.ts"
    );
}

#[test]
fn a_script_with_no_name_is_none_and_names_are_kept_short() {
    let named = |given| named("node", given, || None).map(|script| script.name);
    assert_eq!(named(Given::File(" ".to_owned())), None);
    assert_eq!(named(Given::File(".".to_owned())), None);
    assert_eq!(named(Given::Task("\u{1}".to_owned())), None);
    assert_eq!(
        named(Given::Task("d\nev".to_owned())).as_deref(),
        Some("dev")
    );
    let long = "x".repeat(sanitize::MAX_NAME_CHARS + 1);
    assert_eq!(
        named(Given::Module(long)).map(|name| name.len()),
        Some(sanitize::MAX_NAME_CHARS)
    );
    assert_eq!(
        named(Given::Package("git+https://t0ken@a.test/x".to_owned())).as_deref(),
        Some("git+https://a.test/x")
    );
}
