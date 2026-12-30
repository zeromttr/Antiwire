use std::time::Instant;

use antiwire_policy::AppIdentity;
use antiwire_store::{Script, ScriptKind};
use netmetrics::Launch;

use super::super::normalize_process_name;
use super::super::path::executable_name;
use super::*;
use crate::test_support::{NO_SUCH_PID, app_path, process, timestamp_of};

/// Processes that netmet reported, none of which runs.
struct Reported(ProcessIdentities);

impl Reported {
    fn new() -> Self {
        Self(ProcessIdentities::new())
    }

    /// The process that is the `number`th to start, by the one before it, with `line`.
    fn start(&self, number: u32, executable: &str, line: &str) -> Owner {
        let owner = self.start_unread(number, executable);
        self.launch(number, line);
        owner
    }

    /// As [`Self::start`], before it is known how the process was started.
    fn start_unread(&self, number: u32, executable: &str) -> Owner {
        let start_ts = netmetrics_core::unix_now_ms() - 10_000 + u64::from(number) * 1_000;
        let name = executable_name(executable);
        let process = process(NO_SUCH_PID - number, executable, &name, start_ts);
        let seen = timestamp_of(start_ts);
        self.0.owners().report_start(process.clone(), seen);
        Owner::from(process)
    }

    /// Reports that the `number`th process was started with `line`.
    fn launch(&self, number: u32, line: &str) {
        let pid = NO_SUCH_PID - number;
        let launch = Launch {
            parent: pid + 1,
            command_line: Some(line.to_owned()),
        };
        self.0.owners().report_launch(pid, launch, Instant::now());
    }

    fn origin_of(&self, owner: &Owner) -> Option<Arc<Origin>> {
        self.0.origin_of(owner)
    }

    fn script_of(&self, owner: &Owner) -> Option<Script> {
        self.origin_of(owner)?.script.clone()
    }
}

/// Where a file of that name would be, beside the programs of [`app_path`].
fn script_path(name: &str) -> String {
    app_path("").replace(".exe", name)
}

fn parent(executable: &str, script: &str) -> OriginParent {
    OriginParent {
        name: normalize_process_name(&executable_name(executable)),
        path: executable.to_owned(),
        script: script.to_owned(),
    }
}

#[test]
fn a_script_is_named_with_the_processes_that_led_to_it() {
    let reported = Reported::new();
    let (terminal, shell, bun) = (app_path("terminal"), app_path("pwsh"), app_path("bun"));
    let script = script_path("test.mjs");
    reported.start(1, &terminal, "terminal");
    reported.start(2, &shell, "pwsh -NoLogo -File build.ps1 --token hunter2");
    let owner = reported.start(3, &bun, &format!(r#"bun run "{script}" --key hunter2"#));

    let origin = reported.origin_of(&owner).expect("an origin");
    assert_eq!(
        *origin,
        Origin {
            program: bun,
            script: Some(Script {
                runtime: "bun".to_owned(),
                kind: ScriptKind::File,
                name: "test.mjs".to_owned(),
                path: script,
            }),
            parents: vec![parent(&shell, "build.ps1"), parent(&terminal, "")],
        }
    );
    assert!(!format!("{origin:?}").contains("hunter2"));
    let again = reported.origin_of(&owner).expect("an origin");
    assert!(Arc::ptr_eq(&origin, &again), "it is remembered");
}

/// Where a process is started with arguments and no line of them, each is reported apart.
#[test]
fn arguments_reported_apart_are_not_split_again() {
    let reported = Reported::new();
    let script = script_path("two words.mjs");
    let owner = reported.start(
        1,
        &app_path("bun"),
        &format!("bun\0run\0{script}\0--key\0\0"),
    );
    let named = reported.script_of(&owner).expect("a script");
    assert_eq!(
        (named.name, named.path),
        ("two words.mjs".to_owned(), script)
    );
}

/// What started a program is told beside it, and never in its place.
#[test]
fn a_program_that_runs_no_script_keeps_its_name_and_has_its_parents() {
    let reported = Reported::new();
    let (explorer, app) = (app_path("explorer"), app_path("t3code"));
    reported.start(1, &explorer, "explorer");
    let owner = reported.start(2, &app, "t3code --token hunter2");
    let expected = Origin {
        program: app.clone(),
        script: None,
        parents: vec![parent(&explorer, "")],
    };
    assert_eq!(reported.origin_of(&owner).as_deref(), Some(&expected));
    let name = normalize_process_name(&executable_name(&app));
    assert_eq!(
        reported.0.identity_of(&owner),
        AppIdentity::program(app, name),
        "the traffic is its own"
    );
}

/// The parent of Explorer has ended before anyone could be told of it.
#[test]
fn a_chain_ends_where_a_parent_is_not_known_any_more() {
    let reported = Reported::new();
    let first = reported.start(1, &app_path("explorer"), "explorer");
    assert_eq!(reported.origin_of(&first), None);
    let owner = reported.start(2, &app_path("app"), "app");
    let origin = reported.origin_of(&owner).expect("an origin");
    assert_eq!(origin.parents, [parent(&app_path("explorer"), "")]);
}

/// A host process is named by what it hosts, and its path stays that of a file.
#[test]
fn a_parent_that_hosts_others_keeps_its_path() {
    let reported = Reported::new();
    let host = app_path("svchost");
    let service = reported.start(1, &host, "svchost -k netsvcs");
    let pid = service.pid().expect("a PID");
    let hosted = "Schedule (svchost.exe)";
    reported.0.label(pid, &format!("{host}::Schedule"), hosted);
    let owner = reported.start(2, &app_path("node"), "node a.js");
    let origin = reported.origin_of(&owner).expect("an origin");
    let expected = OriginParent {
        name: hosted.to_owned(),
        path: host,
        script: String::new(),
    };
    assert_eq!(origin.parents, [expected]);
}

#[test]
fn a_program_built_from_a_script_is_named_by_what_built_it() {
    let reported = Reported::new();
    let script = script_path("main.go");
    let built = app_path("go-build1/exe/main");
    reported.start(1, &app_path("go"), &format!("go run {script}"));
    let owner = reported.start(2, &built, "main x.go");
    let origin = reported.origin_of(&owner).expect("an origin");
    let found = origin.script.as_ref().expect("a script");
    assert_eq!(
        (found.runtime.as_str(), found.path.as_str()),
        ("go", script.as_str())
    );
    assert_eq!(origin.program, built);

    let reported = Reported::new();
    let built = app_path("rust-script/binaries/release/fetch_63007e22");
    let script = script_path("fetch.rs");
    let line = format!("rust-script -d time {script} --key hunter2");
    reported.start(1, &app_path("rust-script"), &line);
    let owner = reported.start(2, &built, "fetch_63007e22 --key hunter2");
    let found = reported.script_of(&owner).expect("a script");
    assert_eq!(
        (found.runtime.as_str(), found.path.as_str()),
        ("rust", script.as_str())
    );

    let alone = Reported::new();
    alone.start(1, &app_path("explorer"), "explorer");
    let owner = alone.start(2, &built, "main");
    assert_eq!(
        alone.script_of(&owner),
        None,
        "nothing says what it was built from"
    );
}

/// Electron connects from a process of its own, whose command line names no app.
#[test]
fn a_part_of_an_app_is_named_by_what_started_it() {
    let reported = Reported::new();
    let (electron, script) = (app_path("electron"), script_path("main.js"));
    let part = "electron --type=utility --utility-sub-type=network";
    reported.start(1, &electron, &format!("electron {script} hunter2"));
    let owner = reported.start(2, &electron, part);
    let origin = reported.origin_of(&owner).expect("an origin");
    let found = origin.script.as_ref().expect("a script");
    assert_eq!(found.path, script);
    assert_eq!(origin.parents, [parent(&electron, "main.js")]);

    let owner = reported.start(3, &electron, part);
    assert_eq!(reported.script_of(&owner), None, "a part of a part");
}

#[test]
fn only_a_runtime_that_runs_something_has_a_script() {
    let reported = Reported::new();
    let script = |number, program: &str, line| {
        let owner = reported.start(number, &app_path(program), line);
        reported.script_of(&owner)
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
    let owner = reported.start_unread(2, &node);
    assert_eq!(reported.origin_of(&owner), None);
    reported.launch(2, "node late.js");
    let script = reported.script_of(&owner).expect("a script");
    assert_eq!(script.name, "late.js");
}

/// Netmet reports how a process was started after the process itself.
#[test]
fn a_built_program_is_asked_for_again_until_its_starter_is_known() {
    let reported = Reported::new();
    let script = script_path("late.go");
    reported.start_unread(1, &app_path("go"));
    let owner = reported.start_unread(2, &app_path("go-build1/exe/late"));
    assert_eq!(
        reported.origin_of(&owner),
        None,
        "nothing says what started it"
    );
    reported.launch(2, "late");
    let origin = reported.origin_of(&owner).expect("an origin");
    assert_eq!(origin.script, None, "nor what that was to run");
    assert_eq!(origin.parents, [parent(&app_path("go"), "")]);
    reported.launch(1, &format!("go run {script}"));
    let found = reported.script_of(&owner).expect("a script");
    assert_eq!(found.path, script);
}

#[test]
fn a_chain_of_processes_ends() {
    let reported = Reported::new();
    let owner = (1..=9)
        .map(|number| reported.start(number, &app_path("sh"), "sh a.sh"))
        .last()
        .expect("the last");
    let origin = reported.origin_of(&owner).expect("an origin");
    assert_eq!(origin.parents.len(), MAX_ORIGIN_PARENTS);
}
