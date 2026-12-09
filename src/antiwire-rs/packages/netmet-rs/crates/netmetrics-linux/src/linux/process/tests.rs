use super::*;

#[test]
fn process_start_field_survives_parenthesized_names() {
    // `starttime` is field 22; the state immediately after `)` is field 3.
    let stat = "42 (name with spaces) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 4242 20";
    assert_eq!(parse_proc_start_ticks(stat), Some(4242));
}

/// `proc_pid_stat(5)`: `starttime` is clock ticks after boot, `sysconf(_SC_CLK_TCK)` to a
/// second; `proc_stat(5)`: `btime` is the boot time in seconds since the epoch. A start
/// time is their sum in milliseconds, a fraction of a tick dropped, and an unknown boot
/// time or tick count is no start time at all.
#[test]
fn a_start_time_is_the_boot_time_plus_the_ticks_since_boot() {
    let root = std::env::temp_dir().join(format!("netmetrics-start-{}", std::process::id()));
    fs::create_dir_all(root.join("7")).expect("create fixture root");
    let ticks = clock_ticks_per_second().expect("clock ticks");
    // Twelve and a half seconds after boot. Linux counts these in USER_HZ, 100 a second.
    let half_past_twelve = 12 * ticks + ticks / 2;
    let fields = ["0"; 18].join(" ");
    fs::write(
        root.join("7").join("stat"),
        format!("7 (curl) S {fields} {half_past_twelve} 0\n"),
    )
    .expect("write process stat");
    fs::write(root.join("7").join("comm"), "curl\n").expect("write comm");

    let without_boot_time = read_process(&root, 7, &BootTime::new(&root));
    fs::write(root.join("stat"), "cpu 1 2 3\nbtime 1700000000\n").expect("write stat");
    let boot = BootTime::new(&root);
    let converted = boot.epoch_ms(half_past_twelve);
    let reading = read_process(&root, 7, &boot);
    let one_more_tick = boot.epoch_ms(half_past_twelve + 1);
    fs::remove_file(root.join("7").join("stat")).expect("remove process stat");
    let without_stat = read_process(&root, 7, &BootTime::new(&root));
    fs::remove_dir_all(&root).expect("remove fixture root");

    assert_eq!(converted, Some(1_700_000_012_500));
    assert_eq!(
        one_more_tick,
        Some(1_700_000_012_500 + 1_000 / ticks),
        "one tick later"
    );
    let reading = reading.expect("reading");
    assert_eq!(reading.start_ticks, Some(half_past_twelve));
    assert_eq!(reading.identity.start_ts, 1_700_000_012_500);
    let without_boot_time = without_boot_time.expect("reading without a boot time");
    assert_eq!(without_boot_time.start_ticks, Some(half_past_twelve));
    assert_eq!(
        without_boot_time.identity.start_ts, 0,
        "no boot time, no start time"
    );
    let without_stat = without_stat.expect("reading without a stat file");
    assert_eq!(without_stat.start_ticks, None);
    assert_eq!(
        without_stat.identity.start_ts, 0,
        "never the time it was read"
    );
    assert_eq!(without_stat.identity.name, "curl");
}

/// An exit record's start, in nanoseconds since boot, in the ticks `/proc` counts it in.
#[test]
fn a_start_in_nanoseconds_is_whole_ticks_since_boot() {
    let ticks = clock_ticks_per_second().expect("clock ticks");
    let tick_ns = 1_000_000_000 / ticks;
    assert_eq!(boottime_ticks(0), Some(0));
    assert_eq!(boottime_ticks(10 * 1_000_000_000), Some(10 * ticks));
    assert_eq!(
        boottime_ticks(10 * 1_000_000_000 + tick_ns - 1),
        Some(10 * ticks),
        "a fraction of a tick is dropped, as do_task_stat drops it"
    );
}

/// `proc_pid_exe(5)`: the link of a process whose executable was unlinked reads as the
/// path with " (deleted)" appended. It is still the program the process runs, so the
/// suffix is dropped (L2), once, and the program marked replaced (D12). A live program
/// whose own name ends that way keeps it, and only the program itself counts as live:
/// another file put at that path, a decoy, does not, nor does a symlink there to the
/// program. The path is checked as the kernel's bytes, which need not be UTF-8.
#[test]
fn a_deleted_executable_keeps_its_path() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let root = std::env::temp_dir().join(format!("netmetrics-deleted-{}", std::process::id()));
    let programs = root.join("programs");
    fs::create_dir_all(&programs).expect("create fixture programs");
    // A process whose `exe` links to `program`, in a root that is the host's or a
    // directory of its own.
    let add = |pid: u32, program: &Path, process_root: Option<&Path>| {
        let process = root.join(pid.to_string());
        fs::create_dir_all(&process).expect("create fixture process");
        symlink(program, process.join("exe")).expect("link exe");
        match process_root {
            Some(own) => fs::create_dir_all(process.join("root").join(own)).expect("create root"),
            None => symlink("/", process.join("root")).expect("link root"),
        }
    };
    add(7, Path::new("/opt/app/h11 (deleted)"), None);
    let odd = programs.join("odd (deleted)");
    fs::write(&odd, "").expect("write live binary");
    add(8, &odd, None);
    // The program was unlinked, and another file now sits where its link points.
    let evil = programs.join("evil (deleted)");
    fs::write(&evil, "").expect("write running program");
    let in_own_root = programs.strip_prefix("/").expect("absolute fixture path");
    add(9, &evil, Some(in_own_root));
    fs::write(
        root.join("9/root").join(in_own_root).join("evil (deleted)"),
        "decoy",
    )
    .expect("write decoy");
    add(10, Path::new("/opt/app/x (deleted) (deleted)"), None);
    // The program was unlinked, and a symlink to it now sits where its link points.
    let running = programs.join("sneak-running");
    fs::write(&running, "").expect("write running program");
    let sneak = programs.join("sneak (deleted)");
    symlink(&running, &sneak).expect("link the decoy to the program");
    add(12, &sneak, None);
    let unreadable = programs.join(std::ffi::OsStr::from_bytes(b"odd\xff (deleted)"));
    fs::write(&unreadable, "").expect("write live binary with a non-UTF-8 name");
    add(11, &unreadable, None);

    let boot = BootTime::new(&root);
    let executable = |pid| {
        read_process(&root, pid, &boot)
            .map(|reading| reading.identity)
            .expect("the process")
    };
    let deleted = executable(7);
    let [named, decoyed, twice, not_utf8, linked] = [8, 9, 10, 11, 12].map(|pid| {
        let identity = executable(pid);
        (identity.executable, identity.replaced)
    });
    fs::remove_dir_all(&root).expect("remove fixture root");

    assert_eq!(
        (deleted.executable.as_str(), deleted.replaced),
        ("/opt/app/h11", true)
    );
    assert_eq!(
        deleted.name, "h11",
        "named from the path without the suffix"
    );
    assert_eq!(named, (odd.to_string_lossy().into_owned(), false));
    let evil = programs.join("evil").to_string_lossy().into_owned();
    assert_eq!(decoyed, (evil, true));
    assert_eq!(twice, ("/opt/app/x (deleted)".to_owned(), true));
    assert_eq!(not_utf8, (unreadable.to_string_lossy().into_owned(), false));
    let sneak = programs.join("sneak").to_string_lossy().into_owned();
    assert_eq!(linked, (sneak, true));
}
