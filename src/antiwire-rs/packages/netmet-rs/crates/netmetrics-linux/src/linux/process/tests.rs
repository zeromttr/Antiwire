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
