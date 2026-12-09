//! A stand-in for `/proc`, for the tests of the code that reads processes from it.

use super::clock_ticks_per_second;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// Ten seconds after boot, in the nanoseconds an exit record carries.
pub(in crate::linux) const STARTED_AT_NS: u64 = 10_000_000_000;

/// A `/proc` stand-in for a host booted at second 1,000 of the epoch.
pub(in crate::linux) fn proc_root() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let root = std::env::temp_dir().join(format!(
        "netmetrics-processes-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&root).expect("create proc root");
    set_boot_time(&root, 1_000);
    root
}

/// Sets the boot time `/proc/stat` reports, as setting the wall clock does.
pub(in crate::linux) fn set_boot_time(root: &Path, seconds: u64) {
    fs::write(root.join("stat"), format!("cpu 0 0 0 0\nbtime {seconds}\n")).expect("write stat");
}

/// Adds a live process called `name` that started ten seconds after boot.
pub(in crate::linux) fn add_process(root: &Path, pid: u32, name: &str) {
    add_process_started(root, pid, name, STARTED_AT_NS);
}

/// Adds a live process called `name` that started `started_ns` after boot.
pub(in crate::linux) fn add_process_started(root: &Path, pid: u32, name: &str, started_ns: u64) {
    let ticks_per_second = clock_ticks_per_second().expect("clock ticks");
    let directory = root.join(pid.to_string());
    fs::create_dir_all(&directory).expect("create process");
    fs::write(directory.join("comm"), format!("{name}\n")).expect("write comm");
    let start_ticks = started_ns / (1_000_000_000 / ticks_per_second);
    let fields = ["0"; 18].join(" ");
    fs::write(
        directory.join("stat"),
        format!("{pid} ({name}) S {fields} {start_ticks} 0\n"),
    )
    .expect("write process stat");
}
