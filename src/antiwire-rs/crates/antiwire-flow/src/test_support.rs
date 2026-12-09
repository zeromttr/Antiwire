//! Test fixtures and the thread-local allocation probe.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;

use antiwire_events::{AlertPublisher, NotificationHub, TrafficStreamingHub};
use antiwire_platform::{SiemConfig, SiemExporter};
use antiwire_policy::RuleEngine;
use antiwire_secrets::UnixSecureFileKeyProvider;
use antiwire_store::Store;
use netmetrics_core::{Owner, ProcessIdentity, ProcessInfo, UnknownCause};
use parking_lot::RwLock;

use crate::{AppIdResolver, FlowProcessor};

/// The owner netmet names for a flow its events give `pid` and `process`: none for PID
/// zero, the kernel for the System process on Windows, and otherwise the process, by its
/// path when it has one.
pub fn owner(pid: u32, process: Option<ProcessIdentity>) -> Owner {
    match process {
        _ if pid == 0 => Owner::Unknown(UnknownCause::NoSource),
        _ if crate::process_resolver::is_windows_system(pid) => Owner::Kernel,
        Some(identity) => Owner::from(ProcessInfo { pid, identity }),
        None => Owner::Partial {
            pid,
            name: None,
            start_ts: 0,
        },
    }
}

/// A PID no process can have on any OS: a multiple of four, as Windows PIDs are, above
/// Windows' handle-table range, Linux's 4 194 304 and macOS's 99 999. What a test seeded
/// for it is all that names it.
pub const NO_SUCH_PID: u32 = u32::MAX - 3;

/// Seeds `resolver` with a process on [`NO_SUCH_PID`] that runs this host's system DNS
/// resolver, so the PID names that resolver by its path. Returns the resolver's name.
pub fn seed_system_resolver(resolver: &AppIdResolver) -> &'static str {
    #[cfg(windows)]
    let (path, name) = (
        format!(
            r"{}\System32\dns.exe",
            std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned())
        ),
        "dns.exe",
    );
    #[cfg(target_os = "linux")]
    let (path, name) = ("/usr/sbin/dnsmasq".to_owned(), "dnsmasq");
    #[cfg(target_os = "macos")]
    let (path, name) = ("/usr/sbin/mDNSResponder".to_owned(), "mDNSResponder");
    resolver.processes().started(NO_SUCH_PID, &path, name, 1);
    name
}

/// Where an executable named `stem` would be on this system. Only an absolute
/// location names an executable, and what is absolute differs by system.
pub fn app_path(stem: &str) -> String {
    if cfg!(windows) {
        format!(r"C:\apps\{stem}.exe")
    } else {
        format!("/apps/{stem}.exe")
    }
}

/// Tells `resolver` of this test process, as netmet reports every running process.
pub fn seed_own_process(resolver: &AppIdResolver) {
    let path = std::env::current_exe().expect("test executable");
    let name = path.file_name().expect("name").to_string_lossy();
    resolver
        .processes()
        .started(std::process::id(), &path.to_string_lossy(), &name, 0);
}

pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub store: Arc<Store>,
    pub publisher: AlertPublisher,
    pub resolver: Arc<AppIdResolver>,
    pub siem: SiemExporter,
}

pub fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let keys = UnixSecureFileKeyProvider::new(dir.path().join("key"));
    let store = Arc::new(Store::open_with_keystore(dir.path().join("db.sqlite"), &keys).unwrap());
    let siem = SiemExporter::new(SiemConfig {
        enabled: true,
        file_path: dir.path().join("siem.json"),
        send_allowed: true,
        ..SiemConfig::default()
    });
    let publisher =
        AlertPublisher::saved(NotificationHub::new(), store.clone(), Some(siem.clone()));
    let resolver = Arc::new(AppIdResolver::new(
        store.clone(),
        publisher.clone(),
        siem.clone(),
    ));
    Fixture {
        dir,
        store,
        publisher,
        resolver,
        siem,
    }
}

pub fn processor(f: &Fixture, traffic: TrafficStreamingHub) -> Arc<FlowProcessor> {
    Arc::new(FlowProcessor::with_correlator(
        f.resolver.clone(),
        None,
        Arc::new(RwLock::new(RuleEngine::new())),
        f.store.clone(),
        traffic,
        f.publisher.clone(),
        f.siem.clone(),
        Arc::new(crate::DnsQueryCorrelator::default()),
    ))
}

thread_local! {
    static ALLOCS: Cell<Option<[usize; 5]>> = const { Cell::new(None) };
}

struct CountingAllocator;
#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn count(size: usize) {
    let _ = ALLOCS.try_with(|state| {
        if let Some(mut sample) = state.get() {
            sample[2] += usize::from(size == sample[0]);
            sample[3] += usize::from(size == sample[1]);
            sample[4] += 1;
            state.set(Some(sample));
        }
    });
}

#[expect(
    unsafe_code,
    reason = "test instrumentation delegates the allocator contract unchanged to System"
)]
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: forwarding the caller's valid layout to the system allocator.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: forwarding the caller's valid layout to the system allocator.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: every allocation above is made by the system allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size);
        // SAFETY: forwarding the caller's pointer and allocation layout unchanged.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

pub fn allocations(name_len: usize, path_len: usize, work: impl FnOnce()) -> [usize; 3] {
    ALLOCS.with(|state| state.set(Some([name_len, path_len, 0, 0, 0])));
    work();
    let counts = ALLOCS.with(|state| state.replace(None).unwrap());
    [counts[2], counts[3], counts[4]]
}
