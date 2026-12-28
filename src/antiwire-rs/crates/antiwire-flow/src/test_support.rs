//! Test fixtures and the thread-local allocation probe.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;

use antiwire_events::{AlertPublisher, NotificationHub, TrafficStreamingHub};
use antiwire_platform::{SiemConfig, SiemExporter};
use antiwire_policy::{AppIdentity, RuleEngine};
mod fixtures;
use antiwire_store::NewConnectionLog;
use antiwire_store::Store;
pub use fixtures::{build_processor, fixture, history_writer, open_store};
use netmetrics_core::{
    DnsCallerIdentity, DnsCorrelationId, DnsQueryEvent, FlowKey, FlowMeta, Protocol, Timestamp,
};
use netmetrics_core::{Owner, ProcessIdentity, ProcessInfo, UnknownCause};
use parking_lot::RwLock;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};
use time::OffsetDateTime;

use crate::{AppIdResolver, DnsQueryCorrelator, FlowProcessor, HistoryWriter};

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

/// [`owner`] for a process that runs `executable` and started at `start_ts`, zero when that
/// is not known.
pub fn program(pid: u32, executable: &str, name: &str, start_ts: u64) -> Owner {
    owner(
        pid,
        Some(ProcessIdentity {
            executable: executable.to_owned(),
            name: name.to_owned(),
            start_ts,
            replaced: false,
            start_key: 0,
        }),
    )
}

/// The instant `unix_ms`, in Unix epoch milliseconds, is by the system clock. For a time
/// before any the host can say, one of some while ago: a host up for minutes may know none
/// from an hour before.
pub fn instant_of(unix_ms: u64) -> Instant {
    // Read together: a thread put off between the two readings tries again.
    let (now, now_ms) = loop {
        let Timestamp { at, unix_ms } = Timestamp::now();
        if at.elapsed() < Duration::from_millis(1) {
            break (at, unix_ms);
        }
    };
    if let Some(ahead) = unix_ms.checked_sub(now_ms) {
        return now + Duration::from_millis(ahead);
    }
    let mut ago = Duration::from_millis(now_ms - unix_ms);
    loop {
        if let Some(at) = now.checked_sub(ago) {
            return at;
        }
        ago /= 2;
    }
}

/// The moment `unix_ms`, in Unix epoch milliseconds, dates ([`instant_of`]).
pub fn timestamp_of(unix_ms: u64) -> Timestamp {
    Timestamp {
        at: instant_of(unix_ms),
        unix_ms,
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

/// A history writer over `store`, for a test with no resolver of its own.
pub fn history(store: &Arc<Store>) -> HistoryWriter {
    let resolver = AppIdResolver::new(
        Arc::clone(store),
        AlertPublisher::unsaved(NotificationHub::new(), None),
        SiemExporter::new(SiemConfig::default()),
    );
    history_writer(store, &Arc::new(resolver))
}

/// The row of connections no process was seen to own.
pub fn no_owner_app_id(store: &Store) -> i32 {
    store
        .record_application_sighting(&AppIdentity::no_owner(), OffsetDateTime::now_utc())
        .expect("sighting")
        .app_id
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

pub fn saved_fixture() -> Fixture {
    let (dir, store) = fixture();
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
    processor_with_correlator(f, traffic, Arc::default())
}

pub fn processor_with_correlator(
    f: &Fixture,
    traffic: TrafficStreamingHub,
    correlator: Arc<DnsQueryCorrelator>,
) -> Arc<FlowProcessor> {
    Arc::new(FlowProcessor::with_correlator(
        f.resolver.clone(),
        None,
        Arc::new(RwLock::new(RuleEngine::new())),
        f.store.clone(),
        history_writer(&f.store, &f.resolver),
        traffic,
        f.publisher.clone(),
        f.siem.clone(),
        correlator,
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

pub fn dhcp_key() -> FlowKey {
    FlowKey {
        protocol: Protocol::Udp,
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 68, 50)),
        local_port: 68,
        remote_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 68, 1)),
        remote_port: 67,
        sharer: 0,
    }
}

pub fn dhcp_server_key() -> FlowKey {
    FlowKey {
        protocol: Protocol::Udp,
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 68, 1)),
        local_port: 67,
        remote_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 68, 60)),
        remote_port: 68,
        sharer: 0,
    }
}

pub fn ownerless_meta() -> FlowMeta {
    FlowMeta {
        owner: owner(0, None),
        opened: Timestamp::now(),
    }
}

pub fn test_processor(store: Arc<Store>, traffic_hub: TrafficStreamingHub) -> FlowProcessor {
    test_processor_with_policy(store, traffic_hub, RuleEngine::new())
}

pub fn test_processor_with_policy(
    store: Arc<Store>,
    traffic_hub: TrafficStreamingHub,
    engine: RuleEngine,
) -> FlowProcessor {
    build_processor(store, traffic_hub, engine, 4).0
}

pub fn sample_key(remote: Ipv4Addr) -> FlowKey {
    FlowKey {
        protocol: Protocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        local_port: 50_000,
        remote_addr: IpAddr::V4(remote),
        remote_port: 443,
        sharer: 0,
    }
}

/// A user-mode application path that is trusted on every host, so
/// attribution tests behave identically on Windows, Linux, and macOS.
#[cfg(windows)]
pub fn user_app() -> (&'static str, &'static str) {
    (r"C:\apps\vpn.exe", "vpn.exe")
}

/// A user-mode application path that is trusted on every host, so
/// attribution tests behave identically on Windows, Linux, and macOS.
#[cfg(not(windows))]
pub fn user_app() -> (&'static str, &'static str) {
    ("/tmp/vpn.exe", "vpn.exe")
}

pub fn test_log(key: &FlowKey) -> NewConnectionLog {
    NewConnectionLog {
        id: 1,
        updates: 1,
        is_close: true,
        timestamp: OffsetDateTime::now_utc(),
        app_id: 1,
        app_path: String::new(),
        protocol: "TCP".to_owned(),
        src_ip: key.local_addr.to_string(),
        src_port: i32::from(key.local_port),
        dst_ip: key.remote_addr.to_string(),
        dst_port: i32::from(key.remote_port),
        dst_domain: antiwire_store::RemoteName::confirmed("example.com"),
        bytes_sent: 128,
        bytes_received: 64,
        action_taken: "ALLOWED".to_owned(),
        last_seen: OffsetDateTime::now_utc(),
        country_code: String::new(),
        isp: String::new(),
        blocklist_names: String::new(),
    }
}

pub fn query_event(
    name: &str,
    logging_pid: Option<u32>,
    requesting_pid: Option<u32>,
    resolver_pid: Option<u32>,
    correlation: DnsCorrelationId,
    at: Instant,
) -> DnsQueryEvent {
    DnsQueryEvent {
        name: name.to_owned(),
        caller: DnsCallerIdentity {
            logging_pid,
            requesting_pid,
            resolver_pid,
        },
        correlation,
        at,
        requester: crate::test_support::owner(requesting_pid.unwrap_or(0), None),
    }
}
