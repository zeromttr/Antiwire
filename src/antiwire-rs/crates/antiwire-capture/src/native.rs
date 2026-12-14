//! The pcap ABI, loaded at run time from Npcap or libpcap: native calls and the safe wrappers
//! around them.
#![allow(unsafe_code)]

use libloading::Library;
use std::ffi::{CStr, CString, c_char, c_int, c_uchar, c_uint, c_void};
use std::ptr::{self, NonNull};
use std::sync::Arc;

use parking_lot::Mutex;
use std::time::Duration;

use crate::session::CaptureDevice;

const PCAP_ERROR_BUFFER_SIZE: usize = 256;
const PCAP_IF_LOOPBACK: u32 = 0x0000_0001;
const PCAP_NETMASK_UNKNOWN: u32 = 0xffff_ffff;
#[cfg(windows)]
const ADDRESS_FAMILY_IPV4: i32 = 2;
#[cfg(windows)]
const ADDRESS_FAMILY_IPV6: i32 = 23;
#[cfg(not(windows))]
const ADDRESS_FAMILY_IPV4: i32 = libc::AF_INET;
#[cfg(not(windows))]
const ADDRESS_FAMILY_IPV6: i32 = libc::AF_INET6;

#[repr(C)]
struct PcapInterface {
    next: *mut Self,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut PcapAddress,
    flags: c_uint,
}

#[repr(C)]
struct PcapAddress {
    next: *mut Self,
    address: *mut libc::sockaddr,
    netmask: *mut libc::sockaddr,
    broadcast_address: *mut libc::sockaddr,
    destination_address: *mut libc::sockaddr,
}

#[repr(C)]
struct PcapPacketHeader {
    timestamp: libc::timeval,
    captured_length: u32,
    original_length: u32,
}

#[repr(C)]
struct BpfProgram {
    length: c_uint,
    instructions: *mut c_void,
}

#[repr(C)]
#[derive(Default)]
struct PcapStatistics {
    received: u32,
    dropped: u32,
    interface_dropped: u32,
    #[cfg(windows)]
    captured: u32,
    // Npcap SDK 1.16, Include/pcap/pcap.h: Windows has six u_int fields.
    // https://npcap.com/dist/npcap-sdk-1.16.zip
    #[cfg(windows)]
    sent: u32,
    #[cfg(windows)]
    network_dropped: u32,
}

type FindAllDevices = unsafe extern "C" fn(*mut *mut PcapInterface, *mut c_char) -> c_int;
type FreeAllDevices = unsafe extern "C" fn(*mut PcapInterface);
type CreateCapture = unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut c_void;
type SetInteger = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type ActivateCapture = unsafe extern "C" fn(*mut c_void) -> c_int;
type CompileFilter =
    unsafe extern "C" fn(*mut c_void, *mut BpfProgram, *const c_char, c_int, u32) -> c_int;
type SetFilter = unsafe extern "C" fn(*mut c_void, *mut BpfProgram) -> c_int;
type FreeFilter = unsafe extern "C" fn(*mut BpfProgram);
type NextPacket =
    unsafe extern "C" fn(*mut c_void, *mut *mut PcapPacketHeader, *mut *const c_uchar) -> c_int;
type DataLink = unsafe extern "C" fn(*mut c_void) -> c_int;
type CaptureStats = unsafe extern "C" fn(*mut c_void, *mut PcapStatistics) -> c_int;
type CaptureError = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type CloseCapture = unsafe extern "C" fn(*mut c_void);
type SetNonblocking = unsafe extern "C" fn(*mut c_void, c_int, *mut c_char) -> c_int;
#[cfg(not(windows))]
type SelectableDescriptor = unsafe extern "C" fn(*mut c_void) -> c_int;
#[cfg(not(windows))]
type RequiredSelectTimeout = unsafe extern "C" fn(*mut c_void) -> *const libc::timeval;
#[cfg(windows)]
type CaptureEvent = unsafe extern "C" fn(*mut c_void) -> *mut c_void;

struct PcapApi {
    _library: Library,
    _dependency_libraries: Vec<Library>,
    find_all_devices: FindAllDevices,
    free_all_devices: FreeAllDevices,
    create_capture: CreateCapture,
    set_snap_length: SetInteger,
    set_promiscuous: SetInteger,
    set_timeout: SetInteger,
    set_buffer_size: SetInteger,
    activate_capture: ActivateCapture,
    compile_filter: CompileFilter,
    set_filter: SetFilter,
    free_filter: FreeFilter,
    next_packet: NextPacket,
    data_link: DataLink,
    capture_stats: CaptureStats,
    capture_error: CaptureError,
    close_capture: CloseCapture,
    set_nonblocking: SetNonblocking,
    #[cfg(not(windows))]
    selectable_descriptor: SelectableDescriptor,
    #[cfg(not(windows))]
    required_select_timeout: RequiredSelectTimeout,
    #[cfg(windows)]
    capture_event: CaptureEvent,
}

#[derive(Debug)]
pub struct NativePacket {
    pub timestamp_us: u64,
    pub captured_length: u32,
    pub original_length: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NativeStatistics {
    pub dropped: u64,
    pub interface_dropped: u64,
}

/// Why [`NativeCapture::open`] could not open a capture.
#[derive(Debug)]
pub enum OpenError {
    /// The caller's filter is not one the capture library accepts.
    InvalidFilter(String),
    /// The library, the interface, or one of its settings failed.
    Failed(String),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidFilter(detail) => write!(formatter, "invalid capture filter: {detail}"),
            Self::Failed(detail) => formatter.write_str(detail),
        }
    }
}

impl From<String> for OpenError {
    fn from(detail: String) -> Self {
        Self::Failed(detail)
    }
}

#[derive(Debug)]
pub enum NextPacketResult {
    Packet(NativePacket),
    Timeout,
}

/// The loaded library, once a load has succeeded. A failure is not kept, so installing
/// Npcap or libpcap while the daemon runs takes effect at the next capture request.
static PCAP_API: Mutex<Option<Arc<PcapApi>>> = Mutex::new(None);

fn library_candidates() -> Vec<String> {
    #[cfg(windows)]
    {
        let mut candidates = Vec::new();
        if let Some(windows_directory) =
            std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR"))
        {
            let system32 = std::path::PathBuf::from(windows_directory).join("System32");
            candidates.push(
                system32
                    .join("Npcap")
                    .join("wpcap.dll")
                    .to_string_lossy()
                    .into_owned(),
            );
            candidates.push(system32.join("wpcap.dll").to_string_lossy().into_owned());
        }
        candidates
    }
    #[cfg(target_os = "macos")]
    {
        vec![
            "/usr/lib/libpcap.A.dylib".to_owned(),
            "libpcap.dylib".to_owned(),
        ]
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // The library's own name is `libpcap.so.1`. Debian and Ubuntu kept the name their
        // `libpcap0.8` package had before upstream chose one, and `libpcap.so` exists only
        // where the development package is installed.
        vec![
            "libpcap.so.1".to_owned(),
            "libpcap.so.0.8".to_owned(),
            "libpcap.so".to_owned(),
        ]
    }
}

/// # Safety
///
/// `T` must be the function pointer type of the C declaration of `name`, and the pointer
/// must not be called after `library` is unloaded.
unsafe fn load_symbol<T: Copy>(library: &Library, name: &[u8]) -> Result<T, String> {
    // SAFETY: the caller guarantees that `T` matches the symbol and that the pointer does not
    // outlive the library.
    unsafe { library.get::<T>(name) }
        .map(|symbol| *symbol)
        .map_err(|error| error.to_string())
}

/// Builds a [`PcapApi`] that owns `$library` and `$dependencies`, loading each field from the
/// libpcap symbol named beside it. Must be expanded where `unsafe` calls are allowed, and
/// returns early with the first symbol that fails to load.
macro_rules! pcap_api {
    ($library:ident, $dependencies:ident; $($(#[$attribute:meta])* $field:ident: $symbol:literal,)*) => {
        PcapApi {
            $(
                $(#[$attribute])*
                $field: load_symbol(&$library, concat!($symbol, "\0").as_bytes())?,
            )*
            _library: $library,
            _dependency_libraries: $dependencies,
        }
    };
}

fn load_api() -> Result<Arc<PcapApi>, String> {
    let mut failures = Vec::new();
    for candidate in library_candidates() {
        let dependency_libraries = match load_dependency_libraries(&candidate) {
            Ok(libraries) => libraries,
            Err(error) => {
                failures.push(format!("{candidate}: {error}"));
                continue;
            }
        };
        // SAFETY: Library lifetime is retained by PcapApi and all calls use declared C symbols.
        let library = match unsafe { Library::new(&candidate) } {
            Ok(library) => library,
            Err(error) => {
                failures.push(format!("{candidate}: {error}"));
                continue;
            }
        };

        // SAFETY: each field's type mirrors the libpcap declaration of the symbol it loads,
        // and PcapApi keeps the library loaded for as long as it holds the pointers.
        let loaded = unsafe {
            (|| -> Result<PcapApi, String> {
                Ok(pcap_api!(library, dependency_libraries;
                    find_all_devices: "pcap_findalldevs",
                    free_all_devices: "pcap_freealldevs",
                    create_capture: "pcap_create",
                    set_snap_length: "pcap_set_snaplen",
                    set_promiscuous: "pcap_set_promisc",
                    set_timeout: "pcap_set_timeout",
                    set_buffer_size: "pcap_set_buffer_size",
                    activate_capture: "pcap_activate",
                    compile_filter: "pcap_compile",
                    set_filter: "pcap_setfilter",
                    free_filter: "pcap_freecode",
                    next_packet: "pcap_next_ex",
                    data_link: "pcap_datalink",
                    capture_stats: "pcap_stats",
                    capture_error: "pcap_geterr",
                    close_capture: "pcap_close",
                    set_nonblocking: "pcap_setnonblock",
                    #[cfg(not(windows))]
                    selectable_descriptor: "pcap_get_selectable_fd",
                    #[cfg(not(windows))]
                    required_select_timeout: "pcap_get_required_select_timeout",
                    #[cfg(windows)]
                    capture_event: "pcap_getevent",
                ))
            })()
        };
        match loaded {
            Ok(api) => return Ok(Arc::new(api)),
            Err(error) => failures.push(format!("{candidate}: {error}")),
        }
    }
    Err(format!(
        "could not load libpcap/Npcap ({})",
        failures.join("; ")
    ))
}

#[cfg(windows)]
fn load_dependency_libraries(candidate: &str) -> Result<Vec<Library>, String> {
    let Some(parent) = std::path::Path::new(candidate).parent() else {
        return Ok(Vec::new());
    };
    let packet_library = parent.join("Packet.dll");
    if !packet_library.is_file() {
        return Ok(Vec::new());
    }
    // SAFETY: Packet.dll is loaded from the same absolute system directory as wpcap.dll and is
    // retained for the full lifetime of the dependent capture library.
    unsafe { Library::new(&packet_library) }
        .map(|library| vec![library])
        .map_err(|error| format!("could not load {}: {error}", packet_library.display()))
}

#[cfg(not(windows))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Windows version, which can fail"
)]
fn load_dependency_libraries(_candidate: &str) -> Result<Vec<Library>, String> {
    Ok(Vec::new())
}

fn api() -> Result<Arc<PcapApi>, String> {
    let mut api = PCAP_API.lock();
    if let Some(api) = api.as_ref() {
        return Ok(Arc::clone(api));
    }
    let loaded = load_api()?;
    *api = Some(Arc::clone(&loaded));
    Ok(loaded)
}

fn error_buffer_message(buffer: &[c_char]) -> String {
    let bytes = buffer
        .iter()
        .take_while(|character| **character != 0)
        .map(|character| character.to_ne_bytes()[0])
        .collect::<Vec<_>>();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The capture interfaces, or why libpcap or Npcap could not list them.
pub fn discover_devices() -> Result<Vec<CaptureDevice>, String> {
    let api = api()?;
    let mut devices = ptr::null_mut();
    let mut error_buffer = [0 as c_char; PCAP_ERROR_BUFFER_SIZE];
    // SAFETY: Pointers refer to initialized storage and remain valid for this call.
    let result = unsafe { (api.find_all_devices)(&raw mut devices, error_buffer.as_mut_ptr()) };
    if result != 0 {
        return Err(error_buffer_message(&error_buffer));
    }

    let mut output = Vec::new();
    let mut current = devices;
    while let Some(device) = NonNull::new(current) {
        // SAFETY: The linked list is owned by libpcap until pcap_freealldevs below.
        let device = unsafe { device.as_ref() };
        if !device.name.is_null() {
            // SAFETY: libpcap device strings are NUL-terminated for the list lifetime.
            let name = unsafe { CStr::from_ptr(device.name) }
                .to_string_lossy()
                .into_owned();
            let description = if device.description.is_null() {
                String::new()
            } else {
                // SAFETY: Same lifetime and termination guarantee as the device name.
                unsafe { CStr::from_ptr(device.description) }
                    .to_string_lossy()
                    .into_owned()
            };
            output.push(CaptureDevice {
                name,
                description,
                // SAFETY: the address list belongs to this pcap device and remains live until
                // pcap_freealldevs is called after enumeration completes.
                addresses: unsafe { interface_addresses(device.addresses) },
                loopback: device.flags & PCAP_IF_LOOPBACK != 0,
            });
        }
        current = device.next;
    }
    if !devices.is_null() {
        // SAFETY: devices is the head returned by pcap_findalldevs and is freed exactly once.
        unsafe { (api.free_all_devices)(devices) };
    }
    Ok(output)
}

unsafe fn interface_addresses(mut address: *mut PcapAddress) -> Vec<String> {
    let mut output = Vec::new();
    while let Some(entry) = NonNull::new(address) {
        // SAFETY: callers pass a pcap-owned linked list that remains valid for this traversal.
        let entry = unsafe { entry.as_ref() };
        if let Some(socket_address) = NonNull::new(entry.address) {
            // SAFETY: pcap_addr_t::addr points to a sockaddr matching the reported family.
            let family = i32::from(unsafe { socket_address.as_ref().sa_family });
            match family {
                ADDRESS_FAMILY_IPV4 => {
                    // SAFETY: every supported sockaddr_in layout places the address after the
                    // two-byte family/length pair and two-byte port, at byte offset four.
                    let bytes = unsafe { socket_address.as_ptr().cast::<u8>().add(4) };
                    // SAFETY: an IPv4 address always occupies four bytes at this offset.
                    let octets = unsafe { std::slice::from_raw_parts(bytes, 4) };
                    output.push(
                        std::net::Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])
                            .to_string(),
                    );
                }
                ADDRESS_FAMILY_IPV6 => {
                    // SAFETY: every supported sockaddr_in6 layout places the address after the
                    // family/length, port, and flow-info fields, at byte offset eight.
                    let bytes = unsafe { socket_address.as_ptr().cast::<u8>().add(8) };
                    // SAFETY: an IPv6 address always occupies sixteen bytes at this offset.
                    let octets = unsafe { std::slice::from_raw_parts(bytes, 16) };
                    let mut address_bytes = [0_u8; 16];
                    address_bytes.copy_from_slice(octets);
                    output.push(std::net::Ipv6Addr::from(address_bytes).to_string());
                }
                _ => {}
            }
        }
        address = entry.next;
    }
    output.sort_unstable();
    output.dedup();
    output
}

/// A handle from `pcap_create`, closed with `pcap_close` exactly once, when dropped.
struct RawCapture {
    api: Arc<PcapApi>,
    handle: NonNull<c_void>,
}

impl RawCapture {
    fn as_ptr(&self) -> *mut c_void {
        self.handle.as_ptr()
    }

    /// The handle's last error, from `pcap_geterr`.
    fn error(&self) -> String {
        // SAFETY: the handle is open, and pcap_geterr(3PCAP) returns a string the handle owns.
        let error = unsafe { (self.api.capture_error)(self.as_ptr()) };
        if error.is_null() {
            "unknown libpcap error".to_owned()
        } else {
            // SAFETY: a non-null pcap_geterr result is NUL-terminated and lives as long as the
            // handle; it is copied before any other call on the handle.
            unsafe { CStr::from_ptr(error) }
                .to_string_lossy()
                .into_owned()
        }
    }
}

impl Drop for RawCapture {
    fn drop(&mut self) {
        // SAFETY: the guard owns the handle pcap_create returned, and nothing else closes it.
        unsafe { (self.api.close_capture)(self.as_ptr()) };
    }
}

pub struct NativeCapture {
    capture: RawCapture,
    link_layer: u32,
    wait: PacketWait,
}

/// What a capture waits on between reads, for at most `longest`.
///
/// The handle is nonblocking, because a blocking read cannot be relied on to return:
/// pcap(3PCAP) says the packet buffer timeout "cannot be used to cause calls that read
/// packets to return within a limited period of time", and that on some platforms "the timer
/// doesn't start until at least one packet arrives". A worker waiting here instead sees a
/// stop request within `longest` even when no packet ever comes.
struct PacketWait {
    /// From `pcap_get_selectable_fd(3PCAP)`; owned by the pcap handle, never closed here.
    #[cfg(not(windows))]
    descriptor: c_int,
    /// From `pcap_getevent`, which the Npcap API guide calls "the Windows alternative to
    /// `pcap_get_selectable_fd()`"; owned by the pcap handle, never closed here.
    #[cfg(windows)]
    event: *mut c_void,
    longest: Duration,
}

impl PacketWait {
    /// Puts the active `capture` in nonblocking mode and finds what to wait on.
    fn prepare(capture: &RawCapture, timeout_ms: u32) -> Result<Self, String> {
        let mut error_buffer = [0 as c_char; PCAP_ERROR_BUFFER_SIZE];
        // SAFETY: handle is active, and the error buffer is PCAP_ERRBUF_SIZE (256) bytes, as
        // pcap_setnonblock(3PCAP) requires.
        let result = unsafe {
            (capture.api.set_nonblocking)(capture.as_ptr(), 1, error_buffer.as_mut_ptr())
        };
        if result != 0 {
            return Err(format!(
                "could not make the capture nonblocking: {}",
                error_buffer_message(&error_buffer)
            ));
        }
        let longest = Duration::from_millis(u64::from(timeout_ms.max(1)));
        Self::platform(capture, longest)
    }

    #[cfg(not(windows))]
    fn platform(capture: &RawCapture, longest: Duration) -> Result<Self, String> {
        // SAFETY: handle is active; pcap_get_selectable_fd(3PCAP) returns a descriptor the
        // handle owns, or -1 when there is none.
        let descriptor = unsafe { (capture.api.selectable_descriptor)(capture.as_ptr()) };
        if descriptor < 0 {
            return Err("the capture device has no descriptor to wait on".to_owned());
        }
        // pcap_get_required_select_timeout(3PCAP): a non-null result is the longest a wait
        // may last before reading again, for a device whose descriptor may not become
        // readable on its own.
        // SAFETY: handle is active; the result is null or points to a timeval the handle
        // owns, read here before any other call on the handle.
        let required = unsafe { (capture.api.required_select_timeout)(capture.as_ptr()).as_ref() };
        let longest = required.map_or(longest, |required| {
            let required = Duration::from_secs(u64::try_from(required.tv_sec).unwrap_or(0))
                + Duration::from_micros(u64::try_from(required.tv_usec).unwrap_or(0));
            longest.min(required.max(Duration::from_millis(1)))
        });
        Ok(Self {
            descriptor,
            longest,
        })
    }

    #[cfg(windows)]
    fn platform(capture: &RawCapture, longest: Duration) -> Result<Self, String> {
        // SAFETY: handle is an active live capture; pcap_getevent returns the event it owns.
        let event = unsafe { (capture.api.capture_event)(capture.as_ptr()) };
        if event.is_null() {
            return Err("the capture device has no event to wait on".to_owned());
        }
        Ok(Self { event, longest })
    }

    /// Waits until the device may have packets, or `longest` passes.
    #[cfg(not(windows))]
    fn wait(&self) -> Result<(), String> {
        let mut descriptor = libc::pollfd {
            fd: self.descriptor,
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = c_int::try_from(self.longest.as_millis()).unwrap_or(c_int::MAX);
        // SAFETY: poll(2) reads and writes exactly the one initialized pollfd it is given.
        if unsafe { libc::poll(&raw mut descriptor, 1, millis) } < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(format!("waiting for packets failed: {error}"));
            }
        }
        Ok(())
    }

    /// Waits until the device may have packets, or `longest` passes.
    #[cfg(windows)]
    fn wait(&self) -> Result<(), String> {
        use windows::Win32::Foundation::{HANDLE, WAIT_FAILED};
        use windows::Win32::System::Threading::WaitForSingleObject;

        let millis = u32::try_from(self.longest.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: the event belongs to the capture handle, which outlives this wait, and
        // WaitForSingleObject only waits on it.
        if unsafe { WaitForSingleObject(HANDLE(self.event), millis) } == WAIT_FAILED {
            return Err(format!(
                "waiting for packets failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

impl NativeCapture {
    pub fn open(
        device_name: &str,
        snap_length: u32,
        promiscuous: bool,
        timeout_ms: u32,
        filter: &str,
    ) -> Result<Self, OpenError> {
        let api = api()?;
        let device_name = CString::new(device_name)
            .map_err(|_| "capture device name contains an embedded NUL".to_owned())?;
        let filter = if filter.trim().is_empty() {
            None
        } else {
            Some(
                CString::new(filter)
                    .map_err(|_| OpenError::InvalidFilter("it contains a NUL".to_owned()))?,
            )
        };
        let mut error_buffer = [0 as c_char; PCAP_ERROR_BUFFER_SIZE];
        // SAFETY: CString and error buffer remain valid for the duration of pcap_create.
        let handle =
            unsafe { (api.create_capture)(device_name.as_ptr(), error_buffer.as_mut_ptr()) };
        let handle = NonNull::new(handle).ok_or_else(|| error_buffer_message(&error_buffer))?;
        let capture = RawCapture { api, handle };

        let configure = |function: SetInteger, value: c_int, setting: &str| {
            // SAFETY: the handle is open and not yet activated, as the setters require.
            let result = unsafe { function(capture.as_ptr(), value) };
            if result == 0 {
                Ok(())
            } else {
                Err(format!("failed to configure {setting}: error {result}"))
            }
        };
        let api = &capture.api;
        configure(
            api.set_snap_length,
            c_int::try_from(snap_length).unwrap_or(c_int::MAX),
            "snapshot length",
        )?;
        configure(
            api.set_promiscuous,
            i32::from(promiscuous),
            "promiscuous mode",
        )?;
        configure(
            api.set_timeout,
            c_int::try_from(timeout_ms).unwrap_or(c_int::MAX),
            "read timeout",
        )?;
        configure(api.set_buffer_size, 4 * 1024 * 1024, "capture buffer")?;

        // SAFETY: the handle is open and fully configured.
        if unsafe { (api.activate_capture)(capture.as_ptr()) } < 0 {
            return Err(capture.error().into());
        }
        let wait = PacketWait::prepare(&capture, timeout_ms)?;

        if let Some(filter) = filter.as_ref() {
            let mut program = BpfProgram {
                length: 0,
                instructions: ptr::null_mut(),
            };
            // SAFETY: handle is active; program points to writable storage; filter is valid C text.
            let compile_result = unsafe {
                (api.compile_filter)(
                    capture.as_ptr(),
                    &raw mut program,
                    filter.as_ptr(),
                    1,
                    PCAP_NETMASK_UNKNOWN,
                )
            };
            if compile_result != 0 {
                return Err(OpenError::InvalidFilter(capture.error()));
            }
            // SAFETY: program was initialized by pcap_compile for this active handle.
            let set_result = unsafe { (api.set_filter)(capture.as_ptr(), &raw mut program) };
            // SAFETY: pcap_compile succeeded, so the program must be released exactly once.
            unsafe { (api.free_filter)(&raw mut program) };
            if set_result != 0 {
                return Err(format!("could not apply capture filter: {}", capture.error()).into());
            }
        }

        // SAFETY: handle is active and valid for pcap_datalink.
        let link_layer = unsafe { (api.data_link)(capture.as_ptr()) };
        if link_layer < 0 {
            return Err(format!("could not read capture link type: {}", capture.error()).into());
        }
        Ok(Self {
            capture,
            link_layer: u32::try_from(link_layer).unwrap_or_default(),
            wait,
        })
    }

    pub fn link_layer(&self) -> u32 {
        self.link_layer
    }

    /// The next packet, or `Timeout` after waiting at most the read timeout for one.
    pub fn next_packet(&mut self) -> Result<NextPacketResult, String> {
        let mut header = ptr::null_mut();
        let mut data = ptr::null();
        // SAFETY: handle is active and header/data point to writable pointer storage.
        let result = unsafe {
            (self.capture.api.next_packet)(self.capture.as_ptr(), &raw mut header, &raw mut data)
        };
        match result {
            result if result > 0 => {
                let header = NonNull::new(header)
                    .ok_or_else(|| "libpcap returned a packet without a header".to_owned())?;
                // SAFETY: libpcap guarantees header and packet data until the next capture call.
                let header = unsafe { header.as_ref() };
                let length = usize::try_from(header.captured_length).unwrap_or(usize::MAX);
                // SAFETY: libpcap reports captured_length bytes at data for this packet.
                let bytes = unsafe { copy_packet_data(data, length) }?;
                let seconds = u64::try_from(header.timestamp.tv_sec).unwrap_or_default();
                let microseconds = u64::try_from(header.timestamp.tv_usec).unwrap_or_default();
                Ok(NextPacketResult::Packet(NativePacket {
                    timestamp_us: seconds
                        .saturating_mul(1_000_000)
                        .saturating_add(microseconds),
                    captured_length: header.captured_length,
                    original_length: header.original_length,
                    data: bytes,
                }))
            }
            // A nonblocking handle returns 0 when nothing is buffered yet.
            0 => {
                self.wait.wait()?;
                Ok(NextPacketResult::Timeout)
            }
            -2 => Ok(NextPacketResult::Timeout),
            _ => Err(self.capture.error()),
        }
    }

    pub fn statistics(&self) -> Result<NativeStatistics, String> {
        let mut statistics = PcapStatistics::default();
        // SAFETY: handle is active and statistics points to writable storage of sufficient size.
        let result =
            unsafe { (self.capture.api.capture_stats)(self.capture.as_ptr(), &raw mut statistics) };
        if result == 0 {
            Ok(NativeStatistics {
                dropped: u64::from(statistics.dropped),
                interface_dropped: u64::from(statistics.interface_dropped),
            })
        } else {
            Err(self.capture.error())
        }
    }
}

/// # Safety
/// For non-zero `length`, non-null `data` must point to that many readable bytes.
unsafe fn copy_packet_data(data: *const c_uchar, length: usize) -> Result<Vec<u8>, String> {
    if length == 0 {
        return Ok(Vec::new());
    }
    if data.is_null() {
        return Err("libpcap returned a packet without data".to_owned());
    }
    // SAFETY: the caller guarantees readable data; empty/null input was handled above.
    Ok(unsafe { std::slice::from_raw_parts(data, length) }.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_data_handles_empty_null_and_nonempty_buffers() {
        // SAFETY: null is explicitly accepted for empty packets and rejected otherwise.
        assert_eq!(
            unsafe { copy_packet_data(ptr::null(), 0) }.unwrap(),
            Vec::<u8>::new()
        );
        // SAFETY: the helper rejects null without dereferencing it.
        assert!(unsafe { copy_packet_data(ptr::null(), 1) }.is_err());
        let bytes = [1, 2, 3];
        // SAFETY: bytes is readable for its full length.
        assert_eq!(
            unsafe { copy_packet_data(bytes.as_ptr(), bytes.len()) }.unwrap(),
            bytes
        );
    }

    #[cfg(windows)]
    #[test]
    fn statistics_layout_matches_npcap_sdk() {
        assert_eq!(std::mem::size_of::<PcapStatistics>(), 24);
        assert_eq!(std::mem::align_of::<PcapStatistics>(), 4);
        assert_eq!(std::mem::offset_of!(PcapStatistics, captured), 12);
        assert_eq!(std::mem::offset_of!(PcapStatistics, sent), 16);
        assert_eq!(std::mem::offset_of!(PcapStatistics, network_dropped), 20);
    }

    #[cfg(windows)]
    #[test]
    fn windows_capture_libraries_use_absolute_system_paths() {
        let candidates = library_candidates();
        assert_ne!(candidates, [] as [String; 0]);
        assert!(
            candidates
                .iter()
                .all(|candidate| std::path::Path::new(candidate).is_absolute())
        );
    }
}
