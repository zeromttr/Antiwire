# netmetrics

`netmetrics` is a synchronous Rust library that turns native host network telemetry into one bounded, batched `FlowEvent` stream. It is the flow-accounting package used by Antiwire (`antiwire-flow`). The public crate has no async runtime, packet-capture dependency, `sysinfo`, or database.

Native callbacks only enqueue into a bounded channel. A single collector worker owns the flow and process tables, coalesces byte deltas, and delivers batches of at most 256 events to a `FlowConsumer`.

The library is meant to run inside a privileged process. Without Administrator / `CAP_BPF` / root, the collector still starts, but it falls back to socket-table snapshots: no per-flow byte totals, and short-lived connections can be missed. Those fallbacks emit `FlowEvent::Degraded` instead of pretending they match the privileged path.

## What it reports

Each flow is a local-host 5-tuple (`tcp`/`udp`, local address/port, remote address/port), and for processes that share a UDP port one process's use of it, plus:

| Observation | Meaning |
| --- | --- |
| Open / close | Socket became visible or ended (or the local UDP bind disappeared), once each for a flow |
| Owner | The process that opened the flow, given at its open, and again whenever it is known better |
| Byte deltas | Incremental sent/received counts for that flow |
| Process | PID, executable path, name, and OS start time, on an owner or asked for by PID and time |
| DNS answers | Best-effort `query → answers` with TTL, and the process that asked when it is known |

Addresses are reported in one form on every platform (`FlowKey::canonical`). Linux holds the addresses of an IPv6 socket that carries IPv4 as IPv4-mapped IPv6 (`::ffff:a.b.c.d`); such a flow is reported under its IPv4 addresses, so loopback filtering applies to it and one peer has one address. macOS marks such a socket as IPv4 in its socket table (`insi_vflag`), and it is listed there under its IPv4 addresses too. Loopback filtering leaves out every flow that stays on the host (`FlowKey::stays_on_host`): one with a loopback address at either end, and one from an address to itself, whose two sockets are both on this host and share one key. A socket bound to `::` that exchanges IPv4 datagrams is reported as bound to `0.0.0.0`. Socket-table and endpoint-owner lookups accept either form. A socket bound to `::` owns an IPv4 endpoint on its port when no IPv4 socket does, on every platform, because it receives IPv4 unless it set `IPV6_V6ONLY` and the socket-owner snapshot does not record which sockets did.

`Bytes` events are incremental, and the collector keeps no totals: a consumer that wants a flow's total adds up its `Bytes` events. With `dns_hints` on, which is the default, the collector publishes each DNS answer as a `DnsResolvedWithMetadata` event, naming the process that asked when it is known, and keeps none itself: record them in a `DnsHints` to [name flows](#what-a-connection-was-opened-to).

Point-in-time helpers that do not use the event stream:

- `active_connection_count()` — established TCP connections on the host (`ESTABLISHED` or `CLOSE-WAIT`), by one rule on every platform; never listeners, handshakes or UDP sockets
- `process_executable(pid)` (Linux) — the path of the program a process runs, read from `/proc/<pid>/exe` as the collector reads it: without the ` (deleted)` the kernel appends once the file was unlinked, which only the program itself, found at that path, keeps
- `is_system_resolver(executable)` (Linux) — whether the program at that path is a system resolver, one of the programs and directories `crates/netmetrics/src/collector/system_resolver.rs` lists, which sends DNS for the processes that ask it: the test the collector uses to name such a sender's DNS `Unknown(ViaSystemResolver)`

## Architecture

```
platform backend          collector worker              consumer
(ETW / eBPF / PKTAP)  →  bounded ingress  →  flow table  →  FlowEvent batches
                         (non-blocking)      coalescer
                                             process table
```

Crates in this workspace:

| Crate | Role |
| --- | --- |
| `netmetrics` | Public API: `Collector`, socket table |
| `netmetrics-core` | Platform-independent types, flow table, DNS cache, coalescer |
| `netmetrics-sys` | Internal, not published, no compatibility promise: backend trait, `BackendEvent`, ring-buffer wire decoder |
| `netmetrics-windows` | Kernel ETW + IP Helper |
| `netmetrics-linux` | eBPF (Aya) + `/proc` fallback + port-53 DNS sniffer |
| `netmetrics-macos` | PKTAP via BPF, or libproc socket-table snapshots when PKTAP is unset |

`netmetrics` links the backend of the target it is built for: Windows, Linux or macOS. There is no Cargo feature to choose one, and it does not build for another target.

This workspace is **edition 2024** / MSRV **1.90**. It is nested under `antiwire-rs` but is not an outer-workspace member. Run `cargo fmt` from this directory, not from `src/antiwire-rs` — formatting the nested crates from the outer edition-2021 workspace will fail their `fmt --check`.

## Platform backends

| Platform | Privileged source | Automatic fallback |
| --- | --- | --- |
| Windows | Kernel TCP/IP + Process ETW; DNS-Client ETW unless `dns_hints` is turned off; UDP owner-module cookies | IP Helper TCP snapshots (open/close, no per-flow bytes) |
| Linux | CO-RE eBPF ring buffer (TCP/UDP bytes, cookies, close); port-53 capture (UDP and TCP) with socket-table PID | `/proc/net` socket/process snapshots |
| macOS | PKTAP through a non-blocking BPF device (`NETMETRICS_PKTAP_INTERFACE`) | libproc socket-table snapshots of TCP connections (open/close, no per-flow bytes) |

Degraded modes stay visible through `FlowEvent::Degraded`. They never silently claim byte-accounting parity. Where the privileged source fails at start (Windows, Linux, macOS) or while running (macOS), the backend reports why once, runs its fallback, and tries the privileged source again every 60 seconds; when it is back, `FlowEvent::Restored` names the fallback that ended.

### Windows

Kernel ETW supplies TCP/UDP bytes, opens and closes. A TCP connection is a flow once it is established, as on Linux and macOS: the kernel also logs each further try of a connect that failed, which opens none, so a connection that is refused or never answered is never reported. Process starts and stops, with `CreateTime`, come from a session of their own (Microsoft-Windows-Kernel-Process) and from nowhere else: while that session is down, which is reported and retried, no process is learned of, and a flow is named by its PID and what the socket tables say. A started process's image is given as a Win32 path, never as the `\Device\...` path the event carries: a volume's device becomes its drive letter (the lowest, when it has several), else the folder it is mounted in (the shortest path), else its `\\?\Volume{GUID}` name, which stays the same across restarts; a device that is no volume becomes its lowest drive letter (the volumes are listed with `FindFirstVolumeW` and their mounts read with `GetVolumePathNamesForVolumeNameW`, the letters with `QueryDosDeviceW`, on a thread of their own and never in the session's callback: when the session starts, then once a minute, when the drive letters in use change, which `GetLogicalDrives` is asked once a second, and, at most once a second, after a device they do not name), `\Device\Mup\server\share` and `\??\UNC\server\share` become `\\server\share` (a redirector's leading `;` components dropped; not yet verified against a program started from a share), `\??\C:\...` becomes `C:\...`, and any other device becomes `\\?\GLOBALROOT\Device\...`, which opens the same file, as does a device not read yet, such as a volume mounted since the last read, until the next one. Should a volume get a letter or a folder later, the same file is then spelled with that, so one program can appear under two paths. That session is delivered apart from the flows, so a flow can arrive before the start of the process that opened it, while the PID's earlier process is still the one known. It is asked at each start for its rundown of the processes already running (`EVENT_CONTROL_CODE_CAPTURE_STATE`, event 15), which it logs before the first marker, and names each as it names a start, with its creation time and start key; a rundown that cannot be asked for is reported as `DegradeReason::SourceUnavailable` with the source `windows-process-rundown`. It is asked again, at most once every 5 seconds, after the collector's queue had no room for a lifecycle event or the session reported events it lost, since either may have been a start: a process whose start was lost is then learned while it runs, and its flows are renamed for it. A new flow is therefore held, with everything it does meanwhile, and so is a DNS answer whose asker cannot be named yet, until the process session has delivered what it logged up to the flow's time (a process event that comes with the flows does not count, and nothing from an event the session lost that may have been a start until 300 ms after it, or until the progress that reports the loss if that is later, counts as delivered), a start settles its PID, or 300 ms pass; the process session is asked how far it has come whenever something is held. It answers though no process started or stopped: 25 ms after the request (requests in between share the answer) an event of a private provider, a marker, is written into it, and it is flushed. It delivers events in the order they were logged, so the marker, once it comes, says that every start logged before it came too. A session flushed without one would deliver nothing on a host where no process started or stopped, which cannot be told from a start still to come. The 300 ms run only as far as the collector has applied the events queued by then, so a collector that fell behind, or stalled, does not release a flow before it has applied the events that would settle it. A start settles a flow only when its process was created within 50 ms of the flow's time, before it or after. After, since the sessions' clocks and a process's creation time disagree by a few milliseconds: one that started later, which the time names only because the clocks may disagree, may be the PID's next process, when the start of the one that opened the flow was lost, so the flow waits on. Before, since a start says nothing of what its PID did later: a process created longer before the flow may have stopped and given the PID to the one that opened it, whose start is still to come (starts 125 ms apart on one PID, delivered together, were measured). A flow without a key that opens more than 50 ms after its process was created therefore waits for the session's later progress, or the 300 ms. A start delivered after a later process's with the PID is kept as the earlier process, not dropped, so a flow named for the later process is renamed for it. A process whose start was lost is recorded when its stop names it, the same way: as an earlier process, or, created after the latest one known, as the latest. The 300 ms therefore end a hold only near an event that session lost, or for a flow whose own start, or whose start key, never comes. A flow whose process is known by its start key (from TCPIP, below) is settled by that key instead, as soon as the process table holds the start with it (Kernel-Process's `ProcessSequenceNumber` gives each start and stop its key), and is named for that process whatever the time says. While TCPIP gives start keys (from the passing of its self-test until it stops being read, each change told to the collector as `BackendEvent::StartKeys`, with the time they are given from), a TCP flow that opened since then and comes without a key, of a PID the table holds a process of with a key (with the rundown, every PID but one whose process's start was lost), waits for its key instead of the process session's progress, because TCPIP names a connection's process after the kernel names the flow, and the time alone may name the PID's next process: its key settles it, or the 300 ms release it. A start does not, since it may be the start of the PID's process before. TCPIP's session is flushed when the flow starts to wait, and once more if it still waits halfway through the 300 ms, since a key logged after the first flush would otherwise wait for TCPIP's own timer. A flow whose events name no process, or the System process, which sends for others, is held for its key too while TCPIP gives keys, since nothing else may ever say whose it is and one that closed at once would stay no one's: a TCP flow is given the process TCPIP names for its connection, and a UDP flow that of a bind on its local address within 50 ms of its open, before it or after, and either is then settled as that process's flow; a bind further from the open may be another socket's. The same names a flow the 300 ms released without an owner, while it is open. A flow that opened before TCPIP gave keys waits for none, though the kernel session delivers it afterwards, up to a second after it opened: what TCPIP named before its self-test passed was not kept. A flow whose own later events name its process while it is held waits on as any flow of that process. A UDP flow is not held for this when several processes shared its port. When TCPIP stops giving keys, a flow that waited for its key alone stops waiting, and is released at once if the progress has already reached it. A flow of a PID the table holds no process of with a key is settled by the progress as before. When the table holds processes of the PID with other keys only, the flow waits for its own start or the 300 ms, and is then published with its PID alone, never under one of the others; when it holds none of the PID with a key, as for a process that started before the collector when the rundown was refused, the flow is settled and named as one without a key. A flow released at 300 ms under the wrong process is renamed when the start arrives. A keyed flow the time named, while the table held no key for its PID, is renamed with its PID alone once the table holds that PID's processes with other keys only, since none of them opened it, and for the process with its key, as the table knows it, when that start arrives. While the table also holds a process of the PID without a key, which may be the one with the flow's key (its start announced without one), the time names the flow among those, and with its PID alone when the process that ran then has another key; when the table knows no process of the PID at the flow's time and no longer holds the process the flow is named for, the flow keeps its name. A flow that outlives its process is renamed with its PID alone when the table no longer holds that process (after the quarter of an hour an exited process stays known, or once two later processes have taken the PID) and holds the PID's processes with other keys only. A start key learnt after the flow was published (TCPIP's event can come after the flow's) names it then, unless it was logged more than a second before the flow opened, or the table shows its process stopped more than a second before the flow opened: either way it belongs to an earlier socket on those addresses. An open on a flow's addresses by a process with another start key is a new flow, and closes the one before. `attribution_stats()` counts the releases and the longest hold, and the flows held to wait for their key, with those settled, those released at 300 ms, and those that stopped waiting otherwise (keys no longer given, the hold full, the flow ended, the backend stopped), which sum to the waits once nothing is held, and those asked for again halfway. Process-end events keep image identity even when start/rundown was missed, so a PID that only appears as it exits can still be attributed for the quarter of an hour an exited process stays known. DNS-Client ETW, unless `dns_hints` is turned off, decodes the request/completion pair (3006/3008/3018/3020) plus the outcome, error, NETBIOS, and resolver-operation events that also carry `ClientPID` and `QueryBlob` (1013-1018, 1022, 1024-1028, 3009-3014, 3016-3023); a completion that carries no `ClientPID` borrows the caller from its matching 3006 request by `ActivityId` or query identifier, so answers are attributed to the querying PID and read real TTLs. Failed and denied lookups therefore still name the requesting process instead of falling back to the system resolver. The owner-module TCP/UDP tables supply socket cookies (`liCreateTimestamp`) and close UDP flows when a bind vanishes. TCP listener rows are retained separately: an inbound connection whose transient 5-tuple is already gone falls back to the PID that owns the local listening port, and that owner never contributes a cookie. UDP byte observations carry the bind cookie from an `ArcSwap` snapshot. When a payload PID is missing, the event's own connection is looked up first: the owner TCPIP recorded for it, when there is one (below), and otherwise the live owner snapshot. The connection id (`connid`) learned from an earlier event of the same connection is used only when that finds no owner. If the process has already exited, a recently closed owner retained for 10 seconds can still pin the PID, as long as the event timestamp falls inside that socket's observed lifetime. Those lifetimes are kept on the monotonic clock, as an event's time is (see event times, below): each poll takes off its rows' creation times, which are the system clock's, what that clock had been set by. The two may still differ a little, so an event no socket on its address had takes the one it missed by at most a second, unless it lies between the sockets of two processes. The connection mapping also carries the owner cookie, so a missed lookup on an otherwise known connection cannot drop its socket identity.

From Windows 11 24H2 and Windows Server 2025 (build 26100, read with `RtlGetVersion`), the backend runs a session of its own for Microsoft-Windows-TCPIP's connect (1033), accept (1017) and UDP bind (1396) events, which name the PID and the process start key behind each socket, and its UDP close events (1397, 1398), which name the closed socket by its bind's endpoint object; the key's low 48 bits are the process's `ProcessSequenceNumber`. These events are undocumented and were verified on build 26300 only, so each field is read by name, and only from the event versions verified there. The session decodes from its start. Once it runs, a self-test on a thread of its own opens a loopback TCP connection to the collector itself and binds a loopback UDP socket on a port of its own (found by binding and closing a socket first, so the self-test knows the address before the bind it watches; a port another process takes in between is tried again, up to eight, and a failure gives the socket call's own error), and TCPIP must name each of the three with the collector's own PID and a start key within 5 seconds, the session being flushed meanwhile. When the self-test fails, the backend reports `DegradeReason::SourceUnavailable` with the source `windows-tcpip` and stops the session. A session that cannot start is reported as for the other sessions, under the backend `windows-tcpip`, and costs the process session nothing; one that ends is reported under the source `windows-tcpip`. In each case the session is started, and the self-test run, again a minute later, then after twice as long each time, up to an hour; a self-test that passes starts that schedule over. Below build 26100 the session never starts, and nothing is reported. While a start's self-test has passed, each connect and accept records its process and start key as the owner of the connection, so a kernel event without a PID can find it, and gives the collector the flow's start key. The session can deliver events out of timestamp order, so an owner recorded from an action logged earlier never replaces another process's logged later, and the records of two processes that had one PID, by their start keys, are never merged. A flow whose kernel events named no process takes the one TCPIP names for its connection, when that comes after the flow, unless it was logged more than a second before the flow opened. Only Kernel-Process's starts and stops give the process table its keys, and a start that repeats a known creation time with another key keeps that process's key and adds no process. Each UDP bind records its process and start key as the owner of its local address, from the bind's time until a close names the same socket, or until no event has used the address for 120 seconds. A failed action names no owner, and a UDP close with no address ends nothing and is counted by event: `UdpCloseEndpointUnBound` (1398) in `udp_closes_unbound`, taken for a socket that was never bound, and `UdpCloseEndpointBound` (1397) apart in `udp_bound_closes_unbound`, since that close is a bound socket's, whose owner stays until the kernel gives its object to a newer bind on the address, or until 120 seconds without a bind or a lookup that names an owner. Any other event that does not read as verified is reported once per session start as `DecodeError`, its detail naming the event, its version and the field, and for an address its length and family, never the address. A close names its socket by the bind's endpoint object, which the kernel can give the address's next socket: each bind is a socket of its own, and a close is its socket's first after the bind: one delivered after a newer bind on that address leaves the newer socket's owner, one delivered before its own bind ends that bind when it comes, within five seconds, and one that ended an earlier socket's claim before the later socket's bind was delivered passes to the later socket. A kernel UDP event whose own PID the socket table names keeps the table's owner and cookie; otherwise it takes TCPIP's owner, as of the event's time (see event times, below), before the socket table's, which is the owner when the table was read, and carries its start key when the PID is that owner's, so the UDP flow its bytes open is named for that process as a TCP flow is by its open. A port that sockets of several processes share (`SO_REUSEADDR`), as the socket table or the binds TCPIP saw and has not seen closed say, names none of them: a datagram there is owned by its event's own PID or its connection's, or by no one, and a flow left without an owner that way is counted under `UnknownCause::SharedPort`. Several sockets of one process on a port name that process, without a cookie. TCPIP delivers a bind on its own timer, usually after the socket's first datagrams: when a kernel UDP event finds no owner, TCPIP's session is flushed, once per port until a bind on it is recorded or five seconds pass (a socket bound before TCPIP was read gets no bind), and each bind is told to the collector, which gives its key to the held UDP flows the process opened on that address since, without one, oldest first, up to 50 ms after the bind: a flow opened later may be a later process's with the same PID and port, and is named by the time. A held flow keyed by its own datagrams is keyed in the hold too, and settled by the key. Bytes name a flow only while it has no key; bytes of another start key on the flow's addresses are a new socket's, and a new flow. `attribution_stats()` counts the UDP flows opened with a key, those opened without one, those keyed later, the flushes asked for binds, and the closes with no address, by event. These owners start afresh at each passing self-test and whenever the session reports lost events, so a close missed while TCPIP was not read, or lost, leaves none behind. While TCPIP is not read, on an older build, before the self-test passes, or after it failed, a flow whose events name no owner, on a port processes do not share, is counted under `UnknownCause::FallbackMode` rather than `NoSource`.

Event times: ETW stamps an event with the performance counter and converts it with one reading of the system clock, taken when the session started: "the QPC time stamps in the trace will continue to reflect time as if no update had occurred" ([`WNODE_HEADER`](https://learn.microsoft.com/windows/win32/etw/wnode-header)). A session's own times therefore drift from the system clock by every step the clock takes while the session runs, and Windows' time service steps it by a second or more on some hosts most days. Process creation times and the creation times of sockets follow the clock. So each session pairs its reference with the monotonic clock as it starts, and every event's time is placed on the monotonic clock, where the owners TCPIP names are looked up, and from there on the system clock as it reads when the event is decoded. A flow or process event carries both (`Timestamp`); a DNS answer carries only the monotonic one, since nothing shows or stores the date of one. The collector orders events, matches a process to what it did and waits for the start of a new one by the monotonic time alone, so what the clock is set by, forwards or backwards, moves neither an event's order nor its owner. The time by the system clock is the date flows and processes are shown and stored with, and the dates given before and after a step differ by it. Nothing is matched by those dates: a DNS answer is matched to the question a program asked, and an event to its socket, by the monotonic time too.

Needs Administrator (or Performance Log Users for ETW). Each collector names its ETW sessions after its own process and run, `netmetrics-<pid>-<process creation time>-<run>-{kernel,dns,process,tcpip}`, so several collectors run at once, in one process or in several, with nothing to configure, up to the number of sessions Windows allows. Windows lets eight sessions enable one provider, so a collector beyond the eighth session that enables Microsoft-Windows-TCPIP (other tools count too) runs without the TCPIP source, as below. An ETW session outlives a process that exits without stopping it. A collector that starts stops the sessions of this naming scheme whose owning process has exited: the process identifier is no longer in use, or it now belongs to a process created at another time. It does so after its own kernel session has started, or before one more attempt when a start fails because the system has no session slot left (`ERROR_NO_SYSTEM_RESOURCES`). A session whose owner cannot be shown to have exited is left running, and so is every session with another name, the `netmetrics`, `netmetrics-dns` and `netmetrics-process-<hash>` sessions of earlier versions among them: stop those with `logman stop <name> -ets`, or restart.

While kernel ETW cannot start, the backend polls the IP Helper tables, and it tries ETW again every 60 seconds. When ETW starts, the first poll of the owner tables closes each connection the fallback announced that is no longer established: one that ended after the fallback's last poll and before the session started was seen by neither. A session that is lost mid-run restarts the backend, and a connection that ends during that restart is not closed this way.

WinDivert is a third-party kernel driver, and it is off until the application calls `windivert::enable(package_directory)`; `windivert::disable()` turns it off again. Anti-cheat software can treat a loaded packet-capture driver as an integrity violation, so while WinDivert is off nothing is downloaded, loaded or run for it, and `dns_divert::start` refuses DNS that bypasses the stub where WinDivert would send it there. Only that divert uses WinDivert: the collector takes flow owners from ETW and the socket tables whatever the switch says, so the best attribution needs Windows 11 24H2 or Windows Server 2025, where the TCPIP session above runs. The divert asks the socket table, for each packet of outbound DNS it captures, whether this process sent it. Closing the handles does not unload the driver; WinDivert leaves it loaded until the next reboot or `sc stop WinDivert`.

The library chooses no directory of its own. The official DLL and signed driver are written to, and loaded from, the `2.2.2-A` subdirectory of the `package_directory` the application names, and a package already there is used instead of downloaded. The path must be absolute and start with a drive letter (`C:\..` or `\\?\C:\..`), or `enable` returns an error and changes nothing: a network share (`\\server\share\..`, `\\?\UNC\..`), the device namespace (`\\.\..`) and a verbatim path without a drive letter are refused, because a share's server could give the hash check one file and the loader another. Only the form of the path is checked, so do not name a drive letter that is mapped to a share. Write the path with backslashes: `enable` also refuses one that holds a `/` or a NUL, which the DLL could not be loaded from. Name a directory that only administrators can write to: code is loaded from it into a privileged process. Both files are checked against pinned hashes before each load and held open against replacement while loaded, but the library does not check the directory's permissions.

The package is downloaded by the first `dns_divert::start` that finds none in that directory, and a start whose download fails returns the error: nothing tries again until the next start.

On Windows the collector checks TCP and UDP activity independently at the
configured polling interval (one second by default). Once the TCPIP self-test
passes, an inactive protocol with no pending work can skip reads for up to
five seconds, or the configured interval if longer. Startup, a change in
TCPIP availability, lost kernel or TCPIP events and dropped lifecycle events
trigger a read of both tables. Failed reads retry at the normal cadence. A
table names the sockets of events timed up to 250 ms past the next check, by when
that check's read is published. A check that skips a read, no event of the
protocol having come since the last one, extends the table it has by as much, so
the first event after a quiet spell finds its owner. A failed read extends nothing.

Socket-table lookups share one snapshot of each protocol's tables, read at most every
250 ms. On Windows they can answer from the collector's last successful owner-module
read if both address families were read and the scan started at or after the requested
time. It decodes those rows on demand and keeps the original scan time. TCP reads also refresh the active connection count.
`attribution_stats()` reports collector reads in `tcp_owner_polls` and
`udp_owner_polls`, imports from the native buffers in `owner_snapshot_reuses`, and the
tables read for lookups in `socket_table_scans`.

Historical endpoint ownership uses one bounded tracker for both TCP and UDP. A
[`ClientSocket`](#who-sent-a-request) lookup reads it. On Windows it takes what is recorded
as it begins, which is provisional, and requests delivery when the reader is behind. As it
finishes it waits for the reader to catch up, for up to 1,250 ms after the request on
Windows and 50 ms elsewhere. Without a reader it uses the socket tables.

Windows publishes UDP binds and closes and outgoing TCP connects after the TCPIP
self-test passes. TCP accepts still identify the server in the flow cache. The
TCP history records the client side only. A `TcpConnection` reuses a
confirmed PID across the requests on one accepted stream when both ends match. A new
accept has its own cache even if it reuses all the same addresses and ports.

The TCPIP session uses a [shared ETW buffer](https://learn.microsoft.com/windows/win32/etw/logging-mode-constants).
The flusher groups requests over 5 ms, writes a private marker into that session,
then asks ETW to deliver the buffer. Only a matching marker received by the
consumer with unchanged session loss counters advances the history through the
instant just before the write. If no marker confirms the query by its deadline,
the lookup uses the best record available or returns `Behind` on a miss. A
deadline alone never populates the connection cache. Loss invalidates history
and cached owners. Stopping the session withdraws the feed. Under heavy load,
monitor ETW event and buffer loss as well as the flushes, failures, marker
latency, lookup timeouts and TCP cache hits in `attribution_stats()`. Its `client_*`
counts say how client lookups ended: what the record said, and what the tables did for
those it did not name.

Linux supplies eBPF owner
records from the connect, accept and send entry probes (plus byte records as extra
history), and macOS supplies PKTAP packet PIDs. Linux needs an object that emits owner
records and both send probes attached; otherwise ownership reports `Unavailable`. Events without a PID
never replace a known owner. Native event timestamps
preserve ownership across delayed delivery and port reuse. History retains up to
four owner changes per endpoint, for 120 seconds since its last event or a lookup that
named an owner, with an 8,192-endpoint bound. Repeated I/O on one socket does not consume
extra slots. Each Windows connect or bind gets its own slot. A Windows UDP bind holds
its endpoint until its own close, beside the other sockets that share the port; while
those are of different processes, a lookup trusts none of them. Lookup never backdates a socket-table snapshot. On Linux a TCP
endpoint's history begins when it connects or is accepted and a UDP endpoint's at its
first send, and ends when that socket closes. A close ends only its own socket's
claim, found by its cookie or, without one, by its owner, since the kernel frees a port
before it reports the close and the port's next socket can be recorded first. Without
cookies, one process's next socket on the port cannot be told from the one that closed,
so that close can end the next socket's claim. I/O reported after a socket's close, which
its cookie names, does not reopen its claim. After
the newest claim ends, a lookup finds no owner until the next one is recorded, even
when another socket shares the port, except for the Windows UDP binds above. A Linux lookup
waits until the eBPF ring holds nothing the reader has not taken, however slow the reader
is to wake; macOS treats a reader idle for 1 ms after the query as caught up.
On macOS history begins at the first packet, which for TCP is the SYN. Traffic
not observed by the source cannot establish an owner. Snapshot-only modes record
nothing.

### Linux

The Aya loader attaches `inet_sock_set_state`, TCP/UDP send/recv probes, `skb_consume_udp`, `tcp_connect`, `inet_csk_accept` and `udp_destroy_sock`. Records carry the `NMT1` magic and a version. The loader accepts version 5 only, the one the object writes: a record of another version is dropped, and the first one is reported as a `DecodeError` degradation. A flow record ends with the socket cookie and a flags byte. A collector in a container or WSL names processes by its own PID namespace; a process outside it has no PID there, and its flow is reported with the owner `Unknown(OutsideNamespace)` until a process inside names it. The kernel assigns a socket's cookie only when asked, so BTF tracing programs ask: when a TCP socket first changes state and at a UDP socket's first send (Linux 5.12; the UDP ones need an architecture with BPF trampolines). A connection is attributed when it is made, to the process that connected or accepted it, not at its first byte. The programs record a socket's owner again every 10 seconds while it is used, which keeps endpoint ownership current; the collector is told an owner only when it changes, and once more after the connection opens.

Process starts are read from `/proc` the first time a PID uses the network. After that the `sched_process_exec` and `sched_process_exit` tracepoints keep the process current: an exec replaces its identity and an exit stops it at once. An exec record names the program's file (mount namespace, device and inode) and the path exec was given. The path read from `/proc` for a program is kept, keyed by its file and the absolute path exec was given, so the next process that runs it by that path is named without reading `/proc`; a hard link of the same file is another path, and is read again. An exit record carries the name and start time, so a process that used the network and exited before `/proc` was read is still reported: by the path of its program when that path is known, or when exec was given an absolute path that still names the same file in the loader's mount namespace, and otherwise by name alone. A process whose PID another has taken by the time `/proc` is read, while its exit record is still to be read, is named from its exec record the same way, not for that later process, which is read once the exit record has been. Without kernel BTF the exec record carries no path. Without the exit tracepoint, exits are found by checking `/proc` every second. `/proc` is also checked when eBPF takes over from the fallback, and after the ring lost records or the collector's queue had no room for a lifecycle event, either of which may have been an exit: a process gone, or whose PID a later process holds, is stopped. An exit record of a later process with the PID stops the one known under it too, since that one's exit was lost. A start the queue had no room for is read again at the process's next record, and a stop at the next check of `/proc`. A process is the same one while its start in clock ticks since boot is (`proc_pid_stat(5)`), so setting the wall clock, which moves the start time `/proc` gives, reports no process again. An unconnected UDP socket names its remote end per datagram: a send by the address in its `msghdr`, and a receive by the sender in the datagram's own IP and UDP headers, read where `skb_consume_udp` sees them. UDP destroy becomes `LocalEndpointClosed` so every flow on that bind drains.

DNS: an AF_PACKET sniffer reads port 53, over UDP and TCP and in both directions, and maps the socket that sent a query to a PID via `/proc` (needs `CAP_NET_RAW`). It sees a query leave for any resolver, not only for a stub on loopback. Only a packet this host sent names its sender. Every lookup is recorded for `Owners::asker` when it is sent and again when it is answered, whatever the response code, so who asked is known of a failed lookup too. An answer with addresses is published, and names who asked (`DnsResolvedWithMetadata::attribution`) as an `Owner`, the process that had the sender's PID then. A query a system resolver sends for whichever process asked it (`is_system_resolver` says which programs are one) names no process: its asker is `Unknown(ViaSystemResolver)`. An answer whose asker is unknown, for that or any reason, is for the consumer to use as a system-wide fallback. DNS the host encrypts (DoT, DoH, DoQ) cannot be read from packets.

Build `crates/netmetrics-linux/ebpf/netmetrics.bpf.c` with `ebpf/build.sh` on a Linux host (Clang, bpftool, kernel BTF). Install `netmetrics.bpf.o` at `/usr/lib/netmetrics/`, beside the daemon, or set `NETMETRICS_BPF_OBJECT`. Loading needs `CAP_BPF` (and kernel-dependent companions) or `CAP_SYS_ADMIN`.

When eBPF cannot start, the backend reports why and `SnapshotOnly` once, and polls `/proc/net` and the processes that own its sockets: connections are listed without byte counts, and endpoint ownership is `Unavailable`. An announcement, close, start or stop the collector's queue had no room for is made at the next poll, and a process is told apart by its start in clock ticks, as above. It tries eBPF again every 60 seconds, and a retry costs a file check unless the start could end differently. The object is looked for again each time, so one installed or replaced later is used. An object whose load failed is loaded again only when that failure can pass, a lack of memory or a verification a signal interrupted (`ENOMEM`, `EAGAIN` in `bpf(2)`), or once the file has changed; any other failure, such as a missing privilege, a verifier rejection, a kernel without BTF or missing kernel functions, repeats for as long as the object and the kernel stay the same. eBPF takes over what the fallback listed: a connection the fallback announced is not announced again, one that ended while they switched is closed, the others close as eBPF closes any connection, and the processes the fallback reported stay tracked until they exit. Once started, eBPF runs until the collector stops. The DNS sniffer runs throughout.

### macOS

If `NETMETRICS_PKTAP_INTERFACE` names a safe PKTAP interface (`pktap`, `pktap0`, …), the backend creates it if missing and sets it to tap Ethernet, FireWire, "other" (tunnels) and loopback interfaces: macOS's default set plus lo0, so local DNS traffic shows its owner. It reads the interface through BPF with `BIOCSWANTPKTAP` set, attributes packets with PKTAP PIDs, and reads DNS from port 53 over UDP and TCP. TCP close uses the live socket table (Listen and TIME_WAIT ignored) after a 2s grace; UDP uses bind disappearance, with a 5-minute idle last resort. A flow's cookie is its socket's flow ID from the PKTAP header (`pth_flowid`), a random number the kernel allocates per socket. Packets the host receives through the kernel's own stack do not carry it, so a flow first seen inbound has no cookie until it sends.

Every packet names its process, so a process is known from its first packet. The executable path (`proc_pidpath`) and the start time are read once; a kqueue with `EVFILT_PROC` then reports the process's exec and its exit as they happen. A process that has already exited when its packet is read is still reported, by the name the packet carried and without a path. A start the collector's queue had no room for is reported at the process's next packet, and a stop when the socket table is next read.

DNS lookups are recorded and answers published as on Linux. mDNSResponder sends each lookup on a socket delegated to the application that asked, and PKTAP names both, so the application is the asker and mDNSResponder the resolver it went through. A lookup mDNSResponder sends without delegating its socket is put down to mDNSResponder.

Without the env var, the backend emits `SnapshotOnly` and walks the TCP socket table. It has no socket token there, and derives a cookie from the tuple, the PID and the first observation. Each process the table lists holding a connection is reported before the connection is, with its start time, path and the kernel's short name for it (`pbi_comm` from `proc_pidinfo`), and watched for its exit as under capture. An announcement or close the collector's queue had no room for is made at the next walk. DNS requires PKTAP. With the env var, the backend falls back to the same walk whenever PKTAP cannot start or its read fails, and tries PKTAP again every 60 seconds. Flows pass from one source to the other, so a switch announces no flow twice: a TCP flow closes once the table stops listing it, and a UDP flow capture saw stays open while its socket is bound. A process first seen in the walk is named the same way, and endpoint ownership is `Unavailable` until PKTAP is back. Access to `/dev/bpf*` needs root or a packet-capture entitlement. A Network Extension is the planned successor for sandboxed deployments.

## Public API

```rust,no_run
use netmetrics::{Collector, FlowConsumer, FlowEvent};

struct Printer;

impl FlowConsumer for Printer {
    fn on_batch(&mut self, events: &mut Vec<FlowEvent>) {
        println!("received {} events", events.len());
        for event in events.drain(..) {
            println!("{event:?}");
        }
    }
}

let mut collector = Collector::builder().build()?;
collector.start(Box::new(Printer))?;
std::thread::sleep(std::time::Duration::from_secs(10));
collector.stop()?;
# Ok::<(), netmetrics::MetricsError>(())
```

`FlowConsumer::on_batch` is handed each batch in the collector's own buffer: drain it to take the events without cloning them. The collector drops whatever is left in it afterwards. A whole batch can be written with one downstream lock or transaction; `antiwire-flow` wraps the collector in a Tokio channel.

The builder captures DNS by default. `dns_hints(false)` turns that off, for a consumer that wants byte counts only: no DNS-Client ETW session on Windows, no DNS capture socket on Linux, so the collector needs no `CAP_NET_RAW`, and no DNS decoding on macOS. An exited process stays known for a quarter of an hour, so its events that arrive late are still attributed to it, and to it rather than a later process with its PID.

Other entry points:

- `active_connection_count()` — from the OS tables, no collector required
- `windivert::enable(package_directory)` / `windivert::disable()` — the opt-in for WinDivert, off by default, and the directory its package is kept under; see [Windows](#windows). `windivert::is_enabled()` reads the switch. All three exist only on Windows. On a Windows architecture WinDivert has no driver for, the switch changes nothing, though `is_enabled()` still reports it: `windivert::is_supported()` says, on every platform, whether this build can use WinDivert. `dns_divert::start` redirects only while both are true
- On Windows, `dns_divert::DohBlock::replace` installs TCP and UDP filters for a
  caller-supplied list of DNS-over-HTTPS addresses and port. The only permit in this
  dynamic WFP sublayer matches the current executable path. Call `repair` periodically
  to replace missing filters. Dropping the block or exiting removes the session.
- `dns_divert::start(state_directory, redirect_v6, report)` — sends DNS that bypasses a local stub on port 53 back to it, and blocks port 853, until dropped. Set `redirect_v6` only when the stub serves `[::1]:53`. Port 853 blocks and the Windows blocking mode still apply to both families. `state_directory` is where the divert keeps what a later process needs to finish removing a divert this one leaves behind, and `dns_divert::clear_leftover(state_directory)` is that removal; the library chooses no directory and reads no environment variable for one. Only macOS keeps anything there: the token of its `pfctl -E` reference, in the file `pf-enable-token`, so that a process that ends without dropping its divert does not leave pf enabled for good. The path must be absolute on every platform, or both return an error (`clear_leftover` still removes the rules). The directory must exist, or nothing is recorded there: it is not created. Name one that only root can write to. Windows sends that DNS to the stub only with WinDivert turned on, because redirecting a connection there needs a kernel driver. Without WinDivert, on any architecture, it refuses the traffic with filters in the Windows Filtering Platform: outbound TCP and UDP to ports 53 and 853 is blocked, loopback excepted, for every program but this process and `svchost.exe`, which hosts the system resolver. A program that names its own resolver then fails to resolve. The filters live in a dynamic session, so Windows deletes them when the divert is dropped or the process ends, and they are checked every 5 seconds like the rules below. Each platform lets the stub's own upstream lookups through in its own way: Linux exempts only a socket marked with `dns_divert::exempt_socket` (root is diverted like any other user; the mark is `dns_divert::EXEMPT_SOCKET_MARK`), macOS exempts every process of root, and Windows exempts the process that holds the divert. `report` receives a `DivertEvent` when the divert is lost, when it is restored, and when restoring it failed. With WinDivert, the divert is lost when its packet reader stops: the handle is reopened after 1 second, then after twice as long each time that fails, once a minute at most, and a failure that cannot pass, as when WinDivert has been turned off since, is the last attempt, so the divert stays lost until it is dropped. Any root process can remove the kernel rules on Linux (an nftables table, or without `nft` a chain in the iptables `nat` and `filter` tables of each address family) and macOS (a pf anchor and a `pfctl -E` reference), so there the divert lists them every 5 seconds, compares the listing with the one taken when it installed them, and installs them again on any difference: deleted, emptied, made dormant, pf disabled, or the `com.apple/*` anchors gone from the main ruleset. A loss lasts at most that interval plus one check and one repair. Each check is one `nft list table` on Linux (four `iptables-save` listings in the iptables form) and six `pfctl` listings on macOS. A removal on Linux, when the divert is dropped or by `dns_divert::clear_leftover`, lists the rules after it and removes them again while any are listed, for at most 15 s, because a removal command killed while it waits for the xtables lock leaves DNS redirected to a stub that is gone. `clear_leftover` removes both forms, since `nft` may have been installed or removed after a previous process installed its rules.
- `PfReference::take(token_file)` (macOS) — keeps pf enabled, with a `pfctl -E` reference of the caller's own, for an application that has pf rules besides the divert's. pf enforces nothing while it is disabled, and stops when its last reference is released, so other programs that use it are left alone. The token is recorded in `token_file`, an absolute path in an existing directory only root can write to, because a reference does not end with its process: `take` releases the one an earlier process recorded there, once it holds its own. Give it another file than the divert's `pf-enable-token`. `renew()` enables pf again after another program stopped it, and says whether one had. Dropping the reference or `release()` releases it, and `keep()` leaves pf enabled for rules that outlive the process.

`FlowEvent` variants: `Opened`, `OwnerChanged`, `Finishing`, `Closed`, `Bytes`, `DnsResolvedWithMetadata`, `Degraded`, `Restored`.

A consumer can follow a flow by its `FlowKey` alone. The events of one flow come in order: one `Opened`, which names its owner as far as it is known, then `OwnerChanged` each time the collector learns a better one, `Bytes`, at most one `Finishing`, and one `Closed`. Nothing is said of a key before its flow opens or after it closes, and a new socket on the same addresses is a new flow, opened after the old one has closed. The collector tells the two apart, with the socket identity ("cookie") the platform gives where it gives one, and it alone decides who owns a flow, so a consumer takes the last owner it was told. When the collector stops, the flows still open are not closed.

`Owners` names the owner of what is not a flow, such as a query a DNS server was sent, from the record of processes the collector names its flows from. Make one, give a clone to the builder, and ask it from any thread:

```rust,no_run
use netmetrics::{Collector, Owners, Ownership};

let owners = Owners::new();
let collector = Collector::builder().owners(&owners).build()?;
// The process that has PID 1234 now, once the collector runs.
let owner = owners.at(Ownership::Resolved(1234), std::time::Instant::now());
# Ok::<(), netmetrics::MetricsError>(())
```

`at(socket, at)` gives the process a socket was of at that moment, from what `ClientSocket` (below) found to own it: the one that had the PID then, or why there is none to name. The record outlives a stop of the collector, and its processes begin empty at each start of its source.

`asker(name, sender, at, for_itself)` says which process asked a DNS question a server was sent, for a server whose clients mostly reach it through the system's resolver. `sender` is again what `ClientSocket` found, and the DNS queries the collector heard of around `at` tell who asked that sender. The `Asker` holds the process, the resolver that sent the question for it if there was one, and `by_query`: whether a query named the process. While none did, one reported late still can, so ask again a moment later; on Windows, `request_dns_event_flush()` brings the reports forward.

### Who sent a request

`ClientSocket` finds the process whose socket a request came from, for a server on this host. The record of native events names it whatever became of the socket since, and the socket tables do while it is open, so the lookup is begun before the answer is sent and finished after it:

```rust,no_run
use netmetrics::{ClientSocket, Protocol, TableUse};
use std::time::{Duration, Instant};

let server = std::net::UdpSocket::bind("127.0.0.1:0")?;
let (_, address) = server.recv_from(&mut [0; 512])?;
let asked_at = Instant::now();
let client = ClientSocket::new(Protocol::Udp, address, asked_at, asked_at + Duration::from_secs(5));
let (lookup, read) = client.owner(TableUse::Everywhere);
// Only without a record. It blocks, and has to see the client's socket.
if let Some(read) = read {
    read.run();
}
server.send_to(b"answer", address)?;
// Blocks too. Do it where that holds nothing up.
let owner = lookup.finish();
# Ok::<(), std::io::Error>(())
```

`owner` never blocks. `TableUse::WhereCheap` leaves the tables unread off Windows, where a read walks every process's open files. A client whose DNS the divert sent to the server is looked up by its own address, not the one the divert gave it. For a request that came over TCP, give the lookup the accepted connection's `TcpConnection` with `on_connection`: an owner found once then names the connection's later requests at once.

### What a connection was opened to

A flow has an address, and the DNS answers its process was given say which name the address stood for. Naming is best effort, and the consumer says what to name: it records the answers, those of `DnsResolvedWithMetadata` events and any its own DNS server gives, and asks for the flows it wants named:

```rust,no_run
use netmetrics::{DnsHints, HintedName, Owners};
# fn example(owners: &Owners, client: &netmetrics::Owner, flow: &netmetrics::FlowMeta, remote: std::net::IpAddr) {
let mut hints = DnsHints::new();
let now = std::time::Instant::now();
let program = Some("/usr/bin/curl");
hints.record(client, program, "example.com", &[remote], now, 60_000);
let opener = owners.opener(&flow.owner, program, flow.opened);
if let HintedName::Process(name) = hints.name(&opener, remote) {
    println!("the process asked for {name} and connected to it");
}
# }
```

A connection is judged as of its opening, however late it is asked about, so a name does not change because its answer has expired since. An answer names the connections of the process it was given to, then those of other processes of the same `program`, and one given to nobody known names any connection (`Shared`), which is a guess. An answer is kept for half an hour after its TTL, since programs reuse addresses from caches of their own (`RetainedProcess`, `RetainedProgram`). A process that was given several names for the address is told by the one it asked for just before connecting (`Likeliest`), and otherwise not at all (`Ambiguous`). Answers an earlier process with the same PID was given do not count. A TTL also runs while the host sleeps, and setting the clock does not move it.

## Accounting limits

- Windows ETW and Linux probes count stack-level bytes; PKTAP counts captured IP lengths. Retransmission treatment can differ.
- On Linux, received bytes are the bytes an application takes off its socket, counted once however it reads them. A `MSG_PEEK` read is not counted, since the read that takes the data is. A TCP read that waits for more data, zero-copy receive and `TCP_QUICKACK` are counted by how far the socket's reader advanced, not by the length the kernel reports for each call, which repeats bytes. Two limits remain. A TCP connection established before the collector started has its first read counted by that length. And a UDP datagram longer than the buffer it is read into counts as the bytes copied, not as its length on the wire.
- Every source reports what it loses as `DegradeReason::BufferOverflow`, and those bytes are not counted: records the Linux eBPF ring had no room for, events a Windows ETW session did not record or deliver (`EventsLost` and `RealTimeBuffersLost`, read every second for each session; a lost buffer counts as one event, so the number is the least that was lost), and packets the macOS capture buffer dropped. A lost close or disconnect leaves its flow open until it has been idle too long (below). On Linux it also counts the DNS packets the capture read and had no room to queue, reported once at first and then at most once a second; those leave no DNS hints, and their bytes are counted as usual.
- macOS reads packets through a BPF device, whose buffer the kernel cuts an oversized packet to fit. The backend asks for a 4 MiB buffer (and takes no less than 128 KiB), so every IP packet is captured whole, including the 16 KiB segments of loopback. The kernel keeps two such buffers and drops packets that arrive while both are full, which a burst faster than the reader can still cause; those packets are reported as `DegradeReason::BufferOverflow`, and their bytes are not counted. A read from the device whose bytes stop being whole records is counted up to there and the rest of it is dropped; the first such read of a capture is reported as `DegradeReason::DecodeError` (`pktap-bpf`). To keep reading, the capture thread leaves the listing of sockets, which it needs to close flows, to a thread of its own.
- Socket cookies only contradict when both sides share a `CookieSource`. An absent cookie never splits a flow.
- A socket-table row opens a flow only for an established connection, `ESTABLISHED` or `CLOSE-WAIT` (`TcpState::is_established`), and `active_connection_count()` counts by the same rule. That holds on every platform: the first Windows TCP poll and the IP Helper fallback, the Linux eBPF start, procfs fallback and reconciliation, and the macOS socket-table fallback. So a connection that is still being set up, or that finished before the collector started, is not opened, and a fallback closes a connection when this end sends its FIN rather than when its time-wait row expires. A connection whose application shut down only its sending side is not established either: Windows lists it exactly like one the application has closed, so no platform could count it and stay in step with the others.
- Live capture follows the same rule and still keeps every byte. Linux eBPF and macOS PKTAP open a TCP flow when its connection becomes established, and report `FlowEvent::Finishing` when it stops being so, which is when this end sends its FIN. A finishing flow is no longer an active connection, but it stays open for the bytes that still follow, as after `shutdown(SHUT_WR)`, and `FlowEvent::Closed` ends it when its socket closes. Windows reports no `Finishing`: its ETW source ends a flow with the disconnect event.
- On macOS the packets of a TCP handshake are held until the connection is established and counted on its flow then. A connection attempt that is refused or never answered is not a flow and its packets are not counted, as on Linux and Windows, whose byte counts never include a handshake.
- Two cases still leave a flow open while `active_connection_count()` does not count its connection. A connection that was already half-closed when the collector started is opened, without `Finishing`, by the first bytes it carries. And macOS learns that an application shut down its sending side from the FIN it sends, which follows the data still queued.
- On Windows, TCP polls after the first only attach a socket cookie and do not open a new flow. Time-wait and the other closing states stay in the owner map. On Linux, a `/proc/net/tcp` row a process holds names its owner in socket-table lookups whatever its state, a connection still being set up included; a time-wait row, or a handshake a listener has not completed, names none.
- UDP has no kernel disconnect event in the TCP/IP provider this collector enables (send and receive only). A UDP flow closes when a UDP-table poll, at least 250 ms after the one before, sees its bind disappear. Where TCPIP is read, it also closes two seconds after TCPIP reports the close of the last socket its process had bound to the address, which is how a socket opened and closed between two polls ends its flows. Without TCPIP such a flow stays open until it has been idle too long. On the IP Helper fallback, a UDP exchange that starts and ends between polls is not recorded.
- A flow nothing is heard of for 30 minutes is closed, on every platform, because its close may have been lost. A TCP connection may be quiet for longer, so it is closed only when the socket table no longer lists it, read on a thread of its own, and is asked for again after another 30 minutes. A UDP socket that carries something after that opens a new flow.
- Processes that share a UDP port (`SO_REUSEADDR`), as those that listen for mDNS or SSDP do, each have a flow of their own on the same addresses. The first process's flow has a `FlowKey::sharer` of zero, and each other's has its PID there. A datagram sent to a group is counted once for each process that was given a copy. Processes that use one socket, which its cookie says, share its flow. A datagram whose event names no process, or the Windows System process, is counted on the first flow.
- DNS answers served by the local stub are recorded against the querying process, including answers taken from the stub cache. DNS-Client ETW still covers lookups that never reach the stub. The daemon's own upstream queries are not used as the client's name. On Windows, a lookup an application sends to a resolver itself, without the system DNS client, is not seen; Linux and macOS read the packets, so they report it and name its sender. On Linux, a query to `systemd-resolved` attributes to the app; the upstream query to a public resolver is `Unknown(ViaSystemResolver)`, with resolved as its resolver.
- Procfs / IP Helper / macOS snapshot fallbacks can miss short-lived flows and do not invent per-flow byte totals.
- Capacity uses deterministic LRU eviction and reports counts via `DegradeReason::CapacityExceeded`.
- The ingress queue is bounded. Byte bursts cannot displace a small lifecycle reserve. Byte counts that find the queue full are merged by flow, for up to 4,096 flows at once, so a burst loses none of them; any other overflow is counted, not blocked in native callbacks. Lifecycle events it had no room for (openings, closes, owner keys and UDP binds, process starts and stops, reports) are also counted apart, in `attribution_stats().lifecycle_events_lost`. A backend's `SnapshotOnly` and the `Restored` that ends it are not lost that way: the backend's own thread waits for room for them, since the consumer keeps the mode each sets.

## Example and tests

```bash
cargo run -p netmetrics --example basic
```

From this workspace:

```bash
cargo fmt
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

Linux cross-check from Windows:

```bash
cargo clippy -p netmetrics-linux --target x86_64-unknown-linux-gnu --all-targets --all-features -- -D warnings -A clippy::collapsible_if
```

Elevated Windows tests are `#[ignore]`d (kernel ETW). See `crates/netmetrics/tests/native_windows.rs`. The integration tests that start a collector need the `test-support` feature, which `--all-features` turns on: it holds the settings, the restart counter, and the hold journal (how each held flow was released, which the attribution harness prints under a flow it scored badly) only these tests use. Linux live/eBPF coverage is the `antiwire-rs` Docker image (`docker/linux-test.Dockerfile`).

## License

netmet is distributed under the [MIT License](LICENSE). The eBPF programs in
`crates/netmetrics-linux/ebpf` are the exception: they are licensed
`GPL-2.0-only OR BSD-2-Clause`, as their SPDX headers state, because the kernel requires a
GPL-compatible license for the helpers they call.
