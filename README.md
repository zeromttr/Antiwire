<div align="center">
  <img src="icon.svg" alt="Antiwire logo" width="256" height="256" />
  <h1>Antiwire</h1>
  <p><strong>An all-in-one network monitoring and security suite, built in Rust</strong></p>

  [![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
  [![Rust](https://img.shields.io/badge/rust-1.90%2B-orange.svg)](https://www.rust-lang.org/)
  [![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)](#platform-support)
</div>

Antiwire is an open-source, cross-platform network monitoring and security suite. It shows
which applications are talking to the network and lets you decide which ones may, combining an
application firewall, DNS filtering, packet capture, local network mapping, and domain threat
lookups in one app.

The daemon, which does the monitoring and enforcement, is written in Rust. The desktop app is
built with React and Electron and talks to the daemon over gRPC.

Antiwire is at version `0.1.2` and under active development.

![Antiwire UI example](UI%20Example.png)

## Features

- Live traffic, active connections per application, and connection history.
- The processes that led to a connection and who signed them, and the script behind it, such as
  `test.mjs` run through `bun`.
- Firewall rules for domains, IP addresses, CIDR ranges, and countries, and on Windows for
  applications.
- DNS filtering with encrypted upstreams (DoH, DoT, DoQ), optional community blocklists, and
  optional blocking of newly registered domains.
- On Windows and macOS, a notification when an application is no longer signed by whoever signed
  it before, and on Windows, if you turn it on, a block on such a program until you decide.
- GeoIP lookup, local network mapping, activity analytics, and on-demand packet capture.
- Optional SIEM forwarding (Wazuh, syslog, HTTP webhook).
- Everything is stored locally, with sensitive settings encrypted.

## Platform support

| Platform | Monitoring | Firewall | Rules on applications | DNS redirection |
| --- | --- | --- | --- | --- |
| Windows x64 | ETW (falls back to IP Helper) | Windows Firewall (falls back to WFP) | Yes | WinDivert, once you turn it on. Without it, such queries can be blocked (WFP), also once you turn that on |
| Windows ARM64 | ETW (falls back to IP Helper) | Windows Firewall (falls back to WFP) | Yes | None. Such queries can be blocked (WFP), once you turn that on |
| Linux | eBPF (falls back to procfs) | nftables (falls back to iptables) | eBPF, on Linux 5.11 or later | nftables (falls back to iptables) |
| macOS | PKTAP | PF | No | PF |

On Windows, naming the app behind each connection works best on Windows 11 24H2 and
Windows Server 2025, or later: there Windows reports which process opened each connection.
Earlier versions are supported, back to Windows 10 version 2004 (build 19041), but they more
often show a connection without its app, or with the wrong one when a process ID was reused,
mostly for programs that run only briefly.

DNS redirection sends DNS queries that try to skip Antiwire's resolver back through it. On Linux
that covers every program, those running as root included; on macOS programs running as root are
not redirected.

Windows can redirect such queries only with a kernel driver, which is what WinDivert is. Without
it, Antiwire can block them with the Windows Filtering Platform, which needs no driver. The
block is off until you turn it on, in Settings under "Firewall", because it can cut a
program off: one that sends DNS straight to a resolver of its own choosing (port 53, or port 853
for DNS over TLS) gets no answer that way, and resolves only if it falls back to the system's DNS
settings. The system resolver itself and Antiwire are let through, and Windows removes the block
by itself if Antiwire stops unexpectedly. With neither WinDivert nor the block, such queries
reach the resolver they were sent to, unfiltered.

The DNS-over-HTTPS block covers known resolver addresses on TCP and UDP port 443,
including the selected provider. User-created rules still apply to the daemon.
Windows exempts the daemon executable by path. Linux with nftables requires both
a root-owned socket and the resolver's socket mark. A network capability that lets
a non-root program set a mark is insufficient on its own. The iptables fallback
and macOS exempt all root-owned sockets. Existing macOS connections tracked by
PF can continue until their state expires.

The iptables fallback is for a Linux system without `nft`. Its firewall rules cover IPv4 only:
a rule on an IPv6 address is refused there, and the blocks Antiwire builds itself, on public
DNS-over-HTTPS resolvers and on countries, leave their IPv6 addresses out and say so in the log.

nftables, iptables and PF match addresses and ports, not the program that opened a
connection. So on macOS Antiwire shows what each application does, but cannot block one, and the
app leaves those controls out. Rules on domains, addresses and countries work on every platform.

On Linux, Antiwire blocks applications with eBPF programs of its own, beside the firewall:

- They need Linux 5.11 or later, built with BTF, and control groups version 2, as current
  distributions have them. Without those Antiwire cannot block an application, and the app leaves
  the controls out once the firewall was started.
- A blocked program cannot connect, and what it already has open goes silent. It still reaches
  services on the same computer.
- A program is its executable. A block on an interpreter covers every script it runs, and a script
  cannot be blocked by itself.
- Packets that a program builds itself, through a packet socket, are not covered. That takes root
  or `CAP_NET_RAW`.
- A socket that systemd opened for a service is covered within a minute of the service's start.

A rule on an address never covers this computer's own loopback range (`127.0.0.0/8` and
`::1`), so blocking a wide range such as `0.0.0.0/0` does not cut programs off from services
on the same machine, Antiwire's resolver among them.

WinDivert is a third-party Windows driver. Antiwire uses it for DNS redirection only, and
not unless you turn it on, in Settings under "DNS & privacy". Anti-cheat software may treat the driver as an integrity
violation: a game may refuse to run, or ban the account. While it is off, Antiwire neither
downloads nor loads it, and DNS sent straight to another resolver is not redirected (the
adapters still point at Antiwire's resolver); it can be blocked instead, as above. Turning WinDivert on downloads the
driver from the WinDivert website. After you turn it off again, Windows keeps the driver loaded
until the computer restarts.

WinDivert has no ARM64 driver, so the Windows ARM64 build leaves it out entirely: it never
downloads or loads it, and its settings do not offer it.

iCloud Private Relay does not work on a Mac that runs Antiwire. macOS turns Private Relay off
for as long as an app applies its own packet filter rules
([Apple Support](https://support.apple.com/en-us/102022)), and Antiwire's firewall and DNS
redirection are PF rules. A compatibility mode is being tested: Settings → Firewall → Private Relay
compatibility, on macOS only. It is experimental and largely untested. With it on, Antiwire
loads no PF rules at all, so rules on addresses and countries, DNS-over-HTTPS blocking and DNS
redirection are off. Rules on domains and blocklists still apply to lookups made through the
system's DNS settings, and what Private Relay carries, Safari browsing for one, is not filtered.

The daemon needs Administrator or root. Without it, it still runs but cannot enforce rules or
count traffic. When it falls back to a weaker collector, the app shows a degraded state.

## Process chains

A connection always belongs to the program that made it. Its details list the processes that
started that program, each with its signer on Windows and macOS: an app opened from the desktop on
Windows shows `explorer.exe` above it. Rules, totals and charts go by the program, never by what
started it.

- A process that had ended before Antiwire could see it is missing from the chain, with those
  before it. Windows and Linux report how every program was started, so this is rare there. macOS
  is asked about a process while it runs, and hands the children of one that ended to `launchd`.
  So is Linux about programs older than Antiwire's start, or where eBPF is not available, and it
  hands them to `systemd` or another.
- On Windows, a program can start another under a parent of its choice. Take the chain for a label
  and no proof.
- At most eight processes are listed.

## Scripts

A connection of a program that runs scripts is shown under the script, module, task or package it
runs. What `go run`, `nim r`, `crystal run` and, from a single file, `dotnet run` build is shown
under its source. On Windows, so is what `zig run` builds, and what Cargo and `rust-script` build
from a single file.

| | Known |
|---|---|
| JavaScript | Node.js, Bun, Deno, Electron while an app is developed |
| Shells | PowerShell, `cmd`, Bash, `sh`, Dash, Zsh, KornShell, fish, `tcsh`, Nushell, BusyBox |
| Languages | Python, PyPy, Ruby, JRuby, Perl, PHP, Lua, R, Julia, Tcl, Dart, Swift, Haskell, Go, Nim, Zig, Crystal, Erlang, Elixir, Rust scripts |
| Java and .NET | Java, Kotlin, Groovy and Clojure scripts, C# and F# scripts |
| Automation | AutoHotkey, AutoIt, Windows Script Host, `mshta`, `regsvr32` scriptlets, `osascript` |

- The name comes from the command line, which whoever starts a program chooses. Take it for a
  label: a program can name a script that it does not run.
- Rules apply to the runtime, not to the script. Blocking Bun blocks everything run with it.
- Antiwire keeps the name and path of a script and of the programs in a chain. It does not keep
  the rest of a command line, nor code given on one: that is shown as inline code.
- On macOS, and on Linux without eBPF, the command line is read from the running process, so a
  script that ends right after it connects can be missed. There the connection shows the runtime
  alone.
- Some scripts run inside a program whose command line does not name them. An extension of Visual
  Studio Code is shown as that program, a Jupyter notebook as `ipykernel_launcher`, and a page
  served by PHP-FPM as PHP-FPM.

## Changed signers

On Windows and macOS, Antiwire checks who signed each program that uses the network, and remembers
the signer it first saw for the application. When a program of that application turns up with
another signer, without a signature, or with one that is invalid or not trusted, Antiwire notifies
you and lists the program under Alerts. There you trust the new signer, acknowledge the program and
keep expecting the earlier signer, or block it. Programs on Linux carry no signature to check.

Blocking one, whether you do it or Antiwire does, is only possible on Windows. Doing it without
asking first is off until you turn it on, in Settings under "Firewall":

- The block covers every connection of the program at that path, in both directions, even if you
  allowed the application. It stays until you lift it, even if the original program comes back.
  Antiwire lifts it by itself only if Windows did not trust the program's certificate at first and
  then finds the same file to be by the expected signer after all.
- Only certain findings lead to a block. A program that could not be checked, or whose signer may
  be the same as before, is only reported.
- Parts of Windows, Store apps, programs that run as a service, and applications you exempt are
  only reported too. You can still block them yourself, except Antiwire's own programs.
- A company that changes its name looks like another signer, so its next update is blocked until
  you trust it.
- The block is a firewall rule. It has no effect while Windows Firewall is turned off, and a
  connection that is already open may last until it closes.

What this does not catch:

- A program that was replaced before Antiwire first saw it: its signer is the one Antiwire expects.
- A malicious program by the same signer, a library or script that a good program loads, and code
  injected into a running program.
- Traffic that a program sends through another one. A block on an interpreter, in turn, covers
  everything run with it.
- A certificate that was revoked, unless the system already knows. The check fetches nothing.
- An attacker who has Administrator or root.

## Installed version: prerequisites

If you use a pre-built installer, you don't need Rust or Bun. Install these first so every
feature works.

<details>
<summary>Windows (winget)</summary>

Nothing extra is needed for the app. For packet capture, download and install
[Npcap](https://npcap.com/#download) from its website. WinDivert is optional: on x64,
Antiwire downloads it itself once you turn it on; the ARM64 build does not use it.

</details>

<details>
<summary>Windows (Chocolatey)</summary>

Nothing extra is needed for the app. For packet capture, download and install
[Npcap](https://npcap.com/#download) from its website. WinDivert is optional: on x64,
Antiwire downloads it itself once you turn it on; the ARM64 build does not use it.

</details>

<details>
<summary>Debian / Ubuntu (apt)</summary>

```bash
sudo apt-get install -y libpcap0.8 nftables iptables ipset
```

</details>

<details>
<summary>Fedora (dnf)</summary>

```bash
sudo dnf install -y libpcap nftables iptables ipset
```

</details>

<details>
<summary>macOS</summary>

macOS includes libpcap and PF. PF is off until something turns it on, so Antiwire turns it on
while its firewall or DNS redirection needs it. When Antiwire no longer does, PF goes off again
unless another program is using it.

The installer package is not signed with an Apple Developer ID, so macOS refuses to open it
on a double-click. Try once, then allow it under System Settings → Privacy & Security → Open
Anyway. Or install it from a terminal:
`sudo installer -pkg Antiwire-<version>-macos-aarch64.pkg -target /`.

</details>

## Building from source

You need [Rust 1.90+](https://rustup.rs/) with a C toolchain (the Visual Studio Build Tools on
Windows) and [Bun](https://bun.sh/). `bun install` downloads Electron itself. For packet
capture, install [Npcap](https://npcap.com/) on Windows or libpcap on Linux and macOS.

<details>
<summary>Windows (winget)</summary>

```powershell
winget install --id Rustlang.Rustup
winget install --id Oven-sh.Bun
winget install --id Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

For packet capture, download and install
[Npcap](https://npcap.com/#download) from its website.

</details>

<details>
<summary>Windows (Chocolatey)</summary>

```powershell
choco install rustup.install bun visualstudio2022-workload-vctools -y
```

For packet capture, download and install
[Npcap](https://npcap.com/#download) from its website.

</details>

<details>
<summary>Debian / Ubuntu (apt)</summary>

```bash
sudo apt-get update
sudo apt-get install -y build-essential curl wget file pkg-config libssl-dev \
  clang llvm libbpf-dev libpcap-dev nftables iptables
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
curl -fsSL https://bun.sh/install | bash
```

</details>

<details>
<summary>Fedora (dnf)</summary>

```bash
sudo dnf group install -y c-development
sudo dnf install -y curl wget file pkgconf-pkg-config openssl-devel \
  clang llvm libbpf-devel libpcap-devel nftables iptables
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
curl -fsSL https://bun.sh/install | bash
```

</details>

<details>
<summary>macOS (Homebrew)</summary>

```bash
xcode-select --install
brew install oven-sh/bun/bun libpcap
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

</details>

Start the daemon in an elevated terminal, then the app in a second terminal:

```bash
# Administrator terminal (sudo on Linux/macOS), from src/antiwire-rs
cargo run -p antiwire-daemon -- --no-service
```

```bash
# From src/antiwire-client
bun install
bun run dev
```

## Testing

```bash
# From src/antiwire-rs
cargo test --workspace
```

```bash
# From src/antiwire-client
bun test src/lib
```

Tests that change the host firewall or DNS are opt-in. See [AGENTS.md](AGENTS.md) for the
elevated test suites and the Linux Docker image.

## Packaging

- **Windows:** compile [`installer.iss`](installer.iss) with Inno Setup.
- **Linux:** `.deb` and `.rpm` packages from [`packaging/linux`](packaging/linux).
- **macOS:** see [`packaging/macos/README.md`](packaging/macos/README.md).

Each GitHub release has the installers (`.exe`, `.pkg`, `.deb`, `.rpm`), a portable archive of
the plain files for each platform (`.zip` on Windows, `.tar.gz` on macOS and Linux), and
`SHA256SUMS` for every file. Check a download with
`sha256sum --check --ignore-missing SHA256SUMS`.

Releases come in three update channels, chosen in Settings → Updates: **stable**, **beta**
(`-beta.N` and `-rc.N` versions), and **nightly** (development builds the developers publish).
Each channel also gets the releases of the more stable ones.

## Privacy and security

Your connection history, rules, and settings stay on your machine. Antiwire has no telemetry,
analytics, or crash reporting. It checks GitHub for updates, and installs one only when you
click Install.

These are the only connections Antiwire makes to the internet.

**On by default**

| What | Where to | What is sent | Why |
| --- | --- | --- | --- |
| Encrypted DNS | Cloudflare (`1.1.1.1`) by default; you can pick another provider | The domain names your computer looks up | Resolves domains privately over DNS-over-HTTPS instead of plain DNS |
| Update check (release builds) | `github.com`, which serves the files from `*.githubusercontent.com` | Nothing | Reads the signed release manifests of your update channel and the more stable ones, every 2 hours unless you pick another interval (1 to 24 hours), and again after 15 minutes when that fails. Nothing is downloaded or installed until you click Install |

**Only if you turn it on**

| What | Where to | What is sent | Why |
| --- | --- | --- | --- |
| Custom DNS resolver entered by hostname | Cloudflare (`1.1.1.1`), over encrypted DNS | The resolver's hostname | Looks up the resolver when Antiwire connects to it and has no address for it yet, the last known one has expired, or that one fails. An address that expires is not looked up until the next connection, which uses the last known address while the lookup runs. The resolver must prove its name with its certificate. Entering an IP address skips this lookup |
| WinDivert download (Windows x64 only) | `reqrypt.org` | Nothing | Downloads the official signed driver once, checks its hash, and keeps it locally. A download that fails is tried again the next time DNS redirection starts: when Antiwire starts, or when you change its DNS settings |
| Blocklists | The list's host (GitHub, jsDelivr, GitLab, or the URL you add) | Nothing | Downloads ad, tracker, and malware block lists, daily by default |
| GeoIP | `cdn.jsdelivr.net` | Nothing | Downloads a country/city database about every 90 days. Lookups then happen locally |
| Newly registered domain blocking | IANA and each domain's registry (RDAP or WHOIS) | Registered domain names (`example.com` for `www.example.com`) | Looks up when each domain was registered and blocks those younger than the age you pick (1 week to 3 months). Dates are cached for a day |
| AI domain classification | `api.typesafe.ai` (needs your API key) | Domain names | Rates unknown domains (ads, tracking, malware) to suggest block or allow |
| SIEM forwarding | The syslog server or webhook you enter | Event details (app, the script it runs and the programs that started it, its signers when they change, domain, action) | Sends events to your security tools |
| Network map | Your local network only | Local discovery traffic | Finds devices on your LAN. Runs when you click Scan, or on a schedule if you enable it |

**Only when you click**

| What | Where to | What is sent | Why |
| --- | --- | --- | --- |
| Domain lookup | IANA, the domain's registry (RDAP or WHOIS), and `crt.sh` | The domain name | Shows who registered a domain and which subdomains appear in public certificates |
| Check now (Settings → Updates) | `github.com` | Nothing | Reads the release manifests at once instead of at the next scheduled check |
| Install update | `github.com` | Nothing | Downloads the release you confirmed and checks it against the signed manifest. On Linux it also downloads the installed version's package, to roll back to if the new one fails |
| Reputation links | VirusTotal, AlienVault OTX, Talos, urlscan, URLhaus, IBM X-Force, or Google Safe Browsing | The domain name | Opens that site's report in your browser |

Turning off the DNS resolver in settings stops the DNS traffic above.

The daemon can change firewall rules and adapter DNS settings. Only run it where you understand
the effect of those changes.

## Contributing

Contributions are welcome. Open an issue to report a bug or propose a change, or send a pull
request. [Building from source](#building-from-source) and [Testing](#testing) cover what you
need to build Antiwire and run its tests.

## License

Antiwire is distributed under the [MIT License](LICENSE). Third-party software, data, and
fonts keep their own licenses; see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
