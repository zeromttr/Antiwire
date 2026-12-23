# Third-party licenses

Antiwire is MIT licensed (see [LICENSE](LICENSE)). It uses the third-party projects, data, and
runtime components listed below, each under its own license. This file lists **direct**
dependencies only; each package's transitive dependencies carry their own licenses, which are
recorded in `Cargo.lock`, `bun.lock`, and the packages' own metadata.

Versions are those locked at the time of writing. Where a project offers a choice of licenses
(for example `MIT OR Apache-2.0`), Antiwire uses it under either.

## License texts

| License | Text |
| --- | --- |
| MIT | https://opensource.org/license/mit |
| Apache-2.0 | https://www.apache.org/licenses/LICENSE-2.0 |
| BSD-3-Clause | https://opensource.org/license/bsd-3-clause |
| ISC | https://opensource.org/license/isc-license-txt |
| Zlib | https://opensource.org/license/zlib |
| Unlicense | https://unlicense.org/ |
| MPL-2.0 | https://www.mozilla.org/en-US/MPL/2.0/ |
| LGPL-3.0 | https://www.gnu.org/licenses/lgpl-3.0.html |
| GPL-3.0 | https://www.gnu.org/licenses/gpl-3.0.html |
| SIL OFL 1.1 | https://openfontlicense.org/ |
| CC0 1.0 | https://creativecommons.org/publicdomain/zero/1.0/ |
| CC BY-NC 4.0 | https://creativecommons.org/licenses/by-nc/4.0/ |

## Runtime components

These are not compiled into Antiwire. They are downloaded at runtime or installed by the user.

| Component | Used for | How it is obtained | License |
| --- | --- | --- | --- |
| [WinDivert](https://reqrypt.org/windivert.html) 2.2.2 | Windows DNS diversion, when the user turns it on | Official signed package downloaded from reqrypt.org and loaded dynamically, only once the user turns WinDivert on; not statically linked | LGPL-3.0 |
| [Npcap](https://npcap.com/) | Windows packet capture | Installed by the user | [Npcap License](https://github.com/nmap/npcap/blob/master/LICENSE) |
| [libpcap](https://www.tcpdump.org/) | Linux and macOS packet capture | System library | BSD-3-Clause |
| WebView2 Loader | Windows desktop UI | Microsoft redistributable shipped by the installer | [Microsoft WebView2 terms](https://developer.microsoft.com/microsoft-edge/webview2/) |

## Data

| Data | Used for | How it is obtained | License |
| --- | --- | --- | --- |
| [MaxMind GeoLite2 City](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) | GeoIP lookup | Downloaded at runtime | [GeoLite2 EULA](https://www.maxmind.com/en/geolite2/eula) |
| [ipverse/country-ip-blocks](https://github.com/ipverse/country-ip-blocks) | Country firewall rules | Bundled in the client | CC0 1.0 |
| IEEE OUI registry | MAC vendor lookup | Bundled in the daemon | [IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/) terms |
| [HaGeZi DNS blocklists](https://github.com/hagezi/dns-blocklists) | Optional blocklists; abused-TLD list bundled as `data/hagezi-abused-tlds.txt` | Downloaded at runtime / bundled | GPL-3.0 |
| [StevenBlack/hosts](https://github.com/StevenBlack/hosts) | Optional blocklist | Downloaded at runtime | MIT |
| [1Hosts](https://github.com/badmojr/1Hosts) | Optional blocklist | Downloaded at runtime | MPL-2.0 |
| [URLhaus via malware-filter](https://gitlab.com/malware-filter/urlhaus-filter) | Optional blocklist | Downloaded at runtime | CC0 1.0 / MIT |
| [Phishing Army](https://phishing.army/) | Optional blocklist | Downloaded at runtime | CC BY-NC 4.0 (non-commercial use) |
| [someonewhocares.org hosts](https://someonewhocares.org/hosts/) | Optional blocklist | Downloaded at runtime | Project's own terms |

## Fonts

| Font | License |
| --- | --- |
| [IBM Plex Sans](https://github.com/IBM/plex) (via `@fontsource/ibm-plex-sans` 5.3.0) | SIL OFL 1.1 |
| [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) (via `@fontsource/jetbrains-mono` 5.3.0) | SIL OFL 1.1 |
| [Cascadia Mono](https://github.com/microsoft/cascadia-code) (used if installed; not bundled) | SIL OFL 1.1 |

## Desktop client (JavaScript)

Shipped in the application:

| Package | Version | License |
| --- | --- | --- |
| [electron](https://github.com/electron/electron) | 45.5.0 | MIT |
| [react, react-dom](https://github.com/facebook/react) | 19.3.1 | MIT |
| [react-router](https://github.com/remix-run/react-router) | 8.5.3 | MIT |
| [@radix-ui/react-alert-dialog, @radix-ui/react-dialog](https://github.com/radix-ui/primitives) | 1.2.1, 1.3.1 | MIT |
| [@tanstack/react-virtual](https://github.com/TanStack/virtual) | 3.14.28 | MIT |
| [@visx/curve, @visx/gradient, @visx/shape](https://github.com/airbnb/visx) | 4.0.0 | MIT |
| [lucide-react](https://github.com/lucide-icons/lucide) | 1.81.0 | ISC |
| [clsx](https://github.com/lukeed/clsx) | 2.1.1 | MIT |
| [@inlang/paraglide-js](https://github.com/opral/paraglide-js) | 3.2.2 | MIT |
| [@grpc/grpc-js, @grpc/proto-loader](https://github.com/grpc/grpc-node) | 1.14.7, 0.8.1 | Apache-2.0 |
| [zod](https://github.com/colinhacks/zod) | 4.6.7 | MIT |

Electron bundles Chromium and Node.js, each under its own licenses. The packaged app ships
their full texts as `LICENSES.chromium.html` and `LICENSE.electron.txt` next to the executable.

Build and development tools (not shipped):

| Package | Version | License |
| --- | --- | --- |
| [electron-builder](https://github.com/electron-userland/electron-builder) | 26.18.0 | MIT |
| [electron-vite](https://github.com/alex8088/electron-vite) | 6.0.0 | MIT |
| [@electron/fuses](https://github.com/electron/fuses) | 2.1.3 | MIT |
| [vite](https://github.com/vitejs/vite) | 8.3.8 | MIT |
| [@vitejs/plugin-react](https://github.com/vitejs/vite-plugin-react) | 6.3.0 | MIT |
| [typescript](https://github.com/microsoft/TypeScript) | 6.0.2 | Apache-2.0 |
| [eslint](https://github.com/eslint/eslint), [@eslint/js](https://github.com/eslint/eslint) | 10.15.0, 10.0.1 | MIT |
| [eslint-plugin-react-hooks](https://github.com/facebook/react) | 7.1.1 | MIT |
| [typescript-eslint](https://github.com/typescript-eslint/typescript-eslint) | 8.74.0 | MIT |
| [globals](https://github.com/sindresorhus/globals) | 17.14.0 | MIT |
| [@inlang/plugin-m-function-matcher](https://github.com/opral/inlang) | 2.4.4 | MIT |
| [@inlang/plugin-message-format](https://github.com/opral/inlang) | 4.6.2 | MIT |
| [@playwright/test](https://github.com/microsoft/playwright) | 1.65.1 | Apache-2.0 |
| [@types/node](https://github.com/DefinitelyTyped/DefinitelyTyped), [@types/react, @types/react-dom](https://github.com/DefinitelyTyped/DefinitelyTyped) | 26.6.6, 19.3.3, 19.3.0 | MIT |
| [bun-types](https://github.com/oven-sh/bun) | 1.4.5 | MIT |

## Rust crates

Direct dependencies of the daemon (`src/antiwire-rs`) and its nested `netmet-rs` and `firew-rs`
workspaces.

| Crate | Version | License |
| --- | --- | --- |
| [aes](https://github.com/RustCrypto/block-ciphers) | 0.9.4 | MIT OR Apache-2.0 |
| [ahash](https://github.com/tkaitchuck/ahash) | 0.8.17 | MIT OR Apache-2.0 |
| [anyhow](https://github.com/dtolnay/anyhow) | 1.0.105 | MIT OR Apache-2.0 |
| [arc-swap](https://github.com/vorner/arc-swap) | 1.9.5 | MIT OR Apache-2.0 |
| [async-std](https://github.com/async-rs/async-std) | 1.13.2 | Apache-2.0 OR MIT |
| [atomic-write-file](https://github.com/andreacorbellini/rust-atomic-write-file) | 0.3.1 | BSD-3-Clause |
| [aya](https://github.com/aya-rs/aya) | 0.13.1 | MIT OR Apache-2.0 |
| [bitflags](https://github.com/bitflags/bitflags) | 2.13.2 | MIT OR Apache-2.0 |
| [blocking](https://github.com/smol-rs/blocking) | 1.7.0 | Apache-2.0 OR MIT |
| [bytes](https://github.com/tokio-rs/bytes) | 1.12.2 | MIT |
| [cbc](https://github.com/RustCrypto/block-modes) | 0.2.1 | MIT OR Apache-2.0 |
| [clap](https://github.com/clap-rs/clap) | 4.6.10 | MIT OR Apache-2.0 |
| [crossbeam-queue](https://github.com/crossbeam-rs/crossbeam) | 0.3.14 | MIT OR Apache-2.0 |
| [dashmap](https://github.com/xacrimon/dashmap) | 6.2.1 | MIT |
| [data-encoding](https://github.com/ia0/data-encoding) | 2.11.1 | MIT |
| [digest-io](https://github.com/RustCrypto/utils) | 0.1.0 | MIT OR Apache-2.0 |
| [directories](https://github.com/soc/directories-rs) | 6.0.0 | MIT OR Apache-2.0 |
| [ed25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek) | 3.0.0 | BSD-3-Clause |
| [etherparse](https://github.com/JulianSchmid/etherparse) | 0.21.1 | MIT OR Apache-2.0 |
| [ferrisetw](https://github.com/n4r1b/ferrisetw) | 1.2.0 | MIT OR Apache-2.0 |
| [flate2](https://github.com/rust-lang/flate2-rs) | 1.1.11 | MIT OR Apache-2.0 |
| [futures-util](https://github.com/rust-lang/futures-rs) | 0.3.34 | MIT OR Apache-2.0 |
| [getrandom](https://github.com/rust-random/getrandom) | 0.4.4 | MIT OR Apache-2.0 |
| [hickory-proto, hickory-resolver](https://github.com/hickory-dns/hickory-dns) | 0.26.4 | MIT OR Apache-2.0 |
| [hyper-util](https://github.com/hyperium/hyper-util) | 0.1.22 | MIT |
| [ipconfig](https://github.com/liranringel/ipconfig) | 0.3.5 | MIT OR Apache-2.0 |
| [ipnet](https://github.com/krisprice/ipnet) | 2.12.3 | MIT OR Apache-2.0 |
| [iptables](https://github.com/yaa110/rust-iptables) | 0.6.0 | MIT |
| [junction](https://github.com/tesuji/junction) | 2.1.0 | MIT |
| [libc](https://github.com/rust-lang/libc) | 0.2.192 | MIT OR Apache-2.0 |
| [libloading](https://github.com/nagisa/rust_libloading) | 0.9.1 | ISC |
| [lru](https://github.com/jeromefroe/lru-rs) | 0.19.2 | MIT |
| [maxminddb](https://github.com/oschwald/maxminddb-rust) | 0.34.1 | ISC |
| [moka](https://github.com/moka-rs/moka) | 0.12.16 | (MIT OR Apache-2.0) AND Apache-2.0 |
| [nftables](https://github.com/nftables-rs/nftables-rs) | 0.6.3 | MIT OR Apache-2.0 |
| [parking_lot](https://github.com/Amanieu/parking_lot) | 0.12.5 | MIT OR Apache-2.0 |
| [pfctl](https://github.com/mullvad/pfctl-rs) | 0.7.0 | MIT OR Apache-2.0 |
| [prefix-trie](https://github.com/tiborschneider/prefix-trie) | 0.10.2 | MIT OR Apache-2.0 |
| [proptest](https://github.com/proptest-rs/proptest) (tests only) | 1.12.0 | MIT OR Apache-2.0 |
| [prost](https://github.com/tokio-rs/prost) | 0.14.6 | Apache-2.0 |
| [protoc-bin-vendored](https://github.com/stepancheg/rust-protoc-bin-vendored) (build only) | 3.3.0 | MIT |
| [psl](https://github.com/addr-rs/psl) | 2.1.283 | MIT OR Apache-2.0 |
| [quinn](https://github.com/quinn-rs/quinn) | 0.11.12 | MIT OR Apache-2.0 |
| [rcgen](https://github.com/rustls/rcgen) | 0.14.12 | MIT OR Apache-2.0 |
| [reqwest](https://github.com/seanmonstar/reqwest) | 0.12.28 | MIT OR Apache-2.0 |
| [ring](https://github.com/briansmith/ring) | 0.17.14 | Apache-2.0 AND ISC |
| [rusqlite](https://github.com/rusqlite/rusqlite) (bundles [SQLite](https://sqlite.org/copyright.html), public domain) | 0.44.0 | MIT |
| [rustix](https://github.com/bytecodealliance/rustix) | 1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| [rustls](https://github.com/rustls/rustls) | 0.23.49 | Apache-2.0 OR ISC OR MIT |
| [rustls-native-certs](https://github.com/rustls/rustls-native-certs) | 0.8.5 | Apache-2.0 OR ISC OR MIT |
| [rustls-platform-verifier](https://github.com/rustls/rustls-platform-verifier) | 0.7.1 | MIT OR Apache-2.0 |
| [semver](https://github.com/dtolnay/semver) | 1.0.28 | MIT OR Apache-2.0 |
| [serde](https://github.com/serde-rs/serde) | 1.0.230 | MIT OR Apache-2.0 |
| [serde_json](https://github.com/serde-rs/json) | 1.0.157 | MIT OR Apache-2.0 |
| [sha2](https://github.com/RustCrypto/hashes) | 0.11.3 | MIT OR Apache-2.0 |
| [smallvec](https://github.com/servo/rust-smallvec) | 1.16.7 | MIT OR Apache-2.0 |
| [smol_str](https://github.com/rust-lang/rust-analyzer) | 0.3.7 | MIT OR Apache-2.0 |
| [socket2](https://github.com/rust-lang/socket2) | 0.6.7 | MIT OR Apache-2.0 |
| [strum](https://github.com/Peternator7/strum) | 0.27.2 | MIT |
| [subtle](https://github.com/dalek-cryptography/subtle) | 2.6.1 | BSD-3-Clause |
| [sysinfo](https://github.com/GuillaumeGomez/sysinfo) | 0.38.4 | MIT |
| [tempfile](https://github.com/Stebalien/tempfile) | 3.27.0 | MIT OR Apache-2.0 |
| [thiserror](https://github.com/dtolnay/thiserror) | 2.0.21 | MIT OR Apache-2.0 |
| [time](https://github.com/time-rs/time) | 0.3.55 | MIT OR Apache-2.0 |
| [tokio, tokio-stream, tokio-util](https://github.com/tokio-rs/tokio) | 1.55.0, 1.54.2, 0.1.19, 0.7.20 | MIT |
| [tonic, tonic-prost, tonic-prost-build](https://github.com/hyperium/tonic) | 0.14.11 | MIT |
| [tower](https://github.com/tower-rs/tower) | 0.5.3 | MIT |
| [tracing, tracing-subscriber](https://github.com/tokio-rs/tracing) | 0.1.44, 0.3.24 | MIT |
| [ureq](https://github.com/algesten/ureq) | 3.6.0 | MIT OR Apache-2.0 |
| [url](https://github.com/servo/rust-url) | 2.5.9 | MIT OR Apache-2.0 |
| [webpki-roots](https://github.com/rustls/webpki-roots) | 1.0.12 | CDLA-Permissive-2.0 |
| [windows](https://github.com/microsoft/windows-rs) | 0.62.2, 0.57.0 | MIT OR Apache-2.0 |
| [windows-service](https://github.com/mullvad/windows-service-rs) | 0.8.1 | MIT OR Apache-2.0 |
| [xorf](https://github.com/ayazhafiz/xorf) | 0.13.0 | MIT |
| [zerocopy](https://github.com/google/zerocopy) | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |
| [zeroize](https://github.com/RustCrypto/utils) | 1.9.2 | Apache-2.0 OR MIT |
| [zip](https://github.com/zip-rs/zip2) | 9.10.0 | MIT |
