# Application filter for macOS

pf matches addresses and ports, not the program that opened a connection. This filter lets
Antiwire block applications on macOS. It is **in no release**: macOS runs it only when it is
signed with an Apple Developer ID, which needs a paid Apple Developer account. Until there is one,
it is only compiled and linted, and it has never run on a Mac. Issue #176 lists what is left to do.

| Part | What it is |
|---|---|
| `Antiwire Application Filter.app` | Carries the extension. Opening it turns the filter on; it has no window. |
| `com.antiwire.application-filter.extension` | A system extension with a [content filter](https://developer.apple.com/documentation/networkextension/content-filter-providers). macOS shows it each new connection, and it drops those of blocked programs. |
| The daemon, built with `--features application-filter` | Sends the extension the list of blocked programs, over `/var/run/antiwire-application-filter/socket`, which only root can reach. |

The code of the first two is `src/antiwire-rs/crates/antiwire-application-filter`, and the daemon's
is `antiwire-enforce/src/program_rules/macos.rs`. macOS only takes a system extension from the
application around it, which needs an entitlement and a provisioning profile for that. An
application of its own keeps both out of `Antiwire.app`.

## How it behaves

- While the filter is off, Antiwire works as without it: the app leaves the controls on
  applications out. The daemon looks for the filter again every minute, and then blocks what the
  rules say.
- Blocks end when the daemon stops or dies, unless "Persist rules offline" is on. They never
  outlast a restart of the computer without the daemon.
- Loopback is never blocked. A connection that is already open lasts until it closes.
- When the system connects for an application, as it does for Safari, a block on either of the two
  programs counts.

## Build

In [Certificates, Identifiers & Profiles](https://developer.apple.com/account/resources), create:

1. A "Developer ID Application" certificate.
2. An App ID for `com.antiwire.application-filter`, with the capabilities App Groups, Network
   Extensions and System Extension, and one for `com.antiwire.application-filter.extension`, with
   App Groups and Network Extensions.
3. A Developer ID provisioning profile for each of the two.

Then, on a Mac and from the root of the repository:

```bash
packaging/macos/application-filter/build.sh --version 0.2.0 --team ABCDE12345 \
  --identity "Developer ID Application: Name (ABCDE12345)" \
  --application-profile app.provisionprofile \
  --extension-profile extension.provisionprofile --out dist
```

Have Apple [notarize](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)
it, and attach the ticket:

```bash
ditto -c -k --keepParent "dist/Antiwire Application Filter.app" dist/filter.zip
xcrun notarytool submit dist/filter.zip --keychain-profile antiwire --wait
xcrun stapler staple "dist/Antiwire Application Filter.app"
```

## Turn it on

1. Install a daemon built with `cargo build --release -p antiwire-daemon --features application-filter`.
2. Move the application to `/Applications`, and open it as the user who is logged in.
3. Allow the extension in System Settings, and then allow it to filter the network.

`"/Applications/Antiwire Application Filter.app/Contents/MacOS/antiwire-application-filter" off`
turns it off again. From a terminal, `on` and `off` say what macOS answered.
`systemextensionsctl list` shows whether the extension is active.
