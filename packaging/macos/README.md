# macOS package

`antiwire-<version>-macos-aarch64.tar.gz` and `Antiwire-<version>-macos-aarch64.pkg` hold
the same directory, built by `scripts/package-archive.sh` (from `release.yml` and
`packages.yml`). The `.pkg` is the installer: `scripts/package-macos-pkg.sh` wraps the
directory, and opening it runs the directory's `install.sh` for you.

```text
Antiwire.app
Daemon/antiwire-daemon
Daemon/com.antiwire.daemon.plist
install.sh
uninstall.sh
```

## Install

Open the `.pkg` and follow the installer. It is not signed with an Apple Developer ID, so
macOS refuses the first double-click: allow it under System Settings → Privacy & Security →
Open Anyway, then open it again. Or install it from a terminal:

```bash
sudo installer -pkg Antiwire-<version>-macos-aarch64.pkg -target /
```

From the tarball, run the script yourself:

```bash
chmod +x install.sh uninstall.sh
./install.sh
```

Either way, this copies the app to `/Applications`, installs the daemon to
`/usr/local/libexec/antiwire/antiwire-daemon`, and loads `com.antiwire.daemon` via launchd
with `--data-dir /var/lib/antiwire` (same default the release daemon uses on Unix). Every
version runs from that path, so macOS does not take an update for another program. Updates run
their helper from a second copy, in `/usr/local/libexec/antiwire/versions/<version>/daemon/`.
The version comes from `Antiwire.app`'s `Info.plist`, and is recorded in
`/var/lib/antiwire/install-state.json`.

If `install.sh` fails, it puts the installed version back and starts it again. It does not run
while Antiwire installs an update itself. If an update stopped halfway and the daemon no longer
starts to finish it, replace it from the tarball:

```bash
./install.sh --replace-interrupted-update
```

## Updates

Antiwire installs updates only when you click Install in the app's footer. The
daemon downloads the signed release, then a short-lived helper:

1. unloads the launchd job (`launchctl bootout`), so `KeepAlive` cannot restart the
   old daemon;
2. backs up the database;
3. puts the new daemon in the place of the old one, which it keeps beside it, and loads the
   job again;
4. keeps the new version once its daemon serves the app and the same process is still
   running 15 seconds later, and otherwise restores the database and the previous version;
5. replaces `/Applications/Antiwire.app` with the new bundle, and goes back to the previous
   version if that fails. The app you installed the
   update from restarts itself; otherwise the app offers a **Restart Antiwire** button;
6. removes the previous version's tree.

Its log is `/var/lib/antiwire/update.log`.

Only root and members of the `antiwire` group can use the daemon. `install.sh`
creates the group and adds the account that ran it. To add another account:

```bash
sudo dseditgroup -o edit -a USERNAME -t user antiwire
```

## Build locally

From the repo root:

```bash
cargo build --release -p antiwire-daemon
# (from src/antiwire-rs)

bun install && bun run package:dir
# (from src/antiwire-client; the app is dist/mac*/Antiwire.app)
```
