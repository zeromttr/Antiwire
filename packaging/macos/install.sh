#!/bin/bash
# Installs Antiwire.app to /Applications and registers the elevated daemon
# via launchd. Run from the unpacked macOS package directory (needs sudo).
#
#   ./install.sh [--replace-interrupted-update]
#
# The option replaces an update that stopped halfway, for when the daemon that would finish
# it no longer starts.
set -euo pipefail

if [[ $# -gt 1 || "${1:---replace-interrupted-update}" != "--replace-interrupted-update" ]]; then
  echo "usage: $0 [--replace-interrupted-update]" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "$0")" && pwd)"
APP_SRC="$ROOT/Antiwire.app"
DAEMON_SRC="$ROOT/Daemon/antiwire-daemon"
PLIST_SRC="$ROOT/Daemon/com.antiwire.daemon.plist"
LABEL="com.antiwire.daemon"
PLIST_DST="/Library/LaunchDaemons/${LABEL}.plist"
# launchd runs the daemon from one path in every version, so macOS does not take an update
# for another program. The updater runs its helper from each version's own tree.
INSTALL_ROOT="/usr/local/libexec/antiwire"
LIVE_DST="$INSTALL_ROOT/antiwire-daemon"
DATA_DIR="/var/lib/antiwire"
STATE="$DATA_DIR/install-state.json"
APP_DST="/Applications/Antiwire.app"
# Suffix of this script's copies. The updater's helper uses .new and .old for its own.
STAGED=".installing"
BOOTSTRAP_RETRY_SECONDS=10

# Loads the job, which starts the daemon (RunAtLoad). Codes 5 and 37 mean that launchd still
# removes the old job; see bootstrap_should_retry in antiwire-update.
start_daemon() {
  local output deadline=$((SECONDS + BOOTSTRAP_RETRY_SECONDS))
  # A job somebody disabled cannot be loaded.
  sudo launchctl enable "system/${LABEL}"
  until output="$(sudo launchctl bootstrap system "$PLIST_DST" 2>&1)"; do
    if ((SECONDS >= deadline)) || ! grep -Eq '^Bootstrap failed: (5|37):' <<<"$output"; then
      echo "$output" >&2
      return 1
    fi
    sleep 1
  done
}

if [[ ! -d "$APP_SRC" ]]; then
  echo "error: Antiwire.app not found next to install.sh" >&2
  exit 1
fi
if [[ ! -f "$DAEMON_SRC" || ! -f "$PLIST_SRC" ]]; then
  echo "error: Daemon payload missing under Daemon/" >&2
  exit 1
fi

# The app and the daemon are built as one release, so the bundle's version names
# the daemon's tree too.
VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP_SRC/Contents/Info.plist")"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "error: Antiwire.app has no usable version (got '$VERSION')" >&2
  exit 1
fi
DAEMON_DST="$INSTALL_ROOT/versions/$VERSION/daemon/antiwire-daemon"

# Everything is copied beside what it replaces while the old daemon still runs, so a copy
# that fails changes nothing. In the order it is replaced: the state names the new version
# only once the job does.
REPLACED=("$APP_DST" "$DAEMON_DST" "$LIVE_DST" "$PLIST_DST" "$STATE")

# Puts back what was replaced so far. A copy that is gone was moved in, where nothing was if
# there is no .old either.
restore_previous() {
  local path
  for path in "${REPLACED[@]}"; do
    if sudo test -e "$path.old"; then
      { sudo rm -rf "$path" && sudo mv "$path.old" "$path"; } ||
        echo "error: $path could not be put back; it is at $path.old" >&2
    elif ! sudo test -e "$path$STAGED"; then
      sudo rm -rf "$path" || echo "error: $path could not be removed" >&2
    fi
  done
}

# How far the install got: the old daemon was told to stop, or is being replaced.
PHASE=
# Leaves the previous install working when this one fails, and none of the copies behind.
undo_on_failure() {
  local status=$? path
  trap - EXIT
  if [[ -n "$PHASE" ]]; then
    echo "The install failed; going back to the previous version." >&2
    if [[ "$PHASE" == replacing ]]; then
      restore_previous
    fi
    if [[ -f "$PLIST_DST" ]] && ! sudo launchctl print "system/${LABEL}" >/dev/null 2>&1; then
      start_daemon || echo "error: the previous daemon could not be started again" >&2
    fi
  fi
  for path in "${REPLACED[@]}"; do
    sudo rm -rf "$path$STAGED" || true
  done
  exit "$status"
}
trap undo_on_failure EXIT

echo "Copying Antiwire $VERSION..."
sudo mkdir -p "$(dirname "$APP_DST")" "$(dirname "$DAEMON_DST")" "$DATA_DIR"
# ditto would merge into a copy an earlier run left.
sudo rm -rf "$APP_DST$STAGED"
# ditto keeps the bundle's symlinks and code signature intact.
sudo ditto "$APP_SRC" "$APP_DST$STAGED"

for path in "$DAEMON_DST" "$LIVE_DST"; do
  sudo cp "$DAEMON_SRC" "$path$STAGED"
  sudo chmod 755 "$path$STAGED"
done
sudo chown -R root:wheel "$INSTALL_ROOT"

# plutil takes the array as a single JSON argument, so a path is never split on spaces.
sudo cp "$PLIST_SRC" "$PLIST_DST$STAGED"
sudo plutil -replace ProgramArguments -json \
  "[\"$LIVE_DST\",\"--data-dir\",\"$DATA_DIR\"]" "$PLIST_DST$STAGED"
sudo chown root:wheel "$PLIST_DST$STAGED"
sudo chmod 644 "$PLIST_DST$STAGED"

# Replaces whatever the updater recorded, so an update this install interrupted is not
# resumed. The updater reads `current`.
printf '{"current":"%s","pending":null,"last_error":null}\n' "$VERSION" |
  sudo tee "$STATE$STAGED" >/dev/null

# Only root and members of this group may use the daemon: it makes its IPC socket and
# token group-owned (see IPC_CLIENT_GROUP in antiwire-proto). The group has to exist
# before the daemon starts below.
GROUP="antiwire"
if ! dscl . -read "/Groups/${GROUP}" >/dev/null 2>&1; then
  echo "Creating the ${GROUP} group..."
  sudo dseditgroup -o create -r "Antiwire Users" "$GROUP"
fi
INSTALL_USER="${SUDO_USER:-$USER}"
# The installer package runs this as root, without sudo: the account to add is then the
# one logged in at the screen.
if [[ "$INSTALL_USER" == "root" ]]; then
  INSTALL_USER="$(stat -f %Su /dev/console)"
fi
if [[ "$INSTALL_USER" != "root" ]]; then
  echo "Adding ${INSTALL_USER} to the ${GROUP} group..."
  sudo dseditgroup -o edit -a "$INSTALL_USER" -t user "$GROUP"
fi

# The new daemon stops the old one and restores DNS, unless an update is at work. The codes
# are those of Refusal in antiwire-daemon's prepare_install.rs.
echo "Replacing the installed version..."
PHASE=stopping
code=0
sudo "$DAEMON_DST$STAGED" --prepare-install "$@" --data-dir "$DATA_DIR" || code=$?
case "$code" in
  0) ;;
  3)
    PHASE=
    echo "error: Antiwire is installing an update. Run this again when it has finished." >&2
    exit 1
    ;;
  4)
    PHASE=
    echo "error: an Antiwire update is not finished yet. The daemon finishes or undoes it when" >&2
    echo "it starts, so wait a minute and run this again. If the daemon does not start, run" >&2
    echo "install.sh from the .tar.gz package with --replace-interrupted-update." >&2
    exit 1
    ;;
  7)
    echo "error: a database backup that an update left could not be moved to" >&2
    echo "$DATA_DIR/db-recovery; see $DATA_DIR/update.log" >&2
    exit 1
    ;;
  6) echo "warning: DNS may not be restored yet; the new daemon does it when it starts." >&2 ;;
  *)
    echo "error: the daemon did not stop; see $DATA_DIR/update.log" >&2
    exit 1
    ;;
esac

for path in "${REPLACED[@]}"; do
  # What an install or an update cut short between two renames left comes back first.
  if ! sudo test -e "$path" && sudo test -e "$path.old"; then
    sudo mv "$path.old" "$path"
  fi
  sudo rm -rf "$path.old" "$path.new"
done
PHASE=replacing
for path in "${REPLACED[@]}"; do
  if sudo test -e "$path"; then
    sudo mv "$path" "$path.old"
  fi
  sudo mv "$path$STAGED" "$path"
done

echo "Starting LaunchDaemon ${LABEL}..."
start_daemon
PHASE=
for path in "${REPLACED[@]}"; do
  sudo rm -rf "$path.old"
done
# Installs from before the versioned layout kept the daemon here.
sudo rm -f /usr/local/libexec/antiwire-daemon /usr/local/libexec/antiwire-reaper

echo "Antiwire $VERSION installed. Open /Applications/Antiwire.app to use the UI."
echo "If it cannot connect to the daemon, sign out and back in so the ${GROUP} group applies."
