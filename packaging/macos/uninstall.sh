#!/bin/bash
# Removes the Antiwire LaunchDaemon, daemon versions, and app bundle.
set -euo pipefail

LABEL="com.antiwire.daemon"
PLIST_DST="/Library/LaunchDaemons/${LABEL}.plist"
INSTALL_ROOT="/usr/local/libexec/antiwire"
LIVE_DST="$INSTALL_ROOT/antiwire-daemon"
DATA_DIR="/var/lib/antiwire"

stop_job() {
  if sudo launchctl print "system/${LABEL}" >/dev/null 2>&1; then
    sudo launchctl bootout "system/${LABEL}"
  fi
}

# The job names the daemon that ran: the one path every version runs from, or, up to
# 0.1.2-beta.5, its version tree.
daemon=
if [[ -f "$PLIST_DST" ]]; then
  daemon="$(/usr/bin/plutil -extract ProgramArguments.0 raw -o - "$PLIST_DST")"
fi
if [[ ! -f "$daemon" && -f "$LIVE_DST" ]]; then
  daemon="$LIVE_DST"
elif [[ -z "$daemon" && -d "$INSTALL_ROOT/versions" ]]; then
  echo "error: cannot identify the installed daemon to verify DNS recovery" >&2
  exit 1
fi

# The daemon stops its job, restores DNS and keeps a database backup an update left, unless an
# update is at work. The codes are those of Refusal in antiwire-daemon's prepare_install.rs.
if [[ -z "$daemon" ]]; then
  stop_job
else
  code=0
  sudo "$daemon" --prepare-install --replace-interrupted-update --data-dir "$DATA_DIR" || code=$?
  case "$code" in
    0) ;;
    2)
      # A daemon too old to know the option, up to 0.1.2-beta.5.
      stop_job
      sudo "$daemon" --verify-stopped-dns --data-dir "$DATA_DIR"
      ;;
    3)
      echo "error: Antiwire is installing an update. Run this again when it has finished." >&2
      exit 1
      ;;
    6)
      echo "error: DNS may not be restored yet, so nothing was removed. Run this again." >&2
      exit 1
      ;;
    7)
      echo "error: a database backup that an update left could not be moved to" >&2
      echo "$DATA_DIR/db-recovery, so nothing was removed; see $DATA_DIR/update.log" >&2
      exit 1
      ;;
    *)
      echo "error: the daemon did not stop, so nothing was removed; see $DATA_DIR/update.log" >&2
      exit 1
      ;;
  esac
fi

sudo rm -f "$PLIST_DST"
# Self-updates add version trees this package never installed, so the whole tree goes.
sudo rm -rf "$INSTALL_ROOT"
# Installs from before the versioned layout.
sudo rm -f /usr/local/libexec/antiwire-daemon /usr/local/libexec/antiwire-reaper
sudo rm -rf /Applications/Antiwire.app
# The update state describes the removed versions; updates/ is staging only.
sudo rm -rf "$DATA_DIR/install-state.json" "$DATA_DIR/updates"

echo "Antiwire uninstalled. Data under $DATA_DIR and the antiwire group were left in place."
