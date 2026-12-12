#!/bin/bash
# Removes the Antiwire LaunchDaemon, daemon versions, and app bundle.
set -euo pipefail

LABEL="com.antiwire.daemon"
PLIST_DST="/Library/LaunchDaemons/${LABEL}.plist"
DATA_DIR="/var/lib/antiwire"

if sudo launchctl print "system/${LABEL}" >/dev/null 2>&1; then
  sudo launchctl bootout "system/${LABEL}"
fi

# The active daemon can be a self-update in a different version tree.
if [[ -f "$PLIST_DST" ]]; then
  daemon="$(/usr/bin/plutil -extract ProgramArguments.0 raw -o - "$PLIST_DST")"
  sudo "$daemon" --verify-stopped-dns --data-dir "$DATA_DIR"
elif [[ -d /usr/local/libexec/antiwire/versions ]]; then
  echo "Cannot identify the installed daemon to verify DNS recovery." >&2
  exit 1
fi

sudo rm -f "$PLIST_DST"
# Self-updates add version trees this package never installed, so the whole tree goes.
sudo rm -rf /usr/local/libexec/antiwire
# Installs from before the versioned layout.
sudo rm -f /usr/local/libexec/antiwire-daemon /usr/local/libexec/antiwire-reaper
sudo rm -rf /Applications/Antiwire.app
# The update state describes the removed versions; updates/ is staging only.
sudo rm -rf "$DATA_DIR/install-state.json" "$DATA_DIR/updates"

echo "Antiwire uninstalled. Data under $DATA_DIR and the antiwire group were left in place."
