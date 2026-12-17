#!/bin/sh
set -eu

# What the package manager is doing decides what happens to the service:
#
#   Debian prerm   remove | upgrade NEW | failed-upgrade OLD | deconfigure ...
#   RPM %preun     0 when the package is erased, 1 or more during an upgrade
#   uninstall.sh   no argument
#
# RPM runs the old package's %preun after the new package's %post, so stopping
# the service during an RPM upgrade would stop the daemon the new package had
# just restarted. Disabling it on any upgrade would leave it off after reboot.
action="${1:-}"

DAEMON=/usr/bin/antiwire-daemon

stop_service() {
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl stop antiwire-daemon.service
  fi
}

# Fails while DNS settings still point at the stopped daemon, whose files hold the only record
# of the original ones. A daemon that does not run cannot check, and then refusing would leave
# a package that can be neither upgraded nor removed. The updater, which sets
# ANTIWIRE_UPDATE_HELPER, has checked already, and must be able to replace a broken daemon.
verify_recovered() {
  if [ -n "${ANTIWIRE_UPDATE_HELPER:-}" ]; then
    return 0
  fi
  if ! "$DAEMON" --help >/dev/null 2>&1; then
    echo "antiwire: $DAEMON does not run, so it was not checked that DNS settings were restored" >&2
    return 0
  fi
  "$DAEMON" --verify-stopped-dns --data-dir /var/lib/antiwire
}

case "$action" in
  remove | deconfigure | 0 | "")
    stop_service
    verify_recovered
    systemctl disable antiwire-daemon.service || true
    systemctl daemon-reload || true
    ;;
  upgrade)
    # Debian replaces the files next; the new postinst starts the service again.
    stop_service
    verify_recovered
    ;;
  failed-upgrade)
    # The new package's script, after the installed one's failed (Debian Policy, 6.6). The
    # upgrade goes on if this succeeds, so what may have failed there is checked again.
    stop_service || true
    verify_recovered
    ;;
  *)
    # An RPM upgrade: the new package's %post has already restarted the service.
    ;;
esac
