#!/usr/bin/env bash
# Builds and signs "Antiwire Application Filter.app", which blocks applications on macOS.
#
#   packaging/macos/application-filter/build.sh --version 0.2.0 --team ABCDE12345 \
#     --identity "Developer ID Application: Name (ABCDE12345)" \
#     --application-profile app.provisionprofile \
#     --extension-profile extension.provisionprofile --out dist
#
# Run on macOS, from the repository root. Prints the application's path. No release runs this:
# it needs an Apple Developer ID certificate, which the project does not have yet. See the
# README beside it for the profiles, and for the notarization that has to follow.
set -euo pipefail

usage() {
  echo "usage: $0 --version V --team ID --identity NAME --application-profile FILE" \
    "--extension-profile FILE --out DIR" >&2
  exit 2
}

VERSION= TEAM= IDENTITY= APPLICATION_PROFILE= EXTENSION_PROFILE= OUT=
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || usage
  case "$1" in
    --version) VERSION="$2" ;;
    --team) TEAM="$2" ;;
    --identity) IDENTITY="$2" ;;
    --application-profile) APPLICATION_PROFILE="$2" ;;
    --extension-profile) EXTENSION_PROFILE="$2" ;;
    --out) OUT="$2" ;;
    *) usage ;;
  esac
  shift 2
done
[ -n "$IDENTITY" ] && [ -f "$APPLICATION_PROFILE" ] && [ -f "$EXTENSION_PROFILE" ] \
  && [ -n "$OUT" ] || usage
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || usage
[[ "$TEAM" =~ ^[0-9A-Z]{10}$ ]] || usage

HERE=packaging/macos/application-filter
APP="$OUT/Antiwire Application Filter.app"
EXTENSION="$APP/Contents/Library/SystemExtensions/com.antiwire.application-filter.extension.systemextension"

(cd src/antiwire-rs && cargo build --release -p antiwire-application-filter)
BUILT=src/antiwire-rs/target/release

ENTITLEMENTS="$(mktemp -d)"
trap 'rm -rf "$ENTITLEMENTS"' EXIT

fill() {
  sed -e "s/@VERSION@/$VERSION/g" -e "s/@BUILD@/${VERSION%%-*}/g" -e "s/@TEAM@/$TEAM/g" "$1"
}

# bundle CONTENTS NAME EXECUTABLE PROFILE
bundle() {
  mkdir -p "$1/MacOS"
  cp "$BUILT/$3" "$1/MacOS/$3"
  cp "$4" "$1/embedded.provisionprofile"
  fill "$HERE/$2-Info.plist" >"$1/Info.plist"
  fill "$HERE/$2.entitlements" >"$ENTITLEMENTS/$2"
}

# sign BUNDLE NAME. Notarization asks for the hardened runtime and a secure timestamp.
sign() {
  codesign --force --options runtime --timestamp --entitlements "$ENTITLEMENTS/$2" \
    --sign "$IDENTITY" "$1"
}

rm -rf "$APP"
bundle "$APP/Contents" Application antiwire-application-filter "$APPLICATION_PROFILE"
bundle "$EXTENSION/Contents" Extension antiwire-application-filter-extension "$EXTENSION_PROFILE"
# From the inside out: the application's signature covers the extension's.
sign "$EXTENSION" Extension
sign "$APP" Application
codesign --verify --strict --deep "$APP"

echo "$APP"
