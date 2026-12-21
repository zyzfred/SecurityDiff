#!/bin/sh
# Usage: bundle.sh DIR_WITH_BOTH_BINARIES [OUTPUT.app]
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
input=${1:-"$here/../../dist"}
target=${2:-"$input/Security Diff.app"}
case "$target" in *.app) ;; *) echo "Expected an .app output path" >&2; exit 2 ;; esac
test -x "$input/security-diff"
test -x "$input/security-diff-mac"
if [ -L "$target" ] || { [ -e "$target" ] && [ "$(/usr/bin/plutil -extract CFBundleIdentifier raw "$target/Contents/Info.plist")" != org.securitydiff.desktop ]; }; then
    echo "Refusing to replace an unrelated application" >&2
    exit 2
fi
stage=$(mktemp -d "$(dirname "$target")/.security-diff-bundle.XXXXXXXX")
app="$stage/Security Diff.app"
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$here/Info.plist" "$app/Contents/Info.plist"
if [ "${APP_TEST:-0}" = 1 ]; then
    /usr/bin/plutil -replace CFBundleIdentifier -string "org.securitydiff.desktop.test-$$" "$app/Contents/Info.plist"
fi
cache=${SWIFT_MODULECACHE_PATH:-"${TMPDIR:-/tmp}/security-diff-swift-$(id -u)"}
xcrun swiftc -module-cache-path "$cache" "$here/artwork/Icon.swift" -o "$stage/icon"
"$stage/icon" "$app/Contents/Resources/AppIcon.icns"
for binary in security-diff security-diff-mac; do
    /usr/bin/install -m 755 "$input/$binary" "$app/Contents/MacOS/$binary"
done
/usr/bin/codesign --force --sign - --timestamp=none "$app/Contents/MacOS/security-diff"
/usr/bin/codesign --force --sign - --timestamp=none "$app"
/usr/bin/codesign --verify --deep --strict "$app"
if [ -e "$target" ]; then mv "$target" "$stage/previous.app"; fi
if ! mv "$app" "$target"; then
    if [ -e "$stage/previous.app" ]; then mv "$stage/previous.app" "$target" || trap - EXIT; fi
    exit 1
fi
printf '%s\n' "$target"
