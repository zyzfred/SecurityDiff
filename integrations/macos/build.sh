#!/bin/sh
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out=${1:-"$here/../../dist"}
mkdir -p "$out"
target="${ARCH:-$(uname -m)}-apple-macos13.0"
cache=${SWIFT_MODULECACHE_PATH:-"${TMPDIR:-/tmp}/security-diff-swift-$(id -u)"}
set -- -swift-version 6 -target "$target" -module-cache-path "$cache" \
    -parse-as-library -whole-module-optimization -Osize \
    "$here/Contract.swift" "$here/Actions.swift" "$here/Report.swift" \
    "$here/Inbox.swift" "$here/Notice.swift" "$here/Desktop.swift"
if [ "${SELF_TEST:-0}" = 1 ]; then
    xcrun swiftc "$@" -D SELF_TEST "$here/SelfTest.swift" -o "$out/security-diff-mac-test"
elif [ "${APP_TEST:-0}" = 1 ]; then
    xcrun swiftc "$@" -D APP_TEST "$here/tests/AppProbe.swift" -o "$out/security-diff-mac"
else
    xcrun swiftc "$@" -o "$out/security-diff-mac"
fi
