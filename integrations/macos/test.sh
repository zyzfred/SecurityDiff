#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d "${1:-${TMPDIR:-/tmp}}/security-diff-check.XXXXXXXX")
work=$(cd "$work" && pwd -P)
case "$work" in
    /*/security-diff-check.????????) trap 'rm -rf -- "$work"' EXIT ;;
    *) exit 2 ;;
esac
export SECURITY_DIFF_TEST_ROOT="$work" SECURITY_DIFF_HOME="$work/state"
SELF_TEST=1 "$here/build.sh" "$work"
# Use an isolated Go binary, a new fixture directory and a disposable store.
(cd "$here/../.." && go build -trimpath -o "$work/security-diff" ./cmd/security-diff)
repo="$work/样片库"
mkdir -p "$repo/gallery"
fixture_git() {
    env -i HOME="$work" PATH=/usr/bin:/bin GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
        /usr/bin/git -C "$repo" -c core.hooksPath=/dev/null -c user.name=Fixture \
        -c user.email=test@example.invalid "$@"
}
fixture_git init -q --template=
printf '%s\n' '{' '  "preview": ["member"],' '  "download": ["member"]' '}' > "$repo/gallery/access.json"
fixture_git add gallery/access.json
fixture_git commit -qm fixture
printf '%s\n' '{' '  "preview": ["member", "link"],' '  "download": ["member", "link"]' '}' > "$repo/gallery/access.json"
"$work/security-diff" scan --root "$repo" --report auto --format json > "$work/result.json"
"$work/security-diff-mac-test" --self-test
if [ "${SECURITY_DIFF_APP_TEST:-0}" = 1 ]; then
    APP_TEST=1 "$here/build.sh" "$work"
    APP_TEST=1 "$here/bundle.sh" "$work"
    python3 -B "$here/tests/launch.py" "$work"
fi
