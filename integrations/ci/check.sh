#!/bin/sh
# Use a trusted, pre-installed release. Never build an untrusted PR to scan it.
set -eu
: "${SECURITY_DIFF_BIN:?Set SECURITY_DIFF_BIN to an absolute path}"
: "${SECURITY_DIFF_OUTPUT:?Set SECURITY_DIFF_OUTPUT to a private directory outside the checkout}"
case "$SECURITY_DIFF_BIN" in /*) ;; *) exit 2 ;; esac
umask 077
mkdir -p "$SECURITY_DIFF_OUTPUT"
set -- scan --root "${1:-.}" --report "$SECURITY_DIFF_OUTPUT/review.html" --sarif "$SECURITY_DIFF_OUTPUT/report.sarif" --spdx "$SECURITY_DIFF_OUTPUT/bom.spdx.json"
if [ -n "${SECURITY_DIFF_BASE:-}" ]; then
 set -- "$@" --base "$SECURITY_DIFF_BASE"
else
 # CI checkouts are usually clean. Use full project coverage if no base is supplied.
 set -- "$@" --all
fi
if [ -n "${SECURITY_DIFF_ENGINES:-}" ]; then set -- "$@" --engines "$SECURITY_DIFF_ENGINES"; fi
if [ -n "${SECURITY_DIFF_FAIL_ON:-}" ]; then set -- "$@" --fail-on "$SECURITY_DIFF_FAIL_ON"; fi
if [ "${SECURITY_DIFF_STRICT:-0}" = 1 ]; then set -- "$@" --strict; fi
exec "$SECURITY_DIFF_BIN" "$@"
