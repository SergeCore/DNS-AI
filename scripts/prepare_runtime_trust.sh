#!/usr/bin/env bash
# The reviewed compiled runtime expects an explicit rejection object. Recreate
# it using a pinned public X.509 root and OpenSSL; never substitute an empty
# file, a trust grant, or an insecure TLS context.
set -euo pipefail
umask 077
script_dir="$(cd "$(dirname "$0")" && pwd)"
cert="$script_dir/../runtime/emsign-ecc-root-g3.pem"
engine_dir="${1:?Specify extracted engine directory}"
test -d "$engine_dir" && test ! -L "$engine_dir"
test -s "$cert"
expected='86A1ECBA089C4A8D3BBE2734C612BA341D813E043CF9E8A862CD5C57A36BBE6B'
actual="$(openssl x509 -in "$cert" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':\r\n')"
test "$actual" = "$expected"
target="$engine_dir/codex-rejected-cas.pem"
test ! -e "$target" && test ! -L "$target"
tmp="$(mktemp "$engine_dir/.trust.XXXXXXXX")"
log="$(mktemp "$engine_dir/.trust-check.XXXXXXXX")"
trap 'rm -f -- "$tmp" "$log"' EXIT
openssl x509 -in "$cert" -addreject anyExtendedKeyUsage -trustout -out "$tmp"
# Verify a deliberate refusal, not merely an arbitrary failure.
if LC_ALL=C openssl verify -trusted "$tmp" -purpose sslserver "$cert" >"$log" 2>&1; then
    echo 'Rejected root unexpectedly verified' >&2
    exit 1
fi
grep -q 'error 28 .*certificate rejected' "$log"
mv -- "$tmp" "$target"
echo 'Verified explicit CA distrust object; TLS validation remains enabled.'
