#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# Private-mode signing dry run on the checksums of a real snapshot (default dist/release): detached-signature
# cosign flags, with a throw-away key pair in a temporary directory, the pinned bin/cosign and
# proxy-aware HTTP(S) requests sent to a closed local port.
# TestPrivateSignFlagsMatchWorkflow compares the flags with those of the release workflow.
# Passes when the signature verifies, every archive matches checksums.txt, and changed checksums and an unrelated
# key are refused. Exit 0 pass, 1 a check failed or cannot run (not assessed); callers must fail on nonzero.
# --trace (Linux with strace): also require that no offline cosign call connects or sends to any address, DNS and
# direct connections included, and that the trace shows the online verification on the closed proxy.
# --negctl: require a pass on a copy of the snapshot, then alter one archive in it and require exit 1.
set -euo pipefail
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
cosign="$root/bin/cosign"
want_cosign=v3.1.4

na() { echo "NOT ASSESSED: $*" >&2; exit 1; }
fail() { echo "FAIL: $*" >&2; exit 1; }

negctl=0 trace=0
case "${1:-}" in
--negctl) negctl=1; shift ;;
--trace) trace=1; shift ;;
esac
dist=$(CDPATH='' cd -- "${1:-$root/dist/release}" 2>/dev/null && pwd) || na "no snapshot directory ${1:-dist/release}"

if command -v sha256sum >/dev/null; then sums() { sha256sum "$@"; }
elif command -v shasum >/dev/null; then sums() { shasum -a 256 "$@"; }
else na 'neither sha256sum nor shasum is on PATH'; fi
[ "$trace" = 0 ] || command -v strace >/dev/null || na 'strace is not on PATH (--trace)'

work=$(mktemp -d "${TMPDIR:-/tmp}/private-sign.XXXXXX") || na 'cannot create a temporary directory'
trap 'rm -rf "$work"' EXIT

if [ "$negctl" = 1 ]; then
    mkdir "$work/broken"
    cp "$dist"/checksums.txt "$dist"/secruna_*.tar.gz "$dist"/secruna_*.zip "$work/broken/" 2>/dev/null ||
        na "no archives or checksums.txt in $dist"
    # The unaltered copy must pass, so that the failure below has the altered archive as its only cause.
    bash "$0" "$work/broken" > "$work/negctl.log" 2>&1 || { cat "$work/negctl.log"; fail 'negative control: the unaltered copy fails'; }
    first=$(LC_ALL=C ls "$work/broken"/secruna_*.tar.gz | head -n 1)
    printf 'x' >> "$first"
    code=0
    bash "$0" "$work/broken" > "$work/negctl.log" 2>&1 || code=$?
    cat "$work/negctl.log"
    [ "$code" -eq 1 ] || fail "negative control: altered archive gave exit $code, want 1"
    echo 'private_sign_test negctl: altered archive caught (exit 1)'
    exit 0
fi

[ -x "$cosign" ] || na 'bin/cosign is absent'
"$cosign" version 2>/dev/null | grep -Eq "^GitVersion:[[:space:]]+$want_cosign\$" || na "bin/cosign is not $want_cosign"
[ -s "$dist/checksums.txt" ] || na "no checksums.txt in $dist"
lines=$(grep -c . "$dist/checksums.txt")
[ "$lines" -eq 5 ] || fail "checksums.txt lists $lines archives, want 5"

# A copy: the snapshot stays as GoReleaser wrote it.
mkdir "$work/rel" "$work/keys" "$work/other" "$work/home" "$work/traces"
cp "$dist/checksums.txt" "$work/rel/"
while read -r _ name; do
    case "$name" in */* | '') fail "checksums.txt names '$name', want a bare archive name" ;; esac
    cp "$dist/$name" "$work/rel/" || fail "archive $name of checksums.txt is absent"
done < "$dist/checksums.txt"

# A fresh home (no cached trust root) and a closed proxy for clients that honor proxy variables.
export HOME="$work/home" TUF_ROOT="$work/home/tuf" SIGSTORE_NO_CACHE=true
export HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 http_proxy=http://127.0.0.1:9
export NO_PROXY='' no_proxy=''
export COSIGN_PASSWORD=''

# Every call that names a peer or sends a datagram; io_uring_setup stands for io_uring, which strace cannot show.
network_calls='(connect|sendto|sendmsg|sendmmsg|io_uring_setup)\('
traced() { # FILE COMMAND...
    local file=$1; shift
    if [ "$trace" = 0 ]; then "$@"; return; fi
    strace -f -q -o "$file" -e trace=connect,sendto,sendmsg,sendmmsg,io_uring_setup -- "$@"
}
calls=0
offline() { calls=$((calls + 1)); traced "$work/traces/$calls" "$cosign" "$@"; }

offline generate-key-pair --output-key-prefix "$work/keys/cosign" > /dev/null 2>&1 || fail 'generate-key-pair'
offline generate-key-pair --output-key-prefix "$work/other/cosign" > /dev/null 2>&1 || fail 'generate-key-pair (unrelated key)'

cd "$work/rel"
COSIGN_PRIVATE_KEY=$(cat "$work/keys/cosign.key") \
    offline sign-blob --yes --key env://COSIGN_PRIVATE_KEY --tlog-upload=false --use-signing-config=false \
    --new-bundle-format=false --output-signature checksums.txt.sig checksums.txt || fail 'sign-blob with the offline flags'
offline verify-blob --key "$work/keys/cosign.pub" --signature checksums.txt.sig --insecure-ignore-tlog=true \
    checksums.txt || fail 'signature over checksums.txt did not verify'
# Every archive matches its line (an altered or missing archive fails).
while read -r want name; do
    got=$(sums "$name" | cut -d' ' -f1) || fail "cannot hash $name"
    [ "$got" = "$want" ] || fail "$name does not match checksums.txt"
    echo "$name: OK"
done < checksums.txt

cp checksums.txt "$work/changed-checksums.txt"
printf 'changed\n' >> "$work/changed-checksums.txt"
if offline verify-blob --key "$work/keys/cosign.pub" --signature checksums.txt.sig --insecure-ignore-tlog=true \
    "$work/changed-checksums.txt" > /dev/null 2>&1; then
    fail 'changed checksums were accepted'
fi
if offline verify-blob --key "$work/other/cosign.pub" --signature checksums.txt.sig --insecure-ignore-tlog=true \
    checksums.txt > /dev/null 2>&1; then
    fail 'the signature verified with an unrelated key'
fi
# Check that a verification needing the Sigstore trust root and transparency log fails on the proxy.
# This control checks proxy use by this request, not the absence of all network traffic.
if traced "$work/online.trace" "$cosign" verify-blob --key "$work/keys/cosign.pub" --signature checksums.txt.sig checksums.txt \
    > "$work/online.log" 2>&1; then
    fail 'a verification that needs the transparency log succeeded despite the closed proxy'
fi
grep -q '127.0.0.1:9' "$work/online.log" || fail 'the online verification did not fail on the closed proxy'
if [ "$trace" = 1 ]; then
    for file in $(seq "$calls"); do
        grep -q '+++ exited with' "$work/traces/$file" 2>/dev/null || fail "incomplete trace of offline cosign call $file"
    done
    if grep -hE "$network_calls" "$work"/traces/*; then fail 'an offline cosign call used the network (lines above)'; fi
    # Without this line the trace would not see a connection at all.
    grep -q 'connect(.*sin_port=htons(9), sin_addr=inet_addr("127.0.0.1")' "$work/online.trace" ||
        fail 'the trace does not show the online verification on the closed proxy'
    echo "private_sign_test: traced: $calls offline cosign calls, 0 connection attempts"
else
    echo 'NOT ASSESSED: direct connections and DNS (run with --trace on Linux with strace)' >&2
fi
echo "private_sign_test: $lines archives match; signature verified offline; changed checksums and an unrelated key refused; online lookup refused"
