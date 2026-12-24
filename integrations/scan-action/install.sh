#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Installs the secruna release binary for secruna/scan-action (scan-engine §10.1, FR-1.15).
# Every input comes from the environment: SECRUNA_VERSION, RUNNER_OS, RUNNER_ARCH, RUNNER_TEMP and
# GITHUB_PATH. The archive's SHA-256 must equal its line in the checksums.txt beside this script,
# which ships with the action tag and is never downloaded: the tag pins both version and digest.
# Only the secruna binary is extracted, to ${RUNNER_TEMP}/secruna/bin, which is then added to
# GITHUB_PATH. Any mismatch or unexpected input stops with exit code 1 before GITHUB_PATH changes.
# SECRUNA_DOWNLOAD_BASE replaces the release host only when SECRUNA_ACTION_TEST=1 (test harness).
set -euo pipefail
umask 022

die() {
	printf 'secruna install: %s\n' "$1" >&2
	exit 1
}

dir=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || die "cannot locate the action directory"
sums="$dir/checksums.txt"
[[ -f $sums ]] || die "checksums.txt is missing from the action"

version=${SECRUNA_VERSION:-}
if [[ ${#version} -gt 64 || ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
	die "invalid version: expected MAJOR.MINOR.PATCH, for example 0.1.0"
fi

case ${RUNNER_OS:-} in
Linux) os=linux ext=tar.gz exe=secruna ;;
macOS) os=darwin ext=tar.gz exe=secruna ;;
Windows) os=windows ext=zip exe=secruna.exe ;;
*) die "unsupported RUNNER_OS (expected Linux, macOS or Windows)" ;;
esac
case ${RUNNER_ARCH:-} in
X64) arch=amd64 ;;
ARM64) arch=arm64 ;;
*) die "unsupported RUNNER_ARCH (expected X64 or ARM64)" ;;
esac

[[ -n ${RUNNER_TEMP:-} && $RUNNER_TEMP != *$'\n'* ]] || die "RUNNER_TEMP is not set"
[[ -n ${GITHUB_PATH:-} ]] || die "GITHUB_PATH is not set"

file="secruna_${version}_${os}_${arch}.${ext}"

# The version, then this platform's archive, must be listed; checked before any download.
awk -v p="secruna_${version}_" '!/^#/ && index($2, p) == 1 { n++ } END { exit !n }' "$sums" ||
	die "version ${version} is not listed in this action's checksums.txt"
want=$(awk -v f="$file" '!/^#/ && $2 == f { print $1; n++ } END { exit n != 1 }' "$sums") ||
	die "${file} is not listed exactly once in this action's checksums.txt"
[[ $want =~ ^[0-9a-f]{64}$ ]] || die "malformed checksum line for ${file}"

base=https://github.com/secruna/secruna/releases/download
ca=()
if [[ ${SECRUNA_ACTION_TEST:-} == 1 && -n ${SECRUNA_DOWNLOAD_BASE:-} ]]; then
	base=$SECRUNA_DOWNLOAD_BASE
	# curl built with Schannel (Windows) ignores CURL_CA_BUNDLE: name the harness certificate.
	if [[ -n ${CURL_CA_BUNDLE:-} ]]; then
		ca=(--cacert "$CURL_CA_BUNDLE")
	fi
fi
url="${base}/v${version}/${file}"

root="$RUNNER_TEMP/secruna"
mkdir -p "$root"
work=$(mktemp -d "$root/download.XXXXXX")
trap 'rm -rf "$work"' EXIT
archive="$work/$file"

printf 'secruna install: downloading %s\n' "$url"
curl --proto =https --proto-redir =https --tlsv1.2 -fsSL --max-time 300 --max-filesize 268435456 \
	${ca[@]+"${ca[@]}"} -o "$archive" "$url" || die "download failed: ${url}"

# The digest is read from stdin: GNU sha256sum escapes a file name with a backslash (RUNNER_TEMP
# on Windows is D:\a\_temp) and then prefixes its output line with "\".
if command -v sha256sum >/dev/null 2>&1; then
	got=$(sha256sum <"$archive" | awk '{ print $1 }')
else
	got=$(shasum -a 256 <"$archive" | awk '{ print $1 }')
fi
[[ $got == "$want" ]] || die "checksum mismatch for ${file}: refusing to install"

# Refuse an archive with an absolute or parent path, then extract the binary's content only.
# -P makes tar list member names as stored, so that the check does not depend on a tar's defaults.
# Git Bash on current windows-2025 runner images has no unzip; Windows ships bsdtar (System32\tar.exe),
# which reads zip archives, lists the names as stored and ends its lines with CR LF.
wintar=
if [[ $ext == zip ]] && ! command -v unzip >/dev/null 2>&1; then
	if [[ -n ${SYSTEMROOT:-} ]] && command -v cygpath >/dev/null 2>&1; then
		wintar="$(cygpath -u "$SYSTEMROOT")/System32/tar.exe"
	fi
	[[ -n $wintar && -x $wintar ]] || die "cannot read ${file}: neither unzip nor the tar.exe of Windows is available"
fi
if [[ -n $wintar ]]; then
	names=$("$wintar" -tf "$archive") || die "cannot list ${file}"
	names=${names//$'\r'/}
elif [[ $ext == zip ]]; then
	names=$(unzip -Z1 "$archive") || die "cannot list ${file}"
else
	names=$(tar -tzPf "$archive") || die "cannot list ${file}"
fi
found=0 member=
while IFS= read -r name; do
	case $name in
	/* | [A-Za-z]:* | *\\* | .. | ../* | */.. | */../*) die "unsafe path in ${file}: refusing to install" ;;
	"$exe" | "$exe"/*) found=$((found + 1)) member=$name ;;
	esac
done <<<"$names"
# tar extracts every member of that name and everything below it, one after the other.
[[ $found == 1 && $member == "$exe" ]] || die "${file} does not contain exactly one ${exe}"

# At most max bytes are kept: head stops one byte later, and the size check then refuses the file.
# tar.exe writes the whole member first, and may write a link instead of a file.
max=268435456
if [[ -n $wintar ]]; then
	mkdir "$work/zip" && "$wintar" -xf "$archive" -C "$work/zip" "$exe" && mv -f "$work/zip/$exe" "$work/$exe" ||
		die "cannot extract ${exe}"
elif [[ $ext == zip ]]; then
	unzip -p "$archive" "$exe" | head -c "$((max + 1))" >"$work/$exe" || die "cannot extract ${exe} (at most ${max} bytes)"
else
	tar -xzOf "$archive" "$exe" | head -c "$((max + 1))" >"$work/$exe" || die "cannot extract ${exe} (at most ${max} bytes)"
fi
[[ -f $work/$exe && ! -L $work/$exe && -s $work/$exe ]] || die "${exe} in ${file} is empty or not a regular file"
[[ $(wc -c <"$work/$exe") -le $max ]] || die "${exe} in ${file} is larger than ${max} bytes"

mkdir -p "$root/bin"
chmod 0755 "$work/$exe"
mv -f "$work/$exe" "$root/bin/$exe"
printf '%s\n' "$root/bin" >>"$GITHUB_PATH"
printf 'secruna install: secruna %s installed to %s\n' "$version" "$root/bin"
