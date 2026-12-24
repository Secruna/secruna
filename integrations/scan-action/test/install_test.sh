#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Security tests of integrations/scan-action/install.sh (scan-engine §10.1, FR-1.15, NFR-0.6).
# Fake release assets are served over HTTPS by a local server (python3, a throw-away self-signed
# certificate made with openssl, trusted through CURL_CA_BUNDLE). The script under test is a copy of
# install.sh beside a checksums.txt written by this harness; the shipped checksums.txt is not used.
# The download base override is set with SECRUNA_ACTION_TEST=1 except in the case that proves it is
# ignored without it. Needs bash, python3, openssl, curl, tar, unzip and the permission to listen on
# 127.0.0.1. Exit 0 all passed, 1 a case failed, 2 the harness could not run.
#
# Usage: install_test.sh [server|shim]; the argument overrides INSTALL_TEST_TRANSPORT.
# The transport "shim" replaces the HTTPS server, for sandboxes that forbid listening on any
# socket: a curl stub first on PATH checks that install.sh passed --proto =https --tlsv1.2 -fsSL, then
# serves the same fake assets from the same directory and records the request; any URL outside the
# test base goes to the real curl. The default, "server", is the full test; "shim" does not exercise
# TLS or the real curl's download.
set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
action=$(dirname -- "$here")

for tool in python3 openssl curl tar unzip; do
	command -v "$tool" >/dev/null || {
		printf 'install_test: %s is missing\n' "$tool" >&2
		exit 2
	}
done

work=$(mktemp -d "${TMPDIR:-/tmp}/secruna-install-test.XXXXXX")
server_pid=
cleanup() {
	if [[ -n $server_pid ]]; then kill "$server_pid" 2>/dev/null || true; fi
	rm -rf "$work"
}
trap cleanup EXIT

copy="$work/action"
assets="$work/assets"
mkdir -p "$copy" "$assets"
transport=${1:-${INSTALL_TEST_TRANSPORT:-server}}
case $transport in
server | shim) ;;
*)
	printf 'install_test: INSTALL_TEST_TRANSPORT must be server or shim\n' >&2
	exit 2
	;;
esac
cp "$action/install.sh" "$copy/install.sh" || {
	printf 'install_test: %s/install.sh is missing\n' "$action" >&2
	exit 2
}

# Fixtures. Every archive is listed in checksums.txt with its true digest, except v1.0.1, whose served
# file differs from the listed one in its last byte. Each unsafe archive has exactly one unsafe member,
# so that each pattern of install.sh is tested on its own: v1.0.2 a '..' member, v1.0.3 an absolute
# member, v1.0.4 (zip only) a Windows drive-letter member. In v1.0.5 to v1.0.8 the binary's own member is
# wrong: a symbolic link to a file that exists, a hard link, listed twice, also a directory. In v1.0.9 it
# is one byte above the size limit of install.sh.
printf 'link target\n' >"$work/link-target"
cat >"$work/fixtures.py" <<'PY'
import hashlib, io, os, stat, sys, tarfile, zipfile
assets, sums, escape, target = sys.argv[1:5]
binary = b"#!/bin/sh\necho secruna-fake\n"
big = bytes((256 << 20) + 1)
def tgz_link(kind, linkname):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        info = tarfile.TarInfo("LICENSE"); info.size = 2
        t.addfile(info, io.BytesIO(b"x\n"))
        info = tarfile.TarInfo("secruna"); info.type = kind; info.linkname = linkname
        t.addfile(info)
    return buf.getvalue()
def zipped_link(linkname):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        info = zipfile.ZipInfo("secruna.exe", (1980, 1, 1, 0, 0, 0))
        info.create_system = 3; info.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(info, linkname)
    return buf.getvalue()
def tgz(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in members:
            info = tarfile.TarInfo(name); info.size = len(data); info.mode = 0o755; info.mtime = 0
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()
def zipped(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members:
            z.writestr(zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)), data, zipfile.ZIP_DEFLATED)
    return buf.getvalue()
archives = [
    ("1.0.0", "secruna_1.0.0_linux_amd64.tar.gz", tgz([("secruna", binary), ("LICENSE", b"x\n")])),
    ("1.0.0", "secruna_1.0.0_windows_amd64.zip", zipped([("secruna.exe", binary), ("LICENSE", b"x\n")])),
    ("1.0.1", "secruna_1.0.1_linux_amd64.tar.gz", tgz([("secruna", binary)])),
    ("1.0.2", "secruna_1.0.2_linux_amd64.tar.gz", tgz([("../escape-rel-tar", b"x\n"), ("secruna", binary)])),
    ("1.0.2", "secruna_1.0.2_windows_amd64.zip", zipped([("../escape-rel-zip", b"x\n"), ("secruna.exe", binary)])),
    ("1.0.3", "secruna_1.0.3_linux_amd64.tar.gz", tgz([(escape + "-abs-tar", b"x\n"), ("secruna", binary)])),
    ("1.0.3", "secruna_1.0.3_windows_amd64.zip", zipped([(escape + "-abs-zip", b"x\n"), ("secruna.exe", binary)])),
    ("1.0.4", "secruna_1.0.4_windows_amd64.zip", zipped([("C:/escape-drive-zip", b"x\n"), ("secruna.exe", binary)])),
    ("1.0.5", "secruna_1.0.5_linux_amd64.tar.gz", tgz_link(tarfile.SYMTYPE, target)),
    ("1.0.5", "secruna_1.0.5_windows_amd64.zip", zipped_link(target)),
    ("1.0.6", "secruna_1.0.6_linux_amd64.tar.gz", tgz_link(tarfile.LNKTYPE, "LICENSE")),
    ("1.0.7", "secruna_1.0.7_linux_amd64.tar.gz", tgz([("secruna", binary), ("secruna", binary)])),
    ("1.0.8", "secruna_1.0.8_linux_amd64.tar.gz", tgz([("secruna", binary), ("secruna/x", b"x\n")])),
    ("1.0.9", "secruna_1.0.9_linux_amd64.tar.gz", tgz([("secruna", big)])),
    ("1.0.9", "secruna_1.0.9_windows_amd64.zip", zipped([("secruna.exe", big)])),
]
lines = ["# test checksums\n"]
for version, name, data in archives:
    lines.append("%s  %s\n" % (hashlib.sha256(data).hexdigest(), name))
    if version == "1.0.1":
        data = data[:-1] + bytes([data[-1] ^ 1])
    os.makedirs("%s/v%s" % (assets, version), exist_ok=True)
    with open("%s/v%s/%s" % (assets, version, name), "wb") as f:
        f.write(data)
with open(sums, "w") as f:
    f.writelines(lines)
PY
python3 -I "$work/fixtures.py" "$assets" "$copy/checksums.txt" "$work/escape" "$work/link-target"

# A self-signed certificate for 127.0.0.1, valid for one day.
cat >"$work/cert.cnf" <<'CNF'
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = 127.0.0.1
[ext]
subjectAltName = IP:127.0.0.1
basicConstraints = critical,CA:true
CNF
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -config "$work/cert.cnf" \
	-keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
cert="$work/cert.pem"

cat >"$work/server.py" <<'PY'
import http.server, os, ssl, sys
root, cert, key, portfile, logfile = sys.argv[1:6]
class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=root, **k)
    def log_message(self, fmt, *args):
        with open(logfile, "a") as f:
            f.write(self.requestline + "\n")
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
with open(portfile + ".tmp", "w") as f:
    f.write(str(srv.server_address[1]))
os.rename(portfile + ".tmp", portfile)
srv.serve_forever()
PY
log="$work/requests.log"
: >"$log"
run_path=$PATH
if [[ $transport == server ]]; then
	python3 -I "$work/server.py" "$assets" "$cert" "$work/key.pem" "$work/port" "$log" 2>"$work/server.err" &
	server_pid=$!
	for _ in $(seq 1 100); do
		[[ -s $work/port ]] && break
		kill -0 "$server_pid" 2>/dev/null || break
		sleep 0.1
	done
	if [[ ! -s $work/port ]]; then
		printf 'install_test: the local HTTPS server did not start (INSTALL_TEST_TRANSPORT=shim runs without it):\n' >&2
		cat "$work/server.err" >&2
		exit 2
	fi
	base="https://127.0.0.1:$(cat "$work/port")"
else
	# Nothing listens on port 9; the stub answers for this base instead.
	base="https://127.0.0.1:9"
	mkdir -p "$work/shim"
	printf 'real_curl=%q\nbase=%q\nassets=%q\nlog=%q\n' "$(command -v curl)" "$base" "$assets" "$log" \
		>"$work/shim/shim.conf"
	cat >"$work/shim/curl" <<'SH'
#!/usr/bin/env bash
# curl stub of install_test.sh (INSTALL_TEST_TRANSPORT=shim).
set -euo pipefail
. "${BASH_SOURCE[0]%/*}/shim.conf"
url=${!#}
if [[ $url != "$base"/* ]]; then exec "$real_curl" "$@"; fi
args=" $* "
for flag in " --proto =https " " --tlsv1.2 " " -fsSL "; do
	[[ $args == *"$flag"* ]] || { printf 'curl stub: %s missing\n' "$flag" >&2; exit 2; }
done
out=
while (($# > 0)); do
	if [[ $1 == -o ]]; then out=$2; shift; fi
	shift
done
path=${url#"$base"}
printf 'GET %s HTTP/1.1\n' "$path" >>"$log"
if [[ -z $out || $path == *..* || ! -f $assets$path ]]; then
	printf 'curl: (22) The requested URL returned error: 404\n' >&2
	exit 22
fi
cp "$assets$path" "$out"
SH
	chmod +x "$work/shim/curl"
	run_path="$work/shim:$PATH"
fi
printf 'install_test: transport %s\n' "$transport"

failed=0
check() { # check DESCRIPTION CONDITION...
	local what=$1
	shift
	if "$@"; then
		printf 'ok    %s\n' "$what"
	else
		printf 'FAIL  %s\n' "$what"
		failed=1
	fi
}

# run_case NAME VERSION [VAR=VALUE...]: runs the copy of install.sh from an empty working directory
# of its own, in a clean environment with the test override set; later VAR=VALUE arguments replace
# the defaults. Sets status, out, path_file, runner_temp and requests (the number of requests the
# fake release host received during the case).
run_case() {
	local name=$1 version=$2 before
	shift 2
	runner_temp="$work/$name/runner"
	path_file="$work/$name/github_path"
	out="$work/$name/output"
	mkdir -p "$runner_temp" "$work/$name/cwd"
	: >"$path_file"
	before=$(wc -l <"$log")
	set +e
	(
		cd "$work/$name/cwd" &&
			exec env -i PATH="$run_path" HOME="$work/$name" LC_ALL=C \
				RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="$runner_temp" GITHUB_PATH="$path_file" \
				CURL_CA_BUNDLE="$cert" SSL_CERT_FILE="$cert" SECRUNA_VERSION="$version" \
				SECRUNA_ACTION_TEST=1 SECRUNA_DOWNLOAD_BASE="$base" "$@" \
				bash "$copy/install.sh"
	) >"$out" 2>&1
	status=$?
	set -e
	requests=$(($(wc -l <"$log") - before))
}

# 1. A correct archive installs: only the binary, and its directory is added to GITHUB_PATH.
run_case good 1.0.0
check "good: exit 0" [ "$status" -eq 0 ]
check "good: GITHUB_PATH has the bin directory" [ "$(cat "$path_file")" = "$runner_temp/secruna/bin" ]
check "good: the binary is installed and executable" [ -x "$runner_temp/secruna/bin/secruna" ]
check "good: the binary is the archive's" cmp -s "$runner_temp/secruna/bin/secruna" <(printf '#!/bin/sh\necho secruna-fake\n')
check "good: nothing but the binary is extracted" [ "$(ls -A "$runner_temp/secruna/bin")" = secruna ]
check "good: one download" [ "$requests" -eq 1 ]

# 2. The Windows archive (.zip) installs secruna.exe.
run_case windows 1.0.0 RUNNER_OS=Windows
check "windows: exit 0" [ "$status" -eq 0 ]
check "windows: secruna.exe is installed" [ -s "$runner_temp/secruna/bin/secruna.exe" ]
check "windows: GITHUB_PATH has the bin directory" [ "$(cat "$path_file")" = "$runner_temp/secruna/bin" ]

# 3. An archive whose digest differs by one byte is refused; nothing is installed or added to the path.
run_case mismatch 1.0.1
check "mismatch: downloaded" [ "$requests" -eq 1 ]
check "mismatch: refused" [ "$status" -ne 0 ]
check "mismatch: says checksum mismatch" grep -qF -- "checksum mismatch" "$out"
check "mismatch: GITHUB_PATH unchanged" [ ! -s "$path_file" ]
check "mismatch: no binary" [ ! -e "$runner_temp/secruna/bin" ]

# 4. A version absent from checksums.txt is refused before any download.
run_case unlisted 9.9.9
check "unlisted: refused" [ "$status" -ne 0 ]
check "unlisted: says not listed" grep -qF -- "not listed" "$out"
check "unlisted: no download" [ "$requests" -eq 0 ]
check "unlisted: GITHUB_PATH unchanged" [ ! -s "$path_file" ]

# 5. A listed version without a line for this platform is refused before any download.
run_case platform 1.0.1 RUNNER_ARCH=ARM64
check "unlisted platform: refused" [ "$status" -ne 0 ]
check "unlisted platform: says not listed" grep -qF -- "not listed" "$out"
check "unlisted platform: no download" [ "$requests" -eq 0 ]

# 6. An archive with one '..', absolute or drive-letter member is refused and writes nothing outside
# the target directory. Each archive has exactly one unsafe member, so each pattern is tested alone.
for spec in "rel-tar 1.0.2 Linux" "rel-zip 1.0.2 Windows" "abs-tar 1.0.3 Linux" "abs-zip 1.0.3 Windows" \
	"drive-zip 1.0.4 Windows"; do
	read -r kind version os <<<"$spec"
	run_case "traversal-$kind" "$version" RUNNER_OS="$os"
	check "traversal $kind: downloaded" [ "$requests" -eq 1 ]
	check "traversal $kind: refused" [ "$status" -ne 0 ]
	check "traversal $kind: says unsafe path" grep -qF -- "unsafe path" "$out"
	check "traversal $kind: GITHUB_PATH unchanged" [ ! -s "$path_file" ]
	check "traversal $kind: no binary" [ ! -e "$runner_temp/secruna/bin" ]
done
check "traversal: no file written outside the target" [ -z "$(find "$work" -name '*escape-*' -print)" ]

# 7. Injection through the version input is refused as an invalid version; no injected command runs.
injected=0
for version in "1.0.0; echo pwned" "1.0.0; touch $work/pwned" "\$(touch $work/pwned)" \
	"\`touch $work/pwned\`" $'1.0.0\ntouch '"$work/pwned" "1.0.0 && touch $work/pwned" "../1.0.0" "1.0.0+build.1" ""; do
	injected=$((injected + 1))
	run_case "inject-$injected" "$version"
	check "injection $injected: refused" [ "$status" -ne 0 ]
	check "injection $injected: says invalid version" grep -qF -- "invalid version" "$out"
	check "injection $injected: no download" [ "$requests" -eq 0 ]
	check "injection $injected: no echo of the input" [ "$(grep -c pwned "$out")" = 0 ]
done
check "injection: no injected command ran" [ ! -e "$work/pwned" ]
run_case prerelease 1.0.0-rc.1
check "pre-release version: valid, but not listed" grep -qF -- "version 1.0.0-rc.1 is not listed" "$out"

# 8. Without SECRUNA_ACTION_TEST=1 the download base override is ignored: the script goes to
# github.com (through an unreachable proxy, so that the test uses no network) and the fake release
# host receives nothing. NO_PROXY exempts 127.0.0.1 from that proxy, so a request to the fake host
# would reach it and be counted: without it the dead proxy would swallow such a request as well, and
# the "not contacted" check could not fail.
for flag in "" 0 true yes; do
	run_case "production-$flag" 1.0.0 SECRUNA_ACTION_TEST="$flag" \
		HTTPS_PROXY=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
	check "production (SECRUNA_ACTION_TEST='$flag'): refused" [ "$status" -ne 0 ]
	check "production (SECRUNA_ACTION_TEST='$flag'): local server not contacted" [ "$requests" -eq 0 ]
	check "production (SECRUNA_ACTION_TEST='$flag'): uses the release URL" grep -qF -- \
		"https://github.com/secruna/secruna/releases/download/v1.0.0/secruna_1.0.0_linux_amd64.tar.gz" "$out"
	check "production (SECRUNA_ACTION_TEST='$flag'): GITHUB_PATH unchanged" [ ! -s "$path_file" ]
done

# With the test flag the base is replaced, never the transport: curl refuses a plain HTTP base (exit
# code 1, unsupported protocol) before it connects. Cases 3 and 4 show that the checksum and the
# version are still checked with the flag set.
run_case plain-http 1.0.0 SECRUNA_DOWNLOAD_BASE="http://${base#https://}"
check "plain HTTP base: refused" [ "$status" -ne 0 ]
check "plain HTTP base: curl refused the protocol" grep -qF -- "curl: (1)" "$out"
check "plain HTTP base: no request" [ "$requests" -eq 0 ]
check "plain HTTP base: GITHUB_PATH unchanged" [ ! -s "$path_file" ]

# 9. Unknown runner platform and missing runner variables are refused.
run_case os 1.0.0 RUNNER_OS=Plan9
check "unknown RUNNER_OS: refused" [ "$status" -ne 0 ]
check "unknown RUNNER_OS: no download" [ "$requests" -eq 0 ]
run_case arch 1.0.0 RUNNER_ARCH=X86
check "unknown RUNNER_ARCH: refused" [ "$status" -ne 0 ]
run_case nopath 1.0.0 GITHUB_PATH=
check "missing GITHUB_PATH: refused" [ "$status" -ne 0 ]
check "missing GITHUB_PATH: no download" [ "$requests" -eq 0 ]

# 10. The binary's own member must be one regular file of at most 256 MiB.
for spec in "symlink 1.0.5 Linux" "hardlink 1.0.6 Linux" "twice 1.0.7 Linux" "directory 1.0.8 Linux" \
	"oversize-tar 1.0.9 Linux" "oversize-zip 1.0.9 Windows"; do
	read -r kind version os <<<"$spec"
	run_case "member-$kind" "$version" RUNNER_OS="$os"
	check "member $kind: downloaded" [ "$requests" -eq 1 ]
	check "member $kind: refused" [ "$status" -ne 0 ]
	check "member $kind: GITHUB_PATH unchanged" [ ! -s "$path_file" ]
	check "member $kind: no binary" [ ! -e "$runner_temp/secruna/bin" ]
done

# 11. Windows without unzip: install.sh reads the zip with System32\tar.exe. PATH holds wrappers of the
# tools it needs and no unzip; stand-ins for cygpath and tar.exe (CR LF line ends, links extracted as
# links) show the branch's logic, not the behaviour of the real tar.exe.
nounzip="$work/nounzip"
system32="$work/winroot/System32"
mkdir -p "$nounzip" "$system32"
for tool in awk bash chmod cp curl dirname head mkdir mktemp mv rm sha256sum shasum wc; do
	real=$(PATH="$run_path" command -v "$tool") || continue
	printf '#!/bin/sh\nexec "%s" "$@"\n' "$real" >"$nounzip/$tool"
done
printf '#!/bin/sh\nprintf "%%s\\n" "$2"\n' >"$nounzip/cygpath"
printf '#!/bin/sh\nexec "%s" -I "%s" "$@"\n' "$(command -v python3)" "$work/wintar.py" >"$system32/tar.exe"
chmod +x "$nounzip"/* "$system32/tar.exe"
cat >"$work/wintar.py" <<'PY'
import os, stat, sys, zipfile
mode, archive = sys.argv[1:3]
with zipfile.ZipFile(archive) as z:
    if mode == "-tf":
        for name in z.namelist():
            sys.stdout.write(name + "\r\n")
    elif mode == "-xf" and sys.argv[3] == "-C" and len(sys.argv) == 6:
        info = z.getinfo(sys.argv[5])
        path = os.path.join(sys.argv[4], info.filename)
        if stat.S_ISLNK(info.external_attr >> 16):
            os.symlink(z.read(info).decode(), path)
        else:
            with open(path, "wb") as f:
                f.write(z.read(info))
    else:
        sys.exit("tar.exe stand-in: unexpected arguments")
PY
run_case wintar 1.0.0 RUNNER_OS=Windows PATH="$nounzip" SYSTEMROOT="$work/winroot"
check "tar.exe: exit 0" [ "$status" -eq 0 ]
check "tar.exe: the binary is the archive's" cmp -s "$runner_temp/secruna/bin/secruna.exe" <(printf '#!/bin/sh\necho secruna-fake\n')
check "tar.exe: GITHUB_PATH has the bin directory" [ "$(cat "$path_file")" = "$runner_temp/secruna/bin" ]
for spec in "traversal 1.0.2" "symlink 1.0.5" "oversize 1.0.9"; do
	read -r kind version <<<"$spec"
	run_case "wintar-$kind" "$version" RUNNER_OS=Windows PATH="$nounzip" SYSTEMROOT="$work/winroot"
	check "tar.exe $kind: downloaded" [ "$requests" -eq 1 ]
	check "tar.exe $kind: refused" [ "$status" -ne 0 ]
	check "tar.exe $kind: GITHUB_PATH unchanged" [ ! -s "$path_file" ]
	check "tar.exe $kind: no binary" [ ! -e "$runner_temp/secruna/bin" ]
done
run_case nozip 1.0.0 RUNNER_OS=Windows PATH="$nounzip"
check "neither unzip nor tar.exe: refused" [ "$status" -ne 0 ]
check "neither unzip nor tar.exe: says so" grep -qF -- "neither unzip nor" "$out"
check "neither unzip nor tar.exe: GITHUB_PATH unchanged" [ ! -s "$path_file" ]

if [[ $failed -ne 0 ]]; then
	printf 'install_test: FAILED\n'
	exit 1
fi
printf 'install_test: all cases passed\n'
