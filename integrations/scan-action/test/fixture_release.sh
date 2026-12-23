#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Harness of action-test.yml while no release exists: packs BINARY as this runner's archive of
# VERSION, appends its SHA-256 to the runner's copy of checksums.txt and serves it on
# https://127.0.0.1:PORT (self-signed DIR/cert.pem), so install.sh verifies it as a release.
# Usage: fixture_release.sh BINARY VERSION PORT DIR. Needs python3 (or python) and openssl.
# Refuses to run off a GitHub runner: checksums.txt is a tracked file that pins release digests, and
# a developer could commit the appended line.
set -euo pipefail

[[ ${GITHUB_ACTIONS:-} == true ]] || {
	printf 'fixture_release: runs only on a GitHub runner (GITHUB_ACTIONS=true): it changes checksums.txt\n' >&2
	exit 2
}

binary=$1 version=$2 port=$3 dir=$4
here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
sums="$(dirname -- "$here")/checksums.txt"
py=python3
"$py" -c '' 2>/dev/null || py=python

case $RUNNER_OS in
Linux) os=linux ext=tar.gz exe=secruna ;;
macOS) os=darwin ext=tar.gz exe=secruna ;;
Windows) os=windows ext=zip exe=secruna.exe ;;
esac
case $RUNNER_ARCH in X64) arch=amd64 ;; ARM64) arch=arm64 ;; esac
file="secruna_${version}_${os}_${arch}.${ext}"

mkdir -p "$dir/assets/v$version"
"$py" -I - "$binary" "$exe" "$dir/assets/v$version/$file" "$sums" <<'PY'
import hashlib, io, sys, tarfile, zipfile
binary, exe, out, sums = sys.argv[1:5]
data = open(binary, "rb").read()
buf = io.BytesIO()
if out.endswith(".zip"):
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(zipfile.ZipInfo(exe, (1980, 1, 1, 0, 0, 0)), data)
else:
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        info = tarfile.TarInfo(exe); info.size = len(data); info.mode = 0o755
        t.addfile(info, io.BytesIO(data))
open(out, "wb").write(buf.getvalue())
with open(sums, "a") as f:
    f.write("%s  %s\n" % (hashlib.sha256(buf.getvalue()).hexdigest(), out.replace("\\", "/").rsplit("/", 1)[1]))
PY

printf '[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=127.0.0.1\n[ext]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:true\n' >"$dir/cert.cnf"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -config "$dir/cert.cnf" \
	-keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null

cat >"$dir/server.py" <<'PY'
import functools, http.server, ssl, sys
root, cert, key, port = sys.argv[1:5]
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=root)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", int(port)), handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
nohup "$py" -I "$dir/server.py" "$dir/assets" "$dir/cert.pem" "$dir/key.pem" "$port" >"$dir/server.log" 2>&1 &
for _ in $(seq 1 50); do
	curl -fsS --cacert "$dir/cert.pem" -o /dev/null "https://127.0.0.1:$port/v$version/$file" && exit 0
	sleep 0.2
done
printf 'fixture_release: the HTTPS server did not start\n' >&2
cat "$dir/server.log" >&2
exit 1
