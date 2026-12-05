#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# Offline fixtures; server (default) exercises local TLS, shim needs no listening socket.
# Use shellcheck mode to check the template, rendered scripts and harness without transport.
set -euo pipefail
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$root"
work=$(mktemp -d "${TMPDIR:-/tmp}/install-ci-test.XXXXXX")
pid=
done=0
# bash 3.2 can end the shell with status 0 on an error inside a condition: only a run that
# reaches the end passes.
trap 'if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; fi; rm -rf "$work"; [[ $done == 1 ]] || exit 1' EXIT
transport=${1:-server}
[[ $transport == server || $transport == shim || $transport == shellcheck ]]
mkdir -p "$work/assets" "$work/shim"
python3 - "$work" <<'PY'
import gzip, hashlib, io, os, sys, tarfile, zipfile
root = sys.argv[1]
platforms = ['darwin_amd64.tar.gz','darwin_arm64.tar.gz','linux_amd64.tar.gz','linux_arm64.tar.gz','windows_amd64.zip']
for case in ['good','mismatch','parent','absolute']:
    release = root+'/'+case
    os.makedirs(release)
    lines = []
    for platform in platforms:
        exe = 'secruna.exe' if platform.endswith('.zip') else 'secruna'
        members = [(exe,b'#!/bin/sh\necho fixture\n'),('NOTICE',b'fixture')]
        if case == 'parent': members.append(('../escape',b'x'))
        if case == 'absolute': members.append((root+'/escape',b'x'))
        buf = io.BytesIO()
        if platform.endswith('.zip'):
            with zipfile.ZipFile(buf,'w') as archive:
                for name,data in members: archive.writestr(zipfile.ZipInfo(name,(1980,1,1,0,0,0)),data)
            data = buf.getvalue()
        else:
            with tarfile.open(fileobj=buf,mode='w') as archive:
                for name,data in members:
                    info = tarfile.TarInfo(name); info.size=len(data); info.mode=0o755
                    archive.addfile(info,io.BytesIO(data))
            data = gzip.compress(buf.getvalue(),mtime=0)
        name = 'secruna_0.1.0_'+platform
        lines.append(hashlib.sha256(data).hexdigest()+'  '+name+'\n')
        if case == 'mismatch': data=data[:-1]+bytes([data[-1]^1])
        dest = root+'/assets/'+case+'/v0.1.0'
        os.makedirs(dest,exist_ok=True)
        open(dest+'/'+name,'wb').write(data)
    open(release+'/checksums.txt','w').writelines(lines)
    open(release+'/checksums.txt.sigstore.json','w').write('fixture bundle')
PY
# Controlled verifier substitute for transport tests, never a production verification bypass.
printf '#!/bin/sh\nexit 0\n' >"$work/cosign"
chmod +x "$work/cosign"
for case in good mismatch parent absolute; do
 tools/go run ./tools/gen/installci --dry-run --release "$work/$case" --out "$work/$case/install-ci.sh" --cosign "$work/cosign"
done
if [[ $transport == shellcheck ]]; then
 status=0
 shellcheck -s sh integrations/ci/install-ci.sh.tmpl || status=1
 for case in good mismatch parent absolute; do
  shellcheck -s sh "$work/$case/install-ci.sh" || status=1
 done
 shellcheck -s bash integrations/ci/test/install_ci_test.sh || status=1
 done=1
 exit "$status"
fi
# Dry runs must refuse failed verification in both public and private release modes.
printf '#!/bin/sh\nexit 1\n' >"$work/reject-cosign"
chmod +x "$work/reject-cosign"
cp "$work/good/checksums.txt.sigstore.json" "$work/good/checksums.txt.sig"
for mode in public private; do
 args=(); [[ $mode != private ]] || args=(--key release/cosign.pub)
 if tools/go run ./tools/gen/installci --dry-run --release "$work/good" \
  --out "$work/refused.sh" --cosign "$work/reject-cosign" ${args[@]+"${args[@]}"} >"$work/refusal" 2>&1; then
  echo 'rendered after failed verification' >&2; exit 1
 fi
 [[ ! -e $work/refused.sh ]]
 grep -q 'signature does not verify' "$work/refusal"
 printf 'ok %s dry-run verification refusal\n' "$mode"
done
cat >"$work/shim/uname" <<'SH'
#!/bin/sh
case "$1" in -s) echo "$TEST_OS";; -m) echo "$TEST_ARCH";; *) exit 1;; esac
SH
cat >"$work/shim/curl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
url=${!#}
printf '%s\n' "$url" >>"$TEST_LOG"
args=" $* "
for flag in ' --proto =https ' ' --proto-redir =https ' ' --tlsv1.2 ' ' -fsSL '; do
 [[ $args == *"$flag"* ]]
done
# Never contact a remote host, including in the production override test.
[[ $url == "$TEST_BASE"/* ]] || exit 22
if [[ $TEST_TRANSPORT == server ]]; then exec "$TEST_CURL" "$@"; fi
out=
while (($#)); do if [[ $1 == -o ]]; then out=$2; shift; fi; shift; done
cp "$TEST_ASSETS/${url#"$TEST_BASE"/}" "$out"
SH
chmod +x "$work/shim/"*
base=https://127.0.0.1:9
if [[ $transport == server ]]; then
 openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 \
  -addext subjectAltName=IP:127.0.0.1 -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
 python3 - "$work" <<'PY' &
import http.server, ssl, sys
root=sys.argv[1]
class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self,*a,**k): super().__init__(*a,directory=root+'/assets',**k)
    def log_message(self,*a): pass
server=http.server.HTTPServer(('127.0.0.1',0),Handler)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(root+'/cert.pem',root+'/key.pem')
server.socket=ctx.wrap_socket(server.socket,server_side=True)
open(root+'/port','w').write(str(server.server_port))
server.serve_forever()
PY
 pid=$!
 for _ in {1..100}; do [[ -s $work/port ]] && break; kill -0 "$pid" || break; sleep 0.1; done
 [[ -s $work/port ]] || { echo 'local HTTPS server unavailable' >&2; exit 2; }
 base="https://127.0.0.1:$(cat "$work/port")"
fi
for platform in Linux:x86_64 Linux:aarch64 Darwin:x86_64 Darwin:arm64 MINGW64_NT:AMD64; do
 for case in good mismatch parent absolute production production-unset; do
  fixture=$case; [[ $case != production* ]] || fixture=good
  switch=(SECRUNA_CI_INSTALL_TEST=1)
  [[ $case != production ]] || switch=(SECRUNA_CI_INSTALL_TEST=0)
  [[ $case != production-unset ]] || switch=()
  target="$work/out-$platform-$case"
  : >"$work/requests"
  status=0
  env -i PATH="$work/shim:$PATH" LC_ALL=C TMPDIR="$work" TEST_OS="${platform%:*}" TEST_ARCH="${platform#*:}" \
   TEST_BASE="$base" TEST_LOG="$work/requests" TEST_ASSETS="$work/assets" TEST_TRANSPORT="$transport" \
   TEST_CURL="$(command -v curl)" CURL_CA_BUNDLE="$work/cert.pem" \
   ${switch[@]+"${switch[@]}"} \
   SECRUNA_DOWNLOAD_BASE="$base/$fixture" SECRUNA_INSTALL_DIR="$target" \
   sh "$work/$fixture/install-ci.sh" >"$work/output" 2>&1 || status=$?
  if [[ $case == good ]]; then
   [[ $status == 0 ]] || { cat "$work/output"; exit 1; }
   exe=secruna; [[ $platform != MINGW* ]] || exe=secruna.exe
   [[ -x $target/$exe && -x $target/secruna-pr-base && ! -e $target/NOTICE ]]
   cmp integrations/ci/secruna-pr-base "$target/secruna-pr-base"
  else
   [[ $status != 0 && ! -e $target && ! -e $work/escape ]]
   case $case in
    mismatch) grep -q 'checksum mismatch' "$work/output";;
    parent|absolute) grep -q 'unsafe path' "$work/output";;
    production*) grep -q '^https://github.com/secruna/secruna/releases/download/v0.1.0/' "$work/requests";;
   esac
  fi
  printf 'ok %s %s\n' "$platform" "$case"
 done
done
done=1
