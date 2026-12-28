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
        # Different bytes per platform: the tests also see the archive of another platform.
        binary = b'#!/bin/sh\necho fixture '+platform.encode()+b'\n'
        members = [(exe,binary),('NOTICE',b'fixture')]
        if case == 'good': open(root+'/binary-'+platform.split('.')[0],'wb').write(binary)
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
# The generator never replaces an existing output.
printf 'earlier\n' >"$work/existing.sh"
if tools/go run ./tools/gen/installci --dry-run --release "$work/good" --out "$work/existing.sh" \
 --cosign "$work/cosign" 2>/dev/null; then
 echo 'replaced an existing output' >&2; exit 1
fi
[[ $(cat "$work/existing.sh") == earlier ]]
printf 'ok existing generator output kept\n'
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
# A host without unzip gets a stand-in, so that the Windows branch still runs.
if ! command -v unzip >/dev/null 2>&1; then
 echo 'NOT ASSESSED: the real unzip (absent; a stand-in reads the zip archives)'
 cat >"$work/unzip.py" <<'PY'
import sys, zipfile
mode, path = sys.argv[1:3]
with zipfile.ZipFile(path) as z:
    if mode == '-Z1': print('\n'.join(z.namelist()))
    elif mode == '-p': sys.stdout.buffer.write(z.read(sys.argv[3]))
    else: sys.exit('unzip stand-in: unexpected arguments')
PY
 printf '#!/bin/sh\nexec "%s" -I "%s" "$@"\n' "$(command -v python3)" "$work/unzip.py" >"$work/shim/unzip"
fi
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
# run PLATFORM FIXTURE SCRIPT [VAR=VALUE...]: run an installer with only these variables; sets status.
shell=$(command -v sh)
run() {
 local platform=$1 fixture=$2 script=$3
 shift 3
 : >"$work/requests"
 status=0
 env -i PATH="$work/shim:$PATH" LC_ALL=C TMPDIR="$work" TEST_OS="${platform%:*}" TEST_ARCH="${platform#*:}" \
  TEST_BASE="$base" TEST_LOG="$work/requests" TEST_ASSETS="$work/assets" TEST_TRANSPORT="$transport" \
  TEST_CURL="$(command -v curl)" CURL_CA_BUNDLE="$work/cert.pem" \
  SECRUNA_DOWNLOAD_BASE="$base/$fixture" "$@" "$shell" "$script" >"$work/output" 2>&1 || status=$?
}
for spec in Linux:x86_64=linux_amd64 Linux:aarch64=linux_arm64 Darwin:x86_64=darwin_amd64 \
 Darwin:arm64=darwin_arm64 MINGW64_NT:AMD64=windows_amd64; do
 platform=${spec%%=*}
 for case in good mismatch parent absolute production production-unset; do
  fixture=$case; [[ $case != production* ]] || fixture=good
  switch=(SECRUNA_CI_INSTALL_TEST=1)
  [[ $case != production ]] || switch=(SECRUNA_CI_INSTALL_TEST=0)
  [[ $case != production-unset ]] || switch=()
  target="$work/out-$platform-$case"
  run "$platform" "$fixture" "$work/$fixture/install-ci.sh" ${switch[@]+"${switch[@]}"} SECRUNA_INSTALL_DIR="$target"
  if [[ $case == good ]]; then
   [[ $status == 0 ]] || { cat "$work/output"; exit 1; }
   exe=secruna; [[ $platform != MINGW* ]] || exe=secruna.exe
   [[ -x $target/$exe && -x $target/secruna-pr-base && ! -e $target/NOTICE ]]
   cmp "$work/binary-${spec#*=}" "$target/$exe"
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

# The cases below run the good archive with the test switch on; the script and the PATH vary.
good="$work/good/install-ci.sh"
on=SECRUNA_CI_INSTALL_TEST=1
fail() { printf 'FAIL %s (exit %s)\n' "$1" "$status" >&2; cat "$work/output" >&2; exit 1; }
# refused NAME MESSAGE TARGET: the run failed with the message and left nothing in the target.
refused() {
 [[ $status != 0 ]] || fail "$1: accepted"
 grep -qF -- "$2" "$work/output" || fail "$1: no message '$2'"
 [[ ! -e $3 ]] || fail "$1: the target exists"
 printf 'ok %s\n' "$1"
}

# Without SECRUNA_INSTALL_DIR the files go to ./.secruna/bin of the working directory.
mkdir "$work/checkout"
cd "$work/checkout"
run Linux:x86_64 good "$good" "$on"
cd "$root"
[[ $status == 0 && -x $work/checkout/.secruna/bin/secruna && -x $work/checkout/.secruna/bin/secruna-pr-base ]] ||
 fail 'default directory'
cmp "$work/binary-linux_amd64" "$work/checkout/.secruna/bin/secruna"
printf 'ok default directory\n'

for spec in 'FreeBSD:x86_64 unsupported OS' 'Linux:riscv64 unsupported architecture' 'Linux:i686 unsupported architecture'; do
 run "${spec%% *}" good "$good" "$on" SECRUNA_INSTALL_DIR="$work/unsupported"
 [[ ! -s $work/requests ]] || fail 'unsupported platform: downloaded'
 refused "${spec%% *}" "${spec#* }" "$work/unsupported"
done

# toolbox DIR TOOL...: a PATH with the harness doubles and only the named tools of the host.
toolbox() {
 local dir=$1 tool real
 shift
 mkdir "$dir"
 cp "$work/shim/uname" "$work/shim/curl" "$dir/"
 for tool in "$@"; do
  real=$(command -v "$tool") || continue
  printf '#!/bin/sh\nexec "%s" "$@"\n' "$real" >"$dir/$tool"
  chmod +x "$dir/$tool"
 done
}
tools=(awk bash cat chmod cp env gzip head mkdir mktemp mv rm sleep tar tr wc)
for missing in curl gzip tar digest; do
 want=$missing
 [[ $missing != digest ]] || want='sha256sum or shasum'
 toolbox "$work/no-$missing" "${tools[@]}" sha256sum shasum
 case $missing in digest) rm -f "$work/no-digest/sha256sum" "$work/no-digest/shasum";; *) rm "$work/no-$missing/$missing";; esac
 run Linux:x86_64 good "$good" "$on" SECRUNA_INSTALL_DIR="$work/missing" PATH="$work/no-$missing"
 [[ ! -s $work/requests ]] || fail "missing $missing: downloaded"
 refused "missing $missing" "missing command: $want" "$work/missing"
done

# Windows without unzip: stand-ins for cygpath and tar.exe (CR LF line ends) show the branch's logic,
# not the behaviour of the real tar.exe.
toolbox "$work/no-unzip" "${tools[@]}" sha256sum shasum
run MINGW64_NT:AMD64 good "$good" "$on" SECRUNA_INSTALL_DIR="$work/no-zip" PATH="$work/no-unzip"
refused 'no unzip and no tar.exe' 'no unzip and no tar.exe' "$work/no-zip"
mkdir -p "$work/winroot/System32"
cat >"$work/wintar.py" <<'PY'
import os, sys, zipfile
mode, path = sys.argv[1:3]
with zipfile.ZipFile(path) as z:
    if mode == '-tf': sys.stdout.write(''.join(n+'\r\n' for n in z.namelist()))
    elif mode == '-xf' and sys.argv[3] == '-C': open(os.path.join(sys.argv[4],sys.argv[5]),'wb').write(z.read(sys.argv[5]))
    else: sys.exit('tar.exe stand-in: unexpected arguments')
PY
printf '#!/bin/sh\nexec "%s" -I "%s" "$@"\n' "$(command -v python3)" "$work/wintar.py" >"$work/winroot/System32/tar.exe"
cat >"$work/no-unzip/cygpath" <<'SH'
#!/bin/sh
printf '%s\n' "$2"
SH
chmod +x "$work/winroot/System32/tar.exe" "$work/no-unzip/cygpath"
wintar=(SYSTEMROOT="$work/winroot" PATH="$work/no-unzip")
run MINGW64_NT:AMD64 good "$good" "$on" SECRUNA_INSTALL_DIR="$work/wintar" "${wintar[@]}"
[[ $status == 0 && -x $work/wintar/secruna.exe && -x $work/wintar/secruna-pr-base ]] || fail 'tar.exe'
cmp "$work/binary-windows_amd64" "$work/wintar/secruna.exe"
printf 'ok tar.exe\n'
run MINGW64_NT:AMD64 parent "$work/parent/install-ci.sh" "$on" SECRUNA_INSTALL_DIR="$work/wintar-parent" "${wintar[@]}"
refused 'tar.exe parent' 'unsafe path' "$work/wintar-parent"

# The limits are constants of the script; lower them in a copy.
lower() {
 sed "s/^$1=[0-9]*\$/$1=$2/" "$good" >"$work/$1.sh"
 grep -qx "$1=$2" "$work/$1.sh" || { echo "the installer has no limit $1" >&2; exit 1; }
}
lower max 16
run Linux:x86_64 good "$work/max.sh" "$on" SECRUNA_INSTALL_DIR="$work/large"
refused 'large tar.gz' 'larger than' "$work/large"
run MINGW64_NT:AMD64 good "$work/max.sh" "$on" SECRUNA_INSTALL_DIR="$work/large"
refused 'large zip' 'larger than' "$work/large"
run MINGW64_NT:AMD64 good "$work/max.sh" "$on" SECRUNA_INSTALL_DIR="$work/large" "${wintar[@]}"
refused 'large zip, tar.exe' 'larger than' "$work/large"
lower names_max 8
run Linux:x86_64 good "$work/names_max.sh" "$on" SECRUNA_INSTALL_DIR="$work/names-large"
refused 'long member list' 'cannot list archive' "$work/names-large"
lower seconds 1
mkdir "$work/slow"
for tool in gzip tar unzip; do
 printf '#!/bin/sh\nexec sleep 60\n' >"$work/slow/$tool"
done
chmod +x "$work/slow/"*
for spec in 'Linux:x86_64 cannot decompress archive' 'MINGW64_NT:AMD64 cannot list archive'; do
 SECONDS=0
 run "${spec%% *}" good "$work/seconds.sh" "$on" SECRUNA_INSTALL_DIR="$work/stalled" PATH="$work/slow:$work/shim:$PATH"
 ((SECONDS < 30)) || fail 'stalled tool: not stopped'
 refused "stalled tool ${spec%% *}" "${spec#* }" "$work/stalled"
done

# Both files change or neither does: the second move fails, or a signal arrives after the first.
mv=$(command -v mv)
mkdir "$work/fail" "$work/signal"
cat >"$work/fail/mv" <<SH
#!/bin/sh
case "\$*" in *old-*) ;; *"\$TEST_TARGET/secruna-pr-base") echo 'mv: injected failure' >&2; exit 1;; esac
exec "$mv" "\$@"
SH
cat >"$work/signal/mv" <<SH
#!/bin/sh
case "\$*" in *old-*) ;; *"\$TEST_TARGET/secruna") "$mv" "\$@"; kill -TERM "\$PPID"; exit 0;; esac
exec "$mv" "\$@"
SH
chmod +x "$work/fail/mv" "$work/signal/mv"
for fault in fail signal; do
 for before in absent present; do
  target="$work/$fault-$before"
  mkdir "$target"
  if [[ $before == present ]]; then
   printf 'old binary\n' >"$target/secruna"
   printf 'old helper\n' >"$target/secruna-pr-base"
  fi
  run Linux:x86_64 good "$good" "$on" SECRUNA_INSTALL_DIR="$target" TEST_TARGET="$target" PATH="$work/$fault:$work/shim:$PATH"
  [[ $status != 0 ]] || fail "$fault $before: reported success"
  if [[ $before == present ]]; then
   [[ $(cat "$target/secruna") == 'old binary' && $(cat "$target/secruna-pr-base") == 'old helper' ]] || fail "$fault $before: mixed files"
   rm "$target/secruna" "$target/secruna-pr-base"
  fi
  [[ -z $(ls -A "$target") ]] || fail "$fault $before: files left behind"
  # The recovery is to run the installer again.
  run Linux:x86_64 good "$good" "$on" SECRUNA_INSTALL_DIR="$target"
  [[ $status == 0 && -x $target/secruna && -x $target/secruna-pr-base ]] || fail "$fault $before: rerun"
  cmp "$work/binary-linux_amd64" "$target/secruna"
  printf 'ok move %s, previous files %s\n' "$fault" "$before"
 done
done

# An earlier installation is replaced; a link or a directory in its place is refused and left alone.
target="$work/replace"
mkdir "$target"
printf 'old binary\n' >"$target/secruna"
printf 'old helper\n' >"$target/secruna-pr-base"
run Linux:x86_64 good "$good" "$on" SECRUNA_INSTALL_DIR="$target"
[[ $status == 0 ]] || fail 'replace'
cmp integrations/ci/secruna-pr-base "$target/secruna-pr-base"
cmp "$work/binary-linux_amd64" "$target/secruna"
[[ $(find "$target" -mindepth 1 | wc -l) -eq 2 ]] || fail 'replace: files left behind'
printf 'ok replace\n'
for kind in link directory; do
 target="$work/invalid-$kind"
 mkdir "$target"
 if [[ $kind == link ]]; then ln -s /nonexistent "$target/secruna-pr-base"; else mkdir "$target/secruna-pr-base"; fi
 run Linux:x86_64 good "$good" "$on" SECRUNA_INSTALL_DIR="$target"
 [[ $(ls -A "$target") == secruna-pr-base ]] || fail "existing $kind: changed the target"
 refused "existing $kind" 'invalid install destination' "$target/secruna"
done
[[ -z $(find "$work" -maxdepth 1 -name 'secruna-ci.*') ]] || { echo 'temporary directories left behind' >&2; exit 1; }
done=1
