#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Integration test of the npm packages (tech-stack §8; NFR-0.4, NFR-0.6). From the repo root:
#   integrations/npm/test/install_test.sh DIST VERSION
# DIST is the GoReleaser output (dist/release), VERSION has no "v".
set -eu

fail() {
	echo "install_test: FAIL: $*" >&2
	exit 1
}

# inside PKGS VERSION FIXTURE: step 3, run in the container.
inside() {
	pkgs=$1 version=$2 fixture=$3
	app=$(mktemp -d "${TMPDIR:-/tmp}/secruna-npm-app.XXXXXX")
	trap 'chmod -R u+w "$app" 2>/dev/null || true; rm -rf "$app"' EXIT
	cd "$app"
	export npm_config_cache="$app/.npm" npm_config_update_notifier=false npm_config_audit=false npm_config_fund=false
	printf '{"name":"app","version":"1.0.0","private":true}\n' >package.json
	key=$(node -p 'process.platform + "-" + process.arch')
	npm install --ignore-scripts --offline --no-save "$pkgs/secruna-cli-$version.tgz" "$pkgs/secruna-cli-$key-$version.tgz" \
		|| fail "npm install of the tarballs"
	if find node_modules -name '*.tgz' -o -name binding.gyp | grep -q .; then fail "unexpected files in node_modules"; fi

	code=0
	out=$(npx --offline --no-install secruna version) || code=$?
	echo "npx secruna version: $out (exit $code)"
	[ "$code" -eq 0 ] || fail "npx secruna version exited $code, want 0"
	case "$out" in "secruna $version "*) ;; *) fail "npx secruna version printed '$out', want 'secruna $version ...'" ;; esac

	# A work tree with a high finding; the image has no git, so the marker is written by hand.
	cp -R "$fixture" fx
	chmod -R u+w fx
	mkdir -p fx/.git/objects fx/.git/refs
	printf 'ref: refs/heads/main\n' >fx/.git/HEAD
	code=0
	npx --offline --no-install secruna scan --quiet fx >/dev/null || code=$?
	echo "npx secruna scan (high fixture): exit $code"
	[ "$code" -eq 1 ] || fail "secruna scan exited $code through the launcher, want 1"

	# An unsupported platform, simulated by a preload that overrides process.platform and arch.
	printf "Object.defineProperty(process, 'platform', { value: 'aix' });\nObject.defineProperty(process, 'arch', { value: 'ppc64' });\n" >unsupported.cjs
	code=0
	node -r ./unsupported.cjs node_modules/@secruna/cli/bin/secruna.js version 2>err.txt || code=$?
	echo "unsupported platform: exit $code: $(cat err.txt)"
	[ "$code" -eq 2 ] || fail "launcher on an unsupported platform exited $code, want 2"
	grep -q 'aix-ppc64 is not supported' err.txt || fail "launcher message does not name the platform"

	# Installed without the optional platform package (as with --omit=optional).
	rm -rf "node_modules/@secruna/cli-$key"
	code=0
	node node_modules/@secruna/cli/bin/secruna.js version 2>err.txt || code=$?
	echo "missing platform package: exit $code: $(cat err.txt)"
	[ "$code" -eq 2 ] || fail "launcher without its platform package exited $code, want 2"
	grep -q "@secruna/cli-$key is not installed" err.txt || fail "launcher message does not say the platform package is missing"
	echo "install_test: install step passed"
}

if [ "${1:-}" = "-inside" ]; then
	shift
	inside "$@"
	exit 0
fi

[ $# -eq 2 ] || { echo "usage: $0 DIST VERSION" >&2; exit 2; }
dist=$1 version=$2
root=$(pwd)
[ -f "$root/integrations/npm/cli/package.json" ] || { echo "install_test: run from the repository root" >&2; exit 2; }
NPM=${NPM:-npm}
# npm pack runs with the npm of the host Node.js, which must be the pinned one.
want_node=v$(cat "$root/.nvmrc")
got_node=$(node --version 2>/dev/null || true)
[ "$got_node" = "$want_node" ] || fail "host Node.js is '${got_node:-absent}', want $want_node (.nvmrc)"

work=$(mktemp -d "${TMPDIR:-/tmp}/secruna-npm.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/tgz"

echo "== 1. generate the packages"
tools/go run ./tools/gen/npm -dist "$dist" -version "$version" -out "$work/npm" || fail "generator"

echo "== 2. npm pack: each tarball holds package.json, README.md, LICENSE and the binary or the launcher"
n=0
for dir in "$work"/npm/*/; do
	name=$(basename "$dir")
	case "$name" in
	cli) bin=bin/secruna.js ;;
	cli-win32-*) bin=bin/secruna.exe ;;
	*) bin=bin/secruna ;;
	esac
	tgz=$(npm_config_cache="$work/.npm" "$NPM" pack --ignore-scripts --silent --pack-destination "$work/tgz" "$dir") || fail "npm pack $name"
	got=$(tar -tzf "$work/tgz/$tgz" | LC_ALL=C sort | tr '\n' ' ')
	want=$(printf 'package/%s\n' LICENSE README.md "$bin" package.json | LC_ALL=C sort | tr '\n' ' ')
	[ "$got" = "$want" ] || fail "$tgz holds '$got', want '$want'"
	echo "$tgz: $got"
	n=$((n + 1))
done
[ "$n" -eq 6 ] || fail "$n packages, want 6"

echo "== 3. install from the tarballs with scripts disabled; version; exit codes"
docker run --rm --network none \
	-v "$work/tgz:/pkgs:ro" \
	-v "$root/integrations/npm/test/install_test.sh:/t/install_test.sh:ro" \
	-v "$root/testdata/fixtures/scan-action/high:/fx:ro" \
	"${SECRUNA_NODE_IMAGE:-node:24.22.3-bookworm-slim}" sh /t/install_test.sh -inside /pkgs "$version" /fx \
	|| fail "container step"
echo "install_test: PASS"
