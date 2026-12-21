#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# Run from the repository root on an authorized Linux host with pinned tools
# and cached modules. Keep the command blocks aligned with CI (local_test.go).
set -eu

if [ "$(uname -s)" != Linux ]; then
  echo 'egress: Linux network namespaces and strace required' >&2
  exit 2
fi

echo 'egress: build driver, CLI and sabotage fixture'
command -v unshare strace ip
mkdir -p .cache/bin
# Exercise traversal of a runner-owned private checkout ancestor.
chmod 0750 .cache/bin
# Without cgo: the C resolver's cache socket would trace as a DNS attempt.
CGO_ENABLED=0 tools/go build -o .cache/bin/repo-checks ./tools/repo-checks
CGO_ENABLED=0 tools/go build -o .cache/bin/secruna ./cmd/secruna
CGO_ENABLED=0 tools/go build -tags egressleak -o .cache/bin/secruna-egressleak ./tools/repo-checks/egress/testdata/egressleak
CGO_ENABLED=0 tools/go build -tags egressleak -o .cache/bin/secruna-hookleak ./tools/repo-checks/egress/testdata/hookleak

echo 'egress: normal run'
sudo .cache/bin/repo-checks egress -binary .cache/bin/secruna -privacy PRIVACY.md > .cache/egress.log
cat .cache/egress.log
.cache/bin/repo-checks egress -privacy PRIVACY.md -verify-log .cache/egress.log

echo 'egress: offline run'
sudo unshare --net .cache/bin/repo-checks egress -binary .cache/bin/secruna -privacy PRIVACY.md > .cache/egress-offline.log
cat .cache/egress-offline.log
.cache/bin/repo-checks egress -privacy PRIVACY.md -verify-log .cache/egress-offline.log

echo 'egress: DNS negative control'
if sudo .cache/bin/repo-checks egress -binary .cache/bin/secruna-egressleak -privacy PRIVACY.md > .cache/leak.log 2>&1; then
  echo 'egressleak was not detected'
  exit 1
fi
cat .cache/leak.log
grep -F 'secruna scan' .cache/leak.log
grep -F '192.0.2.53' .cache/leak.log

echo 'egress: hook DNS negative control'
if sudo .cache/bin/repo-checks egress -binary .cache/bin/secruna-hookleak -privacy PRIVACY.md > .cache/hookleak.log 2>&1; then
  echo 'hookleak was not detected'
  exit 1
fi
cat .cache/hookleak.log
grep -F 'secruna guard hook --client' .cache/hookleak.log
grep -F '192.0.2.53' .cache/hookleak.log

echo 'egress: missing command negative control'
sed '/| `secruna` | `secruna rules show` |/d' PRIVACY.md > .cache/privacy-missing.md
if sudo .cache/bin/repo-checks egress -binary .cache/bin/secruna -privacy .cache/privacy-missing.md > .cache/missing.log 2>&1; then
  echo 'missing privacy row was not detected'
  exit 1
fi
cat .cache/missing.log
grep -F 'command not documented: rules show' .cache/missing.log

echo 'egress: host network negative control'
if sudo .cache/bin/repo-checks egress -inside -binary .cache/bin/secruna -privacy PRIVACY.md > .cache/host.log 2>&1; then
  echo 'host network was not detected'
  exit 1
fi
cat .cache/host.log
grep -F 'namespace must contain only active loopback' .cache/host.log

echo 'egress: child execution negative control'
CGO_ENABLED=0 tools/go build -tags egressleak -o .cache/bin/secruna-execleak ./tools/repo-checks/egress/testdata/execleak
if sudo .cache/bin/repo-checks egress -binary .cache/bin/secruna-execleak -privacy PRIVACY.md > .cache/execleak.log 2>&1; then
  echo 'execleak was not detected'
  exit 1
fi
cat .cache/execleak.log
grep -F -- '--pr-base-dir' .cache/execleak.log
grep -F 'subsequent program execution attempt' .cache/execleak.log
