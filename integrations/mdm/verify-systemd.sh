#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
set -eu
# Run from the repository root; the native verifier needs an executable and user targets.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
tools/go build -o "$work/secruna" ./cmd/secruna
mkdir -m 700 "$work/runtime"
sed "s|/usr/local/bin/secruna|$work/secruna|" integrations/mdm/linux/secruna-managed-login.service > "$work/secruna-managed-login.service"
XDG_RUNTIME_DIR="$work/runtime" systemd-analyze --user --man=no verify "$work/secruna-managed-login.service"
echo 'systemd user unit: verified'
