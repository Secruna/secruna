#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
set -eu
# Restore the scan failure after both report storage steps have been attempted.
status=invalid
if [ -f .secruna-orb-status ] && [ "$(wc -c < .secruna-orb-status)" -le 4 ]; then
    status=$(cat .secruna-orb-status)
fi
rm -f .secruna-orb-status
case $status in
    [0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5]) exit "$status" ;;
    *) printf '%s\n' 'CircleCI: missing or invalid scan status' >&2; exit 2 ;;
esac
