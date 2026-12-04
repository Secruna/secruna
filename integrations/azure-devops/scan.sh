#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
set -eu
set -f
umask 077
export LC_ALL=C
export SECRUNA_INSTALL_DIR="$SECRUNA_OUT/bin"
sh "$SECRUNA_TASK/install-ci.sh"
set -- scan --scope repo --fail-on "$SECRUNA_FAIL_ON" \
  --output "junit=$SECRUNA_OUT/scan.xml" --output "md=$SECRUNA_OUT/scan.md"
if [ "$SECRUNA_JSON" = true ]; then set -- "$@" --output "json=$SECRUNA_OUT/scan.json"; fi
if [ "$SECRUNA_SARIF" = true ]; then
  mkdir "$SECRUNA_OUT/sarif"
  set -- "$@" --output "sarif=$SECRUNA_OUT/sarif/scan.sarif"
fi
if [ "${BUILD_REASON:-}" = PullRequest ]; then
  case ${BUILD_SOURCEVERSION:-} in ''|*[!0-9a-fA-F]*) exit 2;; esac
  [ "${#BUILD_SOURCEVERSION}" -eq 40 ] || [ "${#BUILD_SOURCEVERSION}" -eq 64 ] || exit 2
  # The base is the first parent of the merge commit; a source version without a second parent is not
  # that merge commit, and its first parent may carry the change's own configuration.
  git rev-parse -q --verify "$BUILD_SOURCEVERSION^2^{commit}" >/dev/null || exit 2
  base=$(git rev-parse --verify "$BUILD_SOURCEVERSION^1^{commit}") || exit 2
  "$SECRUNA_INSTALL_DIR/secruna-pr-base" "$base" "$SECRUNA_OUT/base" "$SECRUNA_BASELINE"
  set -- "$@" --pr-base-dir "$SECRUNA_OUT/base"
elif [ -n "$SECRUNA_BASELINE" ]; then
  set -- "$@" --baseline "$SECRUNA_BASELINE"
fi
# Deliberate whitespace splitting with globbing disabled, after the Node allow-list.
for arg in $SECRUNA_ARGS; do set -- "$@" "$arg"; done
exec "$SECRUNA_INSTALL_DIR/secruna" "$@" -- "$SECRUNA_PATH"
