#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
set -efu
LC_ALL=C
export LC_ALL
umask 077
die() { printf '%s\n' "$1" >&2; exit 2; }
# The orb restores this status after storage; direct callers keep the scan exit.
work=
if [ "${SECRUNA_DEFER_EXIT:-}" = 1 ]; then
    rm -f .secruna-orb-status || die 'CircleCI: cannot clear scan status'
fi
finish() {
    code=$?
    trap - 0
    if [ -n "$work" ]; then rm -rf "$work" || code=2; fi
    if [ "${SECRUNA_DEFER_EXIT:-}" = 1 ]; then
        printf '%s\n' "$code" > .secruna-orb-status || exit 2
        exit 0
    fi
    exit "$code"
}
trap finish 0
trap 'exit 2' HUP INT TERM
# Clear stale results even when input validation fails. This path is fixed.
rm -rf secruna-reports
for value in "${SECRUNA_PATH:-}" "${SECRUNA_FAIL_ON:-}" "${SECRUNA_FORMAT:-}" \
    "${SECRUNA_BASELINE:-}" "${SECRUNA_VERSION:-}" "${SECRUNA_ARGS:-}" "${SECRUNA_BASE_BRANCH:-}"; do
    [ "${#value}" -le 4096 ] || die 'CircleCI: input exceeds 4096 bytes'
done
[ -n "${SECRUNA_PATH:-}" ] || die 'CircleCI: path is required'
case ${SECRUNA_FAIL_ON:-} in critical|high|medium|low|none) ;; *) die 'CircleCI: invalid fail-on' ;; esac
[ -n "${SECRUNA_VERSION:-}" ] || die 'CircleCI: version is required'
identity=$(secruna version 2>/dev/null) || die 'CircleCI: cannot read scanner version'
case $identity in "secruna $SECRUNA_VERSION ("*) ;; *) die 'CircleCI: scanner version does not match version' ;; esac

# Only switches without values are accepted; they cannot replace base protection,
# output paths or threshold. Word splitting is intentional; globbing is disabled.
set --
IFS=' 	
'
for arg in ${SECRUNA_ARGS:-}; do
    case $arg in
        --strict|--deterministic|--no-color|--verbose|--quiet|--experimental) set -- "$@" "$arg" ;;
        *) die 'CircleCI: unsupported args switch' ;;
    esac
done
set -- scan "$@" --scope repo --fail-on "$SECRUNA_FAIL_ON" --output junit=secruna-reports/tests/scan.xml
IFS=', 	
'
[ -n "${SECRUNA_FORMAT:-}" ] || die 'CircleCI: format is required'
formats_seen=
for format in $SECRUNA_FORMAT; do
    case $format in
        md|json|sarif|codequality) set -- "$@" --output "$format=secruna-reports/scan.$format" ;;
        *) die 'CircleCI: invalid format' ;;
    esac
    formats_seen=yes
done
[ -n "$formats_seen" ] || die 'CircleCI: format is required'
baseline=${SECRUNA_BASELINE:-}
if [ -n "$baseline" ]; then
    case $baseline in /*|*..*|*\\*|*:*|./*|*/./*|*/.|*//*|*/|.) die 'CircleCI: invalid baseline' ;; esac
    [ "${#baseline}" -le 1024 ] || die 'CircleCI: invalid baseline'
    if printf '%s' "$baseline" | grep -q '[[:cntrl:]]'; then die 'CircleCI: invalid baseline'; fi
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/secruna-orb.XXXXXX") || die 'CircleCI: cannot prepare base directory'
if [ "${CIRCLE_PULL_REQUEST+x}" = x ]; then
    branch=${SECRUNA_BASE_BRANCH:-}
    [ -n "$branch" ] || die 'CircleCI: base-branch is required for pull requests'
    case $branch in -*) die 'CircleCI: invalid base-branch' ;; esac
    # The image runs as a non-root user and the checkout may own the clone: trust the clone for git.
    export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$PWD"
    git check-ref-format "refs/heads/$branch" >/dev/null 2>&1 || die 'CircleCI: invalid base-branch'
    git fetch --no-tags origin "+refs/heads/$branch:refs/remotes/origin/$branch" >/dev/null 2>&1 || die 'CircleCI: cannot fetch base-branch'
    base=$(git merge-base HEAD "refs/remotes/origin/$branch" 2>/dev/null) || die 'CircleCI: cannot resolve merge base'
    secruna-pr-base "$base" "$work/base" "$baseline" >/dev/null 2>&1 || die 'CircleCI: base extraction failed'
    set -- "$@" --pr-base-dir "$work/base"
elif [ -n "$baseline" ]; then
    set -- "$@" --baseline "$baseline"
fi
mkdir -p secruna-reports/tests || die 'CircleCI: cannot create report directory'
code=0
secruna "$@" -- "$SECRUNA_PATH" || code=$?
exit "$code"
