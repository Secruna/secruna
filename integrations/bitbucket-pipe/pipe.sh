#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
set -eu
set -f
LC_ALL=C
export LC_ALL
umask 077
die() { printf '%s\n' "$1" >&2; exit 2; }
case ${CODE_INSIGHTS:-true} in true|false) ;; *) die 'CODE_INSIGHTS must be true or false' ;; esac
case ${FAIL_ON:-high} in critical|high|medium|low|none) ;; *) die 'invalid FAIL_ON' ;; esac
PATH_ARG=${PATH_ARG:-.}
BASELINE=${BASELINE:-}
[ "${#PATH_ARG}" -le 4096 ] && [ "${#BASELINE}" -le 1024 ] || die 'path input exceeds the limit'
FORMAT=${FORMAT-sarif}
[ "${#FORMAT}" -le 64 ] || die 'FORMAT exceeds the limit'
IFS=,
for fmt in $FORMAT; do
    case $fmt in sarif|json|md) ;; *) die 'FORMAT must list sarif, json or md, separated by commas' ;; esac
done
unset IFS
ARGS=${ARGS:-}
[ "${#ARGS}" -le 8192 ] 2>/dev/null || die 'ARGS exceeds the limit'
# ARGS is a whitespace-separated argv, never shell source. Reject flags that could
# change the repository, base, output, or network boundary owned by this wrapper.
# shellcheck disable=SC2086 # intentional field splitting, with globbing disabled
set -- ${ARGS:-}
for arg do
    case $arg in --deterministic|--strict|--today=????-??-??) ;;
        *) die 'unsupported ARGS; use --deterministic, --strict or --today=YYYY-MM-DD' ;;
    esac
done
work=$(mktemp -d "${TMPDIR:-/tmp}/secruna-pipe.XXXXXX") || die 'cannot create a work directory'
trap 'rm -rf "$work"' 0
trap 'exit 2' HUP INT TERM
# The Markdown report goes to the job log; FORMAT selects the files kept in secruna-reports/.
set -- scan "$@" --scope repo --fail-on "${FAIL_ON:-high}" --output md --output "json=$work/scan.json"
IFS=,
for fmt in $FORMAT; do
    [ "$fmt" = json ] || set -- "$@" --output "$fmt=$work/scan.$fmt"
done
unset IFS
if [ "${BITBUCKET_PR_ID+x}" = x ]; then
    secruna-pr-base "${BITBUCKET_PR_DESTINATION_COMMIT:-}" "$work/base" "${BASELINE:-}" || exit 2
    set -- "$@" --pr-base-dir "$work/base"
elif [ -n "${BASELINE:-}" ]; then
    set -- "$@" --baseline "$BASELINE"
fi
status=0
secruna "$@" -- "${PATH_ARG:-.}" || status=$?
case $status in 0|1|2) ;; *) status=2 ;; esac
# Replace, never write through, whatever the checkout holds at secruna-reports (it may be a link).
if ! { rm -rf -- secruna-reports && mkdir -- secruna-reports; }; then
    printf '%s\n' 'cannot create secruna-reports' >&2
    [ "$status" -ne 0 ] || status=2
fi
IFS=,
for fmt in $FORMAT; do
    if [ -f "$work/scan.$fmt" ] && ! cp -- "$work/scan.$fmt" "secruna-reports/scan.$fmt"; then
        printf '%s\n' 'cannot write a report file' >&2
        [ "$status" -ne 0 ] || status=2
    fi
done
unset IFS
if [ "${CODE_INSIGHTS:-true}" = true ]; then
    if ! secruna-bitbucket "$status" "${BITBUCKET_WORKSPACE:-}" "${BITBUCKET_REPO_SLUG:-}" "${BITBUCKET_COMMIT:-}" < "$work/scan.json"; then
        printf '%s\n' 'Code Insights reporting failed; not assessed' >&2
        [ "$status" -ne 0 ] || status=2
    fi
fi
exit "$status"
