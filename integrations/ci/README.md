# `integrations/ci` — Shared CI helpers

Apache-2.0 distribution scripts for Scan. Keep scan decisions in the binary; use this directory for
CI packaging and Git extraction. Design notes (private): ADR 0028 level 1, ADR 0021; and
[the manifest schema](../../schemas/pr-base-v1.schema.json).

## Pull-request base extraction

From the checked-out repository, run:

```sh
set -eu
secruna-pr-base "$BASE_COMMIT" "$BASE_DIR" .secruna/baseline.json
secruna scan --pr-base-dir "$BASE_DIR" .
```

Supply a full 40- or 64-character hexadecimal commit id and a **new, nonexistent** output directory
whose parent exists. Use a runner temporary location outside the scanned tree. Omit the third argument
when no baseline is selected. Use a repository-relative baseline path without `..` path components, backslashes or
colons, in valid UTF-8 without control, format (zero-width, bidirectional) or line separator characters; the scan
refuses the same in the manifest. `.` components and repeated slashes are removed, so `./reports//base.json`
selects `reports/base.json`. Stop the job if extraction fails;
do not fall back to a scan without `--pr-base-dir`. Remove the output directory before retrying extraction.

The helper exits 2 when `.secruna/scan.yaml` or the selected baseline is a symbolic link or a directory at the
base commit, and when the base exceeds the limits the scan applies to the manifest: more than 200 rule files, a
rule file above 64 KiB, a configuration above 256 KiB, a baseline above 4 MiB, a rule path with more than 32
slashes, or a tree listing above 1 MiB. A rule file whose name breaks the rules for the baseline path above is
refused too. A failed write also exits 2 and leaves no manifest.

Provide POSIX `sh`, Git, `mktemp`, `od`, NUL-capable `xargs` (`-0`), and the usual text/file utilities on PATH.
Keep the base commit in the checkout for offline extraction; otherwise allow the helper's single-commit
`git fetch --depth 1 origin "$BASE_COMMIT"`. The fetch never prompts, and it stops after 300 seconds
when a `timeout` utility that takes seconds first (GNU coreutils, current BusyBox) is on PATH; without one it has
no time limit. The local Git commands have none, so set the CI job's time and resource limits.
Inspect `.secruna-pr-base` in the output directory for the explicit config/baseline presence entries and
the regular-file rule inventory. The optional `baseline` field selects the baseline; omission selects none.

What remains unverified on the hosted platforms is listed in `docs/ci/README.md`.

## Local checks and Action packaging

Run `bash integrations/ci/test/prbase_helper_test.sh PATH_TO_SECRUNA` from the repository root (Bash, Git and
jq required). It repeats the main cases under each other POSIX shell it finds and prints `NOT ASSESSED` for those
that are not installed. Besides the helper cases, it self-scans the Action directory and the helper and proves with a
negative control that each file it counts is actually read. The scanner does not read the extensionless helper
or the composite `action.yml`, so the test prints `NOT ASSESSED` for them (the helper's content is scanned
through a `.sh` copy).
Run `bash integrations/scan-action/test/pr_weakening_test.sh PATH_TO_SECRUNA` for the Action regression.
Run `bash integrations/ci/test/shellcheck_test.sh`: ShellCheck at the default severity, `-s sh` for both helper
copies and `-s bash` for `scan.sh` and the tests. Without ShellCheck on PATH it exits 2 (not assessed).

After changing `secruna-pr-base`, copy it to `integrations/scan-action/secruna-pr-base`, retain executable
permissions (mode 0755 in Git), and check both copies with `cmp`; the helper test checks both. Include that copy in the whole-directory Action mirror.
