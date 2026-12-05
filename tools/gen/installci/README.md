# `tools/gen/installci`

Apache-2.0 release installer generator. Design notes (private): ADR 0028 level 1 and scan-engine §10.6.
Imports: standard library only.
Run from the repository root. Every run verifies the signature of `checksums.txt` first and renders nothing
when it does not verify. A release run writes `RELEASE/install-ci.sh`; `--dry-run` prints the script instead
and never creates the release asset (`--out` writes either to a new file). Verification inputs are in the
releasing design notes (private).
