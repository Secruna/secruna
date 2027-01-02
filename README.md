# Secruna

Security for AI coding agents: see what they can do, decide what they may do, prove what they did.

> **Status: early access.** Releases are published: the [releases](https://github.com/Secruna/secruna/releases)
> carry the signed archives of the `secruna` binary, with Scan and Guard, and the channels below install them. Rules,
> output and the policy language may still change between versions. Control and Evidence, in the private platform
> repository, are open to invited organisations.

## Scan: what it is and what it is not

Scan (`secruna scan`) reads the configuration of AI coding agents (Claude Code, Cursor, Codex, GitHub Copilot,
VS Code), of their MCP servers and of GitHub Actions workflows that run agents, and reports settings that give an
agent more reach than it needs: shell commands allowed without a prompt, MCP servers whose tools all run without
approval, unpinned servers, credentials in configuration, an agent that runs on untrusted text with a write token.
Every finding names its file, line and fix. The [Scan user guide](docs/scan/README.md) covers every flag and format.

On a device that is not enrolled in Control, `secruna scan` without `--workload-identity` contacts no host. <!-- claim: CLM-scan-no-host -->

This pre-alpha CLI has no usage telemetry; `secruna feed update`, `secruna login` (including `--refresh-keys`) and `secruna logout` use the network as documented in PRIVACY.md. <!-- claim: CLM-no-telemetry -->
[PRIVACY.md](PRIVACY.md) lists, per command, the hosts contacted, what is read and where output goes.

<!-- claim: CLM-scan-stated-limits -->
Scan is not a runtime control. It reads configuration at rest; it does not watch what an agent does, does not stop
a tool call and does not contact an MCP server. A report without findings means that the rules of this version
found nothing in the files they read. It says nothing about the rules the report lists as "not assessed" or about
the sources listed in What Scan cannot see.

## Quick start

On Linux or macOS (x86_64 or arm64) with `curl`, in the directory to scan, for the release `VERSION`:

These commands are the sequence that the install matrix runs for the release installer. <!-- claim: CLM-quick-start-is-install-matrix -->
<!-- claim: CLM-install-matrix-time-limit -->
The install matrix (`.github/workflows/install-matrix.yml`) runs them on five platforms and fails a platform whose
installation and scan take 300 seconds or more; it has not yet run on a hosted runner.

<!-- quick-start:begin -->
```sh
VERSION=0.2.0
curl -fsSLO https://github.com/secruna/secruna/releases/download/v${VERSION}/install-ci.sh
sh install-ci.sh
./.secruna/bin/secruna version
./.secruna/bin/secruna scan .
```
<!-- quick-start:end -->

`install-ci.sh` is a release asset. It carries the release's `checksums.txt`, whose signature the release workflow
verifies before it writes the script; it picks the archive of this OS and architecture, downloads it over HTTPS,
refuses it unless its SHA-256 matches, and puts `secruna` into `./.secruna/bin` (another directory:
`SECRUNA_INSTALL_DIR`). It takes no arguments. To check the script itself before running it, verify
`install-ci.sh.sigstore.json` as shown in [Verifying a release](#verifying-a-release). The last command scans the
current directory and prints a Markdown report; it exits 1 when a finding is at `high` or above, 0 otherwise.
Windows (x86_64): run the same commands in Git Bash, then `./.secruna/bin/secruna.exe`; or download
`secruna_<version>_windows_amd64.zip` and verify it as shown in [Verifying a release](#verifying-a-release).

## Installation

| Channel | Command | Notes |
|---|---|---|
| Release installer | See the quick start | `install-ci.sh` installs the release archive: Linux, macOS, Windows (Git Bash); amd64 and arm64 (Windows amd64 only) |
| Homebrew (macOS) | `brew install --cask secruna/tap/secruna` | The cask checks the SHA-256 of the archive it downloads |
| npm | `npm install --save-dev --ignore-scripts @secruna/cli`, then `npx secruna version` | `@secruna/cli` depends on one package per platform that carries the binary |
| GitHub Action | `uses: secruna/scan-action@<commit>` | [integrations/scan-action](integrations/scan-action/README.md) |
| From source | `make build`, then `dist/secruna` | Needs the tools of "Working on the code" below |

Every channel above carries the releases from v0.1.1 on. Each release also publishes the container image
`ghcr.io/secruna/secruna:<version>`, which the MCP registry entry runs.

## Verifying a release

<!-- claim: CLM-release-signature-verification -->
Each public release carries `checksums.txt` (the SHA-256 of every archive), `checksums.txt.sigstore.json` (its cosign
keyless signature) and a build-provenance attestation of every archive, all made by the reusable workflow
`Secruna/release-workflows/.github/workflows/build-sign.yml`, which the release workflow of this repository calls at
a commit. In the directory of the downloaded files, with [cosign](https://github.com/sigstore/cosign) and the
[GitHub CLI](https://cli.github.com):

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$' \
  --certificate-github-workflow-repository Secruna/secruna \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
sha256sum --check --strict --ignore-missing checksums.txt
gh attestation verify secruna_<version>_<os>_<arch>.tar.gz -R Secruna/secruna \
  --signer-workflow Secruna/release-workflows/.github/workflows/build-sign.yml
```

The first command must print `Verified OK`; the second must print `OK` for each downloaded archive (on macOS:
`shasum -a 256 -c`); the third must exit with code 0 for the archive it names. The installer of the quick start,
`install-ci.sh`, has its own keyless signature, `install-ci.sh.sigstore.json`, made by the same workflow; check it
before `sh install-ci.sh` with the first command, naming `install-ci.sh.sigstore.json` and `install-ci.sh` instead
of the two `checksums.txt` files. The identity in the first and the third command is the workflow file of
the separate repository `Secruna/release-workflows`, run for this repository, and not a workflow of this
repository: the identity `release.yml@refs/tags/<tag>` of earlier drafts of this page is no longer the signer. The
commands accept that file at any commit; they do not check that the commit which signed is a reviewed one. The first
release signed this way is v0.1.2; v0.1.1 was signed by `.github/workflows/release.yml` of this repository at its
tag, and the README of the tag `v0.1.1` holds the commands for it.

## The products

Four products, built from two deliverables. This repository holds the `secruna` binary (Scan and Guard); Control and
Evidence live in the private platform repository.

| Product | Purpose | Deliverable | Licence |
|---|---|---|---|
| **Scan** | Read agent, MCP and workflow configuration and report risky settings | `secruna` binary | Apache-2.0 |
| **Guard** | Turn one YAML policy into each agent client's native settings and hooks, and decide tool calls locally | `secruna` binary | Apache-2.0 |
| **Control** | Distribute policy to enrolled devices, route approvals to people, keep an audit log | `secruna-control` server and web application | Proprietary |
| **Evidence** | Compute from the audit log which controls of a framework have evidence. Without evidence the status is "not assessed" | `secruna-control` (module) | Proprietary add-on |

## Guard

Guard (`secruna guard`) turns one policy into the settings and hooks of the agent clients. In this build `secruna
guard apply` installs into Claude Code, Cursor and Codex at user scope (`--client claude-code,cursor,codex`; without
`--client`, all detected supported clients are selected), and only into Claude Code at system scope (`--scope system`). The [Guard user guide](docs/guard/README.md) has a [quick start](docs/guard/quickstart.md), the policy
language and the commands. Guard evaluates arguments, not traffic: it decides on the arguments an agent client
passes to its hook and does not see what a program does after it starts. [What Guard cannot do](docs/guard/limits.md)
lists its stated limits, and the [capability matrix](docs/guard/capabilities.md), generated from the code, shows
what each client version supports.

### Guard quick start

The [Guard quick start](docs/guard/quickstart.md) explains each step. Write a starter policy in observe mode,
validate it, review the changes, install the hooks, check the installation and read the decisions that Guard
records:

**Before applying changes**, check every client listed in the dry run. The example assumes only Claude Code
is detected. To limit installation to Claude Code, add `--client claude-code` to both apply commands.
Start in observe mode. This build has no `guard remove` command. Keep a backup of your client settings.

<!-- guard-quick-start:begin -->
```console
$ secruna guard init
$ secruna guard validate
$ secruna guard apply --dry-run
$ secruna guard apply
$ secruna guard status
$ secruna guard log
```
<!-- guard-quick-start:end -->

`guard apply` must be run by a person at an interactive terminal and asks for a typed code. Start a new Claude Code
session after it so that the client loads the hooks. [Privacy](PRIVACY.md) lists the hosts each of these commands
contacts.

## Windows support

Windows 10 22H2 and later and Windows 11 (x86_64) are tier 2 for Scan (NFR-0.3, NFR-1.5); the
[Scan v0.2 release notes](docs/release-notes/scan-v0.2.md) describe the Windows release job. The Windows job of
`.github/workflows/platforms.yml` builds `secruna.exe`, runs the unit suite and runs one end-to-end smoke test
(`internal/cli/windows_smoke_test.go`) on a fixture repository and on a fixture user profile found through
`%USERPROFILE%` and `%APPDATA%`. The release notes state which failures in this job block a release.

The same job also runs a Scan step with two parts:

- all tests of `internal/scan/...`, which include the rule fixtures;
- the tests of `secruna scan` in `internal/cli` that the step names: end-to-end, corpus, rule selection, exit codes,
  strict mode, redaction, output formats, pre-commit, upload, and `TestWindowsPathsFixture`, a fixture home with the
  user-level files of each supported client in their Windows locations.

The job `determinism` compares the list of passed tests with a Linux run of the same tests; tests built for one
operating system only are left out of that comparison. The Scan step has not yet run on a hosted runner. It does not run
the tests of the other commands, such as `report`, `feed` and `config`: like the other unit tests outside the Guard
and Scan suites, their failures are listed in the job summary and do not fail the job.

The Windows jobs also run the checks of enrolment, key storage in the Credential Manager and detached sync, and measure
the latency of the Guard hook. These are tier 2: a failure is listed in the job summary and does not fail a job. The
latency is compared with a stored baseline once one is recorded; none is recorded yet.

Known gaps:

1. Registry and Group Policy sources are not read: a report without findings says nothing about managed policy kept
   in the registry (`HKLM\SOFTWARE\Policies\…`) or set by Group Policy (What Scan cannot see).
2. Windows binaries carry no Authenticode signature in v0.1.
3. WSL counts as Linux: inside WSL, use the Linux build of Scan. Scan has no WSL-specific discovery of the Windows
   profile under `/mnt/c/…`; to scan the Windows side, run `secruna.exe` on Windows.
4. Windows becomes tier 1 for Scan only once the Scan suites above have passed on a hosted Windows runner; no
   such run is recorded yet.
5. PowerShell profiles are read only below `Documents` in the user profile
   (`Documents\PowerShell\Microsoft.PowerShell_profile.ps1`, `Documents\PowerShell\Profile.ps1`,
   `Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1`). Scan does not read
   `Documents\WindowsPowerShell\Profile.ps1`, the profiles for all users, or a `Documents` folder that was moved, for
   example to OneDrive, and the report does not list them as not assessed.
6. The Windows job has a required step that writes a fixture to the machine-wide locations (`C:\Program Files\…`,
   `C:\ProgramData\…`) and scans it there. This step has not yet run on a hosted runner; until then these locations
   are tested only in a directory that stands for the drive.
7. Guard does not read the command line of the client process on Windows, so an unattended run is recognised only
   through another session signal ([Client compatibility](docs/compatibility.md#windows)).

Unit tests that fail on Windows. The first complete Windows run (v0.1.0-rc.10,
[run 48064761839](https://github.com/Secruna/secruna/actions/runs/48064761839), job summary) failed 240 tests in 44
packages outside the required checks; the Guard suites, the Scan smoke test, the Action end-to-end test and the
determinism comparison passed. The failures fall into these groups, each still waiting for its issue:

| Group | Tests (about) | Cause seen in the run |
|---|---|---|
| Guard apply round trip | 80 | Tests assume symbolic links and Unix file ownership |
| Unattended-mode conformance | 65 | Shell commands are classified `shell.unknown` on Windows |
| Claude Code settings compile | 34 | The Claude Code registry path is not resolved on Windows |
| Action repository members | 17 | A repository member is reported as `remote` |
| Schedule | 15 | Paths are rejected as `invalid path` |
| Base pins | 11 | A pin is reported without its reason |
| Tool `main` tests | few | Scan exit codes differ from the expected ones |

## Repository map

One Go module, `github.com/secruna/secruna`. Every directory has a README that states its responsibility and names
its design notes. Control, Evidence, the web application and the deployment files live in the private platform
repository.

| Path | Content | Licence |
|---|---|---|
| `cmd/secruna` | The `secruna` command | Apache-2.0 |
| `pkg/` | Public packages shared by the device and the server: `schema`, `canon`, `chain`, `sign`, `policy`, `action`, `classify`, `secrets`, `mcpid`, `event` | Apache-2.0 |
| `internal/` | `cli`, `scan/*`, `guard/*`, `controlclient`, `mcpserver`, `platform/*` | Apache-2.0 |
| `rules/`, `policies/`, `schemas/` | Built-in Scan rules, policy templates, published JSON Schemas | Apache-2.0 |
| `testdata/`, `bench/` | Conformance vectors, fixtures, corpora; benchmark baselines | Apache-2.0 |
| `integrations/` | GitHub Action, Claude Code plugins, MCP registry entry, npm launcher | Apache-2.0 |
| `tools/` | `repo-checks` (the repository's own gates), `benchhook`, `gen`, pinned tool versions | Apache-2.0 |
| `docs/` | User documentation: Scan guide and rule pages, CI guides, published schemas and examples, release notes | Apache-2.0 |
| `.github/` | Workflow definitions, action allow-list, code owners. Not active: the repository has no remote | — |

## Working on the code

Prerequisites: Go 1.21 or later (it fetches the pinned toolchain from the module proxy), Python 3.11 or later,
`git`, GNU Make.

```sh
make setup   # pinned tools into ./bin, git hooks
make check   # every gate; this must pass before a change is handed over
```

| Command | Gate |
|---|---|
| `make lint` | gofumpt, golangci-lint, repository layout, licence headers, import-graph rules and repository boundary |
| `make type` | `go vet` |
| `make test` | `go test -race` and the snapshot feed guards |
| `make build` | `secruna` into `./dist` and a compile for every release platform |
| `make check` | All of the above, and: generated files, negative controls, names deny-list, commit messages, workflow hardening, vulnerability scan, licence allow-list, secret scan |
| `make help` | Every target |

`make check` needs the private names deny-list at `~/.config/secruna-dev/denylist.txt`
(see [`tools/repo-checks`](tools/repo-checks/README.md)). Without it the check fails: a gate that cannot run
fails.

Rules for changes are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation

The user documentation in this repository is the [Scan user guide](docs/scan/README.md), the
[Guard user guide](docs/guard/README.md), the [CI guides](docs/ci/README.md), the published
[JSON Schemas](docs/schemas) and [examples](docs/examples), and the release notes; [docs/README.md](docs/README.md)
describes the `docs/` folder. The architecture, decision,
security and product documents are design notes kept in the private platform repository; READMEs and code comments
cite them by name and section ("design notes, private"), not by path.

## Licence

This repository is licensed under the [Apache License 2.0](LICENSE) ([NOTICE](NOTICE)). Control and Evidence are
proprietary and live in the private platform repository.

## Security

See [SECURITY.md](SECURITY.md).

## Rebuilding a release

Each release will carry `checksums-unsigned.txt`, the SHA-256 of the five binaries
(darwin amd64 and arm64, linux amd64 and arm64, windows amd64) before signing. Use it to check that the
source of a tag builds to the hashes in that list. The macOS binaries change when they are signed and
notarised, so the archives listed in `checksums.txt` cannot be compared with a rebuild. The list is not
covered by `checksums.txt` or its signature: a match shows that the tag reproduces the list you
downloaded, not that the list or a published binary is authentic.

To rebuild a release yourself you need Docker, a clone of this repository with its tags, and access to
the Go module proxy. Download `checksums-unsigned.txt` from the release page, then run:

```sh
make reproduce VERSION=vX.Y.Z CHECKSUMS=path/to/checksums-unsigned.txt
```

The target clones the tag into a temporary directory and builds it in a `golang` container with the Go
toolchain of that tag's `go.mod` and the GoReleaser of its `tools/pinned-tools.txt`. It then compares
the five binaries: `5/5 identical`, or one `DIFFERENT <os>/<arch>` line per binary that differs and a
non-zero exit code. To check a local snapshot, run `make snapshot` on a committed tree, then pass its
version (`0.0.0-SNAPSHOT-<commit>`) as `VERSION` and `CHECKSUMS=dist/release/checksums-unsigned.txt`.
